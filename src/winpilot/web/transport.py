"""Pinned, single-hop HTTP. No ambient proxies, redirects, retries or shared cookie jar."""

import asyncio
from contextlib import asynccontextmanager
from ipaddress import ip_address
import re
import ssl
from urllib.parse import urlsplit
import urllib.request

import certifi
import httpcore
import httpx

from winpilot.web.static import MAX_BYTES, _scope


def system_proxy():
    # Windows user settings only. Neither the model, the page nor environment
    # variables can supply a proxy endpoint or credentials.
    configured = urllib.request.getproxies_registry().get("https", "")
    match = re.fullmatch(r"http://(127\.0\.0\.1|localhost|\[::1\]):([1-9][0-9]{0,4})/?", configured, re.I)
    if not match or int(match[2]) > 65535:
        raise ValueError("SYSTEM_PROXY_UNAVAILABLE")
    return ("::1" if match[1] == "[::1]" else "127.0.0.1", int(match[2]))


class LoopbackTunnel(httpcore.AnyIOBackend):
    """CONNECT the already validated IP. TLS still verifies the original host."""

    def __init__(self, endpoint):
        self.endpoint = endpoint

    async def connect_tcp(self, host, port, timeout=None, local_address=None, socket_options=None):
        address = ip_address(host)
        if port != 443 or _scope(address) != "public":
            raise ValueError("UNSAFE_URL")
        target = (f"[{address}]:443" if address.version == 6 else f"{address}:443").encode("ascii")
        proxy_host, proxy_port = self.endpoint
        url = httpcore.URL(scheme=b"http", host=proxy_host.encode("ascii"), port=proxy_port, target=target)
        stream = await super().connect_tcp(
            proxy_host, proxy_port, timeout=timeout, socket_options=socket_options
        )
        try:
            connection = httpcore.AsyncHTTP11Connection(origin=url.origin, stream=stream)
            response = await connection.handle_async_request(
                httpcore.Request(b"CONNECT", url, headers=[(b"Host", target)])
            )
            if response.status != 200:
                raise ValueError("PROXY_CONNECT_REJECTED")
            return response.extensions["network_stream"]
        except BaseException:
            await stream.aclose()
            raise


class PinnedTransport:
    def __init__(self, proxy=None):
        self.proxy = proxy
        self.document_deadline = None
        self.pools = {}
        self.context = None

    @asynccontextmanager
    async def fetch(self, request, url, addresses, same_origin, check):
        p = urlsplit(url)
        if self.context is None:
            self.context = asyncio.create_task(
                asyncio.to_thread(ssl.create_default_context, cafile=certifi.where())
            )
        context = await asyncio.shield(self.context)
        # Never share a TLS connection between names on the same CDN IP.
        if p.netloc not in self.pools:
            if len(self.pools) >= 64:
                raise ValueError("ORIGIN_LIMIT")
            if self.proxy:
                self.pools[p.netloc] = httpcore.AsyncConnectionPool(
                    ssl_context=context,
                    network_backend=LoopbackTunnel(self.proxy),
                    max_connections=12,
                    max_keepalive_connections=3,
                    retries=0,
                )
            else:
                self.pools[p.netloc] = httpx.AsyncHTTPTransport(
                    verify=context,
                    trust_env=False,
                    retries=0,
                    limits=httpx.Limits(max_connections=12, max_keepalive_connections=3),
                )
        # Do not even request the browser's credential-bearing headers for a CDN.
        headers = await request.all_headers() if same_origin else request.headers
        headers = {
            k: v
            for k, v in headers.items()
            if not k.startswith(":")
            and k
            not in {
                "host",
                "connection",
                "proxy-authorization",
                "content-length",
                "transfer-encoding",
                "accept-encoding",
                "upgrade",
                "te",
            }
        }
        if not same_origin:
            headers = {
                k: v
                for k, v in headers.items()
                if k in {"accept", "accept-language", "origin", "user-agent", "range"}
            }
        headers.update({"host": p.netloc, "accept-encoding": "identity"})
        body = None if request.method in ("GET", "HEAD") else request.post_data_buffer
        address = next((ip for ip in addresses if ip.version == 4), addresses[0])
        target = httpx.URL(url).copy_with(host=str(address))
        req = httpx.Request(
            request.method, target, headers=headers, content=body, extensions={"sni_hostname": p.hostname}
        )
        # Render-blocking style and script loads share the document's single
        # deadline. Writes and background requests still use the short timer.
        navigation = request.method == "GET" and getattr(request, "resource_type", None) in {
            "document",
            "stylesheet",
            "script",
        }
        deadline = self.document_deadline if navigation else None
        timer = asyncio.timeout_at(deadline) if deadline is not None else asyncio.timeout(8)
        async with timer:
            check()
            if self.proxy:
                # httpcore 1.0.9's built-in proxy uses the CONNECT address as
                # the TLS name. Use the normal connection pool over our tunnel
                # so that sni_hostname and certificate validation match direct.
                if p.scheme != "https" or _scope(address) != "public":
                    raise ValueError("UNSAFE_URL")
                async with self.pools[p.netloc].stream(
                    req.method, str(req.url), headers=req.headers.raw, content=body, extensions=req.extensions
                ) as raw:
                    yield httpx.Response(raw.status, headers=raw.headers, content=raw.aiter_stream())
                return
            response = await self.pools[p.netloc].handle_async_request(req)
            try:
                yield response
            finally:
                await response.aclose()

    async def close(self):
        for pool in self.pools.values():
            await pool.aclose()
        self.pools.clear()


async def bounded_body(response):
    length = (response.headers.get("content-length") or "").strip().lstrip("0")
    if (
        length.isascii()
        and length.isdecimal()
        and (len(length) > len(str(MAX_BYTES)) or int(length) > MAX_BYTES)
    ):
        raise ValueError("BYTE_LIMIT")
    data = bytearray()
    async for chunk in response.aiter_bytes(65536):
        if len(data) + len(chunk) > MAX_BYTES:
            raise ValueError("BYTE_LIMIT")
        data.extend(chunk)
    return bytes(data)
