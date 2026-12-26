"""Fixed HTTP sources; separate guarded URLs for the work browser. Archive never leaves loopback."""

import asyncio
from hashlib import sha256
import ipaddress
import re
import socket
import time
from urllib.parse import urlsplit

import httpx

SOURCES = {
    "example": "https://example.com/",
    "python": "https://www.python.org/",
    "ietf": "https://www.rfc-editor.org/rfc/rfc9110.html",
}
MAX_BYTES = 4 * 1024 * 1024


class Blocked(Exception):
    def __init__(self, code, step):
        self.code, self.step = code, step
        super().__init__(code)


FORBIDDEN_NETS = tuple(
    map(
        ipaddress.ip_network,
        (
            "169.254.0.0/16",
            "fe80::/10",
            "100.100.100.200/32",
            "0.0.0.0/8",
            "224.0.0.0/4",
            "ff00::/8",
            "::/128",
            "::ffff:0:0/96",
            "64:ff9b::/96",
            "64:ff9b:1::/48",
            "2002::/16",
            "2001::/32",
            "168.63.129.16/32",
        ),
    )
)
LOCAL_NETS = (
    ipaddress.ip_network("127.0.0.0/8"),
    # RFC 1918 private IPv4 ranges
    ipaddress.IPv4Network((0x0A000000, 8)),
    ipaddress.IPv4Network((0xAC100000, 12)),
    ipaddress.IPv4Network((0xC0A80000, 16)),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
)
_DNS = {}


def _scope(ip):
    if any(ip in net for net in FORBIDDEN_NETS):
        raise ValueError("UNSAFE_URL")
    if any(ip in net for net in LOCAL_NETS):
        return "local"
    if ip.is_global and not ip.is_reserved and not ip.is_multicast:
        return "public"
    raise ValueError("UNSAFE_URL")


def canonical(url):
    if "\\" in url or any(ord(c) <= 32 or ord(c) == 127 for c in url):
        raise ValueError("UNSAFE_URL")
    try:
        parts = urlsplit(url)
        host = parts.hostname
        port = parts.port
    except ValueError:
        raise ValueError("UNSAFE_URL") from None
    if (
        parts.scheme not in ("https", "http")
        or not host
        or not host.isascii()
        or "%" in host
        or parts.username is not None
        or port == 0
        or host in {"metadata.google.internal", "metadata.goog", "instance-data.ec2.internal"}
    ):
        raise ValueError("UNSAFE_URL")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        # Reject legacy decimal, octal and hex IPv4 spellings interpreted by browsers.
        if (
            len(host) > 253
            or any(
                not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", part) for part in host.split(".")
            )
            or re.fullmatch(r"(?:[0-9]+|0x[a-f0-9]+)", host.split(".")[-1])
        ):
            raise ValueError("UNSAFE_URL")
        authority = host
    else:
        _scope(ip)
        authority = f"[{ip}]" if ip.version == 6 else str(ip)
    if parts.netloc.lower() != authority + (f":{port}" if port else ""):
        raise ValueError("UNSAFE_URL")
    default = 443 if parts.scheme == "https" else 80
    return f"{parts.scheme}://{authority}" + (f":{port}" if port and port != default else "")


async def public_host(url):
    """Return validated addresses, never give the transport a hostname to resolve again."""
    origin = canonical(url)
    host = urlsplit(origin).hostname
    now = time.monotonic()
    expires, addresses = _DNS.get(host, (0, ()))
    if now >= expires:
        try:
            addresses = (ipaddress.ip_address(host),)
        except ValueError:
            infos = await asyncio.get_running_loop().getaddrinfo(host, 443, type=socket.SOCK_STREAM)
            addresses = tuple(dict.fromkeys(ipaddress.ip_address(i[4][0]) for i in infos))
        scopes = {_scope(ip) for ip in addresses}
        if len(scopes) != 1:
            raise ValueError("UNSAFE_URL")
        if len(_DNS) >= 512:
            _DNS.pop(next(iter(_DNS)))
        _DNS[host] = now + 60, addresses
    return addresses


def article(body):
    import trafilatura
    from lxml import html

    tree = html.fromstring(body)
    title = tree.xpath("string(//title)").strip()
    text = trafilatura.extract(body, favor_precision=True, include_comments=False)
    if not text or not title:
        raise ValueError("NOT_ARTICLE")
    return {"title": title[:120], "characters": len(text), "sample": text[:400]}


class Direct:
    def __init__(self):
        self._client = None

    async def client(self):
        if self._client is None:
            self._client = asyncio.create_task(
                asyncio.to_thread(
                    httpx.AsyncClient, http2=False, trust_env=False, follow_redirects=False, timeout=12
                )
            )
        # One TLS build even when the first caller times out or is frozen.
        task = self._client
        try:
            return await asyncio.shield(task)
        except Exception:
            if self._client is task:
                self._client = None
            raise

    async def close(self):
        if self._client is not None:
            client = await self.client()
            self._client = None
            await client.aclose()

    async def read(self, source):
        http = await self.client()
        async with http.stream("GET", SOURCES[source]) as r:
            if r.status_code != 200:
                raise Blocked(f"HTTP_{r.status_code}", "Read request failed.")
            body = bytearray()
            async for part in r.aiter_bytes(65536):
                if len(body) + len(part) > MAX_BYTES:
                    raise ValueError("BYTE_LIMIT")
                body.extend(part)
            mime = r.headers.get("content-type", "").split(";")[0].lower()
            summary = dict(
                http=r.http_version, bytes=len(body), source=source, digest=sha256(body).hexdigest()
            )
            if mime not in ("text/html", "application/xhtml+xml"):
                raise ValueError("NOT_HTML")
            return summary | await asyncio.to_thread(article, bytes(body))
