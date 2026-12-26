import asyncio
from contextlib import suppress
import time
import weakref

import httpx

from winpilot.contract.schema import decode, require_visible, uid
from winpilot.web.mux import Mux
from winpilot.web.probe import approved, inventory
from winpilot.web.verify import Gap, digest, evidence, verify


def connected(context):
    # A version endpoint returning 200 (including HTML) cannot establish ownership.
    from playwright.async_api import BrowserContext

    return (
        isinstance(context, BrowserContext) and context.browser is not None and context.browser.is_connected()
    )


def same_target(page, frame, epoch, binding):
    return (page, frame, epoch, page.url) == binding


def json_size(headers):
    length = headers.get("content-length", "")
    mime = headers.get("content-type", "").partition(";")[0].strip().lower()
    if (
        mime != "application/json"
        or not isinstance(length, str)
        or not length.isascii()
        or not length.isdecimal()
        or len(length) > 6
        or not 0 < int(length) <= 200000
    ):
        raise Gap("response_invalid")
    return int(length)


def _context_connected(ctx):
    if connected(ctx):
        return True
    browser = getattr(ctx, "browser", None)
    is_conn = getattr(browser, "is_connected", None)
    if callable(is_conn) and not asyncio.iscoroutinefunction(is_conn):
        with suppress(Exception):
            if is_conn() is True:
                return True
    return False


def _browser_disconnected(ctx):
    browser = getattr(ctx, "browser", None)
    is_conn = getattr(browser, "is_connected", None)
    if callable(is_conn) and not asyncio.iscoroutinefunction(is_conn):
        with suppress(Exception):
            return is_conn() is False
    return False


def _close_registrar(ctx):
    for attr in ("once", "on"):
        fn = getattr(ctx, attr, None)
        if callable(fn) and (
            type(fn).__module__ != "unittest.mock" or getattr(fn, "side_effect", None) is not None
        ):
            return fn
    return None


class _CloseTracker:
    __slots__ = ("has_event", "closed_event", "task", "state", "callbacks")

    def __init__(self, ctx):
        self.closed_event = asyncio.Event()
        self.task = None
        self.state = "idle"
        self.callbacks = {}
        reg = _close_registrar(ctx)
        self.has_event = reg is not None
        if reg is not None:
            try:
                reg("close", self._on_close)
            except Exception:
                self.has_event = False

    def _on_task_done(self, task):
        if task.cancelled():
            self.state = "failed"
        else:
            try:
                exc = task.exception()
            except Exception:
                exc = True
            self.state = "failed" if exc is not None else "ok"
        if self.task is task:
            self.task = None

    def _finish_task(self):
        task = self.task
        if task is not None and task.done():
            self._on_task_done(task)

    def _on_close(self, *_):
        self.closed_event.set()
        self.task = None
        for cb in list(self.callbacks.values()):
            with suppress(Exception):
                cb()
        self.callbacks.clear()

    def on_closed(self, key, cb):
        if self.closed_event.is_set():
            with suppress(Exception):
                cb()
        else:
            self.callbacks[key] = cb


_CLOSE_TRACKERS = weakref.WeakKeyDictionary()


def _track_close(ctx):
    try:
        tracker = _CLOSE_TRACKERS.get(ctx)
    except TypeError:
        return _CloseTracker(ctx)
    if tracker is None:
        tracker = _CloseTracker(ctx)
        _CLOSE_TRACKERS[ctx] = tracker
    return tracker


async def close_context(ctx, mux, timeout=3.0):
    if mux:
        mux.disconnect()
    tracker = _track_close(ctx)
    tracker._finish_task()
    if tracker.closed_event.is_set() or _browser_disconnected(ctx):
        tracker._on_close()
        return True
    if timeout <= 0:
        return False
    if tracker.task is None and (
        tracker.state == "idle" or (tracker.state == "failed" and not tracker.has_event)
    ):
        task = asyncio.create_task(ctx.close())
        tracker.task = task
        tracker.state = "running"
        task.add_done_callback(tracker._on_task_done)
    tracker._finish_task()
    task = tracker.task
    if task is None:
        if tracker.has_event:
            if tracker.closed_event.is_set() or _browser_disconnected(ctx):
                tracker._on_close()
                return True
            return False
        if tracker.state == "failed":
            if not _context_connected(ctx):
                tracker._on_close()
                return True
            return False
        tracker._on_close()
        return True
    shielded = asyncio.shield(task)
    event_task = asyncio.create_task(tracker.closed_event.wait()) if tracker.has_event else None
    waiters = [shielded, event_task] if event_task is not None else [shielded]
    done = set()
    try:
        async with asyncio.timeout(timeout):
            done, _ = await asyncio.wait(waiters, return_when=asyncio.FIRST_COMPLETED)
    except TimeoutError:
        if tracker.closed_event.is_set() or _browser_disconnected(ctx):
            tracker._on_close()
            return True
        return False
    finally:
        if not shielded.done():
            shielded.cancel()
        elif not shielded.cancelled():
            with suppress(Exception):
                shielded.exception()
        if event_task is not None and not event_task.done():
            event_task.cancel()
            with suppress(asyncio.CancelledError):
                await event_task
    if tracker.closed_event.is_set() or _browser_disconnected(ctx):
        tracker._on_close()
        return True
    tracker._finish_task()
    if not done or tracker.task is not None:
        return False
    if tracker.state == "failed":
        if tracker.has_event:
            return False
        if not _context_connected(ctx):
            tracker._on_close()
            return True
        return False
    if tracker.has_event:
        await asyncio.sleep(0)
        if tracker.closed_event.is_set() or _browser_disconnected(ctx):
            tracker._on_close()
            return True
        return False
    tracker._on_close()
    return True


def fixture_writer():
    # Building a TLS context can block for seconds. Never do that on the stop
    # event loop. Reuse the transport, not connections across POSTs.
    transport = httpx.AsyncHTTPTransport(
        retries=0, trust_env=False, limits=httpx.Limits(max_keepalive_connections=0)
    )
    return httpx.AsyncClient(transport=transport, trust_env=False, follow_redirects=False)


class Browser:
    def __init__(self):
        self.writer = None
        self.driver = None
        self.contexts = {}
        self.engines = {}
        self.refs = {}
        self.settings = {}
        self._pending_close = {}
        self._key_locks = weakref.WeakValueDictionary()
        self._engine_locks = weakref.WeakValueDictionary()
        self._driver_lock = asyncio.Lock()
        self.starts = 0

    def _key_lock(self, key):
        lock = self._key_locks.get(key)
        if lock is None:
            lock = asyncio.Lock()
            self._key_locks[key] = lock
        return lock

    def _engine_lock(self, channel):
        lock = self._engine_locks.get(channel)
        if lock is None:
            lock = asyncio.Lock()
            self._engine_locks[channel] = lock
        return lock

    async def probe(self, channel):
        return await asyncio.to_thread(inventory, channel)

    def _mark_pending_close(self, key, ctx, mux):
        tracker = _track_close(ctx)
        if tracker.closed_event.is_set() or _browser_disconnected(ctx):
            tracker._on_close()
            self._pending_close.pop(ctx, None)
            return False
        self._pending_close[ctx] = (key, ctx, mux)
        try:
            browser_ref = weakref.ref(self)
            ctx_ref = weakref.ref(ctx)
        except TypeError:
            tracker.on_closed(id(self), lambda c=ctx: self._pending_close.pop(c, None))
        else:

            def _clear_pending(b_ref=browser_ref, c_ref=ctx_ref):
                browser = b_ref()
                target = c_ref()
                if browser is not None and target is not None:
                    browser._pending_close.pop(target, None)

            tracker.on_closed(id(self), _clear_pending)
        return True

    async def _close_if_idle(self, key, ctx, mux, *, deadline=None):
        if self.refs.get(ctx, 0) > 0:
            self._pending_close.pop(ctx, None)
            return True
        if self.contexts.get(key, (None,))[0] is not ctx and ctx not in self._pending_close:
            return True
        if not self._mark_pending_close(key, ctx, mux):
            if self.contexts.get(key, (None,))[0] is ctx:
                self.settings.pop(key, None)
                self.contexts.pop(key, None)
            return True
        lock = self._key_lock(key)
        budget = 3.0 if deadline is None else max(0.0, deadline - time.monotonic())
        if lock.locked() and budget <= 0:
            return False
        try:
            async with asyncio.timeout(budget if lock.locked() else None):
                await lock.acquire()
        except TimeoutError:
            return False
        try:
            if self.refs.get(ctx, 0) > 0:
                self._pending_close.pop(ctx, None)
                return True
            in_contexts = self.contexts.get(key, (None,))[0] is ctx
            if not in_contexts and ctx not in self._pending_close:
                return True
            if in_contexts:
                self.settings.pop(key, None)
                self.contexts.pop(key, None)
            if not self._mark_pending_close(key, ctx, mux):
                return True
            rem = 3.0 if deadline is None else max(0.0, deadline - time.monotonic())
            ok = await close_context(ctx, mux, timeout=rem)
            if ok:
                self._pending_close.pop(ctx, None)
            return ok
        finally:
            lock.release()

    async def drain_pending(self, *, deadline=None):
        ok = True
        for key, ctx, mux in list(self._pending_close.values()):
            if not await self._close_if_idle(key, ctx, mux, deadline=deadline):
                ok = False
        return ok

    async def acquire(
        self, channel, profile_id=None, persistent=False, *, visible=True, allow_disk=True, network="browser"
    ):
        if persistent or profile_id is not None:
            raise ValueError("Only ephemeral contexts are supported")
        key = "private-" + uid()
        ctx, mux, _ = await self.context(
            channel,
            web=True,
            key=key,
            persistent=persistent,
            visible=visible,
            allow_disk=allow_disk,
            network=network,
            add_ref=True,
        )
        released = False
        closed = False

        async def release(*, deadline=None):
            nonlocal released, closed
            if not released:
                released = True
                left = self.refs.get(ctx, 0) - 1
                if left > 0:
                    self.refs[ctx] = left
                else:
                    self.refs.pop(ctx, None)
            if closed:
                return True
            if self.refs.get(ctx, 0) > 0:
                closed = True
                return True
            ok = await self._close_if_idle(key, ctx, mux, deadline=deadline)
            if ok:
                closed = True
            return ok

        return ctx, mux, release

    async def context(
        self,
        channel,
        *,
        web=False,
        key=None,
        persistent=None,
        visible=True,
        allow_disk=True,
        network="browser",
        add_ref=False,
    ):
        require_visible(visible)
        key = key or ("private-" + uid() if web else channel)
        if persistent:
            raise ValueError("Only ephemeral contexts are supported")
        async with self._key_lock(key):
            cached = self.contexts.get(key)
            if cached and connected(cached[0]) and not cached[1].broken:
                if web and self.settings.get(key) != network:
                    raise ValueError("PROFILE_BUSY")
                if add_ref:
                    self.refs[cached[0]] = self.refs.get(cached[0], 0) + 1
                    self._pending_close.pop(cached[0], None)
                return cached
            if cached:
                self.contexts.pop(key)
                self.refs.pop(cached[0], None)
                if self._mark_pending_close(key, cached[0], cached[1]) and await close_context(*cached[:2]):
                    self._pending_close.pop(cached[0], None)
            from playwright.async_api import async_playwright

            # A policy or signature may have changed since the last probe.
            engine = self.engines.get(channel)
            path = None
            if not engine or not engine.is_connected():
                path = approved(await self.probe(channel))
            if not web and self.writer is None:
                async with self._driver_lock:
                    if self.writer is None:
                        self.writer = await asyncio.to_thread(fixture_writer)
            if self.driver is None:
                async with self._driver_lock:
                    if self.driver is None:
                        async with asyncio.timeout(15.0):
                            self.driver = await async_playwright().start()
            policies = dict(accept_downloads=web, service_workers="allow" if web else "block")
            if network == "direct":
                policies["proxy"] = {"server": "direct://"}
            engine = self.engines.get(channel)
            if not engine or not engine.is_connected():
                async with self._engine_lock(channel):
                    engine = self.engines.get(channel)
                    if not engine or not engine.is_connected():
                        if path is None:
                            path = approved(await self.probe(channel))
                        engine = await self.driver.chromium.launch(
                            channel=channel,
                            executable_path=path,
                            headless=False,
                            chromium_sandbox=True,
                            timeout=18000,
                        )
                        self.engines[channel] = engine
                        self.starts += 1
            async with asyncio.timeout(10.0):
                ctx = await engine.new_context(**policies)
            mux = None
            try:
                if not connected(ctx):
                    raise Gap("not_owned")
                mux = Mux()
                ctx.on("close", mux.disconnect)
                _track_close(ctx)
                ctx.set_default_timeout(5000)
                if not web:  # Only the lab fixture has an allowlisted page.route.
                    await ctx.route("**/*", lambda route: route.abort())
                else:
                    self.settings[key] = network
                self.contexts[key] = (ctx, mux, self.writer)
                if add_ref:
                    self.refs[ctx] = self.refs.get(ctx, 0) + 1
                return self.contexts[key]
            except BaseException:
                if self._mark_pending_close(key, ctx, mux) and await close_context(ctx, mux):
                    self._pending_close.pop(ctx, None)
                raise

    async def close(self):
        self.settings.clear()
        seen = set()
        ok = True
        for key, (context, mux, _) in list(self.contexts.items()):
            seen.add(id(context))
            self.contexts.pop(key, None)
            self.refs.pop(context, None)
            if not self._mark_pending_close(key, context, mux):
                continue
            if await close_context(context, mux):
                self._pending_close.pop(context, None)
            else:
                ok = False
        for key, context, mux in list(self._pending_close.values()):
            if id(context) in seen:
                continue
            seen.add(id(context))
            if not self._mark_pending_close(key, context, mux):
                continue
            if await close_context(context, mux):
                self._pending_close.pop(context, None)
            else:
                ok = False
        self.refs.clear()
        for channel, engine in list(self.engines.items()):
            try:
                async with asyncio.timeout(3.0):
                    await engine.close()
                self.engines.pop(channel, None)
            except Exception:
                is_conn = getattr(engine, "is_connected", None)
                if callable(is_conn) and not asyncio.iscoroutinefunction(is_conn) and is_conn() is True:
                    ok = False
                else:
                    self.engines.pop(channel, None)
        if self.writer:
            with suppress(Exception):
                async with asyncio.timeout(3.0):
                    await self.writer.aclose()
            self.writer = None
        if self.driver:
            with suppress(Exception):
                async with asyncio.timeout(3.0):
                    await self.driver.stop()
            self.driver = None
        return ok and not self._pending_close and not self.engines


class Tab:
    def __init__(self, sid, ctx, mux, writer, url):
        self.writer = writer
        self.routing = set()
        self.sid, self.ctx, self.mux, self.url = sid, ctx, mux, url
        self.epoch = 0
        self.expected = None
        self.request = None
        self.page = self.binding = None

    def guard(self):
        p = self.page
        if (
            self.mux.broken
            or p.is_closed()
            or p.context != self.ctx
            or not same_target(p, p.main_frame, self.epoch, self.binding)
        ):
            raise Gap("target_changed")

    def navigated(self, frame):
        if frame == self.page.main_frame:
            self.epoch += 1

    async def route(self, route):
        task = asyncio.current_task()
        self.routing.add(task)
        try:
            await self._route(route)
        finally:
            self.routing.discard(task)

    async def _route(self, route):
        r = route.request
        if r.frame == self.page.main_frame and r.method == "GET" and r.url == self.url and not self.epoch:
            return await route.continue_()
        allowed = False
        if self.expected and not self.request and r.frame == self.page.main_frame:
            key, payload, permit = self.expected
            if (r.method, r.url) == key[-2:] and r.redirected_from is None:
                try:
                    self.guard()
                    permit()
                    if r.method == "GET" or digest(decode(r.post_data_buffer)) == digest(payload):
                        self.request = r
                        allowed = True
                except Exception:
                    pass
        if allowed and r.method == "POST":
            # Chromium can replay a POST after an empty socket close below the
            # route layer. Dispatch exactly once, with no pooling or retries.
            try:
                permit()
                res = await self.writer.post(
                    r.url,
                    content=r.post_data_buffer,
                    headers={"Content-Type": "application/json", "Origin": self.url.rsplit("/", 2)[0]},
                )
                if json_size(res.headers) != len(res.content):
                    raise Gap("response_invalid")
                return await route.fulfill(
                    status=res.status_code,
                    body=res.content,
                    content_type=res.headers["content-type"],
                    headers={"Content-Length": str(len(res.content))},
                )
            except (httpx.HTTPError, ValueError):
                return await route.abort()
        if allowed:
            return await route.continue_()
        await route.abort()

    def response(self, response):
        if self.expected and response.request == self.request:
            self.mux.feed("response", self.expected[0], response)

    async def fetch(self, path, trigger, payload=None, permit=lambda: None):
        method = "GET" if payload is None else "POST"
        key = (self.sid, uid(), method, self.url + path)
        with self.mux.subscribe(key) as received:
            self.expected = key, payload, permit
            try:
                async with asyncio.timeout(7):
                    await self.mux.command(self.sid, trigger)
                    self.guard()
                    r = await received
                    if r is None or r.status != 200 or r.url != key[-1] or r.from_service_worker:
                        raise Gap("response_invalid")
                    size = json_size(r.headers)
                    raw = await r.body()
                    if len(raw) != size:
                        raise Gap("response_invalid")
                    body = decode(raw)
                    self.guard()
                    return body
            finally:
                self.expected = self.request = None

    async def open(self):
        p = self.page = await self.ctx.new_page()
        p.on("framenavigated", self.navigated)
        p.on("response", self.response)
        p.on(
            "requestfailed",
            lambda r: (
                self.mux.feed("response", self.expected[0], None)
                if self.expected and r == self.request
                else None
            ),
        )
        self.binding = (p, p.main_frame, 1, self.url)
        await p.route("**/*", self.route)
        self.first = await self.fetch("rows/1", lambda: p.goto(self.url))
        await p.locator("table[data-page='1']").wait_for(state="attached")
        self.guard()

    async def extract(self):
        self.guard()
        if self.first is None:
            raise Gap("reopen_for_snapshot")
        pages, self.first = [self.first], None
        for i in range(2, 6):
            await asyncio.sleep(0.04)  # rate bound; readiness uses response + DOM, not sleep
            self.guard()
            pages.append(await self.fetch(f"rows/{i}", lambda: self.page.select_option("#page", str(i))))
            await self.page.locator(f"table[data-page='{i}']").wait_for(state="attached")
        self.guard()
        return verify(pages)

    async def save(self, record, permit):
        import json

        self.guard()
        permit()
        await self.page.locator("#draft").fill(json.dumps(record, ensure_ascii=False, separators=(",", ":")))
        self.guard()
        permit()
        stage = record["stage"]
        result = await self.fetch(stage, lambda: self.page.locator(f"#{stage}Btn").click(), record, permit)
        if result != {"ok": True}:
            raise Gap("not_acknowledged")
        await self.page.locator("output", has_text="saved").wait_for()
        self.guard()

    async def reopen(self, intent):
        # Separate page and request, not the input value, toast or POST response.
        p = await self.ctx.new_page()
        url = self.url + "read/" + intent["stage"]
        try:
            await p.route(
                "**/*",
                lambda r: r.continue_() if r.request.url == url and r.request.method == "GET" else r.abort(),
            )
            response = await p.goto(url)
            if not response or response.status != 200 or response.url != url or p.url != url:
                raise Gap("readback")
            size = json_size(response.headers)
            async with asyncio.timeout(5.0):
                raw = await response.body()
            if len(raw) != size:
                raise Gap("readback")
            return evidence(decode(raw)["records"], intent)
        finally:
            with suppress(Exception):
                async with asyncio.timeout(3.0):
                    await p.close()

    async def close(self, *, deadline=None):
        if not self.page:
            return True
        is_closed = getattr(self.page, "is_closed", None)

        def _closed():
            if callable(is_closed) and not asyncio.iscoroutinefunction(is_closed):
                with suppress(Exception):
                    res = is_closed()
                    if isinstance(res, bool):
                        return res
            return None

        if _closed() is True:
            return True
        rem = 3.0 if deadline is None else min(3.0, max(0.0, deadline - time.monotonic()))
        if rem <= 0:
            return False
        try:
            async with asyncio.timeout(rem):
                await self.page.close()
        except Exception:
            return _closed() is True
        return _closed() is not False
