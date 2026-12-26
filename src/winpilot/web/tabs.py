"""Pages belong to one work session, not to every consumer of the profile."""

import asyncio
from contextlib import suppress
from dataclasses import dataclass
import time
from urllib.parse import urlsplit

from winpilot.contract.schema import uid
from winpilot.web.static import canonical


@dataclass
class Entry:
    page: object
    tab_ref: str
    opener: str | None
    document_id: int = 1
    title: str = ""
    status: str = "unknown"
    active: bool = False

    def info(self, selected):
        raw = self.page.url
        parts = urlsplit(raw)
        url = raw.replace(parts.netloc, parts.netloc.rsplit("@", 1)[-1], 1) if "@" in parts.netloc else raw
        origin = None
        with suppress(ValueError):
            origin = canonical(url)
        return dict(
            tab_ref=self.tab_ref,
            document_id=self.document_id,
            origin=origin,
            url=url,
            title=self.title,
            status=self.status,
            active=self.active,
            selected=selected,
            ownership="owned",
        )


class TabRegistry:
    def __init__(self, context, changed, watch):
        self.context, self.changed, self.watch = context, changed, watch
        self.tabs = {}
        self.active = None
        self.closing = False
        self.closed = False
        self.listener = self.created
        context.on("page", self.listener)

    def find(self, page):
        return next((e for e in self.tabs.values() if e.page is page), None)

    async def created(self, page):
        # A context may serve multiple sessions. Never adopt unrelated pages.
        with suppress(Exception):
            opener = self.find(await page.opener())
            if opener:
                self.popup(opener, page)

    def popup(self, opener, page):
        if opener.tab_ref in self.tabs and not self.closing and not self.closed and not page.is_closed():
            self.register(page, opener.tab_ref, self.active is opener)

    def register(self, page, opener=None, follow=True):
        entry = self.find(page)
        if entry:
            return entry
        entry = Entry(page, uid(), opener)
        self.tabs[entry.tab_ref] = entry

        def navigated(frame):
            if frame == page.main_frame:
                entry.document_id += 1
                entry.title, entry.status = "", "loading"
                if entry is self.active:
                    self.changed(page)

        page.on("framenavigated", navigated)
        page.on("load", lambda *_: setattr(entry, "status", "complete"))
        page.on("popup", lambda child: self.popup(entry, child))
        page.on("close", lambda *_: self.forget(entry))
        self.watch(page, entry.tab_ref)
        if follow:
            self.select(entry.tab_ref)
        return entry

    def forget(self, entry):
        self.tabs.pop(entry.tab_ref, None)
        if self.active is entry:
            self.active = self.tabs.get(entry.opener) or next(iter(self.tabs.values()), None)
            if self.active:
                self.changed(self.active.page)

    def check(self, ref, closing=False):
        if ref not in self.tabs or self.tabs[ref].page.is_closed():
            raise ValueError("STALE")
        if closing and len(self.tabs) == 1:
            raise ValueError("USE_SESSION_CLOSE")
        return self.tabs[ref]

    def select(self, ref):
        entry = self.check(ref)
        if self.active is not entry:
            self.active = entry
            self.changed(entry.page)
        return entry.page

    async def close_one(self, ref):
        entry = self.check(ref, closing=True)
        async with asyncio.timeout(3.0):
            await entry.page.close()
        self.forget(entry)

    async def listing(self):
        async def refresh(entry):
            with suppress(Exception):
                async with asyncio.timeout(5.0):
                    entry.title, entry.status, entry.active = await entry.page.evaluate(
                        "()=>[document.title, document.readyState==='complete'?'complete':'loading', !document.hidden]"
                    )

        await asyncio.gather(*(refresh(entry) for entry in self.tabs.values()))
        return [entry.info(entry is self.active) for entry in self.tabs.values()]

    @staticmethod
    def _page_closed(page):
        is_closed = getattr(page, "is_closed", None)
        if callable(is_closed) and not asyncio.iscoroutinefunction(is_closed):
            with suppress(Exception):
                res = is_closed()
                if isinstance(res, bool):
                    return res
        return None

    async def close(self, *, deadline=None):
        if not self.closing:
            self.closing = True
            with suppress(Exception):
                self.context.remove_listener("page", self.listener)
        for entry in list(self.tabs.values()):
            if entry.tab_ref not in self.tabs:
                continue
            if self._page_closed(entry.page) is True:
                self.forget(entry)
                continue
            rem = 3.0 if deadline is None else min(3.0, max(0.0, deadline - time.monotonic()))
            if rem <= 0:
                continue
            try:
                async with asyncio.timeout(rem):
                    await entry.page.close()
            except Exception:
                if self._page_closed(entry.page) is True:
                    self.forget(entry)
            else:
                if self._page_closed(entry.page) is not False:
                    self.forget(entry)
        if not self.tabs:
            self.active = None
            self.closed = True
            return True
        self.closed = False
        return False
