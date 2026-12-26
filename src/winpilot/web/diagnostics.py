"""Bounded work-session events. Never stringify exceptions, console arguments or requests."""

from collections import deque
import re


class Diagnostics:
    def __init__(self):
        self.events = deque(maxlen=100)
        self.downloads = deque(maxlen=32)

    def listen(self, page, tab_ref):
        def note(kind, **metadata):
            self.events.append(dict(tab_ref=tab_ref, kind=kind, **metadata))

        def response(r):
            if r.status >= 400:
                note("http", status=r.status, resource=r.request.resource_type)

        async def download(d):
            name = re.split(r"[/\\]", d.suggested_filename)[-1][:180]
            if re.search(r"cookie|password|token|secret|sessionid|[\x00-\x1f]", name, re.I):
                name = "[redacted]"
            item = dict(tab_ref=tab_ref, filename=name, status="pending")
            self.downloads.append(item)
            try:
                path = await d.path()
                item.update(status="complete", bytes=path.stat().st_size)
            except Exception as exc:
                item.update(status="failed", error=type(exc).__name__)

        page.on("console", lambda m: note("console", level=m.type))
        page.on("pageerror", lambda _: note("pageerror"))
        page.on("requestfailed", lambda r: note("requestfailed", resource=r.resource_type))
        page.on("response", response)
        page.on("download", download)
