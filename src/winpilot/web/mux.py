"""Playwright owns the transport. A single pump per context orders callbacks and replies."""

import asyncio
from contextlib import contextmanager
import itertools

from winpilot.web.verify import Gap


class Mux:
    def __init__(self, capacity=64):
        self.inbox = asyncio.Queue(capacity)
        self.pending = {}
        self.watch = {}
        self.counter = itertools.count(1)
        self.broken = False
        self.pump = asyncio.create_task(self._receive())

    def feed(self, kind, key, payload):
        if self.broken:
            return
        try:
            self.inbox.put_nowait((kind, key, payload))
        except asyncio.QueueFull:
            self.disconnect()

    def disconnect(self, *_):
        self.broken = True
        for fut in [*self.pending.values(), *self.watch.values()]:
            if not fut.done():
                fut.cancel()
        self.pump.cancel()

    async def _receive(self):
        while True:
            kind, key, obj = await self.inbox.get()
            dest = (self.pending if kind == "reply" else self.watch).get(key)
            if dest is not None:
                if dest.done():
                    self.disconnect()
                else:
                    dest.set_result(obj)

    @contextmanager
    def subscribe(self, key):
        if self.broken or key in self.watch:
            raise Gap("evidence_gap")
        fut = self.watch[key] = asyncio.get_running_loop().create_future()
        try:
            yield fut
            if self.broken or not fut.done() or fut.cancelled():
                raise Gap("evidence_gap")
        finally:
            self.watch.pop(key, None)
            fut.cancel()

    async def command(self, sid, fn):
        if self.broken:
            raise Gap("disconnected")
        key = (sid, next(self.counter))
        result = self.pending[key] = asyncio.get_running_loop().create_future()

        async def issue():
            try:
                value = await fn()
                self.feed("reply", key, (True, value))
            except Exception as exc:
                self.feed("reply", key, (False, exc))

        task = asyncio.create_task(issue())
        try:
            ok, obj = await result
            if not ok:
                raise obj
            return obj
        except asyncio.CancelledError:
            if self.broken:
                raise Gap("disconnected") from None
            raise
        finally:
            self.pending.pop(key, None)
            task.cancel()
