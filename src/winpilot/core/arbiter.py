"""Single-loop admission. No await between choosing a winner and committing all keys."""

import asyncio
from dataclasses import dataclass, field

import win32api
import win32event
import win32process

from winpilot.contract.schema import tick, uid


class Busy(Exception):
    def __init__(self, row):
        self.data = row.public()


@dataclass
class Request:
    keys: frozenset
    owner: object
    since: int = field(default_factory=tick)
    priority: int = 0
    ticket: str = field(default_factory=uid)
    state: str = "waiting"
    event: asyncio.Event = field(default_factory=asyncio.Event)
    conflict: set = field(default_factory=set)
    detached: bool = False

    def public(self):
        return dict(
            ticket=self.ticket,
            state=self.state,
            resources=sorted(self.conflict),
            remaining_ms=max(0, self.since + 5000 - tick()),
        )


@dataclass(frozen=True)
class Grant:
    boot_id: str
    resource_gen: int
    stop_gen: int
    keys: frozenset
    owner: object
    deadline: int


class Tenure:
    def __init__(self, tenant, owner, peer, ttl):
        self.tenant = tenant
        self.owner = owner
        self.owners = {owner}
        self.until = tick() + ttl
        self.process = None
        if peer:
            self.attach(peer)

    def attach(self, peer):
        proc = win32api.OpenProcess(0x101000, False, peer[0])
        if win32process.GetProcessTimes(proc)["CreationTime"] != peer[1]:
            proc.Close()
            raise ValueError("OWNER_EXITED")
        if self.process:
            self.process.Close()
        self.process = proc

    def alive(self):
        return not self.process or win32event.WaitForSingleObject(self.process, 0) == win32event.WAIT_TIMEOUT

    def close(self):
        if self.process:
            self.process.Close()
            self.process = None


class Arbiter:
    def __init__(self, gate, ttl=45000):
        self.gate, self.ttl = gate, ttl
        self.boot_id = uid()
        self.gen = 0
        self.tenants = {}
        self.held, self.queue, self.tenures, self.turn = {}, {}, {}, {}

    def _trim(self):
        for k, lease in list(self.tenures.items()):
            if lease.until <= tick() or not lease.alive():
                lease.close()
                del self.tenures[k]
        for t, r in list(self.queue.items()):
            if tick() >= r.since + 5000:
                self.finish(r, "expired")
                del self.queue[t]

    def _tenant(self, owner, peer=None):
        return self.tenants.get(owner, peer if peer is not None else owner)

    def touch(self, key, owner, peer=None, *, claim=False):
        self._trim()
        tenant = self._tenant(owner, peer)
        old = self.tenures.get(key)
        held = self.held.get(key)
        if (old and old.tenant != tenant) or (held and self._tenant(held.owner) != tenant):
            raise ValueError("BUSY_TARGET")
        if old:
            if owner not in old.owners:
                if not claim:
                    raise ValueError("OBSERVE_REQUIRED")
                if old.process is None and peer is not None:
                    old.attach(peer)
                old.owners.add(owner)
            old.until = tick() + self.ttl
        elif claim:
            self.tenures[key] = Tenure(tenant, owner, peer, self.ttl)
        else:
            raise ValueError("OBSERVE_REQUIRED")

    def drop(self, owner):
        tenant = self.tenants.pop(owner, owner)
        if tenant not in self.tenants.values():
            self.turn = {k: v for k, v in self.turn.items() if k[1] != tenant}
        for key, lease in list(self.tenures.items()):
            if owner in lease.owners:
                lease.owners.discard(owner)
                if lease.owner == owner:
                    lease.owner = next(iter(lease.owners), None)
                if not lease.owners:
                    lease.close()
                    del self.tenures[key]
        self.cancel(owner=owner)
        self._schedule()

    @staticmethod
    def finish(row, state):
        row.state = state
        row.event.set()

    def cancel(self, key=None, owner=None):
        for r in self.queue.values():
            if (key is None or key in r.keys) and (owner is None or r.owner == owner):
                self.finish(r, "cancelled")

    def _schedule(self):
        self._trim()
        if self.gate.stopped:
            self.cancel()
            return
        ready = []
        for r in self.queue.values():
            if r.state != "waiting":
                continue
            if not r.detached:
                r.event.clear()
            tenant = self._tenant(r.owner)
            blocked = {
                k for k in r.keys if k in self.held or k in self.tenures and self.tenures[k].tenant != tenant
            }
            if blocked:
                r.conflict = {k.partition(":")[0] for k in blocked}
            else:
                ready.append(r)
        now = tick()

        def rank(r):
            # Oldest runnable after two seconds; otherwise least recently served.
            if now - r.priority >= 2000:
                return (0, r.priority)
            return (1, max(self.turn.get((k, self.tenants.get(r.owner, r.owner)), 0) for k in r.keys))

        selected = set()
        for r in sorted(ready, key=rank):
            if selected & r.keys:
                continue
            if r.detached:
                self.finish(r, "ready")  # advisory only: never auto-send a stale action
            else:
                selected.update(r.keys)
                r.event.set()

    async def acquire_many(self, keys, owner, deadline):
        self.gate.check(deadline)
        r = Request(frozenset(keys), owner)
        r.priority = r.since
        self.queue[r.ticket] = r
        # A new request is never a replay. Preserve an advisory ticket’s age
        # for a fresh attempt on the same complete set of resources.
        for old in list(self.queue.values()):
            if (
                old.detached
                and old.owner == owner
                and old.keys == r.keys
                and old.state in ("waiting", "ready")
                and tick() < old.since + 5000
            ):
                r.priority = old.priority
                self.finish(old, "cancelled")
        loop = asyncio.get_running_loop()
        end = loop.time() + min(0.250, max(0, deadline - tick()) / 1000)
        try:
            while True:
                self._schedule()
                self.gate.check(deadline)
                if r.state != "waiting":
                    raise ValueError("LEASE_REVOKED")
                if r.event.is_set():
                    r.event.clear()
                    tenant = self._tenant(owner)
                    if not any(
                        k in self.held or k in self.tenures and self.tenures[k].tenant != tenant
                        for k in r.keys
                    ):
                        self.gen += 1
                        g = Grant(self.boot_id, self.gen, self.gate.stop_gen, r.keys, owner, deadline)
                        for k in r.keys:
                            self.held[k] = g
                            self.turn[k, self.tenants.get(owner, owner)] = self.gen
                        return g
                if loop.time() >= end:
                    r.detached = True
                    for old in list(self.queue.values()):
                        if old is not r and old.detached and old.owner == owner and old.keys & r.keys:
                            self.finish(old, "cancelled")
                    raise Busy(r)
                try:
                    await asyncio.wait_for(r.event.wait(), max(0.001, end - loop.time()))
                except TimeoutError:
                    pass
        finally:
            if not r.detached:
                self.queue.pop(r.ticket, None)
                self._schedule()

    async def status(self, ticket, owner, wait_ms):
        self._schedule()
        row = self.queue.get(ticket)
        if not row or row.owner != owner or not row.detached:
            raise ValueError("NO_TICKET")
        if wait_ms and row.state == "waiting":
            try:
                await asyncio.wait_for(row.event.wait(), min(wait_ms, row.public()["remaining_ms"]) / 1000)
            except TimeoutError:
                self._schedule()
        return row.public()

    def check(self, g):
        if (
            g.boot_id != self.boot_id
            or g.stop_gen != self.gate.stop_gen
            or any(self.held.get(k) is not g for k in g.keys)
        ):
            raise ValueError("LEASE_REVOKED")
        self.gate.check(g.deadline)

    def release(self, g):
        for k in g.keys:
            if self.held.get(k) is g:
                del self.held[k]
        self._schedule()
