"""Lightweight in-flight cancellation and sensitive freeze gates.

No persistent 0-byte `human-stop` disk deadlocks and no DPAPI `native-v1/permit`
foreground interlocks.
"""

import asyncio
from contextlib import contextmanager
import threading

from winpilot.contract.schema import tick


class GlobalStopGate:
    stopped = halted = False

    def __init__(self, directory):
        self.path = directory / "human-stop"
        self.stop_gen = 0
        self.lock = threading.Lock()

    def check(self, deadline):
        if tick() >= deadline:
            raise ValueError("LEASE_REVOKED")

    def seal(self):
        # Advance stop_gen to revoke currently in-flight grants without latching a global lock.
        with self.lock:
            self.stop_gen += 1
            return self.stop_gen


class ForegroundPauseGate:
    def __init__(self, directory, global_gate=None):
        self.global_gate = global_gate or GlobalStopGate(directory)
        self.path = self.global_gate.path
        self.interlock = directory / "native-v1"
        self.epoch = 1
        self.owner = None
        self.lock = threading.Lock()

    @property
    def halted(self):
        return self.global_gate.halted

    def check(self, owner, epoch, deadline):
        if self.owner != owner or self.epoch != epoch or tick() >= deadline:
            raise ValueError("LEASE_REVOKED")

    @contextmanager
    def take(self, owner, deadline):
        with self.lock:
            if self.owner is not None:
                raise ValueError("FOREGROUND_BUSY")
            self.epoch += 1
            self.owner = owner
            epoch = self.epoch
        try:
            self.check(owner, epoch, deadline)
            yield lambda: self.check(owner, epoch, deadline)
        finally:
            with self.lock:
                if self.owner == owner and self.epoch == epoch:
                    self.owner = None

    def revoke(self, *, latch=False):
        with self.lock:
            self.owner = None
            self.epoch += 1
            if latch:
                return self.global_gate.seal()

    def stop(self):
        self.revoke(latch=True)


class SensitiveFreezeGate:
    """Only trusted local orchestration may enter/leave. Fail closed on missing ACK."""

    stopped = False  # Hybrid checks this separately from sensitive freeze.

    def __init__(self):
        self.frozen = False
        self.generation = 0
        self.readers = set()
        self.channels = {}
        self.interrupt = None
        self.ack = None

    @staticmethod
    def protected_target(item):
        # Evidence belongs to the actual field or its submitting form, not a label or page.
        return item.get("type") == "password" or bool(item.get("sensitive"))

    @contextmanager
    def observe(self):
        if self.frozen:
            raise ValueError("SENSITIVE")
        task = asyncio.current_task()
        generation = self.generation
        self.readers.add(task)
        try:
            yield
            if self.frozen or generation != self.generation:
                raise ValueError("SENSITIVE")
        finally:
            self.readers.discard(task)

    async def freeze(self, timeout=1):
        self.frozen, self.ack = True, None
        self.generation += 1
        generation = self.generation
        active = list(self.readers)
        for task in active:
            task.cancel()
        # A cancelled await does not stop a worker thread. Signal before waiting
        # for readers: one of them may itself be waiting for the watchdog.
        signalled = self.interrupt is None or self.interrupt()
        async with asyncio.timeout(timeout):
            await asyncio.gather(*active, return_exceptions=True)
            answers = await asyncio.gather(*(pause() for pause in self.channels.values()))
        if (
            not signalled
            or generation != self.generation
            or self.readers
            or not answers
            or not all(v is True for v in answers)
        ):
            raise ValueError("FREEZE_NOT_CONFIRMED")
        self.ack = generation
        return generation

    def leave_sensitive_area(self, generation, *, cleared):
        if (
            not cleared
            or not self.frozen
            or not generation
            or self.ack != generation
            or generation != self.generation
        ):
            raise ValueError("NOT_CLEARED")
        self.ack = None
        self.frozen = False


def check_mutation(policy, steps, allow_disk):
    if steps == ["wait_network_idle"]:
        return
    if policy != "interactive":
        raise ValueError("READ_ONLY")
    if not allow_disk:
        raise ValueError("DISK_REQUIRED")
