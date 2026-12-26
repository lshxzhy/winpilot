"""One coordinator per interactive logon. No public lab toggle or unlock."""

import argparse
import asyncio
from contextlib import contextmanager, suppress
import logging
import os
import subprocess
import threading

import win32event
import time


from winpilot.core.pipe import Listener, ME, security
from winpilot.core.endpoints import HOME, NS
from winpilot.core import workers
from winpilot.contract.schema import envelope, uid
from winpilot.core.service import Service as BaseService


Service = BaseService


async def reap_loop(service, interval=5):
    while True:
        await asyncio.sleep(interval)
        await service.reap_dead_peers()


async def idle(listener, seconds=120, *, reap=True):
    while True:
        await asyncio.sleep(min(5, seconds))
        service = listener.service
        if reap:
            await service.reap_dead_peers()
        if (
            not service.attached_peers
            and not service.sessions
            and not service.writers
            and not service.native.jobs
            and not listener.active
            and time.monotonic() - listener.last >= seconds
        ):
            return


class StopPanel:
    """No raw input hook. Both native buttons signal the same private event."""

    IDLE_GRACE_S = 10.0  # Checked by the existing five-second reaper; no new timer.

    def __init__(self, service):
        name = "Local\\winpilot-mcp.All." + uid()
        self.event = win32event.CreateEvent(security(), False, False, name)
        self.closing = False
        self.process = None
        self.ready = False
        self.last_stop = None
        self.lock = asyncio.Lock()
        self.loop = asyncio.get_running_loop()
        self._last_activity = self.loop.time()
        self.service = service
        self._expected_exits = set()
        self._spawning = None
        os.environ["WINPILOT_MCP_STOP_ALL"] = name
        self.thread = threading.Thread(target=self.watch, daemon=True)
        self.thread.start()

    def watch(self):
        while win32event.WaitForSingleObject(self.event, win32event.INFINITE) == 0:
            if self.closing:
                return
            self.last_stop = self.service.stop_now(envelope("stop", {}), self.loop)

    def _is_active(self):
        s = self.service
        credentials = getattr(s, "credential_lock", None)
        native_input = getattr(s.native, "input", None)
        if (
            getattr(s, "_opening_sessions", 0)
            or (credentials and credentials.locked())
            or (native_input and (native_input.active is not None or not native_input.cleared))
            or any(
                busy.locked()
                for session in s.sessions.values()
                if (busy := getattr(session, "busy", None)) is not None
            )
            or s.writers
            or s.native.jobs
            or getattr(s.native, "reads", None)
            or s.gate.readers
            or s.inflight
            or s._pending_cleanup
        ):
            self._last_activity = self.loop.time()
            return True
        # A connected client can keep borrowed sessions indefinitely. Only retire
        # the panel: the next operation awaits show() before touching the target.
        return bool(s.sessions) and self.loop.time() - self._last_activity < self.IDLE_GRACE_S

    async def _terminate_process(self, proc):
        if proc and proc.returncode is None:
            with suppress(Exception):
                proc.stdin.close()
            try:
                async with asyncio.timeout(2.0):
                    await proc.wait()
            except TimeoutError:
                with suppress(ProcessLookupError, OSError):
                    proc.kill()
                with suppress(Exception):
                    async with asyncio.timeout(1.0):
                        await proc.wait()

    async def show(self):
        async with self.lock:
            if self.closing:
                raise ValueError("STOP_PANEL")
            if self.process and self.process.returncode is None:
                if not self.ready:
                    raise ValueError("STOP_PANEL")
                self._last_activity = self.loop.time()
                return
            self.ready = False
            proc = await asyncio.create_subprocess_exec(
                workers.executable("Watchdog"),
                "--panel",
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                creationflags=subprocess.CREATE_NO_WINDOW,
            )
            self._spawning = proc
            try:
                if (await asyncio.wait_for(proc.stdout.readline(), 3)).strip() != b"ready":
                    raise ValueError("STOP_PANEL")
                if self.closing:
                    raise ValueError("STOP_PANEL")
            except BaseException:
                self._expected_exits.add(proc)
                await self._terminate_process(proc)
                self._expected_exits.discard(proc)
                if self._spawning is proc:
                    self._spawning = None
                self.process = None
                self.ready = False
                raise
            self._spawning = None
            self.process = proc
            self.ready = True
            self._last_activity = self.loop.time()
            self.monitor = asyncio.create_task(self.monitor_panel(proc))

    async def sync(self):
        async with self.lock:
            if self.closing or self._is_active():
                return
            proc = self.process
            if not proc or proc.returncode is not None:
                self.process = None
                self.ready = False
                return
            self._expected_exits.add(proc)
            self.process = None
            self.ready = False
            await self._terminate_process(proc)

    async def monitor_panel(self, proc):
        await proc.wait()
        expected = getattr(self, "_expected_exits", None)
        if expected is not None and proc in expected:
            expected.discard(proc)
            return
        if self.process is proc:
            self.process = None
            self.ready = False
        if not self.closing:
            win32event.SetEvent(self.event)

    async def _finish_close(self):
        proc = self.process
        expected = getattr(self, "_expected_exits", None)
        if expected is not None and proc is not None:
            expected.add(proc)
        await self._terminate_process(proc)
        self.process = None
        self.ready = False

    async def close(self):
        self.closing = True
        win32event.SetEvent(self.event)
        os.environ.pop("WINPILOT_MCP_STOP_ALL", None)
        spawning = getattr(self, "_spawning", None)
        expected = getattr(self, "_expected_exits", None)
        if spawning is not None and spawning.returncode is None:
            if expected is not None:
                expected.add(spawning)
            with suppress(Exception):
                spawning.stdin.close()
        lock = getattr(self, "lock", None)
        if lock is not None:
            async with lock:
                await self._finish_close()
        else:
            await self._finish_close()


@contextmanager
def _attempt(errors):
    """Finish every shutdown step, then propagate the first failure."""
    try:
        yield
    except BaseException as exc:
        errors.append(exc)


async def serve(directory, lab=False, until=None, *, elevated_host=False, allow_disk=True):
    if bool(ME[3]) != elevated_host or (elevated_host and lab):
        raise PermissionError("WinPilot host/token mismatch")
    # Claim both pipes before opening the ledger.
    listener = None if NS else Listener(None, elevated_host=elevated_host)
    service = Service(directory, lab, allow_disk=allow_disk)
    panel = reaper = None
    errors = []
    try:
        if not NS:
            panel = StopPanel(service)
            service.panel = panel.show
            service.panel_sync = panel.sync
        if listener is None:
            listener = Listener(service, elevated_host=elevated_host)
        else:
            listener.service = service
        listener.start()
        reaper = asyncio.create_task(reap_loop(service))
        if elevated_host and until is None:
            await asyncio.Event().wait()  # login host: no ordinary-client cold start
        else:
            await (until() if until else idle(listener, reap=False))
    except BaseException as exc:
        errors.append(exc)
    finally:
        if reaper is not None:
            with _attempt(errors), suppress(asyncio.CancelledError):
                reaper.cancel()
                await reaper
        # Service.close owns both connections, but can fail before closing either.
        dbs = (service.ledger.db, service.budget.db)
        if allow_disk:
            for db in dbs:
                with _attempt(errors):
                    busy, _, _ = db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
                    if busy:
                        raise RuntimeError("WAL checkpoint busy")
        with _attempt(errors):
            await service.close()
        for db in dbs:
            with _attempt(errors):
                db.close()  # idempotent even after successful Service.close
        if panel is not None:
            with _attempt(errors):
                await panel.close()
    if errors:
        for extra in errors[1:]:
            errors[0].add_note(f"Additional shutdown failure: {type(extra).__name__}")
        raise errors[0]


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--lab", action="store_true", help="enable the synthetic fixture locally")
    mode.add_argument("--elevated-host", action="store_true", help="requires an already elevated token")
    parser.add_argument("--no-disk", action="store_true")
    args = parser.parse_args()
    logging.disable(logging.CRITICAL)  # no SDK payloads/exception details in the daemon log
    try:
        asyncio.run(
            serve(HOME / "state", args.lab, elevated_host=args.elevated_host, allow_disk=not args.no_disk)
        )
    except KeyboardInterrupt:
        pass
    except Exception:
        raise SystemExit("WINPILOT_DAEMON_FAILED") from None
