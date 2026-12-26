"""One framed call per named-pipe connection, one logon, no network listeners."""

import asyncio
from concurrent.futures import CancelledError as FutureCancelledError
from contextlib import closing, suppress
import ctypes
from ctypes import wintypes
import os
import threading
import time

import pywintypes
import win32api
import win32event
import win32file as wf
import win32pipe
import win32security as sec
import winerror

from winpilot.contract.schema import frame, receive, tick, unpack
from winpilot.core.endpoints import SUFFIX
import win32process

_KERNEL32 = ctypes.WinDLL("kernel32", use_last_error=True)
_KERNEL32.CancelIoEx.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
_KERNEL32.CancelIoEx.restype = wintypes.BOOL


def _cancel_io(handle):
    try:
        return bool(_KERNEL32.CancelIoEx(int(handle), None))
    except Exception:
        return False


def _retire_overlapped(pipe, ov, buf):
    """Cancel pending OVERLAPPED I/O and keep ov/event/buf alive until completion is confirmed."""
    _cancel_io(pipe)
    if win32event.WaitForSingleObject(ov.hEvent, 50) == win32event.WAIT_OBJECT_0:
        with suppress(Exception):
            wf.GetOverlappedResult(pipe, ov, False)
        with suppress(Exception):
            ov.hEvent.Close()
        return

    def _reap(pending_ov, _keep_buf):
        try:
            win32event.WaitForSingleObject(pending_ov.hEvent, win32event.INFINITE)
        finally:
            with suppress(Exception):
                pending_ov.hEvent.Close()

    threading.Thread(target=_reap, args=(ov, buf), daemon=True).start()


class CallCancel:
    """Thread-safe cancellation token that aborts an in-flight client pipe handle."""

    def __init__(self):
        self._event = threading.Event()
        self._lock = threading.Lock()
        self._pipe = None

    def is_set(self):
        return self._event.is_set()

    def attach(self, handle):
        with self._lock:
            self._pipe = handle
            aborted = self._event.is_set()
        if aborted:
            _cancel_io(handle)

    def detach(self, handle):
        with self._lock:
            if self._pipe is handle:
                self._pipe = None

    def cancel(self):
        with self._lock:
            self._event.set()
            handle = self._pipe
        if handle is not None:
            _cancel_io(handle)


def _wait_overlapped(pipe, ov, deadline, cancel=None, *, buf=None):
    try:
        while True:
            if cancel is not None and cancel.is_set():
                raise TimeoutError
            left = deadline - tick()
            if left <= 0:
                raise TimeoutError
            slice_ms = min(left, 50) if cancel is not None else left
            rc = win32event.WaitForSingleObject(ov.hEvent, int(slice_ms))
            if rc == win32event.WAIT_OBJECT_0:
                return wf.GetOverlappedResult(pipe, ov, False)
            if rc != win32event.WAIT_TIMEOUT:
                raise OSError("WAIT_FAILED")
    except BaseException:
        _retire_overlapped(pipe, ov, buf)
        raise


def peer_id(pid):
    with closing(win32api.OpenProcess(0x1000, False, pid)) as proc:
        return pid, win32process.GetProcessTimes(proc)["CreationTime"]


def peer_alive(peer):
    if not peer:
        return True
    pid, created = peer
    try:
        with closing(win32api.OpenProcess(0x101000, False, pid)) as proc:
            if win32event.WaitForSingleObject(proc, 0) != win32event.WAIT_TIMEOUT:
                return False
            return win32process.GetProcessTimes(proc)["CreationTime"] == created
    except pywintypes.error as exc:
        return exc.winerror not in (5, 87)


def identity(pid):
    process = win32api.OpenProcess(0x1000, False, pid)  # QUERY_LIMITED_INFORMATION
    with closing(sec.OpenProcessToken(process, 8)) as token:

        def info(key):
            return sec.GetTokenInformation(token, key)

        (logon,) = [
            sec.ConvertSidToStringSid(sid)
            for sid, attr in info(sec.TokenGroups)
            if attr & 0xC0000000 == 0xC0000000
        ]
        return (
            sec.ConvertSidToStringSid(info(sec.TokenUser)[0]),
            logon,
            info(sec.TokenSessionId),
            info(sec.TokenElevation),
        )


ME = identity(os.getpid())
BASE = rf"\\.\pipe\winpilot-mcp.control.v1.{ME[2]}.{ME[1]}" + SUFFIX
STOP = BASE.replace(".control.", ".stop.")


def security():
    sa = sec.SECURITY_ATTRIBUTES()
    sa.bInheritHandle = False
    sa.SECURITY_DESCRIPTOR = sec.ConvertStringSecurityDescriptorToSecurityDescriptor(
        f"D:P(A;;GA;;;{ME[1]})", sec.SDDL_REVISION_1
    )
    return sa


def server_pipe(name, first, *, overlapped=False):
    sa = security()
    open_mode = (
        win32pipe.PIPE_ACCESS_DUPLEX
        | (win32pipe.FILE_FLAG_FIRST_PIPE_INSTANCE if first else 0)
        | (wf.FILE_FLAG_OVERLAPPED if overlapped else 0)
    )
    return win32pipe.CreateNamedPipe(
        name,
        open_mode,
        win32pipe.PIPE_TYPE_BYTE
        | win32pipe.PIPE_READMODE_BYTE
        | win32pipe.PIPE_WAIT
        | win32pipe.PIPE_REJECT_REMOTE_CLIENTS,
        win32pipe.PIPE_UNLIMITED_INSTANCES,
        65536,
        65536,
        1000,
        sa,
    )


def _connect_server(pipe):
    ov = pywintypes.OVERLAPPED()
    ov.hEvent = win32event.CreateEvent(None, True, False, None)
    try:
        rc = win32pipe.ConnectNamedPipe(pipe, ov)
        if rc == winerror.ERROR_IO_PENDING:
            win32event.WaitForSingleObject(ov.hEvent, win32event.INFINITE)
            wf.GetOverlappedResult(pipe, ov, True)
        elif rc not in (0, winerror.ERROR_PIPE_CONNECTED):
            raise pywintypes.error(rc, "ConnectNamedPipe", "")
    except pywintypes.error as exc:
        if exc.winerror == winerror.ERROR_IO_PENDING:
            win32event.WaitForSingleObject(ov.hEvent, win32event.INFINITE)
            wf.GetOverlappedResult(pipe, ov, True)
        elif exc.winerror != winerror.ERROR_PIPE_CONNECTED:
            raise
    finally:
        ov.hEvent.Close()


def read_before(pipe, deadline, *, overlapped=False, cancel=None):
    if not overlapped:

        def read(n):
            while tick() < deadline:
                if cancel is not None and cancel.is_set():
                    raise TimeoutError
                available = win32pipe.PeekNamedPipe(pipe, 0)[1]
                if available:
                    return wf.ReadFile(pipe, min(available, n))[1]
                time.sleep(0.002)
            raise TimeoutError

        return receive(read)

    def read_ov(n):
        if (cancel is not None and cancel.is_set()) or tick() >= deadline:
            raise TimeoutError
        buf = wf.AllocateReadBuffer(n)
        ov = pywintypes.OVERLAPPED()
        ov.hEvent = win32event.CreateEvent(None, True, False, None)
        retired = False
        try:
            err, _ = wf.ReadFile(pipe, buf, ov)
            if err == 0:
                count = wf.GetOverlappedResult(pipe, ov, False)
            elif err == winerror.ERROR_IO_PENDING:
                try:
                    count = _wait_overlapped(pipe, ov, deadline, cancel=cancel, buf=buf)
                except BaseException:
                    retired = True
                    raise
            else:
                raise OSError(err)
        finally:
            if not retired:
                ov.hEvent.Close()
        if count <= 0:
            raise EOFError
        return bytes(buf[:count])

    return receive(read_ov)


def write(pipe, f, deadline=None, *, overlapped=False, cancel=None):
    raw = frame(f)
    if not overlapped:
        if (cancel is not None and cancel.is_set()) or (deadline is not None and tick() >= deadline):
            raise TimeoutError
        if wf.WriteFile(pipe, raw)[1] != len(raw):
            raise EOFError
        return
    end = tick() + 30000 if deadline is None else deadline
    view = memoryview(raw)
    sent = 0
    while sent < len(raw):
        if (cancel is not None and cancel.is_set()) or tick() >= end:
            raise TimeoutError
        chunk = view[sent:]
        ov = pywintypes.OVERLAPPED()
        ov.hEvent = win32event.CreateEvent(None, True, False, None)
        retired = False
        try:
            err, _ = wf.WriteFile(pipe, chunk, ov)
            if err == 0:
                n = wf.GetOverlappedResult(pipe, ov, False)
            elif err == winerror.ERROR_IO_PENDING:
                try:
                    n = _wait_overlapped(pipe, ov, end, cancel=cancel, buf=(raw, chunk))
                except BaseException:
                    retired = True
                    raise
            else:
                raise OSError(err)
        finally:
            if not retired:
                ov.hEvent.Close()
        if n <= 0:
            raise EOFError
        sent += n


def connect(name, deadline, *, overlapped=False, cancel=None):
    # Two clients can both see a free instance. Retry only ERROR_PIPE_BUSY,
    # strictly before any request bytes are sent.
    flags = 0x100000 | wf.SECURITY_IDENTIFICATION | (wf.FILE_FLAG_OVERLAPPED if overlapped else 0)
    while (left := deadline - tick()) > 0:
        if cancel is not None and cancel.is_set():
            raise TimeoutError
        try:
            return wf.CreateFile(name, 0x100003, 0, None, wf.OPEN_EXISTING, flags, None)
        except pywintypes.error as exc:
            if exc.winerror != 231:
                raise
            wait_ms = min(left, 200) if cancel is not None else left
            with suppress(pywintypes.error):
                win32pipe.WaitNamedPipe(name, int(wait_ms))
    raise TimeoutError


def endpoint(name, deadline, *, overlapped=False, cancel=None):
    try:
        return connect(name, min(deadline, tick() + 2000), overlapped=overlapped, cancel=cancel)
    except pywintypes.error as e:
        if name != BASE or e.winerror != 2:
            raise
        if cancel is not None and cancel.is_set():
            raise TimeoutError
        from winpilot.core.bootstrap import ready

        handle = ready(deadline)
        if overlapped:
            handle.Close()
            return connect(name, min(deadline, tick() + 2000), overlapped=True, cancel=cancel)
        return handle


def call(f, *, cancel=None):
    name = STOP if f["method"] == "stop" else BASE
    attempted = False
    try:
        with closing(endpoint(name, f["deadline_ms"], overlapped=True, cancel=cancel)) as pipe:
            if cancel is not None:
                cancel.attach(pipe)
            try:
                if (
                    win32pipe.GetNamedPipeServerSessionId(pipe) != ME[2]
                    or identity(win32pipe.GetNamedPipeServerProcessId(pipe)) != ME
                ):
                    raise PermissionError
                if (cancel is not None and cancel.is_set()) or tick() >= f["deadline_ms"]:
                    raise TimeoutError
                attempted = True
                write(pipe, f, f["deadline_ms"], overlapped=True, cancel=cancel)
                r = read_before(pipe, f["deadline_ms"] + 1000, overlapped=True, cancel=cancel)
                if r.get("rid") != f["rid"] or r.get("v") != 1:
                    raise ValueError
                return r
            finally:
                if cancel is not None:
                    cancel.detach(pipe)
    except (pywintypes.error, OSError, EOFError, ValueError):
        from winpilot.contract.schema import reply

        if name == STOP:
            return reply(f, "needs_user_action", "STOP_UNVERIFIED", reason="Stop could not be confirmed.")
        if attempted and f["method"] == "act":
            try:
                if unpack(f | {"deadline_ms": tick() + 1000})["steps"] == ["wait_network_idle"]:
                    return reply(f, "cancelled", "PIPE_LOST")
            except (KeyError, TypeError, ValueError):
                pass
            return reply(f, "unknown", "PIPE_LOST")
        return reply(f, "cancelled", "PIPE_UNAVAILABLE", reason="Service unavailable.")


class Listener:
    def __init__(self, service, *, elevated_host=False):
        # The flag is local startup intent, not authority. Both peer checks still
        # require the entire identity tuple, including actual token elevation.
        if bool(ME[3]) != elevated_host:
            raise PermissionError("WinPilot listener/token mismatch")
        self.service = service
        self.loop = asyncio.get_running_loop()
        self.last = time.monotonic()
        self.active = set()
        self.listeners = {name: server_pipe(name, True, overlapped=True) for name in (BASE, STOP)}

    def start(self):
        for name, pipe in self.listeners.items():
            threading.Thread(target=self.listen, args=(name, pipe), daemon=True).start()

    def listen(self, name, pipe):
        while True:
            try:
                _connect_server(pipe)
            except pywintypes.error:
                next_pipe = server_pipe(name, False, overlapped=True)
                pipe.Close()
                pipe = next_pipe
                continue
            next_pipe = server_pipe(name, False, overlapped=True)
            threading.Thread(target=self.dispatch, args=(pipe, name == STOP), daemon=True).start()
            pipe = next_pipe

    def dispatch(self, pipe, stop):
        self.active.add(id(pipe))
        future = None
        try:
            if (
                win32pipe.GetNamedPipeClientSessionId(pipe) != ME[2]
                or identity(win32pipe.GetNamedPipeClientProcessId(pipe)) != ME
            ):
                return
            request = read_before(pipe, tick() + 3000, overlapped=True)
            raw_deadline = request.get("deadline_ms")
            hard_deadline = (
                min(raw_deadline + 2000, tick() + 122000) if type(raw_deadline) is int else tick() + 32000
            )
            if stop:
                write(pipe, self.service.stop_now(request, self.loop), hard_deadline, overlapped=True)
                return
            future = asyncio.run_coroutine_threadsafe(
                self.service.handle(request, stop, peer_id(win32pipe.GetNamedPipeClientProcessId(pipe))),
                self.loop,
            )
            while not future.done():
                if tick() >= hard_deadline:
                    future.cancel()
                    return
                if win32pipe.PeekNamedPipe(pipe, 0)[1]:
                    return
                try:
                    future.result(timeout=0.025)
                except TimeoutError:
                    continue
            write(pipe, future.result(), hard_deadline, overlapped=True)
        except (OSError, pywintypes.error, EOFError, ValueError, RecursionError, FutureCancelledError):
            pass
        finally:
            if future and not future.done():
                future.cancel()
            self.last = time.monotonic()
            self.active.discard(id(pipe))
            pipe.Close()
