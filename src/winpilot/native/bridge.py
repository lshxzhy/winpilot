"""Local native workers. Trusted coordinator owns the journal and scope."""

import atexit
from contextlib import contextmanager
from contextvars import ContextVar
import copy
import hashlib
from collections import OrderedDict
import json
import math
import os
import re
from pathlib import Path
import struct
import subprocess
import threading
import time
import uuid

from winpilot.core.endpoints import HOME

SOURCE_DIR = Path(__file__).resolve().parent
HERE = HOME / "bin" if os.getenv("WINPILOT_DATA_DIR") else SOURCE_DIR / "bin"
_FLAGS = subprocess.CREATE_NO_WINDOW
_dispatch = ContextVar("native_dispatch", default=None)


@contextmanager
def checked_dispatch():
    """Share one verification across resolver and transport, never across requests."""
    token = _dispatch.set({})
    try:
        yield
    finally:
        _dispatch.reset(token)


def source_files():
    # Binaries can live in a separate data directory; compiler inputs ship in the package.
    return sorted(p for p in SOURCE_DIR.iterdir() if p.suffix.lower() == ".cs")


def verify_sources(manifest):
    """Binary-only installs need no source tree; partial or stale trees fail closed."""
    sources = {p.name: p for p in source_files()}
    if not sources:
        return
    expected = manifest.get("sources")
    if not isinstance(expected, dict) or sources.keys() != expected.keys():
        raise ValueError("SOURCE_SET_MISMATCH")
    for name, path in sources.items():
        if path.is_symlink() or not path.is_file():
            raise ValueError("SOURCE_HASH_MISMATCH " + name)
        # Universal newlines and utf-8-sig match SourceHash in build_native.ps1.
        data = path.read_text(encoding="utf-8-sig").encode("utf-8")
        if hashlib.sha256(data).hexdigest() != expected[name]:
            raise ValueError("SOURCE_HASH_MISMATCH " + name)


def verify():
    scope = _dispatch.get()
    if scope is not None and HERE in scope:
        return scope.pop(HERE)
    manifest = json.loads((HERE / "MANIFEST.json").read_bytes(), object_pairs_hook=_unique)
    if manifest["protocol"] != 2 or manifest["version"] != "2.0.0":
        raise ValueError("PROTOCOL")
    for part in ("Input", "Watchdog", "Observe"):
        name = "WinPilot" + part + ".exe"
        path = HERE / name
        if path.is_symlink() or hashlib.sha256(path.read_bytes()).hexdigest() != manifest["sha256"][name]:
            raise ValueError("HASH_MISMATCH " + name)
    verify_sources(manifest)
    if scope is not None:
        scope[HERE] = manifest
    return manifest


def _worker(part):
    verify()
    if part == "Observe" and _persistent():
        return _workers[part]
    return subprocess.Popen(
        [HERE / ("WinPilot" + part + ".exe"), "--framed"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        creationflags=_FLAGS,
    )


def _packet(**body):
    data = json.dumps(dict(v=1, **body), ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode()
    if not 2 <= len(data) <= 65536:
        raise ValueError("FRAME_SIZE")
    return struct.pack("<I", len(data)) + data


def _unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("DUPLICATE_FIELD")
    return obj


def _finite(value):
    number = float(value)
    if not math.isfinite(number):
        raise ValueError("NONFINITE")
    return number


def _decode(data):
    if len(data) < 4 or struct.unpack("<I", data[:4])[0] != len(data) - 4:
        raise ValueError("BROKEN_PIPE")
    if not 2 <= len(data) - 4 <= 1048576:
        raise ValueError("FRAME_SIZE")
    try:
        result = json.loads(
            data[4:].decode("utf-8"), object_pairs_hook=_unique, parse_constant=_finite, parse_float=_finite
        )
    except RecursionError as exc:
        raise ValueError("DEPTH") from exc
    if not isinstance(result, dict):
        raise ValueError("OBJECT")
    return result


def _reply(p, reply, receive, pages, authorize):
    if authorize is not None and "challenge" in reply:
        challenge = reply["challenge"]
        if not isinstance(challenge, str) or not re.fullmatch("[0-9a-f]{32}", challenge):
            raise ValueError("PERMIT")
        grant = challenge if authorize() else ""
        _send(p, json.dumps(dict(grant=grant)).encode() + b"\n")
        reply = receive()
    if pages:
        nodes = []
        while reply.get("more") is True:
            nodes.extend(reply["nodes"])
            if len(nodes) > 16384:
                raise ValueError("UIA_LIMIT")
            reply = receive()
        if reply.get("ok") is True:
            reply["nodes"] = nodes
            reply.pop("more", None)
    return reply


def _persistent():
    return os.getenv("WINPILOT_MCP_NATIVE_PERSISTENT") != "0"


class _Worker:
    """One pipe pair per part. Never replay a failed exchange, even on EOF."""

    def __init__(self, part):
        self.part = part
        self.lock = threading.Lock()
        self.process = None
        self.local = threading.local()

    @property
    def pid(self):
        # observe() reports its own request's PID, not a concurrent restart.
        return self.local.pid

    def _close(self, graceful=False):
        p, self.process = self.process, None
        if p is None:
            return
        if graceful:
            try:
                p.stdin.close()  # EOF
                p.wait(timeout=0.5)
            except (OSError, subprocess.TimeoutExpired):
                pass
        if p.poll() is None:
            p.kill()
        try:
            p.wait(timeout=1.0)
        except subprocess.TimeoutExpired:
            pass
        try:
            p.stdin.close()
        except OSError:
            pass
        try:
            p.stdout.close()
        except OSError:
            pass

    def call(self, payload, seconds, pages=False, authorize=None, *, listing=False, before_send=None):
        request_id = uuid.uuid4().hex
        packet = b'{"id":"' + request_id.encode() + b'",' + payload + b"}\n"
        deadline = time.monotonic() + seconds
        exe = HERE / f"WinPilot{self.part}.exe"
        expired = subprocess.TimeoutExpired([exe, "--serve"], seconds)
        timed_out = threading.Event()
        authorizing = False
        self.local.pid = None
        if not self.lock.acquire(timeout=seconds):
            raise expired
        try:
            if self.process is None or self.process.poll() is not None or self.process.args[0] != exe:
                self._close()
                verify()
                self.process = subprocess.Popen(
                    [exe, "--serve", str(os.getpid())],
                    creationflags=_FLAGS,
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                )
            p = self.process
            self.local.pid = p.pid

            def receive(*, initial=False):
                # One MiB result plus the JSONL envelope. Buffered readline
                # retains coalesced pages for the next read.
                line = p.stdout.readline(1049601)
                if len(line) == 1049601:
                    raise ValueError("FRAME_SIZE")
                if not line.endswith(b"\n"):
                    raise BrokenPipeError("NATIVE_EXIT")
                frame = json.loads(
                    line.decode(), object_pairs_hook=_unique, parse_constant=_finite, parse_float=_finite
                )
                if not isinstance(frame, dict) or len(frame) != 2 or frame.get("id") != request_id:
                    raise ValueError("PROTOCOL")
                result = frame.get("result")
                if listing and isinstance(result, list):
                    return result
                if not isinstance(result, dict):
                    raise ValueError("PROTOCOL")
                if "challenge" in result:
                    if not initial or authorize is None or len(result) != 1:
                        raise ValueError("PERMIT")
                elif type(result.get("ok")) is not bool or (not pages and result.get("more") is True):
                    raise ValueError("PROTOCOL")
                return result

            if before_send is not None:
                if time.monotonic() >= deadline:
                    raise expired
                # The request owns the pipe, but hasn't touched it yet. A
                # caller refusal is not a transport error, even for OSError.
                authorizing = True
                before_send()
                authorizing = False

            def expire():
                # Windows timers can fire just before monotonic() reaches
                # the deadline. Publish the cause *before* kill wakes I/O.
                timed_out.set()
                p.kill()

            # Kill unblocks both a full stdin and a stalled read. Join before
            # unlocking so a late timer cannot kill the next exchange.
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise expired
            timer = threading.Timer(remaining, expire)
            timer.daemon = True
            timer.start()
            try:
                _send(p, packet)
                result = _reply(p, receive(initial=True), receive, pages, authorize)
            finally:
                timer.cancel()
                timer.join()
            if timed_out.is_set() or time.monotonic() >= deadline:
                raise expired
            if p.poll() is not None:
                raise BrokenPipeError("NATIVE_EXIT")
            return result
        except BaseException as exc:
            if authorizing:
                raise
            late = timed_out.is_set() or time.monotonic() >= deadline
            self._close()
            if late and isinstance(exc, Exception) and exc is not expired:
                raise expired from exc
            if isinstance(exc, (RecursionError, KeyError, TypeError)):
                raise ValueError("PROTOCOL") from exc
            raise
        finally:
            self.lock.release()


_workers = {part: _Worker(part) for part in ("Observe", "Input")}


def shutdown_workers():
    for worker in _workers.values():
        with worker.lock:
            worker._close(graceful=True)


atexit.register(shutdown_workers)


def _finish(p, packet, seconds, *, line=False, pages=False, authorize=None):
    if isinstance(p, _Worker):
        return p.call(b'"body":' + packet[4:], seconds, pages, authorize)

    # A worker that never drains stdin must not stall the deadline either.
    def write():
        try:
            if packet:
                _send(p, packet)
            if authorize is None:
                p.stdin.close()
        except OSError:
            pass  # A short request will fail the reply check below.

    writer = threading.Thread(target=write, daemon=True)
    writer.start()
    received = False
    try:
        end = time.monotonic() + seconds
        reply = _receive(p, seconds, line=line)
        reply = _reply(p, reply, lambda: _receive(p, end - time.monotonic(), line=line), pages, authorize)
        received = True
    except TimeoutError as exc:
        raise subprocess.TimeoutExpired(p.args, seconds) from exc
    finally:
        p.stdout.close()
        if not received and p.poll() is None:
            p.kill()
        writer.join(0.05)
        if authorize is not None and not writer.is_alive():
            p.stdin.close()
        try:
            status = p.wait(timeout=0.05)
        except subprocess.TimeoutExpired:
            # Only reap the direct one-shot worker. Its resident child owns
            # the recovery panel or confirmation pipe independently.
            status = None
            p.kill()
            try:
                p.wait(timeout=0.1)
            except subprocess.TimeoutExpired:
                pass
    if line and status:
        raise BrokenPipeError("NATIVE_EXIT") from subprocess.CalledProcessError(status, p.args)
    return reply


def bind(hwnd):
    return _bind(hwnd, "bind")


def _bind(hwnd, mode):
    if type(hwnd) is not int or not 0 < hwnd < 2**63:
        return {"ok": False, "code": "WINDOW_UNAVAILABLE"}
    try:
        reply = _finish(_worker("Observe"), _packet(mode=mode, hwnd=hwnd), 2)
    except subprocess.TimeoutExpired:
        return {"ok": False, "code": "BIND_TIMEOUT"}
    except (OSError, ValueError, RuntimeError) as exc:
        return {"ok": False, "code": str(exc) or "BIND_FAILED"}
    if reply.get("ok") is True and isinstance(reply.get("target"), dict):
        return reply
    return {"ok": False, "code": reply.get("code") or "BIND_FAILED"}


def observe(target, mode="uia", *, max_depth=4, region=None, since=0):
    if mode not in ("uia", "frame"):
        raise ValueError("MODE")
    packet = _packet(mode=mode, target=target, max_depth=max_depth, region=region, since=since)
    try:
        worker = _worker("Observe")
        result = _finish(worker, packet, 2.0 if mode == "uia" else 3)
    except subprocess.TimeoutExpired:
        result = {"ok": False, "code": mode.upper() + "_TIMEOUT"}
    except (OSError, ValueError) as exc:
        return {"ok": False, "code": str(exc) or "OBSERVE_FAILED"}
    result["observer_pid"] = worker.pid
    if result.get("ok") is True:
        result["rev"] = uuid.uuid4().hex
    else:
        result.pop("rev", None)
    return result


def _receive(p, timeout, *, line=False):
    import ctypes
    import msvcrt

    handle = ctypes.c_void_p(msvcrt.get_osfhandle(p.stdout.fileno()))
    available = ctypes.c_uint()
    due = time.monotonic() + timeout
    buffer = bytearray()
    size = 1048578 if line else 4
    while len(buffer) < size:
        if time.monotonic() >= due:
            raise TimeoutError("NATIVE_TIMEOUT")
        if not ctypes.windll.kernel32.PeekNamedPipe(handle, None, 0, None, ctypes.byref(available), None):
            raise BrokenPipeError("NATIVE_EXIT")
        if available.value:
            chunk = os.read(p.stdout.fileno(), min(available.value, size - len(buffer)))
            if not chunk:
                raise BrokenPipeError("NATIVE_EXIT")
            if line and b"\n" in chunk:
                buffer.extend(chunk.split(b"\n", 1)[0])
                if buffer.endswith(b"\r"):
                    buffer.pop()
                if not 2 <= len(buffer) <= 1048576:
                    raise ValueError("FRAME_SIZE")
                return json.loads(
                    buffer.decode(), object_pairs_hook=_unique, parse_constant=_finite, parse_float=_finite
                )
            buffer.extend(chunk)
            if not line and len(buffer) == 4:
                size = 4 + struct.unpack("<I", buffer)[0]
                if not 6 <= size <= 1048580:
                    raise ValueError("FRAME_SIZE")
        else:
            time.sleep(0.002)
    if line:
        raise ValueError("FRAME_SIZE")
    return _decode(buffer)


def _send(p, packet):
    p.stdin.write(packet)
    p.stdin.flush()


def _tick():
    import ctypes

    tick = ctypes.windll.kernel32.GetTickCount64
    tick.restype = ctypes.c_ulonglong
    return tick()


_OBSERVE_CLI = ("--inspect", "--list-windows", "--window-info")


class InputPacket(dict):
    """Snapshot the JSONL body once, before admission and any worker I/O."""

    def __init__(self, command):
        super().__init__(command)
        self.line = json.dumps(self, ensure_ascii=False, allow_nan=False).encode() + b"\n"
        if len(self.line) > 65536:
            raise ValueError("SIZE")


def call_worker(part: str, *, args=None, body=None, timeout: float = 10.0, authorize=None):
    """Run a coordinator CLI request. Input authorization raises to veto
    the first byte; it is distinct from NativeBridge's UIA challenge/grant.
    """
    if part == "Observe":
        if (
            body is not None
            or not isinstance(args, list)
            or not args
            or not all(isinstance(arg, str) for arg in args)
            or args[0] not in _OBSERVE_CLI
        ):
            raise ValueError("ARGS")
        return _line(part, args, timeout=timeout)
    if part != "Input":
        raise ValueError("PART")
    if args is not None or not isinstance(body, dict):
        raise ValueError("BODY")
    return _line(part, body=body, timeout=timeout, before_send=authorize)


def _line(part, args=(), *, body=None, timeout=5, authorize=None, before_send=None):
    if not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("DEADLINE")
    verify()
    data = None
    if body is not None:
        data = (
            body.line
            if type(body) is InputPacket
            else json.dumps(body, ensure_ascii=False, allow_nan=False).encode() + b"\n"
        )
        if len(data) > 65536:
            raise ValueError("FRAME_SIZE")
    if _persistent():
        if part == "Observe" and args and args[0] in _OBSERVE_CLI:
            payload = b'"args":' + json.dumps(list(map(str, args)), ensure_ascii=False).encode()
            return _workers[part].call(payload, timeout, listing=args[0] == "--list-windows")
        # Keep secret handling and the legacy paired --framed lease one-shot.
        if part == "Input" and not args and isinstance(body, dict) and body.get("op") != "fill_credential":
            return _workers[part].call(
                b'"body":' + data[:-1], timeout, authorize=authorize, before_send=before_send
            )
    worker = subprocess.Popen(
        [HERE / f"WinPilot{part}.exe", *map(str, args)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        creationflags=_FLAGS,
    )
    if before_send is not None:
        deadline = time.monotonic() + timeout
        try:
            before_send()
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise subprocess.TimeoutExpired(worker.args, timeout)
            timeout = remaining
        except BaseException:
            with worker:
                worker.kill()
            raise
    return _finish(worker, data, timeout, line=True, authorize=authorize)


# Observe reports its own integrity as self_elevated on successful bind,
# observe, inspect and each list entry. It is never taken from request data.
def list_windows():
    return _line("Observe", ["--list-windows"])


def inspect(
    hwnd,
    *,
    region=None,
    frame_out=None,
    frozen=False,
    max_dim=1280,
    frames=1,
    warmup=0,
    no_frame=False,
    no_uia=False,
    max_depth=4,
    since=0,
    with_preview=False,
):
    args = [
        "--inspect",
        "--hwnd",
        hwnd,
        "--max-dim",
        max_dim,
        "--frozen",
        int(frozen),
        "--frames",
        frames,
        "--warmup",
        warmup,
        "--max-depth",
        max_depth,
        "--since",
        since,
    ]
    if with_preview:
        args.append("--with-preview")
    if no_uia:
        args.append("--no-uia")
    if no_frame:
        args.append("--no-frame")
    if region is not None:
        args += ["--region", ",".join(map(str, region))]
    if frame_out is not None:
        args += ["--frame-out", frame_out]
    return _line("Observe", args, timeout=4 + 0.1 * (frames + warmup))


def confirm_credential(alias, target, timeout_ms=15000):
    return _line(
        "Watchdog",
        ["--confirm-cred", "--alias", alias, "--target", target, "--timeout-ms", timeout_ms],
        timeout=2 + timeout_ms / 1000,
    )


def _events():
    import ctypes as c

    kernel = c.WinDLL("kernel32", use_last_error=True)
    adv = c.WinDLL("advapi32", use_last_error=True)
    token = c.c_void_p()
    session = c.c_ulong()
    sid = c.c_wchar_p()
    groups = c.create_string_buffer(256)
    size = c.c_ulong()
    if not kernel.ProcessIdToSessionId(os.getpid(), c.byref(session)) or not adv.OpenProcessToken(
        c.c_void_p(-1), 8, c.byref(token)
    ):
        raise c.WinError(c.get_last_error())
    try:
        if not adv.GetTokenInformation(token, 28, groups, len(groups), c.byref(size)):
            raise c.WinError(c.get_last_error())
        if not adv.ConvertSidToStringSidW(c.c_void_p.from_buffer(groups, 8), c.byref(sid)):
            raise c.WinError(c.get_last_error())
        name = rf"Local\winpilot-mcp.Stop.{session.value}.{sid.value}"
    finally:
        kernel.CloseHandle(token)
        if sid:
            kernel.LocalFree(sid)
    kernel.OpenEventW.restype = c.c_void_p
    kernel.CreateEventW.restype = c.c_void_p
    return kernel, name + (
        ".ns." + os.environ["WINPILOT_MCP_TEST_NAMESPACE"] if os.getenv("WINPILOT_MCP_TEST_NAMESPACE") else ""
    )


def signal_stop(timeout_ms=45):
    """Set the session event directly. A successful SetEvent alone is not a release."""
    import ctypes as c

    kernel, name = _events()
    event = c.c_void_p(kernel.OpenEventW(2, False, name))
    ack = c.c_void_p(kernel.OpenEventW(0x100000, False, name + ".released"))
    try:
        sent = bool(event and kernel.SetEvent(event))
        cleared = bool(sent and ack and kernel.WaitForSingleObject(ack, min(45, max(timeout_ms, 0))) == 0)
        return dict(
            ok=cleared,
            signalled=sent,
            verified=cleared,
            in_flight_cleared=cleared,
            held_keys_empty=cleared,
            release_error=0 if cleared else -1,
        )
    finally:
        for handle in (event, ack):
            if handle:
                kernel.CloseHandle(handle)


def _text_budget_ms(units, floor=8000):
    # Cold startup plus EDIT consumption, not just time to queue SendInput.
    return max(floor, 3000 + 8 * units)


UIA_VIEWS = ("full", "focus", "find")
UIA_FILTER_MAX_LIMIT = 16
UIA_FILTER_DEFAULT_LIMIT = 6
_UIA_FILTER_ROLE_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


def _normalize_uia_filter(uia_filter):
    if uia_filter is None:
        return {"limit": UIA_FILTER_DEFAULT_LIMIT}
    if not isinstance(uia_filter, dict):
        raise ValueError("UIA_OPTIONS")
    allowed = {"roles", "name_contains", "auto_id", "limit", "shell_only"}
    if uia_filter.keys() - allowed:
        raise ValueError("UIA_OPTIONS")
    out = {}
    if "roles" in uia_filter:
        roles = uia_filter["roles"]
        if (
            not isinstance(roles, list)
            or not 1 <= len(roles) <= 16
            or any(not isinstance(r, str) or not _UIA_FILTER_ROLE_RE.fullmatch(r) for r in roles)
            or len(set(roles)) != len(roles)
        ):
            raise ValueError("UIA_OPTIONS")
        out["roles"] = list(roles)
    for key in ("name_contains", "auto_id"):
        if key in uia_filter:
            val = uia_filter[key]
            if (
                not isinstance(val, str)
                or not 1 <= len(val) <= 128
                or "\n" in val
                or "\r" in val
                or "\0" in val
            ):
                raise ValueError("UIA_OPTIONS")
            out[key] = val
    if "shell_only" in uia_filter:
        val = uia_filter["shell_only"]
        if type(val) is not bool:
            raise ValueError("UIA_OPTIONS")
        out["shell_only"] = val
    limit = uia_filter.get("limit", UIA_FILTER_DEFAULT_LIMIT)
    if type(limit) is not int or not 1 <= limit <= UIA_FILTER_MAX_LIMIT:
        raise ValueError("UIA_OPTIONS")
    out["limit"] = limit
    return out


def _snapshot(target, continuing, options):
    packet = _packet(mode="uia_continue" if continuing else "uia_page", target=target, **options)
    compact = not continuing and options.get("uia_view") in ("focus", "find")
    try:
        return _finish(_worker("Observe"), packet, 10, pages=not continuing and not compact)
    except subprocess.TimeoutExpired:
        return dict(ok=False, code="UIA_TIMEOUT")
    except (OSError, ValueError):
        return dict(ok=False, code="UIA_FAILED")


def _index(rows):
    # Compare parent identity, not its shifting ordinal. Never retain text in a baseline.
    return {
        row["id"]: hashlib.sha256(
            json.dumps(
                dict(row, parent=rows[row["parent"]]["id"] if row["parent"] >= 0 else None), sort_keys=True
            ).encode()
        ).digest()
        for row in rows
    }


def _slice(snapshot, old, diff, offset, cursor):
    rows, index, extra, rev = snapshot
    if diff:
        changes = [
            ("added" if n["id"] not in old else "changed", n)
            for n in rows
            if old.get(n["id"]) != index[n["id"]]
        ]
        changes.extend(("removed", key) for key in old if key not in index)
        items = changes[offset : offset + 96]
        delta = {kind: [value for k, value in items if k == kind] for kind in ("added", "changed", "removed")}
        page = delta["added"] + delta["changed"]
        total = len(changes)
    else:
        page, delta, total = rows[offset : offset + 96], False, len(rows)
    return copy.deepcopy(
        dict(extra, nodes=page, rev=rev, uia_diff=delta, next_cursor=cursor if offset + 96 < total else None)
    )


class NativeBridge:
    """One instance in the coordinator. Never queue an action behind stop."""

    def __init__(self):
        self._listener = None
        self._listener_lock = threading.Lock()
        self._pages = threading.Lock()
        self._history = OrderedDict()
        self._pending = {}
        self._gate = threading.Lock()
        self._busy = threading.Lock()
        self._guard = None
        self._v2 = False
        self._epoch = 0
        self._stop_sent = False
        self.window = None
        self.input_pid = None

    @staticmethod
    def bind_activation(hwnd):
        return _bind(hwnd, "bind_activation")

    bind = staticmethod(bind)
    observe = staticmethod(observe)

    list_windows = staticmethod(list_windows)
    inspect = staticmethod(inspect)
    confirm_credential = staticmethod(confirm_credential)

    @staticmethod
    def modal_candidates(parent, before):
        # Keep references private until service revalidates the single modal.
        try:
            packet = _packet(
                mode="modal_candidates",
                hwnd=parent["hwnd"],
                pid=parent["pid"],
                started=parent["start_ticks"],
                before=sorted(before),
            )
            result = _finish(_worker("Observe"), packet, 3)
        except subprocess.TimeoutExpired as exc:
            raise ValueError("UIA_TIMEOUT") from exc
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
            return [], None
        if not result.get("ok"):
            if result.get("code") in {"SENSITIVE", "MANUAL_ONLY", "UIA_TIMEOUT"}:
                raise ValueError(result["code"])
            return [], None
        rows = result["candidates"]
        unique = rows[0] if len(rows) == 1 and result.get("eligible") is True else None
        if unique and result.get("ready"):
            unique = dict(unique, ready=result["ready"])
        return rows, unique

    def uia_page(
        self,
        target,
        *,
        uia_cursor=None,
        uia_diff=False,
        focused_element=False,
        selected_text=False,
        document_text=False,
        owned_popups=False,
    ):
        options = dict(
            focused_element=focused_element,
            selected_text=selected_text,
            document_text=document_text,
            owned_popups=owned_popups,
        )
        if any(type(v) is not bool for v in (*options.values(), uia_diff)):
            return dict(ok=False, code="UIA_OPTIONS")
        key = json.dumps(target, sort_keys=True)
        with self._pages:
            now = time.monotonic()
            self._pending = {k: v for k, v in self._pending.items() if v[0] > now}
            state = self._pending.get(key)
            if uia_cursor is not None:
                if not state or type(uia_cursor) is not str or state[1] != uia_cursor:
                    return dict(ok=False, code="UIA_CURSOR")
                expires, _, snapshot, offset, diff, flags = state
                if (uia_diff and not diff) or any(v and not flags[k] for k, v in options.items()):
                    return dict(ok=False, code="UIA_CURSOR")
                result = _snapshot(target, True, {})
            else:
                diff, flags, offset = uia_diff, options, 0
                result = _snapshot(target, False, flags)
                expires = time.monotonic() + 60
            self._pending.pop(key, None)
            if result.get("ok") is not True:
                self._history.pop(key, None)
                return result
            if uia_cursor is None:
                rows = result.pop("nodes")
                snapshot = (rows, _index(rows), result, uuid.uuid4().hex)
            old = self._history.pop(key, {})
            page = _slice(snapshot, old, diff, offset, uuid.uuid4().hex)
            if page["next_cursor"]:
                # Optional text and popups are first-page only. Never cache them.
                tail = (
                    snapshot[0],
                    snapshot[1],
                    dict(
                        ok=True, focused_element=None, selected_text=None, document_text=None, owned_popups=[]
                    ),
                    snapshot[3],
                )
                self._pending[key] = (expires, page["next_cursor"], tail, offset + 96, diff, flags)
                self._history[key] = old
            else:
                self._history[key] = snapshot[1]
            while len(self._history) > 4:
                self._pending.pop(self._history.popitem(last=False)[0], None)
            return page

    def uia_query(
        self,
        target,
        *,
        uia_view="full",
        uia_filter=None,
        uia_cursor=None,
        uia_diff=False,
        focused_element=False,
        selected_text=False,
        document_text=False,
        owned_popups=False,
    ):
        if uia_view not in UIA_VIEWS:
            return dict(ok=False, code="UIA_OPTIONS")
        if uia_view == "full":
            if uia_filter is not None:
                return dict(ok=False, code="UIA_OPTIONS")
            return self.uia_page(
                target,
                uia_cursor=uia_cursor,
                uia_diff=uia_diff,
                focused_element=focused_element,
                selected_text=selected_text,
                document_text=document_text,
                owned_popups=owned_popups,
            )
        flags = dict(
            focused_element=focused_element,
            selected_text=selected_text,
            document_text=document_text,
            owned_popups=owned_popups,
        )
        if any(type(v) is not bool for v in (*flags.values(), uia_diff)):
            return dict(ok=False, code="UIA_OPTIONS")
        if uia_cursor is not None or uia_diff:
            return dict(ok=False, code="UIA_OPTIONS")
        options = dict(flags, uia_view=uia_view)
        if uia_view == "focus":
            if uia_filter is not None:
                return dict(ok=False, code="UIA_OPTIONS")
            options["focused_element"] = True
        else:
            try:
                options["uia_filter"] = _normalize_uia_filter(uia_filter)
            except ValueError:
                return dict(ok=False, code="UIA_OPTIONS")
        # Compact focus/find queries never allocate or mutate paging cursors.
        result = _snapshot(target, False, options)
        if result.get("ok") is not True:
            return result
        out = copy.deepcopy(result)
        out.pop("more", None)
        out.pop("uia_cursor", None)
        out["uia_view"] = uia_view
        out.setdefault("nodes", [])
        out.setdefault("focused_element", None)
        out.setdefault("selected_text", None)
        out.setdefault("document_text", None)
        out.setdefault("owned_popups", [])
        out.setdefault("truncated", False)
        out["uia_diff"] = False
        out["next_cursor"] = None
        out["rev"] = uuid.uuid4().hex
        return out

    def start_watchdog(self):
        """Private local listener. Keep alive across foreground lease changes."""
        if os.getenv("WINPILOT_MCP_TEST_NAMESPACE") or os.getenv("WINPILOT_MCP_LIVE") == "0":
            raise ValueError("TEST_NAMESPACE_NO_PHYSICAL_INPUT")
        with self._listener_lock:
            if self._listener and self._listener.poll() is None:
                return
            verify()
            p = subprocess.Popen(
                [HERE / "WinPilotWatchdog.exe", "--physical-esc"],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                creationflags=_FLAGS,
            )
            try:
                if _receive(p, 2, line=True) != dict(ready=True, pid=p.pid):
                    raise ValueError("GUARD_EXIT")
            except BaseException:
                p.kill()
                p.wait()
                p.stdin.close()
                p.stdout.close()
                raise
            self._listener = p
            threading.Thread(target=self._listen, args=(p,), daemon=True).start()

    def check_watchdog(self):
        if self._listener is None or self._listener.poll() is not None:
            raise ValueError("GUARD_EXIT")

    def close_watchdog(self):
        shutdown_workers()
        with self._listener_lock:
            p, self._listener = self._listener, None
            if p:
                p.stdin.close()
                p.wait(timeout=2)

    def _listen(self, p):
        try:
            for line in p.stdout:
                event = json.loads(line, object_pairs_hook=_unique)
                stamp = event.get("captured_t0_ms")
                if (
                    self._listener is not p
                    or type(stamp) is not int
                    or not 0 <= stamp <= _tick()
                    or event.get("physical_double_esc") is not True
                    or len(event) != 2
                ):
                    break
                self.on_physical_double_esc(stamp)
        finally:
            p.stdout.close()
            if self._listener is p:
                if p.poll() is None:
                    p.kill()
                self.stop()

    def on_physical_double_esc(self, captured_t0_ms: int) -> None:
        # Watchdog has already signalled both native stop and STOP_ALL.
        self.stop()

    def activate_window(self, target, *, permit, deadline_ms):
        return self._window_control("activate_window", target, permit, deadline_ms)

    def uia_invoke(self, target, uia_ref, *, permit, deadline_ms):
        return self._window_control("uia_invoke", target, permit, deadline_ms, uia_ref)

    def uia_set_value(self, target, uia_ref, text, *, permit, deadline_ms):
        return self._window_control("uia_set_value", target, permit, deadline_ms, uia_ref, text)

    def _window_control(self, op, target, permit, deadline_ms, ref=None, text=None):
        def deny(code):
            return dict(ok=False, code=code, effect="none", cleared=True)

        if not callable(permit):
            return deny("PERMIT")
        if type(deadline_ms) is not int or deadline_ms <= _tick():
            return deny("DEADLINE")
        if (
            not isinstance(target, dict)
            or not target.get("identity")
            or any(type(target.get(k)) is not int or target[k] <= 0 for k in ("hwnd", "pid", "started"))
        ):
            return deny("TARGET_CHANGED")
        if op != "activate_window" and (not isinstance(ref, str) or not re.fullmatch("[0-9a-f]{64}", ref)):
            return deny("UIA_REF")
        if op == "uia_set_value":
            if not isinstance(text, str) or len(text.encode("utf-16-le", "surrogatepass")) > 4096:
                return deny("TEXT_LIMIT")
            if any(ord(c) < 32 or 127 <= ord(c) < 160 or 0xD800 <= ord(c) <= 0xDFFF for c in text):
                return deny("TEXT_CONTROL")
        if os.getenv("WINPILOT_MCP_TEST_NAMESPACE") or os.getenv("WINPILOT_MCP_LIVE") == "0":
            return deny("TEST_NAMESPACE_NO_PHYSICAL_INPUT")
        with self._gate:
            if not self._busy.acquire(False):
                return deny("BUSY")
            generation = self._epoch
        event = None
        granted = False
        try:
            import ctypes as c

            with self._gate:
                if self._epoch != generation:
                    return deny("STOP")
                kernel, name = _events()
                event = c.c_void_p(kernel.CreateEventW(None, True, False, name))
                if not event:
                    return deny("GUARD_EXIT")
                self._v2 = True
            self.start_watchdog()
            target = copy.deepcopy(target)
            body = dict(
                op=op,
                target=target,
                hwnd=target["hwnd"],
                pid=target["pid"],
                start_ticks=target["started"],
                sid=uuid.uuid4().hex,
                op_id=uuid.uuid4().hex,
                deadline_ms=deadline_ms,
                uia_ref=ref,
                text=text,
            )

            def authorize():
                nonlocal granted
                granted = self._authorize(permit, deadline_ms, generation)
                return granted

            if not self._authorize(permit, deadline_ms, generation, final=False):
                return deny("PERMIT")
            seconds = min(30, (deadline_ms - _tick()) / 1000)
            if seconds <= 0:
                return deny("DEADLINE")
            result = _line("Input", body=body, timeout=seconds, authorize=authorize)
            if op == "uia_set_value" and result.get("ok") and result.get("value_verified") is not True:
                result.update(ok=False, code="VALUE_MISMATCH", effect="possibly_written")
            if result.get("ok") and not granted:
                return dict(ok=False, code="PERMIT", effect="possibly_written", cleared=False)
            return result
        except (OSError, ValueError, subprocess.SubprocessError, TimeoutError):
            return dict(
                ok=False,
                code="NATIVE_UNVERIFIED",
                cleared=False,
                effect="possibly_written" if granted else "none",
            )
        finally:
            with self._gate:
                self._v2 = False
                if event:
                    kernel.CloseHandle(event)
            self._busy.release()

    def _authorize(self, permit, deadline, generation, final=True):
        try:
            decision = permit()
            if decision is not None and decision is not True:
                return False
            guard = getattr(permit, "before_write", None)
            if final and guard is not None:
                if guard() is False:
                    return False
                decision = permit()
                if decision is not None and decision is not True:
                    return False
            return (
                self._epoch == generation
                and _tick() < deadline
                and self._listener is not None
                and self._listener.poll() is None
            )
        except Exception:
            return False

    def action(self, body, *, timeout=None):
        if body.get("op") in ("activate_window", "uia_invoke", "uia_set_value"):
            raise ValueError("PERMIT")
        if os.getenv("WINPILOT_MCP_TEST_NAMESPACE"):
            raise ValueError("TEST_NAMESPACE_NO_PHYSICAL_INPUT")
        if timeout is None:
            timeout = 15
            if body.get("op") == "type_text" and isinstance(body.get("text"), str):
                text = body["text"].replace("\r\n", "\n")
                units = len(text.encode("utf-16-le")) // 2
                if units <= 2048:
                    timeout = _text_budget_ms(units, 15000) / 1000
        import ctypes as c

        kernel, name = _events()
        with self._gate:
            if not self._busy.acquire(False):
                return dict(ok=False, code="BUSY", effect="none", cleared=True)
            event = c.c_void_p(kernel.CreateEventW(None, True, False, name))
            if not event:
                self._busy.release()
                raise c.WinError(c.get_last_error())
            self._v2 = True
        try:
            if not math.isfinite(timeout) or timeout <= 0:
                raise ValueError("DEADLINE")
            limit = _tick() + max(1, int(min(30, timeout) * 1000))
            deadline = min(body.get("deadline_ms", limit), limit)
            if deadline <= 0:
                raise ValueError("DEADLINE")
            return _line("Input", body=dict(body, deadline_ms=deadline), timeout=timeout)
        finally:
            with self._gate:
                self._v2 = False
                if event:
                    kernel.CloseHandle(event)
            self._busy.release()

    def stop(self):
        """Return verified only after the native release event. Reconcile the original action too."""
        with self._gate:
            self._epoch += 1
            if self._v2 or self._guard is not None:
                report = signal_stop()
                if self._v2 or report["signalled"]:
                    return report
            if self._guard is None:
                return {"ok": True, "signalled": False, "busy": self._busy.locked()}
            try:
                if not self._stop_sent:
                    _send(self._guard, _packet(method="stop"))
                    self._stop_sent = True
                return {"signalled": True}
            except OSError:
                return {"signalled": False, "code": "GUARD_EXIT"}

    def type_text(self, target, text, *, timeout_ms=None):
        if os.getenv("WINPILOT_MCP_TEST_NAMESPACE"):
            raise ValueError("TEST_NAMESPACE_NO_PHYSICAL_INPUT")
        units = len(text.encode("utf-16-le")) // 2 if isinstance(text, str) else 0
        if not 1 <= units <= 2048 or any(ord(c) < 32 or 127 <= ord(c) < 160 for c in text):
            raise ValueError("SINGLE_LINE_ONLY")
        if timeout_ms is None:
            timeout_ms = _text_budget_ms(units)
        return self._act(target, text, False, timeout_ms)

    def _act(self, target, text, pulse, timeout_ms):
        if not 1 <= timeout_ms <= 30000:
            raise ValueError("DEADLINE")
        with self._gate:
            if not self._busy.acquire(False):
                return {"ok": False, "code": "BUSY", "effect": "none"}
            self._epoch += 1
            generation = self._epoch
        guard = executor = None
        possible = False
        try:
            args = dict(
                nonce=uuid.uuid4().hex,
                epoch=generation,
                parent=os.getpid(),
                target=target,
                deadline_ms=_tick() + timeout_ms,
                pulse=pulse,
            )
            setup = _packet(**args)
            guard = _worker("Watchdog")
            _send(guard, setup)
            with self._gate:
                self._guard = guard
                self._stop_sent = generation != self._epoch
                if self._stop_sent:
                    _send(guard, _packet(method="stop"))
            self.window = _receive(guard, 4)
            if not self.window["ok"]:
                return dict(self.window, effect="none")
            if self.window["pid"] != guard.pid:
                raise ValueError("PEER")
            if self._epoch == generation:
                packet = _packet(**args, watchdog=guard.pid, text=text)
                executor = _worker("Input")
                self.input_pid = executor.pid
                possible = True
                _send(executor, packet)
            result = _receive(guard, timeout_ms / 1000 + 1)
            if executor:
                try:
                    result["input"] = _receive(executor, 1)
                except (OSError, ValueError):
                    result["input"] = {"ok": False, "code": "INPUT_EXIT"}
                if result["ok"] and not result["input"]["ok"]:
                    result["ok"] = False
                    result["code"] = result["input"]["code"]
            # Only the caller's independent read-back can upgrade this to confirmed.
            result["effect"] = (
                "possibly_written"
                if possible
                and (
                    result.get("downs")
                    or result.get("ups")
                    or result.get("inflight")
                    or "downs" not in result
                )
                else "none"
            )
            return result
        except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
            result = {"ok": False, "code": str(exc), "effect": "possibly_written" if possible else "none"}
            if executor:
                try:
                    result["input"] = _receive(executor, 0.5)
                except (OSError, ValueError):
                    pass
            return result
        finally:
            with self._gate:
                self._guard = self.window = self.input_pid = None
            for p in (guard, executor):
                if p is None:
                    continue
                try:
                    p.stdin.close()
                except OSError:
                    pass
                p.stdout.close()
                try:
                    p.wait(timeout=0.25)
                except subprocess.TimeoutExpired:
                    # A latched local panel must survive disconnection. No remote unlock.
                    if p is executor:
                        p.kill()
                        p.wait()
                    else:
                        threading.Thread(target=p.wait, daemon=True).start()
            self._busy.release()


_default = NativeBridge()
type_text = _default.type_text
stop = _default.stop
action = _default.action
