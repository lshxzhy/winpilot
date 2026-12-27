"""Private ABI v2. No vault reader, password argument, shell, clipboard or raw worker replies."""

import base64
from contextlib import ExitStack, closing, contextmanager, suppress, nullcontext
import ctypes
from hashlib import sha256
import json
import msvcrt
import os
from pathlib import Path
import re
import subprocess
import tempfile
import threading
import time
from weakref import WeakKeyDictionary

import pywintypes
import win32api
import win32con
import win32event
import win32gui
import win32pipe
import win32process
import win32security

from winpilot.contract.content import annotate_image_meta
from winpilot.contract.schema import BeforeSend, CREDENTIAL, LIMIT, PROTOCOL, decode, tick, unique
from winpilot.core.pipe import ME, security
from winpilot.core.frame_pool import pool as frame_pool
from winpilot.core.endpoints import NS
from winpilot.native import bridge

HERE = bridge.HERE
STOP_EVENT = rf"Local\winpilot-mcp.Stop.{ME[2]}.{ME[1]}"
IDENTITY = ("hwnd", "pid", "start_ticks")
FOCUS_POLICIES = ("auto_when_idle", "keep_background", "require_focused")
PRE_SEND_CODES = {
    "LOCKED",
    "BUSY",
    "TARGET_CHANGED",
    "WINDOW_NOT_FOCUSED",
    "WINDOW_UNAVAILABLE",
    "MANUAL_ONLY",
    "SENSITIVE",
}
NATIVE_FAULT_CODES = {
    "human": "HUMAN",
    "focus": "FOCUS",
    "button": "BUTTON",
    "disconnect": "DISCONNECT",
    "unavailable": "UNAVAILABLE",
    "occupied": "OCCUPIED",
    "expired": "EXPIRED",
    "heartbeat": "HEARTBEAT",
    "stop": "STOP",
    "occluded": "OCCLUDED",
    "sendfailed": "SEND_FAILED",
    "send_failed": "SEND_FAILED",
    "inputexit": "INPUT_EXIT",
    "guardexit": "GUARD_EXIT",
    "rawfailed": "RAW_FAILED",
    "desktop": "DESKTOP",
    "invalidcontrol": "INVALID_CONTROL",
}
_SHELL_CLASSES = {"WorkerW", "Progman", "Shell_TrayWnd"}
_MANUAL_EXES = {"consent.exe", "credentialuibroker.exe"}
# Courtesy guard for automatic foreground switches only. This
# must not become a keyword blacklist for binding, reading or inspecting a target.
_NO_AUTO_FOCUS_TITLE = re.compile(
    r"(?:^|[-–—|])\s*(?:user account control|confirm payment|payment confirmation|payment verification code)\s*(?:$|[-–—|])",
    re.I,
)

_USER32 = ctypes.WinDLL("user32", use_last_error=True)
_USER32.SetThreadDpiAwarenessContext.argtypes = [ctypes.c_void_p]
_USER32.SetThreadDpiAwarenessContext.restype = ctypes.c_void_p
_USER32.GetDpiForWindow.argtypes = [ctypes.c_void_p]
_USER32.GetDpiForWindow.restype = ctypes.c_uint
_USER32.GetDesktopWindow.argtypes = []
_USER32.GetDesktopWindow.restype = ctypes.c_void_p
_USER32.GetShellWindow.argtypes = []
_USER32.GetShellWindow.restype = ctypes.c_void_p
_USER32.IsWindow.argtypes = [ctypes.c_void_p]
_USER32.IsWindow.restype = ctypes.c_int
_USER32.IsWindowVisible.argtypes = [ctypes.c_void_p]
_USER32.IsWindowVisible.restype = ctypes.c_int
_USER32.IsIconic.argtypes = [ctypes.c_void_p]
_USER32.IsIconic.restype = ctypes.c_int
_USER32.GetAncestor.argtypes = [ctypes.c_void_p, ctypes.c_uint]
_USER32.GetAncestor.restype = ctypes.c_void_p

_KERNEL32 = ctypes.WinDLL("kernel32", use_last_error=True)
_KERNEL32.GetProcessTimes.argtypes = [
    ctypes.c_void_p,
    ctypes.POINTER(ctypes.c_uint64),
    ctypes.POINTER(ctypes.c_uint64),
    ctypes.POINTER(ctypes.c_uint64),
    ctypes.POINTER(ctypes.c_uint64),
]
_KERNEL32.GetProcessTimes.restype = ctypes.c_int
_KERNEL32.QueryFullProcessImageNameW.argtypes = [
    ctypes.c_void_p,
    ctypes.c_uint,
    ctypes.c_wchar_p,
    ctypes.POINTER(ctypes.c_uint),
]
_KERNEL32.QueryFullProcessImageNameW.restype = ctypes.c_int


def normalize_native_code(code):
    if not isinstance(code, str) or not code:
        return "INPUT_UNAVAILABLE"
    mapped = NATIVE_FAULT_CODES.get(code.lower())
    if mapped is not None:
        return mapped
    if re.fullmatch(r"[A-Z][A-Z0-9_]{0,63}", code):
        return code
    return "INPUT_UNAVAILABLE"


def _button_timestamp(result):
    if not isinstance(result, dict):
        return 0
    for key in ("button", "button_time", "button_ms"):
        value = result.get(key)
        if isinstance(value, (int, float)) and not isinstance(value, bool) and value > 0:
            return value
    return 0


def _build_id(manifest):
    # MANIFEST v2 has no release id. Fingerprint the verified binary set,
    # not the (unchanging) ABI version or an arbitrary manifest string.
    hashes = manifest.get("sha256", {})
    parts = [hashes.get(f"WinPilot{part}.exe") for part in ("Input", "Observe", "Watchdog")]
    if not all(isinstance(h, str) and re.fullmatch("[0-9a-fA-F]{64}", h) for h in parts):
        return "unknown"
    return "sha256:" + sha256(bytes.fromhex("".join(parts))).hexdigest()


_last_native_build = "unknown"
_resident_builds = WeakKeyDictionary()
_build_lock = threading.Lock()


def native_build_id():
    """Last dispatched native build. Verification alone is not a launch."""
    return _last_native_build


def _resident_build(process, build):
    global _last_native_build
    with _build_lock:
        # Key by Popen lifetime, never by a recyclable PID or the mutable exe path.
        if build is not None:
            _resident_builds.setdefault(process, build)
        _last_native_build = _resident_builds.get(process, "unknown")


class _ManifestCapture:
    """Observe verify() without caching a Watchdog check for a separate Input launch."""

    def __init__(self):
        self.manifest = None

    def __contains__(self, key):
        # Only worker() pairs a resolver and its transport via checked_dispatch().
        return False

    def __setitem__(self, key, value):
        if key == HERE:
            self.manifest = value


@contextmanager
def _capture_dispatch():
    capture = _ManifestCapture()
    token = bridge._dispatch.set(capture)
    try:
        yield capture
    finally:
        bridge._dispatch.reset(token)


@contextmanager
def _track_pool_start(part, startup):
    pool = bridge._workers[part]
    previous = pool.process
    # A bridge extension may verify the watchdog and return before pool.call()
    # resets the thread-local PID. Never attribute that refusal to an old call.
    local = getattr(pool, "local", None)
    if local is not None:
        local.pid = None
    try:
        yield
    finally:
        # pid is dispatch-thread local. Never relabel a resident process
        # with a newer on-disk manifest or a concurrent caller's restart.
        current = pool.process
        if current is not None and current.pid == getattr(pool, "pid", None):
            if current is not previous:
                _resident_build(current, startup.get("build"))
            elif startup.get("build"):
                _resident_build(current, None)


def _confirmed_bridge_reply(part, result):
    if isinstance(result, dict):
        return result.get("ok") is True or result.get("verified") is True or result.get("sent") == 1
    # modal_candidates returns (rows, unique). Empty rows also cover a failed
    # Popen; nonempty rows prove a reply even when no candidate is unique.
    return (
        part == "Observe"
        and isinstance(result, tuple)
        and len(result) == 2
        and isinstance(result[0], list)
        and bool(result[0])
    )


def bridge_call(part, read, *args, frame=False, **kwargs):
    """WGC, framed UIA and extension bridge calls bypass worker(). Track their launch check."""
    global _last_native_build
    if not hasattr(bridge, "_dispatch"):
        return read(*args, **kwargs)
    startup = {}
    pooled = (
        not frame
        and os.getenv("WINPILOT_MCP_NATIVE_PERSISTENT") != "0"
        and part in getattr(bridge, "_workers", {})
    )
    previous_child = frame_pool._child if frame else None
    result = None
    completed = False
    with _capture_dispatch() as capture, _track_pool_start(part, startup) if pooled else nullcontext():
        try:
            result = read(*args, **kwargs)
            completed = True
            return result
        finally:
            # Publish the last independent check before _track_pool_start exits.
            manifest = capture.manifest
            if manifest:
                startup["build"] = _build_id(manifest)
            if frame:
                child = frame_pool._child
                if child is not None and (child is not previous_child or completed):
                    _resident_build(child.proc, startup.get("build") if child is not previous_child else None)
            elif not pooled and manifest and _confirmed_bridge_reply(part, result):
                _last_native_build = startup["build"]


def observe_call(read, *args, frame=False, **kwargs):
    """WGC and framed UIA bypass worker(). Use their own single launch check."""
    return bridge_call("Observe", read, *args, frame=frame, **kwargs)


def capture_frame(*args, **options):
    # A dead frame child may be replaced during a write-boundary proof too.
    return observe_call(frame_pool.capture, *args, frame=True, **options)


def executable(part, *, startup=None):
    if part not in ("Input", "Observe", "Watchdog"):
        raise ValueError("PART")
    name = f"WinPilot{part}.exe"
    path = HERE / name
    if part in ("Input", "Observe") and HERE == getattr(bridge, "HERE", None) and hasattr(bridge, "checked_dispatch"):
        manifest = bridge.verify()
    else:
        manifest = json.loads((HERE / "MANIFEST.json").read_bytes(), object_pairs_hook=unique)
        if path.is_symlink() or sha256(path.read_bytes()).hexdigest() != manifest["sha256"][name].lower():
            raise ValueError("NATIVE_V2_REQUIRED")
    if manifest["version"] != PROTOCOL["native_v2"]["version"]:
        raise ValueError("NATIVE_V2_REQUIRED")
    if startup is not None:
        startup["build"] = _build_id(manifest)
    return path


def _exchange(process, payload, permit, timeout, limit):
    deadline = time.monotonic() + timeout

    def check():
        if time.monotonic() >= deadline:
            raise subprocess.TimeoutExpired(process.args, timeout)

    if payload is not None:
        # A stalled reader must not block the coordinator on a full stdin pipe.
        fd = process.stdin.fileno()
        os.set_blocking(fd, False)
        check()
        if permit:
            permit()
        # This is a fresh pipe. Only a failed first write proves zero input;
        # a timeout or broken pipe after a short write must stay uncertain.
        try:
            sent = os.write(fd, payload)
        except OSError as exc:
            raise BeforeSend("INPUT_UNAVAILABLE") from exc
        if not sent:
            raise BeforeSend("INPUT_UNAVAILABLE")
        remaining = memoryview(payload)[sent:]
        while remaining:
            check()
            try:
                remaining = remaining[os.write(fd, remaining) :]
            except BlockingIOError:
                time.sleep(0.001)
        process.stdin.close()

    # The watchdog/confirmation host may keep a duplicate write handle alive.
    # Read only bytes known to be available, never wait for the tree's EOF.
    fd = process.stdout.fileno()
    handle = msvcrt.get_osfhandle(fd)
    line = bytearray()
    while True:
        check()
        try:
            available = win32pipe.PeekNamedPipe(handle, 0)[1]
        except pywintypes.error as exc:
            raise BrokenPipeError("WORKER_EXIT") from exc
        if not available:
            time.sleep(0.001)
            continue
        chunk = os.read(fd, min(available, 65536, limit + 5 - len(line)))
        if not chunk:
            raise BrokenPipeError("WORKER_EXIT")
        data, newline, _ = chunk.partition(b"\n")
        line.extend(data)
        if newline:
            raw = bytes(line).removeprefix(b"\xef\xbb\xbf").removesuffix(b"\r")
            if len(raw) <= limit:
                return raw
        if newline or len(line) > limit + 4:  # optional UTF-8 BOM and CR
            raise ValueError("SIZE")


def _terminate(process):
    with suppress(OSError, subprocess.TimeoutExpired):
        process.kill()
        process.wait(timeout=0.2)


def _reap(process, timeout):
    # A complete line ends the RPC. Bound the direct process's remaining
    # lifetime separately; never kill the independent confirmation host.
    try:
        process.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        _terminate(process)


def worker(part, *args, command=None, timeout=4, permit=None):
    global _last_native_build
    listing = args == ("--list-windows",)
    # Only the single-reply CLI and JSON input packet share the pool protocol.
    observe = (
        part == "Observe" and command is None and args and args[0] in ("--list-windows", "--window-info", "--inspect")
    )
    write = (
        part == "Input"
        and not args
        and isinstance(command, dict)
        and command.get("op") != CREDENTIAL
        and "confirm_token" not in command
    )
    call_worker = getattr(bridge, "call_worker", None)
    pooled = (
        (observe or write)
        and os.getenv("WINPILOT_MCP_NATIVE_PERSISTENT") != "0"
        and callable(call_worker)
        and HERE == bridge.HERE
        and hasattr(bridge, "checked_dispatch")
    )
    startup = {"build": "unknown"}
    with bridge.checked_dispatch() if pooled else nullcontext():
        path = executable(part, startup=startup)
        if pooled and path == HERE / f"WinPilot{part}.exe":
            # A different executable must never be redirected into this pool.
            if write:
                command = bridge.InputPacket(command)
            with _track_pool_start(part, startup):
                return call_worker(
                    part, args=list(args) if args else None, body=command, timeout=timeout, authorize=permit
                )
    payload = None if command is None else (json.dumps(command, ensure_ascii=False, allow_nan=False) + "\n").encode()
    if payload and len(payload) > 65536:
        raise ValueError("SIZE")
    # Popen.__exit__ also waits unconditionally. Own and bound cleanup here.
    result = subprocess.Popen(
        [path, *args],
        stdin=subprocess.DEVNULL if payload is None else subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        bufsize=0,
        creationflags=subprocess.CREATE_NO_WINDOW,
    )
    try:
        raw = _exchange(result, payload, permit, timeout, 4 << 20 if listing else LIMIT)
    except BaseException:
        _terminate(result)
        raise
    finally:
        # Publish only after Popen, and after any nested frame proof.
        _last_native_build = startup["build"]
        result.stdout.close()
        if result.stdin:
            result.stdin.close()
    # Catch a worker that reports success and immediately exits abnormally,
    # without making the response depend on teardown or any descendant.
    try:
        exit_code = result.wait(timeout=min(0.05, timeout))
    except subprocess.TimeoutExpired:
        exit_code = None
        threading.Thread(target=_reap, args=(result, timeout), daemon=True).start()
    if listing:
        if exit_code:
            raise ValueError("LIST_FAILED")
        return json.loads(raw, object_pairs_hook=unique)
    result_data = decode(raw)
    if exit_code and result_data.get("ok") is True:
        raise ValueError("WORKER_EXIT")
    return result_data


class _GuiThreadInfo(ctypes.Structure):
    _fields_ = [
        ("size", ctypes.c_uint32),
        ("flags", ctypes.c_uint32),
        ("active", ctypes.c_void_p),
        ("focus", ctypes.c_void_p),
        ("other", ctypes.c_void_p * 4),
        ("caret_rect", ctypes.c_int32 * 4),
    ]


def _query_window_fast(hwnd, *, allow_iconic=False, uia=False):
    """Single-HWND Win32 query matching Target.Bind geometry without enumerating all windows."""
    if type(hwnd) is not int or hwnd <= 0:
        return None
    w = ctypes.c_void_p(hwnd)
    if not _USER32.IsWindow(w):
        return None
    desktop = _USER32.GetDesktopWindow()
    shell = _USER32.GetShellWindow()
    if (
        hwnd == desktop
        or hwnd == shell
        or _USER32.GetAncestor(w, 2) != hwnd
        or not _USER32.IsWindowVisible(w)
        or (not allow_iconic and _USER32.IsIconic(w))
    ):
        raise ValueError("WINDOW_UNAVAILABLE")
    tid, pid = win32process.GetWindowThreadProcessId(hwnd)
    if not tid or pid <= 0:
        raise ValueError("WINDOW_UNAVAILABLE")
    cls = win32gui.GetClassName(hwnd)
    if not cls or cls in _SHELL_CLASSES:
        raise ValueError("WINDOW_UNAVAILABLE")
    with closing(win32api.OpenProcess(0x1000, False, pid)) as proc:
        handle = ctypes.c_void_p(int(proc))
        created = ctypes.c_uint64()
        exited = ctypes.c_uint64()
        kernel = ctypes.c_uint64()
        user = ctypes.c_uint64()
        if not _KERNEL32.GetProcessTimes(
            handle, ctypes.byref(created), ctypes.byref(exited), ctypes.byref(kernel), ctypes.byref(user)
        ):
            raise OSError("PROCESS_TIMES")
        buf = ctypes.create_unicode_buffer(32768)
        size = ctypes.c_uint(len(buf))
        if not _KERNEL32.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(size)):
            raise OSError("IMAGE_PATH")
        exe_path = buf.value
        if Path(exe_path).name.lower().startswith("winpilot"):
            raise ValueError("WINDOW_UNAVAILABLE")
        with closing(win32security.OpenProcessToken(proc, 8)) as token:
            session_id = win32security.GetTokenInformation(token, win32security.TokenSessionId)
            if session_id != ME[2]:
                raise ValueError("WINDOW_UNAVAILABLE")
            sid, _ = win32security.GetTokenInformation(token, win32security.TokenIntegrityLevel)
            level = sid.GetSubAuthority(sid.GetSubAuthorityCount() - 1)
            elevated = bool(level >= 0x3000)
    title = win32gui.GetWindowText(hwnd)
    old_ctx = _USER32.SetThreadDpiAwarenessContext(ctypes.c_void_p(-4))
    if not old_ctx:
        raise OSError("DPI_CONTEXT")
    try:
        bounds = tuple(win32gui.GetWindowRect(hwnd))
        area = win32gui.GetClientRect(hwnd)
        cx, cy = win32gui.ClientToScreen(hwnd, (0, 0))
        client = (cx, cy, cx + area[2], cy + area[3])
        dpi = int(_USER32.GetDpiForWindow(w))
    finally:
        _USER32.SetThreadDpiAwarenessContext(old_ctx)
    if dpi <= 0:
        raise OSError("DPI_INVALID")
    tid2, pid2 = win32process.GetWindowThreadProcessId(hwnd)
    if not _USER32.IsWindow(w) or not tid2 or pid2 != pid:
        raise ValueError("WINDOW_UNAVAILABLE")
    item = dict(
        hwnd=hwnd,
        pid=pid,
        start_ticks=int(created.value),
        exe_path=exe_path,
        title=title,
        class_name=cls,
        dpi=dpi,
        bounds=bounds,
        client=client,
        elevated=elevated,
    )
    if uia:
        gui = _GuiThreadInfo(size=ctypes.sizeof(_GuiThreadInfo))
        if tid2 != tid or not _USER32.GetGUIThreadInfo(tid, ctypes.byref(gui)):
            raise OSError("FOCUS_UNKNOWN")
        item["focus"] = gui.focus or hwnd
    return item


def compact_target(native):
    """Build the Target.Bind wire stamp locally. Observe.Verify still rebinds before reading."""
    try:
        item = _query_window_fast(native["hwnd"], uia=True)
        if item is None:
            return None
        if _check_bind_item(item) != native:
            raise ValueError("TARGET_CHANGED")
        focus = item["focus"]
        control = win32gui.GetClassName(focus)
        cls = control.lower()
        flags = 0
        if cls == "edit" or cls.startswith("richedit") or ".edit." in cls or ".richedit" in cls:
            flags = win32gui.GetWindowLong(focus, win32con.GWL_STYLE) & (win32con.ES_PASSWORD | win32con.ES_READONLY)
    except (OSError, pywintypes.error):
        return None  # Use the normal bridge bind when Win32 metadata is unavailable.
    x, y, right, bottom = item["client"]
    target = dict(
        hwnd=item["hwnd"],
        pid=item["pid"],
        started=item["start_ticks"],
        dpi=item["dpi"],
        client=dict(x=x, y=y),
        area=dict(left=0, top=0, right=right - x, bottom=bottom - y),
        bounds=dict(zip(("left", "top", "right", "bottom"), item["bounds"])),
    )
    # Common.cs uses JavaScriptSerializer in declaration order. Defer unusual escaping to it.
    labels = (item["exe_path"], item["class_name"], control)
    if any(re.search(r"['<>&\x00-\x1f\u0085\u2028\u2029]", label) for label in labels):
        return None
    stamp = dict(target, path=labels[0], windowClass=labels[1], focus=focus, controlClass=control, editFlags=flags)
    identity = sha256(json.dumps(stamp, ensure_ascii=False, separators=(",", ":")).encode()).hexdigest()
    return dict(target, focus=focus, identity=identity)


def _check_bind_item(item):
    if (
        not (item.get("elevated") is False or (ME[3] and item.get("elevated") is True))
        or Path(item["exe_path"]).name.lower() in _MANUAL_EXES
    ):
        raise ValueError("MANUAL_ONLY")
    if any(type(item[k]) is not int or item[k] <= 0 for k in IDENTITY):
        raise ValueError("WINDOW_UNAVAILABLE")
    return {k: item[k] for k in (*IDENTITY, "exe_path")}


def bind_window(hwnd):
    try:
        item = _query_window_fast(hwnd, allow_iconic=True)
    except ValueError:
        raise ValueError("WINDOW_UNAVAILABLE") from None
    except (OSError, pywintypes.error):
        item = None
    if item is not None:
        return _check_bind_item(item)
    for item in worker("Observe", "--list-windows"):
        if item["hwnd"] == hwnd:
            return _check_bind_item(item)
    raise ValueError("WINDOW_UNAVAILABLE")


def _geometry_fallback(target):
    """Safe single-window native fallback when fast Win32 query fails or is unavailable."""
    hwnd = target["hwnd"]
    if _USER32.IsIconic(ctypes.c_void_p(hwnd)):
        raise ValueError("TARGET_CHANGED")
    reply = worker("Observe", "--window-info", "--hwnd", str(hwnd))
    if isinstance(reply, dict) and reply.get("ok") is True and isinstance(reply.get("window"), dict):
        item = reply["window"]
        if any(item.get(k) != target[k] for k in IDENTITY):
            raise ValueError("TARGET_CHANGED")
        if (
            not (item.get("elevated") is False or (ME[3] and item.get("elevated") is True))
            or Path(item.get("exe_path", "")).name.lower() in _MANUAL_EXES
        ):
            raise ValueError("MANUAL_ONLY")
        return tuple(item["client"]), tuple(item["bounds"]), item["dpi"]
    if isinstance(reply, dict) and reply.get("code") in ("MANUAL_ONLY", "NATIVE_V2_REQUIRED"):
        raise ValueError(reply["code"])
    if isinstance(reply, dict) and reply.get("code") != "MODE":
        raise ValueError("TARGET_CHANGED")
    for item in worker("Observe", "--list-windows"):
        if all(item.get(k) == target[k] for k in IDENTITY):
            return tuple(item["client"]), tuple(item["bounds"]), item["dpi"]
    raise ValueError("TARGET_CHANGED")


def geometry(target):
    hwnd = target.get("hwnd")
    if type(hwnd) is not int or hwnd <= 0:
        raise ValueError("TARGET_CHANGED")
    try:
        item = _query_window_fast(hwnd, allow_iconic=False)
    except ValueError:
        raise ValueError("TARGET_CHANGED") from None
    except (OSError, pywintypes.error):
        item = None
    if item is not None:
        if any(item.get(k) != target[k] for k in IDENTITY):
            raise ValueError("TARGET_CHANGED")
        if (
            not (item.get("elevated") is False or (ME[3] and item.get("elevated") is True))
            or Path(item["exe_path"]).name.lower() in _MANUAL_EXES
        ):
            raise ValueError("MANUAL_ONLY")
        return tuple(item["client"]), tuple(item["bounds"]), item["dpi"]
    return _geometry_fallback(target)


class _LastInput(ctypes.Structure):
    _fields_ = [("size", ctypes.c_uint32), ("stamp", ctypes.c_uint32)]


def last_input():
    info = _LastInput(ctypes.sizeof(_LastInput), 0)
    if not _USER32.GetLastInputInfo(ctypes.byref(info)):
        raise ValueError("HUMAN")
    return info.stamp


def ordinary_window(native):
    """Only a positively identified unowned, non-dialog root can use normal sequences."""
    hwnd = native["hwnd"]
    try:
        cls = win32gui.GetClassName(hwnd)
        return bool(
            isinstance(cls, str)
            and cls
            and cls != "#32770"
            and win32gui.IsWindowEnabled(hwnd)
            and win32gui.GetWindow(hwnd, win32con.GW_OWNER) == 0
            and not win32gui.GetWindowLong(hwnd, win32con.GWL_EXSTYLE) & win32con.WS_EX_DLGMODALFRAME
        )
    except (OSError, pywintypes.error):
        return False


def local_folder(path, target):
    """Check the focused field. Input independently checks IDOK, DM_GETDEFID and exact text."""
    dialog, edit = target["hwnd"], target["focus"]
    try:
        if (
            win32gui.GetClassName(dialog) != "#32770"
            or win32gui.GetClassName(edit) != "Edit"
            or win32process.GetWindowThreadProcessId(edit)[1] != target["pid"]
            or not win32gui.IsWindowEnabled(edit)
            or not win32gui.IsWindowVisible(edit)
            or win32gui.GetWindowLong(edit, win32con.GWL_STYLE)
            & (win32con.ES_MULTILINE | win32con.ES_PASSWORD | win32con.ES_READONLY)
        ):
            return False
        parent = win32gui.GetParent(edit)
        if parent == dialog:
            if win32gui.GetDlgCtrlID(edit) != 1152 or win32gui.GetDlgItem(dialog, 1152) != edit:
                return False
        else:
            combo = win32gui.GetParent(parent)
            if (
                win32gui.GetClassName(parent) != "ComboBox"
                or win32gui.GetClassName(combo) != "ComboBoxEx32"
                or win32gui.GetParent(combo) != dialog
                or win32gui.GetDlgItem(dialog, 1148) != combo
            ):
                return False
        return _KERNEL32.GetDriveTypeW(Path(path).anchor) == 3 and Path(path).is_dir()
    except (OSError, pywintypes.error):
        return False


def cancel_click(target, action):
    """Recognize a left click on IDCANCEL only in an already validated modal."""
    if action.get("action") != "click" or action.get("button", "left") != "left":
        return False
    hwnd = target["hwnd"]
    previous = _USER32.SetThreadDpiAwarenessContext(ctypes.c_void_p(-4))
    if not previous:
        return False
    try:
        button = win32gui.GetDlgItem(hwnd, 2)
        if (
            not button
            or win32gui.GetClassName(button) != "Button"
            or not win32gui.IsWindowEnabled(button)
            or win32process.GetWindowThreadProcessId(button)[1] != target["pid"]
        ):
            return False
        x, y = action["x"], action["y"]
        if action["coord_space"] == "norm":
            _, _, w, h = win32gui.GetClientRect(hwnd)
            x, y = x * (w - 1), y * (h - 1)
        elif action["coord_space"] == "client_logical":
            dpi = _USER32.GetDpiForWindow(ctypes.c_void_p(hwnd))
            if not dpi:
                return False
            x, y = x * dpi / 96, y * dpi / 96
        elif action["coord_space"] != "client_physical":
            return False
        point = win32gui.ClientToScreen(hwnd, (round(x), round(y)))
        return win32gui.WindowFromPoint(point) == button
    except (OSError, pywintypes.error):
        return False
    finally:
        _USER32.SetThreadDpiAwarenessContext(previous)


def dialogs(owner=None):
    seen = set()

    def visit(hwnd, _):
        try:
            if win32gui.IsWindowVisible(hwnd) and (
                win32gui.GetClassName(hwnd) == "#32770"
                or owner
                and win32gui.GetWindow(hwnd, win32con.GW_OWNER) == owner
            ):
                seen.add(hwnd)
        except pywintypes.error:
            if win32gui.IsWindow(hwnd):
                raise
        return True

    win32gui.EnumWindows(visit, None)
    return frozenset(seen)


def modal_before(target):
    hwnd = target["hwnd"]
    if win32gui.IsWindow(hwnd) and win32gui.IsWindowEnabled(hwnd):
        return dialogs()
    return None


def owned_by(hwnd, owner):
    for _ in range(4):
        if not hwnd:
            break
        hwnd = win32gui.GetWindow(hwnd, win32con.GW_OWNER)
        if hwnd == owner:
            return True
    return False


def check_modal(parent, child, snapshot=None):
    if (
        bind_window(parent["hwnd"]) != parent
        or win32gui.IsWindowEnabled(parent["hwnd"])
        or bind_window(child["hwnd"]) != child
        or not win32gui.IsWindowEnabled(child["hwnd"])
        or win32gui.GetForegroundWindow() != child["hwnd"]
    ):
        raise ValueError("TARGET_CHANGED")
    candidates = dialogs() if snapshot is None else snapshot
    related = {
        dialog
        for dialog in candidates
        if win32gui.GetClassName(dialog) == "#32770" and owned_by(dialog, parent["hwnd"])
    }
    if related != {child["hwnd"]}:
        raise ValueError("MODAL_AMBIGUOUS")


def dialog_closed(parent, child):
    # Destruction alone could be a killed broker. Require both original processes alive.
    try:
        end = time.monotonic() + 1
        while True:
            if not win32gui.IsWindow(child["hwnd"]) and win32gui.IsWindowEnabled(parent["hwnd"]):
                with closing(win32api.OpenProcess(0x101000, False, child["pid"])) as proc:
                    times = [ctypes.c_uint64() for _ in range(4)]
                    return (
                        bool(_KERNEL32.GetProcessTimes(int(proc), *(ctypes.byref(t) for t in times)))
                        and times[0].value == child["start_ticks"]
                        and win32event.WaitForSingleObject(proc, 0) == win32event.WAIT_TIMEOUT
                        and bind_window(parent["hwnd"]) == parent
                        and win32gui.IsWindowEnabled(parent["hwnd"])
                        and not win32gui.IsWindow(child["hwnd"])
                    )
            if time.monotonic() >= end:
                return False
            time.sleep(0.025)
    except (ValueError, OSError, pywintypes.error):
        return False


def sequence_guard(native, stamp, prior, parent=None):
    hwnd = native["hwnd"]
    if bind_window(hwnd) != native:
        raise ValueError("TARGET_CHANGED")
    # Superset includes non-dialog popups of the child. Only #32770
    # participates in the independent parent-ownership uniqueness test.
    snapshot = dialogs(hwnd)
    if not win32gui.IsWindowEnabled(hwnd) or snapshot - prior:
        raise ValueError("UNEXPECTED_POPUP")
    if win32gui.GetForegroundWindow() != hwnd:
        raise ValueError("FOCUS")
    if parent:
        check_modal(parent, native, snapshot)
    if last_input() != stamp:
        raise ValueError("HUMAN")


def write_metrics(result, started):
    # Explicit allow-list; never forward worker text or provider diagnostics.
    timing = result.get("timing_ms") or {}
    ms = {
        k: timing[k]
        for k in (
            "resolve",
            "write",
            "verify",
            "guard_wait",
            "guard_take",
            "warm_wait",
            "lease",
            "layout",
            "show",
            "ready",
        )
        if type(timing.get(k)) in (float, int) and 0 <= timing[k] <= 120000
    }
    for key in ("standby_hit", "standby_ready"):
        if type(timing.get(key)) is bool:
            ms[key] = timing[key]
    ms["worker"] = round((time.perf_counter() - started) * 1000, 3)
    return dict(
        timing_ms=ms,
        write_path=result.get("write_path")
        if result.get("write_path") in ("classic_edit", "value_pattern")
        else "unknown",
        value_verified=result.get("value_verified") is True,
    )


def minimized(hwnd):
    return bool(_USER32.IsIconic(ctypes.c_void_p(hwnd)))


def _check_activation_idle():
    # GetLastInputInfo is conservative: synthetic events also delay activation.
    info = _LastInput(ctypes.sizeof(_LastInput), 0)
    if not _USER32.GetLastInputInfo(ctypes.byref(info)) or (tick() - info.stamp) % 2**32 < 3000:
        raise ValueError("HUMAN_ACTIVE_FOREGROUND")


def check_activation(target):
    _check_activation_idle()
    current = win32gui.GetForegroundWindow()
    if not current or bind_window(target["hwnd"]) != target:
        raise ValueError("TARGET_CHANGED")
    bind_window(current)  # same integrity, manual and sensitive application checks
    # A fallback binding can take seconds, even without a foreground change.
    _check_activation_idle()


def surface_snapshot(target):
    """Private candidates only. Native resolves every link; parent PID is not evidence."""
    hwnd = target.get("hwnd")
    if not hwnd or not _USER32.IsWindow(hwnd):
        return []
    children = []

    def visit(child, _):
        try:
            if (
                len(children) < 64
                and win32gui.IsWindowVisible(child)
                and win32process.GetWindowThreadProcessId(child)[1] != target["pid"]
            ):
                children.append(child)
        except pywintypes.error:
            pass  # destroyed while enumerating: no candidate
        return True

    win32gui.EnumChildWindows(hwnd, visit, None)
    if not children:
        return []
    packet = {key: target[key] for key in IDENTITY}
    result = worker("Input", command=dict(packet, op="inspect_surfaces", children=children))
    if result.get("ok") is not True:
        raise ValueError(normalize_native_code(result.get("code")))
    return result["surfaces"]


def check_pointer_target(target, xy, surface=None):
    hwnd = target["hwnd"]
    old_ctx = _USER32.SetThreadDpiAwarenessContext(ctypes.c_void_p(-4))
    if not old_ctx:
        raise ValueError("STALE")
    try:
        for point in xy:
            hit = win32gui.WindowFromPoint(point)
            if not hit or win32gui.GetAncestor(hit, win32con.GA_ROOT) != hwnd:
                raise BeforeSend("OCCLUDED" if surface else "TARGET_REGION_CHANGED")
            if surface and hit != surface["child_hwnd"]:
                raise BeforeSend("OCCLUDED")
        if win32gui.GetForegroundWindow() != hwnd:
            raise ValueError("WINDOW_NOT_FOCUSED")
    finally:
        _USER32.SetThreadDpiAwarenessContext(old_ctx)


def uia_view(page, *, deep):
    """Canonical nodes for readers; only deep snapshots can supply action refs."""
    if deep:
        nodes = page["nodes"]
    else:
        nodes = [dict(n, role=n["control_type"]) for n in page["uia"]]
    return page | dict(
        nodes=nodes,
        uia_depth="deep" if deep else "shallow",
        uia_available=page.get("uia_available", True),
        supports_uia_ref=deep,
        truncated=page.get("truncated", False),
    )


def inspect_window(target, args):
    mode = args.get("mode", "uia")
    if mode == "frame":
        if "max_depth" in args or ("regions" in args and "region" in args):
            raise ValueError("MODE")
        regions = [args["region"]] if "region" in args else args.get("regions")
        obj = capture_frame(target, regions, args.get("since_100ns", args.get("since", 0)))
        if "regions" in args:
            for idx, part in enumerate(obj["regions"]):
                annotate_image_meta(part, index=idx)
            return obj
        (part,) = obj.pop("regions")
        part.pop("region")
        return obj | part
    return inspect_diagnostic(target, args)


def inspect_diagnostic(target, args):
    """CLI parity probe only for disk frames. Never a capture fallback."""
    mode = args.get("mode", "uia")
    if mode == "frame" and not args.get("allow_disk", True):
        raise ValueError("DISK_REQUIRED")
    flags = ["--inspect", "--hwnd", str(target["hwnd"]), "--frozen", "0"]
    if "regions" in args or "since_100ns" in args:
        raise ValueError("MODE")
    if mode == "uia" and not {"region", "since"} & args.keys():
        flags.append("--no-frame")
        if "max_depth" in args:
            flags.extend(["--max-depth", str(args["max_depth"])])
    elif mode == "frame" and "max_depth" not in args:
        if "region" in args:
            flags.extend(["--region", ",".join(map(str, args["region"]))])
        if "since" in args:
            flags.extend(["--since", str(args["since"])])
    else:
        raise ValueError("MODE")
    with tempfile.TemporaryDirectory(prefix="winpilot-mcp.frame-") if mode == "frame" else nullcontext() as root:
        limits = PROTOCOL["frame"]["preview"]
        if args.get("mode") == "frame":
            frame = Path(root) / "region.preview"
            flags.extend(["--frame-out", str(frame), "--max-dim", str(limits["max_dim"])])
        obj = worker("Observe", *flags)
        if (
            obj.get("frozen_blocked")
            or obj.get("code") == "SENSITIVE"
            or any(n.get("password") or n.get("is_password") for n in obj.get("uia", []))
        ):
            raise ValueError("SENSITIVE")
        if obj.get("code") in (
            "UIA_TIMEOUT",
            "MANUAL_ONLY",
            "BLACK_FRAME",
            "NO_NEW_FRAME",
            "FRAME_UNAVAILABLE",
        ):
            raise ValueError(obj["code"])
        if obj.get("ok") is not True or any(obj.get(k) != target[k] for k in IDENTITY):
            raise ValueError("TARGET_CHANGED")
        frame_fields = (
            "frame_source",
            "capture_scale",
            "region_sha256",
            "source_100ns",
            "width",
            "height",
            "screen",
            "content_screen",
        )
        out = {k: obj[k] for k in (*IDENTITY, "dpi", "bounds", "client", "focused", *frame_fields) if k in obj}
        if args.get("mode") != "frame":
            out["uia"] = [
                {k: n.get(k) for k in ("auto_id", "name", "control_type", "rect", "focused")}
                for n in obj.get("uia", [])[:150]
            ]
            # Caret blinking changes the pixel hash without changing any UIA control.
            # Never use frame-only state to authorize a UIA-bound action.
            for field in frame_fields:
                out.pop(field, None)
            # Observe.Walk stops at 128, before the legacy Python safety cap.
            out["uia_available"] = "uia" in obj
            out["truncated"] = obj.get("truncated", len(out["uia"]) >= 128) or len(obj.get("uia", [])) > 150
            return uia_view(out, deep=False)
        else:
            if not frame.is_file() or frame.stat().st_size > limits["max_bytes"]:
                raise ValueError("FRAME_UNAVAILABLE")
            raw = frame.read_bytes()
            if raw.startswith(b"\x89PNG\r\n\x1a\n"):
                field = "png_base64"
            elif raw.startswith(b"\xff\xd8\xff"):
                field = "jpeg_base64"
            else:
                raise ValueError("FRAME_UNAVAILABLE")
            size = args["region"][2:] if "region" in args else (obj["width"], obj["height"])
            out["preview"] = tuple(max(1, round(n * obj["capture_scale"])) for n in size)
            out[field] = base64.b64encode(raw).decode("ascii")
        return out


def confirm(alias, target, deadline):
    timeout = min(15000, deadline - tick())
    if timeout < 1000:
        raise ValueError("CONFIRM_TIMEOUT")
    result = worker(
        "Watchdog",
        "--confirm-cred",
        "--alias",
        alias,
        "--target",
        target,
        "--timeout-ms",
        str(timeout),
        timeout=timeout / 1000 + 1,
    )
    token = result.get("confirm_token")
    if (
        result.get("ok") is not True
        or not isinstance(token, str)
        or not re.fullmatch(r"[-A-Za-z0-9_+/=.]{16,512}", token)
    ):
        raise ValueError("CONFIRM_REQUIRED")
    return token


def _refused_before_send(result, command):
    # A contradictory receipt never proves zero input or a safe release.
    if (
        result.get("ok") is not False
        or any(result.get(k) for k in ("sent", "downs", "ups", "inflight", "release", "release_error", "verification"))
        or any(
            result.get(k, True) is not True
            for k in ("cleared", "held_keys_empty", "in_flight_cleared", "verified", "keys_released")
        )
    ):
        return False
    if "effect" in result:
        return result["effect"] == "none"
    # RC2 may return just a code. Its Wire.Error (hr) during VerifyAfter,
    # however, is indistinguishable from the same exception before typing.
    if "hr" in result and result.get("code") == "TARGET_CHANGED" and command.get("op") == "type_text":
        return False
    return normalize_native_code(result.get("code")) in PRE_SEND_CODES


def _foreground_allows_auto_focus(current_hwnd):
    """Return True only when current_hwnd is confirmed as a valid, non-sensitive ordinary window."""
    if type(current_hwnd) is not int or current_hwnd <= 0:
        return False
    try:
        if not _USER32.IsWindow(ctypes.c_void_p(current_hwnd)):
            return False
    except Exception:
        return False
    try:
        title = win32gui.GetWindowText(current_hwnd)
    except Exception:
        return False
    if not isinstance(title, str) or _NO_AUTO_FOCUS_TITLE.search(title):
        return False
    try:
        _tid, pid = win32process.GetWindowThreadProcessId(current_hwnd)
        if type(pid) is not int or pid <= 0:
            return False
        with closing(win32api.OpenProcess(0x1000, False, pid)) as proc:
            proc_int = int(proc)
            if proc_int <= 0:
                return False
            handle = ctypes.c_void_p(proc_int)
            buf = ctypes.create_unicode_buffer(32768)
            size = ctypes.c_uint(len(buf))
            if not _KERNEL32.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(size)):
                return False
            exe_name = Path(buf.value).name.lower()
            if not exe_name or exe_name in _MANUAL_EXES:
                return False
    except Exception:
        return False
    return True


def _try_focus_window(hwnd):
    """Best-effort safe foreground activation; returns True only if hwnd becomes foreground."""
    if _USER32.IsIconic(ctypes.c_void_p(hwnd)):
        return False
    with suppress(Exception):
        win32gui.BringWindowToTop(hwnd)
    focused_call_ok = False
    try:
        win32gui.SetForegroundWindow(hwnd)
        focused_call_ok = True
    except Exception:
        focused_call_ok = False
    if win32gui.GetForegroundWindow() == hwnd:
        return True
    if focused_call_ok:
        time.sleep(0.015)
        return win32gui.GetForegroundWindow() == hwnd
    return False


GUARD_FIELDS = (
    "stage",
    "sent",
    "downs",
    "ups",
    "release",
    "release_error",
    "capabilities",
    "focus_only",
    "focus_acquired",
    "text_state",
    "first_reason",
    "keys_released",
)


def _guard_meta(result):
    """Do not project worker objects, HWNDs, nested provider data or free text."""
    meta = {
        k: result[k]
        for k in ("sent", "downs", "ups", "release", "release_error")
        if type(result.get(k)) is int and result[k] >= 0
    }
    if result.get("stage") in ("resolve", "focus", "arm", "down", "hold", "up", "verify"):
        meta["stage"] = result["stage"]
    for key in ("focus_only", "focus_acquired"):
        if type(result.get(key)) is bool:
            meta[key] = result[key]
    caps = result.get("capabilities")
    if isinstance(caps, dict):
        meta["capabilities"] = {
            k: caps[k]
            for k in ("hit", "focus", "verifiable_edit")
            if k in caps and (caps[k] is None or type(caps[k]) is bool)
        }
    return meta


class ProtectedRefusal(BeforeSend):
    """Zero input does not make a native credential signal safe to observe."""


class InputV2:
    def __init__(self):
        self.active = None
        self.last_code = ""
        self.last_meta = {}
        self.cleared = True
        self.release_ack = False

    def stop(self):
        # Signal both channels before waiting on either acknowledgement.
        # Service.gate owns re-admission. Never rearm a failed pixel purge.
        ticket = frame_pool.interrupt()
        try:
            result = self._stop_input()
        finally:
            cleared = frame_pool.finish(ticket, resume=True)
        if not cleared:
            result.update(ok=False, frames_cleared=False)
        return result

    def _stop_input(self):
        active = self.active
        deadline = time.monotonic() + 0.045
        with ExitStack() as handles:
            try:
                event = handles.enter_context(
                    closing(win32event.OpenEvent(win32con.EVENT_MODIFY_STATE, False, STOP_EVENT))
                )
            except pywintypes.error as exc:
                return dict(ok=exc.winerror == 2 and not active and self.cleared, signalled=False)
            # Open the release handle before SetEvent: the watchdog can exit immediately.
            try:
                ack = handles.enter_context(
                    closing(win32event.OpenEvent(win32con.SYNCHRONIZE, False, STOP_EVENT + ".released"))
                )
            except pywintypes.error:
                ack = None
            try:
                win32event.SetEvent(event)
            except pywintypes.error:
                return dict(ok=False, signalled=False)
            if ack:
                remaining = max(0, int(1000 * (deadline - time.monotonic())))
                verified = win32event.WaitForSingleObject(ack, remaining) == win32event.WAIT_OBJECT_0
            else:
                verified = bool(
                    active and active.wait(max(0, deadline - time.monotonic())) and self.release_ack and self.cleared
                )
            return dict(
                ok=verified,
                signalled=True,
                verified=verified,
                in_flight_cleared=verified,
                held_keys_empty=verified,
                release_error=0 if verified else -1,
            )

    def _ensure_focus(self, target, command, policy, permit):
        """Only the lease holder may switch. A sequence cannot reacquire lost focus."""
        hwnd = target["hwnd"]
        try:
            current = win32gui.GetForegroundWindow()
        except Exception:
            current = 0
        if current == hwnd:
            return

        def refuse(reason, stage="not_allowed", code="WINDOW_NOT_FOCUSED"):
            self.last_meta.update(focus_stage=stage, stage_reason=reason)
            raise BeforeSend(code)

        if policy != "auto_when_idle":
            refuse("sequence_identity" if "sequence_identity" in command else policy)
        if not (_foreground_allows_auto_focus(current) and _foreground_allows_auto_focus(hwnd)):
            refuse("protected_or_unknown_window")
        permit()
        try:
            check_activation(target)
        except ValueError as exc:
            if str(exc) == "HUMAN_ACTIVE_FOREGROUND":
                refuse("idle_not_confirmed", "human_active_foreground", str(exc))
            raise
        permit()
        try:
            unchanged = win32gui.GetForegroundWindow() == current
        except Exception:
            unchanged = False
        if not unchanged:
            refuse("foreground_changed")
        if not _try_focus_window(hwnd):
            refuse("foreground_not_acquired", "activate_failed")
        self.last_meta.update(activated=True, focus_changed=True, reobserve=True, rebind=True)
        permit()
        if bind_window(hwnd) != target:
            raise ValueError("TARGET_CHANGED")

    def send(self, target, command, permit, deadline):
        if NS:
            raise BeforeSend("TEST_NAMESPACE_NO_PHYSICAL_INPUT")
        pending = None
        dispatched = False
        self.last_code = ""
        command = command.copy()
        policy = command.pop("focus_policy", "auto_when_idle")
        if command.get("op") == CREDENTIAL or "sequence_identity" in command:
            policy = "require_focused"
        self.last_meta = {"focus_policy": policy} if policy in FOCUS_POLICIES else {}
        was_cleared = self.cleared
        done = threading.Event()

        def before_write():
            nonlocal dispatched
            permit()
            guard = getattr(permit, "before_write", None)
            # Only a fresh, matching point proof can re-authorize this action
            # after a switch. Geometry alone (scaled previews) is not proof.
            proved = guard() if guard else None
            if self.last_meta.get("activated") and (command.get("op") != "mouse" or proved is not True):
                raise BeforeSend("OBSERVE_REQUIRED")
            if guard:
                permit()
            # From the first write attempt onward, even a partial send is uncertain.
            dispatched = True
            self.cleared = False

        try:
            if policy not in FOCUS_POLICIES:
                raise BeforeSend("ARGUMENTS")
            if bind_window(target["hwnd"]) != target:
                raise ValueError("TARGET_CHANGED")
            self._ensure_focus(target, command, policy, permit)
            packet = command | {k: target[k] for k in IDENTITY}
            packet["deadline_ms"] = deadline
            # Keep the event alive even while Input is starting, before Watchdog is ready.
            pending = win32event.CreateEvent(security(), True, False, STOP_EVENT)
            self.release_ack = False
            self.active = done
            permit()
            started = time.perf_counter()
            result = worker("Input", command=packet, permit=before_write, timeout=max(0.01, (deadline - tick()) / 1000))
            first_reason = (
                "OK"
                if result.get("ok") is True and result.get("code") == "None"
                else normalize_native_code(result.get("code"))
            )
            if command["op"] != CREDENTIAL:
                self.last_meta.update(_guard_meta(result))
            button_time = _button_timestamp(result)
            stop_signalled = (
                result.get("signalled") is True or result.get("stop_signalled") is True or first_reason == "STOP"
            )
            has_button = button_time > 0 or first_reason == "BUTTON"
            global_stop = has_button or stop_signalled
            manual_lock = (
                result.get("manual") is True
                or result.get("manual_lock") is True
                or first_reason in {"HUMAN", "BUTTON", "LOCKED"}
                or has_button
            )
            effective_code = "BUTTON" if has_button else ("STOP" if stop_signalled else first_reason)
            self.last_code = effective_code
            if _refused_before_send(result, command):
                self.last_meta.update(
                    {
                        "first_reason": first_reason,
                        "code": effective_code,
                        "global_stop": global_stop,
                        "stop_signalled": stop_signalled,
                        "button_time": button_time,
                        "manual_lock": manual_lock,
                        "effect": "none",
                        "keys_released": True,
                    }
                )
                if command["op"] == "type_text":
                    self.last_meta["text_state"] = "not_sent"
                if first_reason == "SENSITIVE":
                    raise ProtectedRefusal("SENSITIVE")
                raise BeforeSend(effective_code)
            success = result.get("ok") is True
            credential = command["op"] == "fill_credential"
            release = (
                result.get("verified") is True
                and result.get("in_flight_cleared") is True
                and result.get("held_keys_empty") is True
                and result.get("release_error") == 0
                and result.get("keys_released", True) is True
            )
            self.release_ack = release
            if credential:
                self.cleared = (
                    result.get("cleared") is True
                    and result.get("release_error", 0) == 0
                    and not result.get("inflight")
                    and result.get("verified", True) is True
                )
            else:
                self.cleared = release or (
                    success
                    and result.get("release_error", 0) == 0
                    and not result.get("inflight")
                    and result.get("verified", True) is True
                    and result.get("held_keys_empty", True) is True
                    and result.get("keys_released", True) is True
                )
            paired = (
                release
                and not manual_lock
                and not global_stop
                and result.get("downs") == 1
                and result.get("ups") == 1
                and (success or first_reason in {"FOCUS", "UNAVAILABLE", "INPUT_UNAVAILABLE"})
            )
            self.last_meta.update(
                {
                    "first_reason": first_reason,
                    "code": effective_code,
                    "global_stop": global_stop,
                    "stop_signalled": stop_signalled,
                    "button_time": button_time,
                    "manual_lock": manual_lock,
                    "effect": "confirmed" if (success and self.cleared) else "possibly_written",
                    "confirmation": paired and result.get("confirmation") is True,
                    "paired": paired,
                    "keys_released": bool(self.cleared),
                }
            )
            if command["op"] == "type_text":
                text = command["text"]
                units = len(text.encode("utf-16-le")) // 2
                self.last_meta["text_state"] = "dispatched_unverified"
                if units > 128 or text.count("\n") >= 4:
                    verified = result.get("verified_utf16")
                    if type(verified) is not int or not 0 <= verified <= units:
                        verified = 0
                    self.last_meta.update(verified_utf16=verified, requested_utf16=units)
                    if verified != units:
                        self.last_meta["effect"] = "possibly_written"
                        success = False
                    elif (
                        success and self.cleared and result.get("text_state") == "verified" and "surface" not in command
                    ):
                        self.last_meta["text_state"] = "verified"
            if not credential and success and isinstance(result.get("timing_ms"), dict):
                self.last_meta["timing_ms"] = write_metrics(result, started)["timing_ms"]
            if "sequence_identity" in command and type(result.get("input_stamp")) is int:
                self.last_meta["input_stamp"] = result["input_stamp"]
            verification = result.get("verification") or {}
            if result.get("code") == "SENSITIVE" or verification.get("code") == "SENSITIVE":
                raise ValueError("SENSITIVE")
            # No forwarding status strings, aliases, token, paths, value previews or stdout.
            return success and self.cleared
        except Exception as exc:
            if isinstance(exc, BeforeSend):
                # Undo before_write's provisional flag, not a prior release failure.
                self.cleared = was_cleared
            elif dispatched:
                raise
            code = str(exc) if isinstance(exc, ValueError) else "INPUT_UNAVAILABLE"
            self.last_code = code
            if "surface" in command and not dispatched:
                self.last_meta.update(
                    stage="focus" if "focus_stage" in self.last_meta else "resolve",
                    first_reason=normalize_native_code(code),
                    sent=0,
                    downs=0,
                    ups=0,
                    release=0,
                    release_error=0,
                    keys_released=was_cleared,
                )
                if command["op"] == "type_text":
                    self.last_meta["text_state"] = "not_sent"
            if code == "TARGET_REGION_CHANGED":
                reason = "native_guard" if dispatched else "hit_test" if isinstance(exc, BeforeSend) else "frame"
                self.last_meta.update(focus_stage="region_changed", stage_reason=reason)
            elif code == "WINDOW_NOT_FOCUSED" and "focus_stage" not in self.last_meta:
                stage = "focus_lost_after_activate" if self.last_meta.get("activated") else "not_allowed"
                self.last_meta.update(focus_stage=stage, stage_reason="native_guard" if dispatched else "before_write")
            if isinstance(exc, BeforeSend):
                raise
            if code == "SENSITIVE":
                raise ProtectedRefusal("SENSITIVE") from exc
            raise BeforeSend(code) from exc
        finally:
            if pending is not None:
                self.active = None
                done.set()
                pending.Close()
