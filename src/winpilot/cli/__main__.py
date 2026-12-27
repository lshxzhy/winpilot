"""Use --jsonl for JSON lines: {"method":"session","params":{"op":"probe"}}. Default: MCP stdio."""

from concurrent.futures import ThreadPoolExecutor
import asyncio
import ctypes
from ctypes import wintypes
import json
import os
from pathlib import Path
import sys
import threading


from winpilot.contract.content import split_content
from winpilot.contract.schema import (
    FOCUS_POLICIES,
    SEQUENCE_HOTKEYS,
    sequence_keys_schema,
    ID,
    POS,
    ContractError,
    LIMIT,
    TOOLS,
    client_envelope as envelope,
    decode,
    describe_error,
    enrich_reply,
    reply,
    sanitize_error_code,
)
from winpilot.core.pipe import CallCancel, call


_SHUTTING_DOWN = threading.Event()
_SESSION_LOCK = threading.Lock()
_SESSION_TARGETS = {}


def _remember_session_target(method, args, resp):
    if method != "session" or not isinstance(args, dict) or not isinstance(resp, dict):
        return
    if resp.get("status") != "done":
        return
    op = args.get("op")
    if op == "open":
        sid = resp.get("sid")
        target = (resp.get("data") or {}).get("target") or args.get("target")
        if isinstance(sid, str) and sid and isinstance(target, str) and target:
            with _SESSION_LOCK:
                if len(_SESSION_TARGETS) >= 128:
                    _SESSION_TARGETS.pop(next(iter(_SESSION_TARGETS)))
                _SESSION_TARGETS[sid] = target
    elif op == "close":
        sid = args.get("sid")
        if isinstance(sid, str) and sid:
            with _SESSION_LOCK:
                _SESSION_TARGETS.pop(sid, None)


def _lookup_session_target(args):
    if not isinstance(args, dict):
        return None
    sid = args.get("sid")
    if not isinstance(sid, str) or not sid:
        return None
    with _SESSION_LOCK:
        return _SESSION_TARGETS.get(sid)


def invoke(method, args, *, cancel=None):
    if _SHUTTING_DOWN.is_set():
        raise RuntimeError("SHUTTING_DOWN")
    target = _lookup_session_target(args)
    safe_args = args if isinstance(args, dict) else None
    try:
        req = envelope(method, args, target=target)
        if method == "session" and req["params"].get("op") == "probe":
            from winpilot.core.service import probe

            return probe(req)
        resp = call(req, cancel=cancel)
    except ContractError as exc:
        code = sanitize_error_code(exc.code)
        primary = "TABLE_INDEX" if code == "TABLE_INDEX" else "ARGUMENTS"
        detail = exc.to_dict()
        detail["detail_code"] = code
        return reply({}, "cancelled", primary, data=detail, reason=detail["hint"] or "Invalid request.")
    except ValueError as exc:
        code = sanitize_error_code(str(exc))
        primary = "TABLE_INDEX" if code == "TABLE_INDEX" else "ARGUMENTS"
        detail = describe_error(code, method=method, args=safe_args, target=target)
        return reply({}, "cancelled", primary, data=detail, reason=detail["hint"] or "Invalid request.")
    except (KeyError, TypeError, RecursionError):
        detail = describe_error("ARGUMENTS", method=method, args=None, target=target)
        return reply({}, "cancelled", "ARGUMENTS", data=detail, reason=detail["hint"] or "Invalid request.")
    if isinstance(resp, dict):
        _remember_session_target(method, safe_args, resp)
        if resp.get("status") != "done":
            resp = enrich_reply(method, safe_args, resp, target=target)
    return resp


def _submit_executor(loop, pool, fn):
    if pool is None:
        pool = getattr(loop, "_default_executor", None)
        if pool is None:
            pool = ThreadPoolExecutor(thread_name_prefix="asyncio")
            loop.set_default_executor(pool)
    return pool.submit(fn)


def mcp_content(obj):
    from mcp.types import ImageContent, TextContent

    obj, frames = split_content(obj)
    blocks = [ImageContent(type="image", data=image, mimeType=mime) for image, mime, _ in frames]
    text = json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
    return [TextContent(type="text", text=text), *blocks]


_TH32CS_SNAPPROCESS = 0x00000002
_INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
_SYNCHRONIZE = 0x00100000
_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
_PROCESS_COMMAND_LINE_INFORMATION = 60
_ERROR_INVALID_PARAMETER = 87
_THREAD_TERMINATE = 0x0001


class _PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("cntUsage", wintypes.DWORD),
        ("th32ProcessID", wintypes.DWORD),
        ("th32DefaultHeapID", ctypes.c_void_p),
        ("th32ModuleID", wintypes.DWORD),
        ("cntThreads", wintypes.DWORD),
        ("th32ParentProcessID", wintypes.DWORD),
        ("pcPriClassBase", wintypes.LONG),
        ("dwFlags", wintypes.DWORD),
        ("szExeFile", wintypes.WCHAR * 260),
    ]


class _UNICODE_STRING(ctypes.Structure):
    _fields_ = [
        ("Length", wintypes.USHORT),
        ("MaximumLength", wintypes.USHORT),
        ("Buffer", wintypes.LPWSTR),
    ]


def _win32_apis():
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    ntdll = ctypes.WinDLL("ntdll")
    shell32 = ctypes.WinDLL("shell32", use_last_error=True)
    kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
    kernel32.CreateToolhelp32Snapshot.restype = ctypes.c_void_p
    kernel32.Process32FirstW.argtypes = [ctypes.c_void_p, ctypes.POINTER(_PROCESSENTRY32W)]
    kernel32.Process32FirstW.restype = wintypes.BOOL
    kernel32.Process32NextW.argtypes = [ctypes.c_void_p, ctypes.POINTER(_PROCESSENTRY32W)]
    kernel32.Process32NextW.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
    kernel32.CloseHandle.restype = wintypes.BOOL
    kernel32.GetCurrentProcess.argtypes = []
    kernel32.GetCurrentProcess.restype = ctypes.c_void_p
    kernel32.GetProcessTimes.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(wintypes.FILETIME),
        ctypes.POINTER(wintypes.FILETIME),
        ctypes.POINTER(wintypes.FILETIME),
        ctypes.POINTER(wintypes.FILETIME),
    ]
    kernel32.GetProcessTimes.restype = wintypes.BOOL
    kernel32.QueryFullProcessImageNameW.argtypes = [
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.LPWSTR,
        ctypes.POINTER(wintypes.DWORD),
    ]
    kernel32.QueryFullProcessImageNameW.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p
    kernel32.GetCurrentThreadId.argtypes = []
    kernel32.GetCurrentThreadId.restype = wintypes.DWORD
    kernel32.OpenThread.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.OpenThread.restype = ctypes.c_void_p
    kernel32.CancelSynchronousIo.argtypes = [ctypes.c_void_p]
    kernel32.CancelSynchronousIo.restype = wintypes.BOOL
    ntdll.NtQueryInformationProcess.argtypes = [
        ctypes.c_void_p,
        wintypes.ULONG,
        ctypes.c_void_p,
        wintypes.ULONG,
        ctypes.POINTER(wintypes.ULONG),
    ]
    ntdll.NtQueryInformationProcess.restype = ctypes.c_long
    shell32.CommandLineToArgvW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(ctypes.c_int)]
    shell32.CommandLineToArgvW.restype = ctypes.POINTER(wintypes.LPWSTR)
    return kernel32, ntdll, shell32


def _process_snapshot(kernel32):
    snap = kernel32.CreateToolhelp32Snapshot(_TH32CS_SNAPPROCESS, 0)
    if not snap or snap == _INVALID_HANDLE_VALUE:
        return {}
    procs = {}
    try:
        entry = _PROCESSENTRY32W()
        entry.dwSize = ctypes.sizeof(_PROCESSENTRY32W)
        ok = kernel32.Process32FirstW(snap, ctypes.byref(entry))
        while ok:
            procs[int(entry.th32ProcessID)] = (int(entry.th32ParentProcessID), entry.szExeFile)
            ok = kernel32.Process32NextW(snap, ctypes.byref(entry))
    finally:
        kernel32.CloseHandle(snap)
    return procs


def _process_creation_time(kernel32, handle):
    creation = wintypes.FILETIME()
    exit_t = wintypes.FILETIME()
    kernel_t = wintypes.FILETIME()
    user_t = wintypes.FILETIME()
    if not kernel32.GetProcessTimes(
        handle, ctypes.byref(creation), ctypes.byref(exit_t), ctypes.byref(kernel_t), ctypes.byref(user_t)
    ):
        return None
    return (int(creation.dwHighDateTime) << 32) | int(creation.dwLowDateTime)


def _process_image_path(kernel32, handle):
    buf = ctypes.create_unicode_buffer(32768)
    size = wintypes.DWORD(len(buf))
    if not kernel32.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(size)):
        return ""
    return buf.value


def _process_cmdline(ntdll, handle):
    needed = wintypes.ULONG(0)
    ntdll.NtQueryInformationProcess(handle, _PROCESS_COMMAND_LINE_INFORMATION, None, 0, ctypes.byref(needed))
    if not needed.value or needed.value > 65536:
        return ""
    buf = ctypes.create_string_buffer(needed.value)
    status = ntdll.NtQueryInformationProcess(
        handle, _PROCESS_COMMAND_LINE_INFORMATION, buf, needed.value, ctypes.byref(needed)
    )
    if status != 0:
        return ""
    us = _UNICODE_STRING.from_buffer(buf)
    if not us.Buffer or not us.Length:
        return ""
    return us.Buffer[: us.Length // 2]


def _split_cmdline(kernel32, shell32, cmdline):
    if not cmdline:
        return []
    argc = ctypes.c_int(0)
    argv = shell32.CommandLineToArgvW(cmdline, ctypes.byref(argc))
    if not argv:
        return []
    try:
        return [argv[i] for i in range(argc.value)]
    finally:
        kernel32.LocalFree(argv)


def _cmdlines_match(kernel32, shell32, my_cmd, parent_cmd):
    if not my_cmd or not parent_cmd:
        return False
    if my_cmd == parent_cmd:
        return True
    my_args = _split_cmdline(kernel32, shell32, my_cmd)
    parent_args = _split_cmdline(kernel32, shell32, parent_cmd)
    return bool(len(my_args) >= 2 and my_args[1:] == parent_args[1:])


def _same_path(a, b):
    if not a or not b:
        return False
    try:
        return os.path.normcase(os.path.realpath(str(a))) == os.path.normcase(os.path.realpath(str(b)))
    except OSError:
        return os.path.normcase(os.path.abspath(str(a))) == os.path.normcase(os.path.abspath(str(b)))


def _is_venv_redirector(
    kernel32,
    shell32,
    my_img,
    my_cmd,
    parent_img,
    parent_cmd,
    *,
    prefix=None,
    base_prefix=None,
    executable=None,
):
    prefix = sys.prefix if prefix is None else prefix
    base_prefix = sys.base_prefix if base_prefix is None else base_prefix
    executable = sys.executable if executable is None else executable
    if not prefix or not base_prefix or _same_path(prefix, base_prefix):
        return False
    if not my_img or not parent_img or _same_path(my_img, parent_img):
        return False
    parent_path = Path(parent_img)
    if not parent_path.name.lower().startswith("python"):
        return False
    prefix_path = Path(prefix)
    if not (prefix_path / "pyvenv.cfg").is_file():
        return False
    in_venv_scripts = (
        parent_path.parent.name.lower() in ("scripts", "bin")
        and len(parent_path.parents) >= 2
        and _same_path(parent_path.parents[1], prefix_path)
    )
    if not (_same_path(parent_img, executable) or in_venv_scripts):
        return False
    return _cmdlines_match(kernel32, shell32, my_cmd, parent_cmd)


def _open_watch_handles():
    import pywintypes
    import win32api

    my_pid = os.getpid()
    kernel32, ntdll, shell32 = _win32_apis()
    procs = _process_snapshot(kernel32)
    ppid = procs[my_pid][0] if my_pid in procs else os.getppid()
    if not ppid or ppid == my_pid:
        return [], False

    cur = kernel32.GetCurrentProcess()
    my_ctime = _process_creation_time(kernel32, cur)
    my_img = _process_image_path(kernel32, cur)
    my_cmd = _process_cmdline(ntdll, cur)

    handles = []
    try:
        parent_query = True
        try:
            parent_handle = win32api.OpenProcess(
                _SYNCHRONIZE | _PROCESS_QUERY_LIMITED_INFORMATION, False, ppid
            )
        except pywintypes.error as exc:
            if exc.winerror == _ERROR_INVALID_PARAMETER:
                return [], True
            parent_query = False
            try:
                parent_handle = win32api.OpenProcess(_SYNCHRONIZE, False, ppid)
            except pywintypes.error as exc2:
                return [], exc2.winerror == _ERROR_INVALID_PARAMETER
        handles.append(parent_handle)

        if not parent_query:
            return handles, False

        parent_raw = int(parent_handle)
        parent_ctime = _process_creation_time(kernel32, parent_raw)
        if my_ctime is not None and parent_ctime is not None and parent_ctime > my_ctime:
            for h in handles:
                h.Close()
            return [], True

        parent_img = _process_image_path(kernel32, parent_raw)
        parent_cmd = _process_cmdline(ntdll, parent_raw)
        if not _is_venv_redirector(kernel32, shell32, my_img, my_cmd, parent_img, parent_cmd):
            return handles, False

        host_pid = procs[ppid][0] if ppid in procs else 0
        if not host_pid or host_pid in (my_pid, ppid):
            return handles, False

        if procs and host_pid not in procs:
            for h in handles:
                h.Close()
            return [], True

        host_query = True
        try:
            host_handle = win32api.OpenProcess(
                _SYNCHRONIZE | _PROCESS_QUERY_LIMITED_INFORMATION, False, host_pid
            )
        except pywintypes.error as exc:
            if exc.winerror == _ERROR_INVALID_PARAMETER:
                for h in handles:
                    h.Close()
                return [], True
            host_query = False
            try:
                host_handle = win32api.OpenProcess(_SYNCHRONIZE, False, host_pid)
            except pywintypes.error as exc2:
                if exc2.winerror == _ERROR_INVALID_PARAMETER:
                    for h in handles:
                        h.Close()
                    return [], True
                return handles, False

        if host_query:
            host_ctime = _process_creation_time(kernel32, int(host_handle))
            if parent_ctime is not None and host_ctime is not None and host_ctime > parent_ctime:
                host_handle.Close()
                for h in handles:
                    h.Close()
                return [], True

        handles.append(host_handle)
        return handles, False
    except Exception:
        for h in handles:
            try:
                h.Close()
            except Exception:
                pass
        raise


class _McpShutdownGate:
    """Atomic host-exit shutdown gate that stops all new MCP reads, dispatches, and writes immediately."""

    def __init__(self, on_shutdown=None):
        self.shutting_down = threading.Event()
        self._lock = threading.Lock()
        self._in_flight = 0
        self._idle = threading.Event()
        self._idle.set()
        self._reader_tid = None
        self._on_shutdown = on_shutdown
        self._kernel32 = None
        try:
            self._kernel32, _, _ = _win32_apis()
        except Exception:
            self._kernel32 = None

    def is_shutting_down(self):
        return self.shutting_down.is_set()

    def register_reader_thread(self):
        if self._kernel32 is None:
            return
        tid = int(self._kernel32.GetCurrentThreadId())
        with self._lock:
            self._reader_tid = tid

    def clear_reader_thread(self):
        with self._lock:
            self._reader_tid = None

    def _cancel_reader_io(self, tid):
        if not tid or self._kernel32 is None:
            return
        handle = self._kernel32.OpenThread(_THREAD_TERMINATE, False, tid)
        if not handle:
            return
        try:
            self._kernel32.CancelSynchronousIo(handle)
        finally:
            self._kernel32.CloseHandle(handle)

    def begin_call(self):
        with self._lock:
            if self.shutting_down.is_set():
                return False
            self._in_flight += 1
            self._idle.clear()
            return True

    def end_call(self):
        with self._lock:
            if self._in_flight > 0:
                self._in_flight -= 1
            if self._in_flight == 0:
                self._idle.set()

    def wait_idle(self, timeout=0.5):
        return self._idle.wait(timeout=timeout)

    def trigger(self):
        with self._lock:
            already = self.shutting_down.is_set()
            self.shutting_down.set()
            _SHUTTING_DOWN.set()
            tid = self._reader_tid
            cb = self._on_shutdown
        self._cancel_reader_io(tid)
        if not already and cb is not None:
            try:
                cb()
            except Exception:
                pass


class _GuardedStdin:
    """Text stream wrapper that immediately turns EOF once host-exit shutdown is latched."""

    def __init__(self, stream, gate):
        self._stream = stream
        self._gate = gate

    def readline(self, size=-1):
        if self._gate.is_shutting_down():
            return ""
        self._gate.register_reader_thread()
        try:
            if self._gate.is_shutting_down():
                return ""
            line = self._stream.readline() if size == -1 else self._stream.readline(size)
        except OSError:
            if self._gate.is_shutting_down():
                return ""
            raise
        finally:
            self._gate.clear_reader_thread()
        if self._gate.is_shutting_down():
            return ""
        return line

    def __getattr__(self, name):
        return getattr(self._stream, name)


class _GuardedStdout:
    """Text stream wrapper that refuses emitting any bytes once host-exit shutdown is latched."""

    def __init__(self, stream, gate, closed_error):
        self._stream = stream
        self._gate = gate
        self._closed_error = closed_error

    def write(self, data):
        if self._gate.is_shutting_down():
            raise self._closed_error()
        return self._stream.write(data)

    def flush(self):
        if self._gate.is_shutting_down():
            raise self._closed_error()
        return self._stream.flush()

    def __getattr__(self, name):
        return getattr(self._stream, name)


def _watch_parent(gate=None, exit_done=None, grace_seconds=0.5):
    """Zero-CPU daemon watchdog so an orphaned MCP wrapper stops accepting RPCs immediately on host exit."""
    try:
        import win32event
    except ImportError:
        return
    try:
        handles, already_dead = _open_watch_handles()
    except ImportError:
        return
    if already_dead:
        if gate is not None:
            gate.trigger()
        else:
            _SHUTTING_DOWN.set()
        os._exit(0)
    if not handles:
        return

    def wait():
        try:
            rc = win32event.WaitForMultipleObjects(handles, False, win32event.INFINITE)
            if win32event.WAIT_OBJECT_0 <= rc < win32event.WAIT_OBJECT_0 + len(handles):
                # First-microsecond atomic latch: immediately reject any further stdin reads,
                # RPC dispatches, named-pipe forwards, and stdout responses.
                if gate is not None:
                    gate.trigger()
                    gate.wait_idle(timeout=grace_seconds)
                else:
                    _SHUTTING_DOWN.set()
                if exit_done is not None:
                    exit_done.wait(timeout=0.05)
                os._exit(0)
        finally:
            for h in handles:
                h.Close()

    threading.Thread(target=wait, name="parent-watch", daemon=True).start()


_DEFAULT_MCP_REQUEST_METHODS = frozenset(
    {
        "completion/complete",
        "initialize",
        "logging/setLevel",
        "ping",
        "prompts/get",
        "prompts/list",
        "resources/list",
        "resources/read",
        "resources/subscribe",
        "resources/templates/list",
        "resources/unsubscribe",
        "tasks/cancel",
        "tasks/get",
        "tasks/list",
        "tasks/result",
        "tools/call",
        "tools/list",
    }
)
_DEFAULT_MCP_NOTIFICATION_METHODS = frozenset(
    {
        "notifications/cancelled",
        "notifications/initialized",
        "notifications/progress",
        "notifications/roots/list_changed",
    }
)


def _mcp_known_methods(model_type, fallback):
    import typing

    methods = set()
    try:
        root_field = model_type.model_fields.get("root")
        if root_field is not None:
            for cls in typing.get_args(root_field.annotation):
                field = getattr(cls, "model_fields", {}).get("method")
                if field is not None:
                    methods.update(x for x in typing.get_args(field.annotation) if isinstance(x, str))
    except Exception:
        pass
    return frozenset(methods) if methods else fallback


def _run_ack_pending(argv):
    from winpilot.cli.ack_pending import main as acknowledge

    return acknowledge(argv)


def _project_schema(node):
    """Copy for discovery only. envelope/unpack still validate the original TOOLS."""
    if isinstance(node, list):
        return [_project_schema(item) for item in node]
    if not isinstance(node, dict):
        return node
    return {
        k: _project_schema(v)
        for k, v in node.items()
        if not (k == "pattern" and v == ID["pattern"] or k == "maximum" and v == POS["maximum"])
    }


def _input_schema(name, schema):
    projected = _project_schema(schema)
    props = projected["properties"]
    for key in ("v", "rid"):
        props.pop(key)
    if name == "act":
        # Discovery describes the client envelope. The service checks the actual window.
        props["focus_policy"] = {"enum": list(FOCUS_POLICIES), "description": "Window actions only."}
        props["sequence"]["items"]["properties"]["keys"] = sequence_keys_schema(SEQUENCE_HOTKEYS)
    return projected


def mcp_tools():
    from mcp.types import Tool, ToolAnnotations

    descriptions = {
        "session": "Probe, list windows, open, status, reconcile or close. Web requires an explicit URL, visible work surface and ephemeral isolation.",
        "observe": "Observe a window or page.",
        "extract": "Read page content.",
        "act": "Use a unique op_id and the latest rev and result_ref as expect.",
        "stop": "Emergency stop. Never replay an uncertain action.",
    }
    tools = []
    for name, schema in TOOLS.items():
        read_only = name in ("observe", "extract")
        external = name in ("session", "act")
        annotations = ToolAnnotations(
            readOnlyHint=read_only, destructiveHint=False, idempotentHint=not external, openWorldHint=external
        )
        tools.append(
            Tool(
                name=name,
                description=descriptions[name],
                annotations=annotations,
                inputSchema=_input_schema(name, schema),
            )
        )
    return tools


async def mcp():
    from contextlib import suppress
    import anyio
    from io import TextIOWrapper
    from mcp.server import Server
    from mcp.server.stdio import stdio_server
    from mcp.shared.message import SessionMessage
    from mcp.types import (
        ClientNotification,
        ClientRequest,
        ErrorData,
        JSONRPCError,
        JSONRPCMessage,
        JSONRPCNotification,
        JSONRPCRequest,
        METHOD_NOT_FOUND,
    )

    _SHUTTING_DOWN.clear()
    loop = asyncio.get_running_loop()
    exit_done = threading.Event()
    server_task = None
    pump_task = None
    active_streams = {}
    active_cancels = set()
    known_requests = _mcp_known_methods(ClientRequest, _DEFAULT_MCP_REQUEST_METHODS)
    known_notifications = _mcp_known_methods(ClientNotification, _DEFAULT_MCP_NOTIFICATION_METHODS)

    def abort_server():
        for token in list(active_cancels):
            token.cancel()

        def _stop():
            for key in ("r", "w", "fr", "fw"):
                stream = active_streams.get(key)
                if stream is not None:
                    try:
                        stream.close()
                    except Exception:
                        pass
            for task in (pump_task, server_task):
                if task is not None and not task.done():
                    task.cancel()

        try:
            loop.call_soon_threadsafe(_stop)
        except RuntimeError:
            pass

    gate = _McpShutdownGate(on_shutdown=abort_server)
    _watch_parent(gate=gate, exit_done=exit_done)
    urgent = ThreadPoolExecutor(2, thread_name_prefix="stop")
    server = Server("winpilot")

    @server.list_tools()
    async def tools():
        if gate.is_shutting_down():
            raise asyncio.CancelledError("host exited")
        return mcp_tools()

    @server.call_tool(validate_input=False)
    async def execute(name, arguments):
        if not gate.begin_call():
            raise asyncio.CancelledError("host exited")
        cancel = CallCancel()
        active_cancels.add(cancel)
        cleanup_lock = threading.Lock()
        cleaned = False

        def finish(_fut=None):
            nonlocal cleaned
            with cleanup_lock:
                if cleaned:
                    return
                cleaned = True
            active_cancels.discard(cancel)
            gate.end_call()

        def run_invoke():
            if cancel.is_set() or gate.is_shutting_down():
                raise asyncio.CancelledError("cancelled")
            return invoke(name, arguments, cancel=cancel)

        cfut = None
        try:
            cur_loop = asyncio.get_running_loop()
            pool = urgent if name == "stop" else None
            cfut = _submit_executor(cur_loop, pool, run_invoke)
            cfut.add_done_callback(finish)
            obj = await asyncio.wrap_future(cfut, loop=cur_loop)
            if gate.is_shutting_down():
                raise asyncio.CancelledError("host exited")
            return mcp_content(obj)
        except asyncio.CancelledError:
            cancel.cancel()
            if cfut is not None:
                cfut.cancel()
            raise
        finally:
            if cfut is None:
                finish()

    raw_in = TextIOWrapper(sys.stdin.buffer, encoding="utf-8", errors="replace")
    raw_out = TextIOWrapper(sys.stdout.buffer, encoding="utf-8")
    guarded_in = anyio.wrap_file(_GuardedStdin(raw_in, gate))
    guarded_out = anyio.wrap_file(_GuardedStdout(raw_out, gate, anyio.ClosedResourceError))

    try:
        with urgent:
            async with stdio_server(stdin=guarded_in, stdout=guarded_out) as (r, w):
                filtered_writer, filtered_reader = anyio.create_memory_object_stream(0)
                active_streams["r"] = r
                active_streams["w"] = w
                active_streams["fr"] = filtered_reader
                active_streams["fw"] = filtered_writer
                if gate.is_shutting_down():
                    await filtered_writer.aclose()
                    await filtered_reader.aclose()
                    return

                async def _filter_incoming():
                    try:
                        async with filtered_writer:
                            async for item in r:
                                if gate.is_shutting_down():
                                    return
                                if isinstance(item, SessionMessage):
                                    root = item.message.root
                                    if isinstance(root, JSONRPCRequest) and root.method not in known_requests:
                                        err = JSONRPCError(
                                            jsonrpc="2.0",
                                            id=root.id,
                                            error=ErrorData(
                                                code=METHOD_NOT_FOUND,
                                                message="Method not found",
                                            ),
                                        )
                                        await w.send(SessionMessage(message=JSONRPCMessage(err)))
                                        continue
                                    if (
                                        isinstance(root, JSONRPCNotification)
                                        and root.method not in known_notifications
                                    ):
                                        continue
                                await filtered_writer.send(item)
                    except (anyio.ClosedResourceError, anyio.BrokenResourceError, asyncio.CancelledError):
                        pass

                pump_task = asyncio.create_task(_filter_incoming())
                server_task = asyncio.create_task(
                    server.run(filtered_reader, w, server.create_initialization_options())
                )
                try:
                    await server_task
                except asyncio.CancelledError:
                    if not gate.is_shutting_down():
                        raise
                finally:
                    if pump_task is not None and not pump_task.done():
                        pump_task.cancel()
                    if pump_task is not None:
                        with suppress(asyncio.CancelledError):
                            await pump_task
                    with suppress(Exception):
                        await filtered_reader.aclose()
                    with suppress(Exception):
                        await filtered_writer.aclose()
    finally:
        exit_done.set()


def main():
    if sys.argv[1:] in ([], ["--mcp"]):
        return asyncio.run(mcp())
    if sys.argv[1:2] == ["doctor"]:
        from winpilot.cli.doctor import main as doctor_main

        raise SystemExit(doctor_main(sys.argv[2:]))
    if sys.argv[1:2] == ["ack-pending"]:
        return _run_ack_pending(sys.argv[2:])
    if sys.argv[1:] != ["--jsonl"]:
        raise SystemExit("Usage: python -m winpilot [--mcp | --jsonl | doctor [--json] | ack-pending ...]")
    output = threading.Lock()

    def respond(obj):
        result = invoke(obj["method"], obj["params"]) if obj else reply({}, "cancelled", "ARGUMENTS")
        with output:
            sys.stdout.buffer.write(json.dumps(result, ensure_ascii=False).encode() + b"\n")
            sys.stdout.buffer.flush()

    # Keep ordinary JSON lines ordered, but never queue a stop behind an active request.
    with ThreadPoolExecutor(1) as normal, ThreadPoolExecutor(1) as urgent, ThreadPoolExecutor(8) as waits:
        while raw := sys.stdin.buffer.readline(LIMIT + 1):
            try:
                obj = decode(raw)
                if set(obj) != {"method", "params"}:
                    raise ValueError
            except (ValueError, RecursionError):
                obj = {}
            params = obj.get("params")
            waiting = obj.get("method") == "session" and isinstance(params, dict) and "ticket" in params
            (urgent if obj.get("method") == "stop" else waits if waiting else normal).submit(respond, obj)
            if len(raw) > LIMIT:
                break


if __name__ == "__main__":
    main()
