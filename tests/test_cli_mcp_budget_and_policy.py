"""End-to-end CLI/MCP entrypoint tests for focus_policy, ordinary-window sequences, and tools/list budget."""
import asyncio
from contextlib import closing, suppress
from copy import deepcopy
import io
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import threading
import unittest
from unittest.mock import patch

from jsonschema import Draft202012Validator
import pywintypes
import win32event
import win32file as wf
import win32pipe as wp
import winerror

from winpilot.cli import __main__ as cli
from winpilot.contract import schema
from winpilot.core import pipe as pipe_mod, workers
from tests import _view_harness as modal_lab
from tests import test_runtime_and_focus_policy as p0_lab
from tests import _view_harness as sec_lab
from winpilot.web.verify import digest


WP_ROOT = Path(__file__).resolve().parents[1]
BASE = dict(sid="s", op_id="op1", rev=1, expect="view")


def hotkey(*keys):
    return dict(op="hotkey", keys=list(keys))


def seq_args(*items, **extra):
    return dict(BASE, steps=["sequence"], sequence=list(items), **extra)


def roundtrip_frame(req):
    raw = schema.frame(req)
    buf = io.BytesIO(raw)
    return schema.receive(buf.read)


class _IsolatedPipeBridge:
    """Short-lived test-only named-pipe bridge on a private WINPILOT_DATA_DIR to a real Service."""

    def __init__(self, service, loop, data_dir):
        import hashlib
        self.service = service
        self.loop = loop
        suffix = "." + hashlib.sha256(os.fsencode(Path(data_dir).resolve())).hexdigest()[:16]
        self.name = rf"\\.\pipe\winpilot-mcp.control.v1.{pipe_mod.ME[2]}.{pipe_mod.ME[1]}{suffix}"
        self._stop = threading.Event()
        self._ready = threading.Event()
        self._thread = threading.Thread(target=self._serve, name="stdio-mcp-pipe", daemon=True)

    def start(self):
        self._thread.start()
        assert self._ready.wait(timeout=5), "isolated pipe listener did not start"

    def stop(self):
        self._stop.set()
        with suppress(Exception):
            handle = wf.CreateFile(self.name, 0x100003, 0, None, wf.OPEN_EXISTING, 0, None)
            handle.Close()
        self._thread.join(timeout=5)

    def _serve(self):
        first = True
        while not self._stop.is_set():
            pipe = pipe_mod.server_pipe(self.name, first, overlapped=True)
            first = False
            self._ready.set()
            try:
                ov = pywintypes.OVERLAPPED()
                ov.hEvent = win32event.CreateEvent(None, True, False, None)
                try:
                    try:
                        rc = wp.ConnectNamedPipe(pipe, ov)
                    except pywintypes.error as exc:
                        if exc.winerror == winerror.ERROR_IO_PENDING:
                            rc = winerror.ERROR_IO_PENDING
                        elif exc.winerror == winerror.ERROR_PIPE_CONNECTED:
                            rc = 0
                        else:
                            raise
                    if rc == winerror.ERROR_IO_PENDING:
                        while not self._stop.is_set():
                            wait_rc = win32event.WaitForSingleObject(ov.hEvent, 50)
                            if wait_rc == win32event.WAIT_OBJECT_0:
                                wf.GetOverlappedResult(pipe, ov, True)
                                break
                        else:
                            pipe_mod._cancel_io(pipe)
                            continue
                finally:
                    ov.hEvent.Close()
                if self._stop.is_set():
                    continue
                if (wp.GetNamedPipeClientSessionId(pipe) != pipe_mod.ME[2]
                        or pipe_mod.identity(wp.GetNamedPipeClientProcessId(pipe)) != pipe_mod.ME):
                    continue
                req = pipe_mod.read_before(pipe, schema.tick() + 5000, overlapped=True)
                peer = pipe_mod.peer_id(wp.GetNamedPipeClientProcessId(pipe))
                fut = asyncio.run_coroutine_threadsafe(self.service.handle(req, False, peer), self.loop)
                resp = fut.result(timeout=10)
                pipe_mod.write(pipe, resp, schema.tick() + 5000, overlapped=True)
            except (OSError, pywintypes.error, EOFError, ValueError):
                pass
            finally:
                with suppress(Exception):
                    pipe.Close()


class ClientBoundary(unittest.TestCase):
    def setUp(self):
        with cli._SESSION_LOCK:
            self._saved_targets = dict(cli._SESSION_TARGETS)
            cli._SESSION_TARGETS.clear()

    def tearDown(self):
        with cli._SESSION_LOCK:
            cli._SESSION_TARGETS.clear()
            cli._SESSION_TARGETS.update(self._saved_targets)

    def test_mcp_list_tools_wire_size_under_limit_and_schema_closed(self):
        original = deepcopy(schema.TOOLS)
        tools = cli.mcp_tools()
        wire = json.dumps(
            [t.model_dump(exclude_none=True) for t in tools],
            ensure_ascii=False,
            separators=(",", ":"),
        ).encode("utf-8")
        self.assertLessEqual(len(wire), 13500)
        self.assertEqual(schema.TOOLS, original)
        # Default strict schema.envelope / schema.validate must remain unchanged.
        for bad in (
            seq_args(hotkey("Enter")),
            seq_args(hotkey("Ctrl", "Z"), hotkey("Enter")),
            dict(BASE, **sec_lab.CLICK, focus_policy="keep_background"),
        ):
            with self.assertRaises(schema.ContractError):
                schema.envelope("act", bad)

    def test_invalid_focus_policy_rejected_before_transport_without_echo(self):
        for bad in ("bogus", "always", "", None, True, False, 123, ["keep_background"]):
            with self.subTest(bad=bad), patch.object(cli, "call") as transport:
                out = cli.invoke("act", dict(BASE, **sec_lab.CLICK, focus_policy=bad))
                transport.assert_not_called()
            self.assertEqual((out["status"], out["code"], out["effect"]), ("cancelled", "ARGUMENTS", "none"))
            self.assertEqual((out["data"]["field"], out["data"]["rule"]), ("focus_policy", "schema.enum"))
            self.assertEqual(out["data"]["allowed"], list(schema.FOCUS_POLICIES))
            self.assertNotIn("bogus", json.dumps(out, ensure_ascii=False))

    def test_focus_policy_rejected_for_non_window_methods_steps_and_sessions(self):
        non_window_calls = [
            ("session", dict(op="probe", focus_policy="keep_background")),
            ("observe", dict(sid="s", mode="uia", focus_policy="keep_background")),
            ("extract", dict(sid="s", focus_policy="keep_background")),
            ("stop", dict(focus_policy="keep_background")),
            ("act", dict(BASE, steps=["click_ref"], ref="@e1", focus_policy="keep_background")),
            ("act", dict(BASE, steps=["press"], key="Enter", focus_policy="require_focused")),
            ("act", dict(BASE, steps=["goto"], url="https://example.com", focus_policy="auto_when_idle")),
            ("act", dict(BASE, steps=["tap"], x=10, y=10, map_rev="m1", focus_policy="keep_background")),
            ("act", seq_args(dict(op="fill_ref", ref="@e1", text="hi"), focus_policy="keep_background")),
        ]
        for method, args in non_window_calls:
            with self.subTest(method=method, steps=args.get("steps")), patch.object(cli, "call") as transport:
                out = cli.invoke(method, args)
                transport.assert_not_called()
            self.assertEqual((out["status"], out["code"], out["effect"]), ("cancelled", "ARGUMENTS", "none"))
        # Known web session target must also refuse focus_policy on shared step names like credential/sequence.
        with cli._SESSION_LOCK:
            cli._SESSION_TARGETS["web-s"] = "web"
        with patch.object(cli, "call") as transport:
            out = cli.invoke("act", dict(BASE, sid="web-s", steps=[schema.CREDENTIAL], alias="cred://demo",
                                         focus_policy="keep_background"))
            transport.assert_not_called()
        self.assertEqual((out["status"], out["code"], out["effect"]), ("cancelled", "ARGUMENTS", "none"))
        self.assertEqual(out["data"]["rule"], "act.focus_policy.window_only")

    def test_forbidden_sequence_chords_and_injected_ordinary_window_blocked_before_transport(self):
        cases = [
            seq_args(hotkey("Ctrl", "NOTAKEY")),
            seq_args(hotkey("Alt", "F4")),
            seq_args(hotkey("Ctrl", "S")),
            seq_args(hotkey("Win", "R")),
            seq_args(hotkey("RWin", "D")),
            seq_args(hotkey("Ctrl", "Alt", "Del")),
            seq_args(hotkey("Ctrl", "Enter")),
            seq_args(hotkey("Enter"), hotkey("Tab")),
            seq_args(*([hotkey("Tab")] * 5)),
            seq_args(hotkey("Ctrl", "Z"), ordinary_window=True),
            seq_args(hotkey("Enter"), ordinary_window=True),
            dict(BASE, steps=["sequence"], sequence=[dict(op="hotkey", keys=["Enter"], ordinary_window=True)]),
            seq_args(hotkey("Ctrl", "Z"), dict(op="fill_ref", ref="@e1", text="x")),
        ]
        for args in cases:
            snapshot = deepcopy(args)
            with self.subTest(args=args), patch.object(cli, "call") as transport:
                out = cli.invoke("act", args)
                transport.assert_not_called()
            self.assertEqual((out["status"], out["code"], out["effect"]), ("cancelled", "ARGUMENTS", "none"))
            self.assertNotIn("NOTAKEY", json.dumps(out, ensure_ascii=False))
            self.assertEqual(args, snapshot)

    def test_client_envelope_normalizes_without_mutating_caller_or_leaking_ordinary_flag(self):
        args = seq_args(hotkey("Control", "z"), hotkey("Return"), focus_policy="require_focused")
        original = deepcopy(args)
        req = schema.client_envelope("act", args)
        self.assertEqual(args, original)
        self.assertEqual(req["params"]["sequence"], [hotkey("Ctrl", "Z"), hotkey("Enter")])
        self.assertEqual(req["params"]["focus_policy"], "require_focused")
        self.assertNotIn("ordinary_window", req["params"])


class CliInvokeFocusPolicyEndToEnd(unittest.IsolatedAsyncioTestCase):
    asyncSetUp = p0_lab.Policies.asyncSetUp
    call = p0_lab.Policies.call
    window = p0_lab.Policies.window
    observe = p0_lab.Policies.observe
    idle = p0_lab.Policies.idle
    activate = p0_lab.Policies.activate
    exchange = p0_lab.Policies.exchange
    denied = p0_lab.Policies.denied

    def invoke_service(self, loop, method, args):
        def bridge_call(req, cancel=None):
            return asyncio.run_coroutine_threadsafe(self.service.handle(roundtrip_frame(req)), loop).result(timeout=10)

        with patch.object(cli, "call", side_effect=bridge_call):
            return cli.invoke(method, args)

    async def invoke_async(self, method, args):
        loop = asyncio.get_running_loop()
        return await asyncio.to_thread(self.invoke_service, loop, method, args)

    async def test_all_three_focus_policies_pass_through_cli_invoke_to_service(self):
        # Background window: keep_background & require_focused deny without activation.
        for policy in ("keep_background", "require_focused"):
            view = await self.observe(self.sid)
            out = await self.invoke_async("act", view | sec_lab.CLICK | dict(focus_policy=policy))
            self.denied(out, "not_allowed")
            self.assertEqual(out["data"]["focus_policy"], policy)

        # Background window + idle < 3000ms + explicit auto_when_idle yields HUMAN_ACTIVE_FOREGROUND.
        self.idle_ms = 2500
        view = await self.observe(self.sid)
        out = await self.invoke_async("act", view | sec_lab.CLICK | dict(focus_policy="auto_when_idle"))
        self.denied(out, "human_active_foreground", "HUMAN_ACTIVE_FOREGROUND")
        self.assertEqual(out["data"]["focus_policy"], "auto_when_idle")

        # Background window + idle >= 3000ms + explicit auto_when_idle activates, rebinds and succeeds.
        self.idle_ms = 3000
        view = await self.observe(self.sid)
        out = await self.invoke_async("act", view | sec_lab.CLICK | dict(focus_policy="auto_when_idle"))
        self.assertEqual(out["code"], "OK", out)
        self.assertTrue(out["data"]["activated"] and out["data"]["rebind"])
        self.assertEqual(self.writes, ["mouse"])

        # Already focused: all three policies succeed via cli.invoke.
        self.fg.return_value = 21
        with patch.object(self.service, "bind_uia", return_value=sec_lab.TARGET):
            for idx, policy in enumerate(schema.FOCUS_POLICIES, start=3):
                view = await self.observe(self.sid, idx)
                proof = sec_lab.frame(idx + 1, "A", "bg")
                proof["regions"] = proof["regions"][:1]
                self.capture.return_value = proof
                out = await self.invoke_async("act", view | sec_lab.CLICK | dict(focus_policy=policy))
                self.assertEqual(out["code"], "OK", (policy, out))
                self.assertEqual(out["data"]["focus_policy"], policy)

    async def test_invalid_focus_policy_never_reaches_service(self):
        view = await self.observe(self.sid)
        with patch.object(self.service, "handle", wraps=self.service.handle) as spy:
            out = await self.invoke_async("act", view | sec_lab.CLICK | dict(focus_policy="bogus"))
            spy.assert_not_called()
        self.assertEqual((out["status"], out["code"], out["effect"]), ("cancelled", "ARGUMENTS", "none"))
        self.assertEqual(out["data"]["field"], "focus_policy")
        self.assertNotIn("bogus", json.dumps(out, ensure_ascii=False))

    async def test_fill_credential_still_locks_require_focused_through_cli_invoke(self):
        target = dict(sec_lab.TARGET, exe_path=sec_lab.FIXTURE_EXE)
        uia_obs = dict(target, dpi=96, bounds=[0, 0, 160, 120], client=[0, 0, 160, 120],
                       focused=False, uia=[], nodes=[], uia_available=True, truncated=False)
        self.fg.return_value = 22
        self.idle_ms = 5000
        with patch.object(workers, "bind_window", return_value=target), \
                patch.object(workers, "confirm", return_value="confirm-tok"), \
                patch.object(self.service, "_ensure_panel", return_value=None):
            for policy in ("keep_background", "auto_when_idle", "require_focused"):
                self.service.gate.frozen = False
                self.service.sensitive_owner = None
                sid = await self.window(dynamic=False)
                with patch.object(workers, "inspect_window", return_value=uia_obs):
                    seen = (await self.call("observe", sid=sid, mode="uia"))["data"]
                out = await self.invoke_async(
                    "act",
                    dict(
                        sid=sid,
                        rev=seen["rev"],
                        expect=seen["result_ref"],
                        op_id=schema.uid(),
                        steps=[schema.CREDENTIAL],
                        alias="cred://demo",
                        focus_policy=policy,
                    ),
                )
                self.denied(out, "not_allowed")
                self.assertEqual(out["data"]["focus_policy"], "require_focused")


class CliInvokeSequenceEndToEnd(unittest.IsolatedAsyncioTestCase):
    asyncSetUp = modal_lab.Isolated.asyncSetUp
    mock = modal_lab.Isolated.mock
    dialogs = modal_lab.Isolated.dialogs
    advance = modal_lab.Isolated.advance
    args = modal_lab.Isolated.args
    call = modal_lab.Isolated.call
    open_modal = modal_lab.Isolated.open_modal
    folder = modal_lab.Isolated.folder
    live_process = modal_lab.Isolated.live_process

    def invoke_service(self, loop, method, args):
        def bridge_call(req, cancel=None):
            return asyncio.run_coroutine_threadsafe(self.svc.handle(roundtrip_frame(req)), loop).result(timeout=10)

        with patch.object(cli, "call", side_effect=bridge_call):
            return cli.invoke(method, args)

    async def invoke_async(self, method, args):
        loop = asyncio.get_running_loop()
        return await asyncio.to_thread(self.invoke_service, loop, method, args)

    async def test_ordinary_window_sequence_end_to_end_via_cli_invoke(self):
        self.classes[60] = "Canvas"
        self.snapshot.return_value = dict(ok=True, nodes=[])
        view = await self.args()
        out = await self.invoke_async(
            "act",
            view | dict(
                steps=["sequence"],
                sequence=[hotkey("Control", "z"), hotkey("Return")],
                focus_policy="require_focused",
            ),
        )
        self.assertEqual(out["code"], "OK", out)
        self.assertEqual(out["data"]["completed_prefix"], 2)
        self.assertTrue(out["data"]["readback_required"])
        self.assertFalse(out["data"]["auto_replay"])
        commands = [c.args[1] for c in self.keys.call_args_list]
        self.assertEqual([c["keys"] for c in commands], [["Ctrl", "Z"], ["Enter"]])
        self.assertTrue(all(c["ordinary_window"] is True for c in commands))

        # Same op_id retry via cli.invoke must replay cached receipt with 0 extra key sends.
        replay = await self.invoke_async(
            "act",
            view | dict(
                steps=["sequence"],
                sequence=[hotkey("Ctrl", "Z"), hotkey("Enter")],
                focus_policy="require_focused",
            ),
        )
        self.assertEqual(replay["code"], "OK", replay)
        self.assertEqual(self.keys.call_count, 2)

        # Standalone Enter, Tab, Backspace on ordinary window also pass through cli.invoke.
        for chord in (("Enter",), ("Tab",), ("Backspace",)):
            step_view = await self.args()
            res = await self.invoke_async("act", step_view | dict(steps=["sequence"], sequence=[hotkey(*chord)]))
            self.assertEqual(res["code"], "OK", (chord, res))

    async def test_unidentified_window_cannot_use_ordinary_sequence(self):
        view = await self.args()
        self.classes[21] = ""
        out = await self.invoke_async(
            "act", view | dict(steps=["sequence"], sequence=[hotkey("Ctrl", "Z")], focus_policy="auto_when_idle"),
        )
        self.assertEqual((out["status"], out["code"], out["effect"]), ("cancelled", "INVALID_FRAME", "none"), out)
        self.keys.assert_not_called()
        self.write.assert_not_called()

    async def test_modal_32770_still_rejects_ordinary_sequence_via_cli_invoke(self):
        sid = (await self.open_modal())["data"]["modal_sid"]
        self.keys.reset_mock()
        self.write.reset_mock()
        for items in ([hotkey("Enter")], [hotkey("Ctrl", "Z"), hotkey("Enter")]):
            view = await self.args(sid)
            out = await self.invoke_async("act", view | dict(steps=["sequence"], sequence=items))
            self.assertEqual((out["status"], out["code"], out["effect"]), ("cancelled", "INVALID_FRAME", "none"), out)
            self.assertIsNone(self.svc.ledger.get(digest(view["op_id"])))
        self.keys.assert_not_called()
        self.write.assert_not_called()

        # Verified uia_set_value -> Enter on #32770 continues to work via cli.invoke.
        self.folder()
        self.live_process()

        def confirm(*_):
            self.input.last_meta = dict(input_stamp=8, confirmation=True)
            self.closed = True
            return True

        self.keys.side_effect = confirm
        out = await self.invoke_async(
            "act",
            (await self.args(sid)) | dict(steps=["sequence"], sequence=[modal_lab.SET, hotkey("Enter")]),
        )
        self.assertEqual((out["code"], out["last_verified"]), ("OK", "dialog_closed"), out)
        self.keys.assert_called_once()
        self.assertFalse(self.keys.call_args.args[1]["ordinary_window"])


class StdioMcpEndToEnd(unittest.IsolatedAsyncioTestCase):
    asyncSetUp = modal_lab.Isolated.asyncSetUp
    mock = modal_lab.Isolated.mock
    dialogs = modal_lab.Isolated.dialogs
    advance = modal_lab.Isolated.advance
    args = modal_lab.Isolated.args
    call = modal_lab.Isolated.call
    open_modal = modal_lab.Isolated.open_modal
    folder = modal_lab.Isolated.folder
    live_process = modal_lab.Isolated.live_process

    async def test_real_stdio_mcp_subprocess_list_tools_focus_policy_and_sequence(self):
        self.classes[60] = "Canvas"
        self.snapshot.return_value = dict(ok=True, nodes=[])
        loop = asyncio.get_running_loop()
        with TemporaryDirectory(prefix="wp-stdio-mcp-") as tmp:
            bridge = _IsolatedPipeBridge(self.svc, loop, tmp)
            bridge.start()
            try:
                env = os.environ | {
                    "LOCALAPPDATA": tmp,
                    "APPDATA": tmp,
                    "WINPILOT_DATA_DIR": tmp,
                    "WP_LIVE": "0",
                    "PYTHONDONTWRITEBYTECODE": "1",
                }
                proc = subprocess.Popen(
                    [sys.executable, "-B", "-m", "winpilot", "--mcp"],
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    cwd=str(WP_ROOT),
                    env=env,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                )
                try:
                    def send_only(msg):
                        proc.stdin.write((json.dumps(msg, ensure_ascii=False) + "\n").encode("utf-8"))
                        proc.stdin.flush()

                    def rpc_sync(msg):
                        send_only(msg)
                        line = proc.stdout.readline()
                        assert line, "MCP server closed stdout unexpectedly"
                        if msg["method"] == "tools/list":
                            # Include JSON-RPC framing, the echoed request ID and the line ending.
                            self.assertLessEqual(len(line), 13500)
                        return json.loads(line.decode("utf-8"))

                    async def rpc(msg):
                        return await asyncio.to_thread(rpc_sync, msg)

                    init = await rpc({
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "initialize",
                        "params": {
                            "protocolVersion": "2024-11-05",
                            "capabilities": {},
                            "clientInfo": {"name": "stdio-mcp-test", "version": "1.0"},
                        },
                    })
                    self.assertIn("result", init)
                    send_only({"jsonrpc": "2.0", "method": "notifications/initialized"})

                    # 1) tools/list payload size <= 13500 bytes.
                    listed = await rpc({"jsonrpc": "2.0", "id": schema.uid(), "method": "tools/list", "params": {}})
                    wire = json.dumps(listed["result"]["tools"], ensure_ascii=False, separators=(",", ":")).encode("utf-8")
                    self.assertLessEqual(len(wire), 13500)
                    self.assertEqual([t["name"] for t in listed["result"]["tools"]],
                                     ["session", "observe", "extract", "act", "stop"])

                    act = next(t["inputSchema"] for t in listed["result"]["tools"] if t["name"] == "act")
                    for tool in listed["result"]["tools"]:
                        Draft202012Validator.check_schema(tool["inputSchema"])
                    validator = Draft202012Validator(act)
                    # Discovery is a superset; press remains web-only at dispatch.
                    for args in (
                        dict(BASE, **sec_lab.CLICK),
                        dict(BASE, steps=["press"], key="Enter"),
                        dict(BASE, steps=["key_hold"], key="W", duration_ms=150),
                        seq_args(hotkey("Ctrl", "Z"), hotkey("Enter")),
                    ):
                        for policy in schema.FOCUS_POLICIES:
                            self.assertTrue(validator.is_valid(dict(args, focus_policy=policy)), args)
                        for bad in ("bogus", "", None, 1, True, []):
                            self.assertFalse(validator.is_valid(dict(args, focus_policy=bad)), args)

                    async def call_tool(req_id, name, arguments):
                        resp = await rpc({
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "method": "tools/call",
                            "params": {"name": name, "arguments": arguments},
                        })
                        return json.loads(resp["result"]["content"][0]["text"])

                    # 2) Client-side rejections via real stdio MCP tools/call (zero service hits).
                    for req_id, bad_args in (
                        (3, dict(BASE, **sec_lab.CLICK, focus_policy="bogus")),
                        (4, seq_args(hotkey("Ctrl", "NOTAKEY"))),
                        (5, seq_args(hotkey("Alt", "F4"))),
                        (6, seq_args(hotkey("Ctrl", "Z"), ordinary_window=True)),
                    ):
                        payload = await call_tool(req_id, "act", bad_args)
                        self.assertEqual((payload["status"], payload["code"], payload["effect"]),
                                         ("cancelled", "ARGUMENTS", "none"), payload)
                        blob = json.dumps(payload, ensure_ascii=False)
                        self.assertNotIn("bogus", blob)
                        self.assertNotIn("NOTAKEY", blob)

                    # 3) Open an ordinary window session from the MCP child so session.peer matches.
                    opened = await call_tool(10, "session", dict(op="open", target="window", hwnd=21))
                    self.assertEqual(opened["code"], "OK", opened)
                    mcp_sid = opened["sid"]

                    obs = await call_tool(11, "observe", dict(sid=mcp_sid, mode="uia", uia_view="focus"))
                    self.assertEqual(obs["code"], "OK", obs)
                    view = dict(sid=mcp_sid, rev=obs["data"]["rev"], expect=obs["data"]["result_ref"])

                    # 4) Ordinary window sequence [Ctrl+Z, Enter] with focus_policy succeeds end-to-end.
                    seq_ok = await call_tool(
                        12,
                        "act",
                        view | dict(
                            op_id=schema.uid(),
                            steps=["sequence"],
                            sequence=[hotkey("Ctrl", "Z"), hotkey("Enter")],
                            focus_policy="require_focused",
                        ),
                    )
                    self.assertEqual(seq_ok["code"], "OK", seq_ok)
                    self.assertEqual(seq_ok["data"]["completed_prefix"], 2)
                    self.assertEqual(seq_ok["data"]["focus_policy"], "require_focused")

                    # 5) Window focus_policy values reach Service via real stdio MCP tools/call.
                    orig_fg = self.foreground.side_effect
                    self.foreground.side_effect = None
                    self.foreground.return_value = 999
                    try:
                        for req_id, policy in ((13, "keep_background"), (14, "require_focused")):
                            obs_p = await call_tool(req_id * 10, "observe", dict(sid=mcp_sid, mode="uia", uia_view="focus"))
                            view_p = dict(sid=mcp_sid, rev=obs_p["data"]["rev"], expect=obs_p["data"]["result_ref"])
                            denied = await call_tool(
                                req_id,
                                "act",
                                view_p | dict(
                                    op_id=schema.uid(),
                                    steps=["activate_window"],
                                    hwnd=21,
                                    focus_policy=policy,
                                ),
                            )
                            self.assertEqual(denied["code"], "WINDOW_NOT_FOCUSED", (policy, denied))
                            self.assertEqual(denied["data"]["focus_policy"], policy)
                    finally:
                        self.foreground.side_effect = orig_fg

                    obs_auto = await call_tool(150, "observe", dict(sid=mcp_sid, mode="uia", uia_view="focus"))
                    view_auto = dict(sid=mcp_sid, rev=obs_auto["data"]["rev"], expect=obs_auto["data"]["result_ref"])
                    auto_ok = await call_tool(
                        15,
                        "act",
                        view_auto | dict(
                            op_id=schema.uid(),
                            steps=["hotkey"],
                            keys=["Home"],
                            focus_policy="auto_when_idle",
                        ),
                    )
                    self.assertEqual(auto_ok["code"], "OK", auto_ok)
                    self.assertEqual(auto_ok["data"]["focus_policy"], "auto_when_idle")

                    # 6) Same window reclassified as #32770 rejects standalone Enter on the server.
                    self.classes[21] = "#32770"
                    self.keys.reset_mock()
                    obs3 = await call_tool(160, "observe", dict(sid=mcp_sid, mode="uia", uia_view="focus"))
                    view3 = dict(sid=mcp_sid, rev=obs3["data"]["rev"], expect=obs3["data"]["result_ref"])
                    modal_denied = await call_tool(
                        16,
                        "act",
                        view3 | dict(op_id=schema.uid(), steps=["sequence"], sequence=[hotkey("Enter")]),
                    )
                    self.assertEqual((modal_denied["status"], modal_denied["code"], modal_denied["effect"]),
                                     ("cancelled", "INVALID_FRAME", "none"), modal_denied)
                    self.keys.assert_not_called()

                    proc.stdin.close()
                    rc = await asyncio.to_thread(proc.wait, 15)
                    stderr = proc.stderr.read()
                    self.assertEqual(rc, 0, f"unexpected rc={rc}, stderr={stderr!r}")
                    self.assertEqual(stderr, b"", f"unexpected stderr={stderr!r}")
                finally:
                    if proc.poll() is None:
                        proc.kill()
                        proc.wait(timeout=5)
                    for stream in (proc.stdin, proc.stdout, proc.stderr):
                        if stream is not None:
                            with closing(stream):
                                pass

                # 7) Also verify plain JSON Lines CLI (`python -B -m winpilot --jsonl`) against the same bridge.
                self.classes[21] = "Fixture"
                cli_proc = subprocess.Popen(
                    [sys.executable, "-B", "-m", "winpilot", "--jsonl"],
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    cwd=str(WP_ROOT),
                    env=env,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                )
                try:
                    def jsonl_sync(method, params):
                        line = (json.dumps({"method": method, "params": params}, ensure_ascii=False) + "\n").encode("utf-8")
                        cli_proc.stdin.write(line)
                        cli_proc.stdin.flush()
                        out_line = cli_proc.stdout.readline()
                        assert out_line, "CLI process closed stdout unexpectedly"
                        return json.loads(out_line.decode("utf-8"))

                    async def jsonl(method, params):
                        return await asyncio.to_thread(jsonl_sync, method, params)

                    bad_cli = await jsonl("act", dict(BASE, **sec_lab.CLICK, focus_policy="bogus"))
                    self.assertEqual((bad_cli["status"], bad_cli["code"]), ("cancelled", "ARGUMENTS"), bad_cli)

                    opened_cli = await jsonl("session", dict(op="open", target="window", hwnd=21))
                    self.assertEqual(opened_cli["code"], "OK", opened_cli)
                    cli_sid = opened_cli["sid"]

                    obs_cli = await jsonl("observe", dict(sid=cli_sid, mode="uia", uia_view="focus"))
                    cli_view = dict(sid=cli_sid, rev=obs_cli["data"]["rev"], expect=obs_cli["data"]["result_ref"])
                    seq_cli = await jsonl(
                        "act",
                        cli_view | dict(
                            op_id=schema.uid(),
                            steps=["sequence"],
                            sequence=[hotkey("Ctrl", "Z"), hotkey("Enter")],
                            focus_policy="require_focused",
                        ),
                    )
                    self.assertEqual(seq_cli["code"], "OK", seq_cli)
                    self.assertEqual(seq_cli["data"]["completed_prefix"], 2)

                    cli_proc.stdin.close()
                    rc2 = await asyncio.to_thread(cli_proc.wait, 15)
                    stderr2 = cli_proc.stderr.read()
                    self.assertEqual(rc2, 0, f"unexpected cli rc={rc2}, stderr={stderr2!r}")
                    self.assertEqual(stderr2, b"", f"unexpected cli stderr={stderr2!r}")
                finally:
                    if cli_proc.poll() is None:
                        cli_proc.kill()
                        cli_proc.wait(timeout=5)
                    for stream in (cli_proc.stdin, cli_proc.stdout, cli_proc.stderr):
                        if stream is not None:
                            with closing(stream):
                                pass
            finally:
                bridge.stop()
