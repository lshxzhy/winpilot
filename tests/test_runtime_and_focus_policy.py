"""WinPilot 1B. Real service/ledger/guards, simulated foreground, clock and native pipe."""
from hashlib import sha256
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from winpilot.contract.content import split_content
from winpilot.contract.schema import BeforeSend, CREDENTIAL, PROTOCOL, enrich_reply, envelope, tick
from winpilot.core import service, workers
from winpilot.native import bridge
from tests import _view_harness as lab


class Policies(unittest.IsolatedAsyncioTestCase):
    call = lab.Security.call
    window = lab.Security.window
    observe = lab.Security.observe

    async def asyncSetUp(self):
        await lab.Security.asyncSetUp(self)
        self.sid = await self.window(dynamic=True)
        self.input = self.service.native.input
        self.enterContext(patch.object(self.input, "send", workers.InputV2.send.__get__(self.input)))
        self.enterContext(patch.object(workers, "STOP_EVENT", "Local\\Test." + lab.uid()))
        self.fg = self.enterContext(patch("win32gui.GetForegroundWindow", return_value=22))
        self.enterContext(patch("win32gui.WindowFromPoint", return_value=21))
        self.enterContext(patch("win32gui.GetAncestor", return_value=21))
        self.allowed = self.enterContext(patch.object(workers, "_foreground_allows_auto_focus", return_value=True))
        self.activation = self.enterContext(patch.object(workers, "_try_focus_window", side_effect=self.activate))
        self.idle_ms = 3000
        self.enterContext(patch.object(workers, "tick", return_value=10000))
        self.clock = self.enterContext(patch.object(workers._USER32, "GetLastInputInfo", side_effect=self.idle))
        proof = lab.frame(2, "A", "bg")
        proof["regions"] = proof["regions"][:1]
        self.capture = self.enterContext(patch.object(workers.frame_pool, "capture", return_value=proof))
        self.pipe = self.enterContext(patch.object(workers, "worker", side_effect=self.exchange))
        self.enterContext(patch.object(workers, "NS", ""))
        self.writes = []

    def idle(self, ptr):
        ptr._obj.stamp = (10000 - self.idle_ms) % 2**32
        return True

    def activate(self, hwnd):
        self.fg.return_value = hwnd
        return True

    def exchange(self, part, *, command, permit, timeout):
        self.assertEqual(part, "Input")
        self.assertNotIn("focus_policy", command)
        permit()
        self.writes.append(command["op"])
        return dict(ok=True, verified=True, held_keys_empty=True, in_flight_cleared=True, release_error=0)

    async def act(self, args, policy, action=lab.CLICK):
        # v1 clients prevalidate a closed schema. Exercise the daemon's raw
        # transport extension without mutating the shared client schema.
        request = envelope("act", args | action)
        request["params"]["focus_policy"] = policy
        return await self.service.handle(request)

    def denied(self, result, stage, code="WINDOW_NOT_FOCUSED"):
        self.assertEqual(result["code"], code, result)
        self.assertEqual(result["data"]["focus_stage"], stage)
        self.assertTrue(result["data"]["stage_reason"])
        self.assertEqual(result["data"]["transport_state"], "not_sent")
        self.assertFalse(self.writes or self.service.ledger.pending())
        self.activation.assert_not_called()
        self.capture.assert_not_called()
        self.pipe.assert_not_called()

    async def test_default_yields_at_2999_and_if_clock_unavailable(self):
        self.idle_ms = 2999
        for available in (True, False):
            if not available:
                self.clock.side_effect = None
                self.clock.return_value = False
            out = await self.call("act", **await self.observe(self.sid), **lab.CLICK)
            self.denied(out, "human_active_foreground", "HUMAN_ACTIVE_FOREGROUND")
            self.assertEqual(out["data"]["focus_policy"], "auto_when_idle")

    async def test_new_input_during_bind_yields_even_when_foreground_is_unchanged(self):
        def idle_then_busy(ptr):
            result = self.idle(ptr)
            self.idle_ms = 0
            return result

        self.clock.side_effect = idle_then_busy
        result = await self.call("act", **await self.observe(self.sid), **lab.CLICK)
        self.denied(result, "human_active_foreground", "HUMAN_ACTIVE_FOREGROUND")

    async def test_exactly_3000_rebinds_then_proves_and_retires_old_view(self):
        args = await self.observe(self.sid)
        events = []

        def bind(hwnd):
            events.append(("bind", hwnd))
            return lab.TARGET

        def switch(hwnd):
            events.append(("switch", hwnd))
            return self.activate(hwnd)

        self.activation.side_effect = switch
        with patch.object(workers, "bind_window", side_effect=bind):
            out = await self.act(args, "auto_when_idle")
        self.assertEqual(out["code"], "OK", out)
        self.assertEqual(events[-2:], [("switch", 21), ("bind", 21)])
        self.assertEqual(self.writes, ["mouse"])
        self.assertTrue(out["data"]["activated"] and out["data"]["rebind"] and out["data"]["reobserve"])
        replay = await self.call("act", **args, **lab.CLICK)
        self.assertEqual(replay["code"], "OK", replay)
        self.assertEqual(self.writes, ["mouse"])
        self.activation.assert_called_once()
        with patch.object(self.service, "bind_uia", return_value=lab.TARGET) as rebind:
            new = await self.observe(self.sid, 3)
        rebind.assert_called_once()
        self.assertNotEqual(new["expect"], args["expect"])
        self.assertFalse(self.service.sessions[self.sid].rebind)

    async def test_sequence_identity_and_credential_never_auto_activate(self):
        for cmd in (dict(op="hotkey", sequence_identity="bound"), dict(op=CREDENTIAL)):
            for policy in workers.FOCUS_POLICIES:
                with self.assertRaisesRegex(BeforeSend, "^WINDOW_NOT_FOCUSED$"):
                    self.input.send(lab.TARGET, dict(cmd, focus_policy=policy), lambda: None, tick() + 3000)
                self.assertEqual(self.input.last_meta["focus_stage"], "not_allowed")
                self.assertEqual(self.input.last_meta["focus_policy"], "require_focused")
        self.clock.assert_not_called()
        self.activation.assert_not_called()
        self.pipe.assert_not_called()
        self.assertFalse(self.writes)

    async def test_no_direct_or_keyboard_write_without_new_point_proof(self):
        for command in (dict(op="mouse", action="click"), dict(op="hotkey", keys=["Home"])):
            self.fg.return_value = 22
            with self.assertRaisesRegex(BeforeSend, "^OBSERVE_REQUIRED$"):
                self.input.send(lab.TARGET, command, lambda: None, tick() + 3000)
            self.assertTrue(self.input.last_meta["activated"] and self.input.last_meta["rebind"])
            self.assertFalse(self.writes)

    async def test_no_switch_policies_block_background_mouse_activation_and_uia(self):
        for policy in ("keep_background", "require_focused"):
            for action in (lab.CLICK, dict(steps=["activate_window"], hwnd=21),
                           dict(steps=["uia_invoke"], uia_ref="a"*64)):
                out = await self.act(await self.observe(self.sid), policy, action)
                self.denied(out, "not_allowed")
                self.assertEqual(out["data"]["focus_policy"], policy)
                projected, _ = split_content(enrich_reply("act", action, out))
                self.assertEqual(projected["data"]["focus_stage"], "not_allowed")
                self.assertEqual(projected["meta"], out["meta"])
        self.clock.assert_not_called()

    async def test_already_focused_retains_guards_for_all_policies(self):
        self.fg.return_value = 21
        for policy in workers.FOCUS_POLICIES:
            out = await self.act(await self.observe(self.sid), policy)
            self.assertEqual(out["code"], "OK", out)
            self.assertEqual(out["data"]["focus_policy"], policy)
        self.clock.assert_not_called()
        self.activation.assert_not_called()
        self.assertEqual(self.capture.call_count, 3)
        self.assertEqual(self.writes, ["mouse"]*3)

    async def test_protect_both_windows_and_abort_on_user_switch(self):
        for protected in (21, 22):
            self.allowed.side_effect = lambda hwnd: hwnd != protected
            result = await self.call("act", **await self.observe(self.sid), **lab.CLICK)
            self.denied(result, "not_allowed")
        self.allowed.side_effect = None
        self.fg.side_effect = [22, 22, 23]
        result = await self.call("act", **await self.observe(self.sid), **lab.CLICK)
        self.denied(result, "not_allowed")
        self.assertEqual(result["data"]["stage_reason"], "foreground_changed")

    async def test_changed_identity_after_switch_never_reaches_worker(self):
        def bind(hwnd):
            if self.fg.return_value == 21:
                return dict(lab.TARGET, pid=9)
            return lab.TARGET

        with patch.object(workers, "bind_window", side_effect=bind):
            result = await self.call("act", **await self.observe(self.sid), **lab.CLICK)
        self.assertEqual(result["code"], "TARGET_CHANGED", result)
        self.assertTrue(result["data"]["rebind"] and result["data"]["activated"])
        self.assertFalse(self.writes or self.service.ledger.pending())
        self.pipe.assert_not_called()

    async def test_scaled_source_only_cannot_authorize_old_coordinates_after_switch(self):
        image = lab.frame(1, "A", "bg") | dict(width=160, height=120, capture_scale=.5,
                                              region_sha256="a"*64, screen=dict(x=0, y=0))
        image.pop("regions")
        with patch.object(workers, "inspect_window", return_value=image):
            seen = (await self.call("observe", sid=self.sid, mode="frame"))["data"]
        self.capture.return_value = dict(image, source_100ns=2, regions=[])
        result = await self.call("act", sid=self.sid, rev=seen["rev"], expect=seen["result_ref"],
                                 op_id=lab.uid(), **lab.CLICK)
        self.assertEqual(result["code"], "OBSERVE_REQUIRED", result)
        self.assertTrue(result["data"]["activated"] and result["data"]["reobserve"])
        self.assertTrue(self.service.sessions[self.sid].rebind)
        self.assertFalse(self.writes or self.service.ledger.pending())

    async def test_invalid_policy_and_unrelated_field_fail_closed(self):
        args = await self.observe(self.sid)
        for extra in ({"focus_policy": "always"}, {"focus_policy": None},
                      {"focus_policy": "keep_background", "other": 1}):
            req = envelope("act", args | lab.CLICK)
            req["params"].update(extra)
            result = await self.service.handle(req)
            self.assertEqual(result["code"], "INVALID_FRAME")
            self.assertEqual(result["meta"]["service_build"], service.BUILD)
        self.activation.assert_not_called()
        self.pipe.assert_not_called()

    async def test_versions_on_status_probe_actions_and_errors(self):
        self.fg.return_value = 21
        with patch.object(workers, "_last_native_build", "unknown"), \
                patch.object(service, "inventory", return_value={"channel": "msedge", "installed": False, "trusted": False, "denied": False}):
            for args in (dict(op="status"), dict(op="status", sid=self.sid), dict(op="probe")):
                result = await self.call("session", **args)
                self.assertEqual(result["code"], "OK", result)
                self.versions(result, "unknown")
            args = await self.observe(self.sid)
            result = await self.call("act", **args, **lab.CLICK)
            self.assertEqual(result["code"], "OK", result)
            self.versions(result, "unknown")
            stale = await self.call("act", **dict(args, op_id=lab.uid(), rev=99), **lab.CLICK)
            self.assertNotEqual(stale["code"], "OK")
            self.versions(stale, "unknown")

    async def test_service_build_matches_package_version(self):
        from winpilot._version import __version__
        self.assertEqual(service.BUILD, __version__)

    async def test_activated_refusal_on_non_dynamic_window_clears_uia_refs(self):
        sid = await self.window(dynamic=False)
        session = self.service.sessions[sid]
        uia_obs = dict(lab.TARGET, dpi=96, bounds=[0, 0, 160, 120], client=[0, 0, 160, 120],
                       focused=False, uia=[], nodes=[], uia_available=True, truncated=False)
        with patch.object(workers, "inspect_window", return_value=uia_obs):
            seen = (await self.call("observe", sid=sid, mode="uia"))["data"]
        session.uia_target = dict(lab.TARGET)
        session.uia_refs = frozenset({"a" * 64})
        with patch.object(workers, "inspect_window", return_value=uia_obs), \
                patch.object(self.service, "bind_uia", side_effect=AssertionError) as bind_uia:
            out = await self.call("act", sid=sid, rev=seen["rev"], expect=seen["result_ref"],
                                  op_id=lab.uid(), **lab.CLICK)
        self.assertEqual(out["code"], "OBSERVE_REQUIRED", out)
        self.assertTrue(out["data"]["activated"] and out["data"]["rebind"] and out["data"]["reobserve"])
        self.assertTrue(session.rebind)
        self.assertFalse(session.uia_refs or session.result or session.signature)
        bind_uia.assert_not_called()
        self.assertFalse(self.writes or self.service.ledger.pending())

    async def test_already_foreground_region_changed_keeps_exact_stage_reason_without_refresh(self):
        self.fg.return_value = 21
        args = await self.observe(self.sid)
        with patch.object(self.service, "can_refresh_frame", return_value=False), \
                patch("win32gui.GetAncestor", return_value=22):
            out = await self.call("act", **args, **lab.CLICK)
        self.assertEqual(out["code"], "TARGET_REGION_CHANGED", out)
        self.assertEqual(out["data"]["focus_stage"], "region_changed")
        self.assertEqual(out["data"]["stage_reason"], "hit_test")
        self.assertFalse(self.writes or self.service.ledger.pending())

    async def test_window_extension_records_input_pool_native_build_in_service_meta(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        self.enterContext(patch.object(bridge, "HERE", root))
        self.enterContext(patch.object(bridge, "SOURCE_DIR", root))
        self.enterContext(patch.object(workers, "HERE", root))
        pool = SimpleNamespace(process=None, pid=None)
        files = {f"WinPilot{part}.exe": f"ext-{part}".encode() for part in ("Input", "Observe", "Watchdog")}

        def read_bytes(path):
            if path.name == "MANIFEST.json":
                hashes = {name: sha256(raw).hexdigest() for name, raw in files.items()}
                return json.dumps(dict(protocol=2, version="2.0.0", sha256=hashes)).encode()
            return files[path.name]

        def fake_activate(target, *, permit, deadline_ms):
            bridge.verify()
            bridge.verify()
            pool.process = Mock(pid=46)
            pool.pid = 46
            return dict(ok=True, activated=True, sent=1, verified=True,
                        held_keys_empty=True, in_flight_cleared=True, release_error=0)

        args = await self.observe(self.sid)
        with patch.object(workers, "_last_native_build", "unknown"), \
                patch.dict(os.environ, WINPILOT_MCP_NATIVE_PERSISTENT="1"), \
                patch.dict(bridge._workers, Input=pool), \
                patch.object(Path, "read_bytes", read_bytes), \
                patch.object(workers, "check_activation"), \
                patch.object(self.service, "bind_uia", return_value=dict(lab.TARGET, identity="id-1")), \
                patch.object(self.service.native.bridge, "activate_window", side_effect=fake_activate):
            out = await self.call("act", **args, steps=["activate_window"], hwnd=21)
            expected = workers._build_id(bridge.verify())
            self.assertEqual(out["code"], "OK", out)
            self.assertEqual(out["meta"]["native_build_id"], expected)
            status = await self.call("session", op="status", sid=self.sid)
            self.assertEqual(status["meta"]["native_build_id"], expected)

    def versions(self, result, expected):
        data = result["meta"]
        self.assertEqual(data["service_build"], service.BUILD)
        self.assertEqual(data["contract_version"], PROTOCOL["v"])
        self.assertEqual(data["native_build_id"], expected)


class NativeBuild(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        self.enterContext(patch.object(bridge, "HERE", root))
        self.enterContext(patch.object(bridge, "SOURCE_DIR", root))
        self.enterContext(patch.object(workers, "HERE", root))
        self.enterContext(patch.object(workers, "_last_native_build", "unknown"))
        self.manifest = {"version": "2.0.0", "sha256": {
            f"WinPilot{part}.exe": "a"*64 for part in ("Input", "Observe", "Watchdog")}}
        self.popen = self.enterContext(patch.object(workers.subprocess, "Popen"))

    def native_files(self):
        files = {key: key.encode() for key in self.manifest["sha256"]}

        def read_bytes(path):
            if path.name == "MANIFEST.json":
                hashes = {name: sha256(raw).hexdigest() for name, raw in files.items()}
                return json.dumps(dict(protocol=2, version="2.0.0", sha256=hashes)).encode()
            return files[path.name]

        self.enterContext(patch.object(Path, "read_bytes", read_bytes))
        return files

    def test_verified_is_not_loaded_and_pool_is_pinned_until_restart(self):
        self.enterContext(patch.object(bridge, "verify", return_value=self.manifest))
        self.enterContext(patch.dict(os.environ, WINPILOT_MCP_NATIVE_PERSISTENT="1"))
        pool = SimpleNamespace(process=None, pid=None)
        self.enterContext(patch.dict(bridge._workers, Input=pool))

        def start(*a, **kw):
            if pool.process is None:
                pool.process = Mock(pid=41)
                pool.pid = pool.process.pid
            return {"ok": True}

        self.enterContext(patch.object(bridge, "call_worker", side_effect=start))
        workers.executable("Input")
        self.assertEqual(workers.native_build_id(), "unknown")
        workers.worker("Input", command={"op": "mouse"})
        first = workers.native_build_id()
        self.assertRegex(first, "^sha256:[0-9a-f]{64}$")
        self.manifest["sha256"]["WinPilotInput.exe"] = "b"*64
        workers._last_native_build = "different-short-worker"
        workers.worker("Input", command={"op": "mouse"})
        self.assertEqual(workers.native_build_id(), first)
        pool.process = None
        workers.worker("Input", command={"op": "mouse"})
        self.assertNotEqual(workers.native_build_id(), first)
        self.popen.assert_not_called()

    def test_frame_and_framed_uia_pin_their_own_launch_manifest(self):
        # Exercise the actual launch verification, not a second
        # manifest read in status. No native process or observer is launched.
        pool = SimpleNamespace(process=None, pid=None)
        self.enterContext(patch.dict(bridge._workers, Observe=pool))
        self.enterContext(patch.dict(os.environ, WINPILOT_MCP_NATIVE_PERSISTENT="1"))
        self.enterContext(patch.object(workers.frame_pool, "_child", None))
        worker = Mock(pid=42)
        files = self.native_files()

        def capture():
            if workers.frame_pool._child is None:
                workers.executable("Observe")
                workers.frame_pool._child = SimpleNamespace(proc=worker)
            return {"ok": True}

        def bind():
            bridge.verify()
            pool.process, pool.pid = Mock(pid=43), 43
            return {"ok": True}

        workers.observe_call(capture, frame=True)
        first = workers.native_build_id()
        self.assertEqual(first, workers._build_id(bridge.verify()))
        files["WinPilotObserve.exe"] = b"new-build"
        workers.observe_call(bind)
        self.assertNotEqual(workers.native_build_id(), first)
        workers.observe_call(capture, frame=True)
        self.assertEqual(workers.native_build_id(), first)
        self.popen.assert_not_called()

    def test_one_shot_only_after_popen_not_on_failed_start(self):
        self.enterContext(patch.object(bridge, "verify", return_value=self.manifest))
        self.enterContext(patch.dict(os.environ, WINPILOT_MCP_NATIVE_PERSISTENT="0"))
        self.popen.side_effect = OSError("not started")
        with self.assertRaises(OSError):
            workers.worker("Observe", "--inspect")
        self.assertEqual(workers.native_build_id(), "unknown")
        self.popen.side_effect = None
        self.popen.return_value.wait.return_value = 0
        with patch.object(workers, "_exchange", return_value=b'{"ok":true}'):
            workers.worker("Observe", "--inspect")
        self.assertEqual(workers.native_build_id(), workers._build_id(self.manifest))
        self.assertNotEqual(workers.native_build_id(), "unknown")

    def test_frame_pool_error_after_spawn_still_pins_child_build(self):
        self.enterContext(patch.object(workers.frame_pool, "_child", None))
        worker = Mock(pid=44)
        files = self.native_files()
        calls = 0

        def capture():
            nonlocal calls
            calls += 1
            if workers.frame_pool._child is None:
                workers.executable("Observe")
                workers.frame_pool._child = SimpleNamespace(proc=worker)
                raise ValueError("NO_NEW_FRAME")
            return {"ok": True}

        with self.assertRaisesRegex(ValueError, "^NO_NEW_FRAME$"):
            workers.observe_call(capture, frame=True)
        first = workers.native_build_id()
        self.assertEqual(first, workers._build_id(bridge.verify()))
        files["WinPilotObserve.exe"] = b"changed-after-spawn"
        workers.observe_call(capture, frame=True)
        self.assertEqual(workers.native_build_id(), first)
        self.assertEqual(calls, 2)
        self.popen.assert_not_called()

    def test_extension_pool_launch_is_tracked_and_never_clobbered_by_input_worker(self):
        self.enterContext(patch.dict(os.environ, WINPILOT_MCP_NATIVE_PERSISTENT="1"))
        pool = SimpleNamespace(process=None, pid=None)
        self.enterContext(patch.dict(bridge._workers, Input=pool))
        files = self.native_files()

        def exchange(*args, **kwargs):
            if pool.process is None:
                pool.process = Mock(pid=45)
                pool.pid = pool.process.pid
            return {"ok": True, "activated": True, "sent": 1, "verified": True}

        pool.call = exchange

        def fake_extension():
            # Watchdog and Input are distinct launches, not two halves of one check.
            bridge.verify()
            files["WinPilotInput.exe"] = b"second-launch"
            return bridge._line("Input", body={"op": "activate_window"})

        workers.bridge_call("Input", fake_extension)
        first = workers.native_build_id()
        self.assertEqual(first, workers._build_id(bridge.verify()))

        # An early local refusal before verify/spawn must not overwrite an unrelated build.
        workers._last_native_build = "sha256:" + "1" * 64
        workers.bridge_call("Input", lambda: {"ok": False, "code": "UIA_REF", "effect": "none"})
        self.assertEqual(workers.native_build_id(), "sha256:" + "1" * 64)

        # Subsequent InputV2 worker() reusing the extension-spawned resident process
        # must keep its pinned build and never clobber it to "unknown".
        files["WinPilotInput.exe"] = b"newer-on-disk-input"
        self.enterContext(patch.object(bridge, "call_worker", return_value={"ok": True}))
        workers.worker("Input", command={"op": "mouse"})
        self.assertEqual(workers.native_build_id(), first)
        self.popen.assert_not_called()

    def test_extension_refusal_after_verify_does_not_reuse_previous_dispatch_pid(self):
        self.native_files()
        self.enterContext(patch.dict(os.environ, WINPILOT_MCP_NATIVE_PERSISTENT="1"))
        pool = bridge._Worker("Input")
        self.enterContext(patch.dict(bridge._workers, Input=pool))
        pool.process = Mock(pid=47)
        pool.local.pid = pool.process.pid
        workers._resident_build(pool.process, "prior-input")
        workers._last_native_build = "last-observe"

        def refuse():
            bridge.verify()
            return {"ok": False, "code": "GUARD_EXIT", "effect": "none"}

        workers.bridge_call("Input", refuse)
        self.assertEqual(workers.native_build_id(), "last-observe")
        self.popen.assert_not_called()

    def test_one_shot_modal_tracks_candidates_but_not_failed_launch(self):
        self.native_files()
        self.enterContext(patch.dict(os.environ, WINPILOT_MCP_NATIVE_PERSISTENT="0"))
        modal = bridge.NativeBridge.modal_candidates
        self.popen.side_effect = OSError("not started")
        self.assertEqual(workers.observe_call(modal, lab.TARGET, set()), ([], None))
        self.assertEqual(workers.native_build_id(), "unknown")
        self.popen.side_effect = None
        rows = [{"hwnd": 31}, {"hwnd": 32}]
        with patch.object(bridge, "_finish", return_value=dict(ok=True, candidates=rows)):
            self.assertEqual(workers.observe_call(modal, lab.TARGET, set()), (rows, None))
        self.assertEqual(self.popen.call_count, 2)
        self.assertEqual(workers.native_build_id(), workers._build_id(bridge.verify()))
