"""Disposable Win32 host + two foreign canvases. Live mode uses real input on an idle desktop."""
from contextlib import closing, suppress
import ctypes
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

import win32api
import win32con as wc
import win32event
import win32gui as gui
import win32process

MSG = wc.WM_APP + 10


def fixture(role, host, name):
    user = ctypes.windll.user32
    user.SetProcessDpiAwarenessContext(ctypes.c_void_p(-4))
    downs = ups = keys = 0
    retire = False
    lose_focus = False

    def window(hwnd, msg, w, param):
        nonlocal downs, ups, keys, retire, lose_focus
        if msg == wc.WM_LBUTTONDOWN:
            gui.SetFocus(hwnd)
            downs += 1
            if retire:
                gui.DestroyWindow(hwnd)
            elif lose_focus:
                gui.SetFocus(host)
        elif msg == wc.WM_LBUTTONUP:
            ups += 1
        elif msg == wc.WM_KEYDOWN:
            keys += 1
        elif msg == MSG:
            return (downs, ups, keys)[w]
        elif msg == MSG + 1:
            gui.SetFocus(hwnd)
        elif msg == MSG + 2:
            retire = True
        elif msg == MSG + 3:
            gui.MoveWindow(hwnd, 0, 10, 210, 140, True)
        elif msg == MSG + 4:
            gui.SetCapture(hwnd)
        elif msg == MSG + 5:
            gui.ReleaseCapture()
        elif msg == MSG + 6:
            lose_focus = True
        elif msg == MSG + 7:
            return gui.CreateWindowEx(0, "EDIT", "", wc.WS_CHILD | wc.WS_VISIBLE | wc.ES_PASSWORD,
                                      30, 20, 120, 60, hwnd, 1, cls.hInstance, None)
        elif msg == wc.WM_DESTROY:
            gui.PostQuitMessage(0)
        else:
            return gui.DefWindowProc(hwnd, msg, w, param)
        return 0

    cls = gui.WNDCLASS()
    cls.hInstance = win32api.GetModuleHandle(None)
    cls.lpszClassName, cls.lpfnWndProc = name, window
    cls.hbrBackground = wc.COLOR_WINDOW + 1
    gui.RegisterClass(cls)
    child = role in ("a", "b")
    mask = 0 if child else wc.WS_EX_TOPMOST
    x, y = 120, 120
    if role == "cover":
        mask |= wc.WS_EX_NOACTIVATE
        x, y = gui.ClientToScreen(host, (0, 0))
    hwnd = gui.CreateWindowEx(mask, name, name, wc.WS_POPUP | wc.WS_CLIPCHILDREN,
                              x, y, 180 if role == "cover" else 480, 180, 0, 0, cls.hInstance, None)
    if child:
        gui.SetWindowLong(hwnd, wc.GWL_STYLE, wc.WS_CHILD)
        gui.SetParent(hwnd, host)
        # A is deliberately clipped at the host's left edge.
        gui.MoveWindow(hwnd, -16 if role == "a" else 240, 10, 210, 140, True)
    if role == "editor":
        edit = gui.CreateWindowEx(0, "EDIT", "", wc.WS_CHILD | wc.WS_VISIBLE | wc.ES_AUTOHSCROLL,
                                  10, 10, 400, 42, hwnd, 1, cls.hInstance, None)
    gui.ShowWindow(hwnd, wc.SW_SHOWNOACTIVATE if child or role == "cover" else wc.SW_SHOW)
    if role in ("host", "editor"):
        with suppress(gui.error):
            gui.SetForegroundWindow(hwnd)
        gui.SetFocus(edit if role == "editor" else hwnd)
    gui.UpdateWindow(hwnd)
    def watch_parent():
        os.read(0, 1)
        if gui.IsWindow(hwnd):
            gui.PostMessage(hwnd, wc.WM_CLOSE, 0, 0)

    threading.Thread(target=watch_parent, daemon=True).start()
    print(hwnd, os.getpid(), flush=True)
    gui.PumpMessages()


if __name__ == "__main__" and sys.argv[1:2] == ["fixture"]:
    fixture(sys.argv[2], int(sys.argv[3]), sys.argv[4])
    sys.exit()


# The fixture subprocess only imports Win32, never a coordinator or a worker.
from winpilot.contract.schema import BeforeSend, envelope, tick, uid  # noqa: E402
from winpilot.core import service, workers  # noqa: E402
from winpilot.native import bridge  # noqa: E402

CLICK = dict(action="click", coord_space="client_physical", x=60, y=64)


def message(hwnd, offset=0, index=0):
    return gui.SendMessageTimeout(hwnd, MSG + offset, index, 0, wc.SMTO_ABORTIFHUNG, 500)[1]


def counts(hwnd):
    return tuple(message(hwnd, index=i) for i in range(3))


def build(root):
    script = Path(__file__).resolve().parents[1] / "scripts" / "build_native.ps1"
    subprocess.run([shutil.which("pwsh") or "powershell", "-NoProfile", "-ExecutionPolicy", "Bypass",
                    "-File", script, "-OutputDir", str(root)],
                   check=True, timeout=45, creationflags=subprocess.CREATE_NO_WINDOW)


class SurfaceContract(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        from tests import _view_harness as lab
        # The synthetic coordinator never owns a session-wide stop.
        self.enterContext(patch.object(service.NativeChannel, "stop", return_value={"ok": True}))
        await lab.Security.asyncSetUp(self)
        self.call = lab.Security.call.__get__(self)
        self.sid = await lab.Security.window(self, dynamic=True)
        self.enterContext(patch.object(workers, "surface_snapshot", return_value=[
            dict(child_hwnd=i, child_pid=100, child_start_ticks=123, rect=[i, 0, i+40, 40])
            for i in (11, 81)]))
        self.frames = self.enterContext(patch.object(workers, "inspect_window",
                                                      side_effect=[lab.frame(i, "A", "B") for i in range(1, 9)]))

    async def observe(self):
        data = (await self.call("observe", sid=self.sid, mode="frame",
                                regions=[[0, 0, 40, 40], [80, 0, 40, 40]]))["data"]
        self.assertNotIn("child_pid", str(data["surfaces"]))
        return dict(sid=self.sid, rev=data["rev"], expect=data["surfaces"][0]["surface_ref"],
                    op_id=uid(), steps=["mouse"], **(CLICK | dict(x=20, y=20)))

    async def test_tokens_are_bound_to_view_geometry_and_expiry(self):
        old = await self.observe()
        new = await self.observe()
        self.assertNotEqual(old["expect"], new["expect"])
        out = await self.call("act", **old)
        self.assertEqual(out["code"], "STALE_OR_UNVERIFIED")
        session = self.service.sessions[self.sid]
        session.geometry_rev += 1
        self.assertEqual((await self.call("act", **new))["code"], "STALE_OR_UNVERIFIED")
        current = await self.observe()
        session.freshness["captured_t0_ms"] -= 30001
        self.assertEqual((await self.call("act", **current))["code"], "FRAME_EXPIRED")
        self.send.assert_not_called()

    async def test_guard_partial_never_confirms_as_a_modal_handoff(self):
        def stopped(native, command, permit, deadline):
            self.assertEqual(command["surface"]["child_hwnd"], 11)
            writer = self.service.native.input
            writer.last_code = "FOCUS"
            writer.last_meta = dict(first_reason="FOCUS", keys_released=True, stage="hold", sent=3,
                                    downs=1, ups=1, release=1, release_error=0, raw="not public")
            return False

        self.send.side_effect = stopped
        args = await self.observe()
        out = await self.call("act", **args)
        self.assertEqual((out["status"], out["effect"]), ("unknown", "possibly_written"))
        self.assertEqual(out["data"]["stage"], "hold")
        self.assertEqual(out["data"]["first_reason"], "FOCUS")
        self.assertNotIn("raw", out["data"])
        self.assertTrue(self.service.ledger.pending())
        self.assertEqual((await self.call("act", **args))["status"], "unknown")
        self.send.assert_called_once()

    def test_meta_projection_rejects_free_text_and_bool_counts(self):
        meta = workers._guard_meta(dict(stage="not a stage", sent=True, downs=1, ups=-1,
                                        release=0, text_state="verified", secret="echo",
                                        capabilities=dict(focus=True, hit="untrusted", child_pid=123)))
        self.assertEqual(meta, dict(downs=1, release=0, capabilities=dict(focus=True)))
        self.assertFalse(workers._refused_before_send(
            dict(ok=False, effect="none", sent=0, downs=0, ups=0, release=1), CLICK))


@unittest.skipUnless(os.getenv("WP_P1_LIVE") == "1" and not os.getenv("WINPILOT_NS"),
                     "requires an idle interactive Win32 desktop")
class Live(unittest.IsolatedAsyncioTestCase):
    @classmethod
    def setUpClass(cls):
        lab = Path(cls.enterClassContext(tempfile.TemporaryDirectory(prefix="wp-p1-")))
        build(lab)
        cls.enterClassContext(patch.object(bridge, "HERE", lab))
        cls.enterClassContext(patch.object(workers, "HERE", lab))
        cls.addClassCleanup(bridge.shutdown_workers)
        cls.addClassCleanup(workers.frame_pool.close)
        bridge.verify()
        lock = cls.enterClassContext(closing(win32event.CreateMutex(None, False, r"Local\WinPilot.DesktopFixtures.v1")))
        if win32event.WaitForSingleObject(lock, 0) not in (0, win32event.WAIT_ABANDONED):
            raise RuntimeError("DESKTOP_FIXTURES_BUSY")
        cls.addClassCleanup(win32event.ReleaseMutex, lock)
        workers._check_activation_idle()

    def spawn(self, role, host=0):
        proc = subprocess.Popen([sys.executable, "-B", __file__, "fixture", role, str(host), uid()],
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
                                creationflags=subprocess.CREATE_NO_WINDOW)

        def close():
            proc.stdin.close()
            if proc.poll() is None:
                try:
                    proc.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=2)
            proc.stdout.close()

        self.addCleanup(close)
        proc.hwnd, proc.owner = map(int, proc.stdout.readline().split())
        self.assertEqual(win32process.GetWindowThreadProcessId(proc.hwnd)[1], proc.owner)
        if role in ("host", "editor"):
            self.assertEqual(gui.GetForegroundWindow(), proc.hwnd, "fixture did not acquire foreground")
        return proc

    def canvases(self):
        root = self.spawn("host").hwnd
        a, b = self.spawn("a", root), self.spawn("b", root)
        self.assertNotEqual(a.owner, b.owner)
        message(root, 1)
        return root, a, b

    def send(self, native, op, **options):
        writer = workers.InputV2()
        cmd = dict(op=op, sid=uid(), op_id=uid(), focus_policy="require_focused", **options)
        try:
            ok = writer.send(native, cmd, lambda: None, tick() + 8000)
        except BeforeSend as exc:
            return dict(writer.last_meta, ok=False, code=str(exc))
        return dict(writer.last_meta, ok=ok)

    @staticmethod
    def stamp(native, child):
        return next(row for row in workers.surface_snapshot(native) if row["child_hwnd"] == child)

    async def test_observe_select_click_and_replace_during_hold(self):
        root, a, b = self.canvases()
        state = Path(self.enterContext(tempfile.TemporaryDirectory()))
        svc = service.Service(state)

        async def close():
            # This is an in-process coordinator. Don't signal a session-wide
            # stop on teardown after all the test leases have drained.
            with patch.object(svc.native, "stop", return_value={"ok": True}):
                await svc.close()

        self.addAsyncCleanup(close)

        async def call(method, **args):
            return await svc.handle(envelope(method, args))

        sid = (await call("session", op="open", target="window", hwnd=root, dynamic=True))["sid"]

        async def select_a():
            result = await call("observe", sid=sid, mode="frame", regions=[[20, 20, 120, 100], [260, 20, 120, 100]])
            self.assertEqual(result["code"], "OK")
            data = result["data"]
            rows = sorted(data["surfaces"], key=lambda x: x["client_rect"])
            self.assertEqual(len(rows), 2)
            self.assertEqual(set(rows[0]), {"surface_ref", "client_rect", "coord_space"})
            self.assertEqual(rows[0]["client_rect"], [0, 10, 194, 150])
            self.assertEqual(len({data["result_ref"], *(r["surface_ref"] for r in rows)}), 3)
            return dict(sid=sid, rev=data["rev"], expect=rows[0]["surface_ref"], op_id=uid())

        retired = await select_a()
        selected = await select_a()
        stale = await call("act", **retired, steps=["mouse"], **CLICK)
        self.assertEqual(stale["code"], "STALE_OR_UNVERIFIED")
        wrong = await call("act", **selected, steps=["mouse"], **(CLICK | dict(x=300)))
        self.assertEqual((wrong["code"], wrong["data"]["sent"]), ("OCCLUDED", 0))
        self.assertEqual(counts(b.hwnd), (0, 0, 0))

        selected = await select_a()
        result = await call("act", **selected, steps=["mouse"], **CLICK)
        self.assertEqual(result["code"], "OK", result)
        data = result["data"]
        self.assertEqual(data["focus_policy"], "auto_when_idle")
        self.assertTrue(data["focus_only"] and data["focus_acquired"])
        self.assertEqual(data["capabilities"], dict(hit=True, focus=False, verifiable_edit=False))
        self.assertEqual((data["stage"], data["sent"], data["downs"], data["ups"], data["release"]),
                         ("verify", 3, 1, 1, 1))
        replay = await call("act", **selected, steps=["mouse"], **CLICK)
        self.assertEqual(replay["code"], "OK")
        self.assertTrue(replay["data"]["focus_only"])
        self.assertEqual(replay["last_verified"], "focus_acquired")
        self.assertEqual(counts(a.hwnd), (1, 1, 0))
        self.assertEqual(counts(b.hwnd), (0, 0, 0))

        selected = await select_a()
        old = svc.sessions[sid].surfaces[selected["expect"]][2]
        message(a.hwnd, 2)  # on DOWN destroy the child and exit its process
        drag = CLICK | dict(action="drag", x2=100, y2=80, duration_ms=220, hold_before_ms=50)
        result = await call("act", **selected, steps=["mouse"], **drag)
        data = result["data"]
        self.assertEqual((result["status"], result["effect"]), ("unknown", "possibly_written"), result)
        self.assertEqual((data["first_reason"], data["stage"]), ("TARGET_CHANGED", "hold"))
        self.assertEqual((data["sent"], data["downs"], data["ups"], data["release"], data["release_error"]),
                         (3, 1, 1, 1, 0))
        self.assertTrue(data["keys_released"])
        self.assertGreaterEqual(win32api.GetAsyncKeyState(wc.VK_LBUTTON), 0)
        self.assertEqual(a.wait(timeout=2), 0)
        replacement = self.spawn("a", root)
        native = workers.bind_window(root)
        new = self.stamp(native, replacement.hwnd)
        self.assertNotEqual(new["child_start_ticks"], old["child_start_ticks"])
        refused = self.send(native, "mouse", surface=old, **CLICK)
        self.assertEqual((refused["code"], refused["sent"]), ("TARGET_CHANGED", 0))
        self.assertEqual(counts(replacement.hwnd), (0, 0, 0))
        self.assertEqual(counts(b.hwnd), (0, 0, 0))

    def test_exact_hit_foreign_root_and_changed_geometry(self):
        root, a, b = self.canvases()
        native = workers.bind_window(root)
        stamp = self.stamp(native, a.hwnd)
        for opts in ({}, dict(surface=stamp, x=300)):
            out = self.send(native, "mouse", **(CLICK | opts))
            self.assertEqual((out["code"], out["sent"]), ("OCCLUDED", 0))
        cover = self.spawn("cover", root)
        out = self.send(native, "mouse", surface=stamp, **CLICK)
        self.assertEqual((out["code"], out["sent"]), ("OCCLUDED", 0))
        self.assertEqual(counts(cover.hwnd), (0, 0, 0))
        message(a.hwnd, 3)
        out = self.send(native, "mouse", surface=stamp, **CLICK)
        self.assertEqual((out["code"], out["sent"]), ("TARGET_CHANGED", 0))
        self.assertEqual(counts(a.hwnd), counts(b.hwnd))
        self.assertEqual(counts(a.hwnd), (0, 0, 0))

    def test_focus_keyboard_and_opaque_text_are_independent(self):
        root, a, b = self.canvases()
        native = workers.bind_window(root)
        stamp = self.stamp(native, a.hwnd)
        message(a.hwnd, 1)
        hotkey = self.send(native, "hotkey", surface=stamp, keys=["F7"])
        self.assertTrue(hotkey["ok"], hotkey)
        self.assertEqual(hotkey["capabilities"], dict(hit=None, focus=True, verifiable_edit=False))
        out = self.send(native, "type_text", surface=stamp, text="sample")
        self.assertEqual((out["code"], out["text_state"], out["sent"]), ("READBACK_UNAVAILABLE", "not_sent", 0))
        message(b.hwnd, 1)
        for op, args in [("hotkey", dict(keys=["F7"])), ("key_hold", dict(scancode=65, duration_ms=20)),
                         ("mouse", CLICK | dict(action="double_click"))]:
            refused = self.send(native, op, surface=stamp, **args)
            self.assertEqual((refused["code"], refused["stage"], refused["sent"]), ("FOCUS_UNKNOWN", "focus", 0))
        message(b.hwnd, 4)
        try:
            out = self.send(native, "mouse", surface=stamp, **CLICK)
            self.assertEqual((out["code"], out["sent"]), ("CAPTURE_CONFLICT", 0))
        finally:
            message(b.hwnd, 5)
        self.assertEqual(counts(a.hwnd), (0, 0, 1))
        self.assertEqual(counts(b.hwnd), (0, 0, 0))

    def test_focus_loss_after_down_and_password_overlay(self):
        root, a, b = self.canvases()
        native = workers.bind_window(root)
        stamp = self.stamp(native, a.hwnd)
        message(a.hwnd, 1)
        message(a.hwnd, 6)
        drag = CLICK | dict(action="drag", x2=100, y2=80, duration_ms=220, hold_before_ms=60)
        out = self.send(native, "mouse", surface=stamp, **drag)
        self.assertFalse(out["ok"], out)
        self.assertEqual((out["first_reason"], out["stage"], out["effect"]),
                         ("FOCUS", "hold", "possibly_written"))
        self.assertEqual((out["sent"], out["downs"], out["ups"], out["release"]), (3, 1, 1, 1))
        self.assertTrue(out["keys_released"])
        self.assertGreaterEqual(win32api.GetAsyncKeyState(wc.VK_LBUTTON), 0)
        password = message(a.hwnd, 7)
        self.assertTrue(gui.IsWindow(password))
        self.assertNotIn(password, {s["child_hwnd"] for s in workers.surface_snapshot(native)})
        out = self.send(native, "mouse", surface=stamp, **CLICK)
        self.assertEqual((out["code"], out["sent"]), ("OCCLUDED", 0))
        self.assertEqual(counts(a.hwnd)[0], 1)
        self.assertEqual(counts(b.hwnd), (0, 0, 0))

    def test_same_process_edit_packet_and_readback(self):
        root = self.spawn("editor").hwnd
        native = workers.bind_window(root)
        self.assertEqual(workers.surface_snapshot(native), [])
        short = self.send(native, "type_text", text="ok")
        self.assertTrue(short["ok"], short)
        self.assertEqual(short["text_state"], "dispatched_unverified")
        text = "中" * 129 + "x"
        long = self.send(native, "type_text", text=text)
        self.assertTrue(long["ok"] and long["capabilities"]["verifiable_edit"], long)
        self.assertEqual((long["text_state"], long["verified_utf16"]), ("verified", len(text)))
        field = gui.GetDlgItem(root, 1)
        buf = ctypes.create_unicode_buffer(256)
        gui.SendMessageTimeout(field, wc.WM_GETTEXT, 256, ctypes.addressof(buf), wc.SMTO_ABORTIFHUNG, 200)
        self.assertEqual(buf.value, "ok" + text)


if __name__ == "__main__":
    unittest.main()
