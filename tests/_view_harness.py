"""Synthetic in-memory service harness for offline view and post-frame tests."""

import base64
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory, gettempdir
import time
import unittest
from unittest.mock import MagicMock, patch

from PIL import Image, ImageDraw

from winpilot.contract.schema import envelope, uid
from winpilot.core import workers
from winpilot.core.freshness import digest
from winpilot.core.service import Service

FIXTURE_EXE = str(Path(gettempdir()) / "fixture.exe")
TARGET = dict(hwnd=21, pid=8, start_ticks=1, exe_path="Fixture.exe")
RECT = (0, 0, 160, 120)
GEOM = (RECT, RECT, 96)
BOXES = [[0, 0, 40, 40], [80, 0, 40, 40]]
CLICK = dict(steps=["mouse"], action="click", coord_space="client_physical", x=20, y=20)
REF = "a" * 64
EDIT = dict(role="ControlType.Edit", uia_ref=REF, enabled=True, focused=True, name="")
SET = dict(op="uia_set_value", uia_ref=REF, text=str(Path(gettempdir()) / "Folder"))
ACK = dict(
    ok=True,
    sent=1,
    verified=True,
    in_flight_cleared=True,
    held_keys_empty=True,
    release_error=0,
    effect="possibly_written",
    value_verified=True,
    focused_edit=True,
)
ROW = dict(hwnd=31, pid=32, start_ticks=3, hops=1)


def window(hwnd):
    return dict(hwnd=hwnd, pid=hwnd + 1, start_ticks=3, exe_path=FIXTURE_EXE)


def frame(t, first, other):
    return dict(
        TARGET,
        client=GEOM[0],
        bounds=GEOM[1],
        dpi=96,
        source_100ns=t,
        regions=[
            dict(region=r, region_sha256=digest(key), source_100ns=t)
            for r, key in zip(BOXES, (first, other))
        ],
    )


class SyntheticListFixture:
    def __init__(self):
        self.sends = 0
        self.page = 0

    def dispatch(self, action, y):
        self.sends += 1
        if action == "click" and y >= 10:
            self.page += 1

    def image(self):
        img = Image.new("RGB", (80, 60), color=(20, 24, 30))
        ImageDraw.Draw(img).text((5, 20), f"page:{self.page}", fill="white")
        buf = BytesIO()
        img.save(buf, format="PNG")
        return base64.b64encode(buf.getvalue()).decode()


class SyntheticViews(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.enterContext(patch("winpilot.native.bridge.verify", return_value=dict(protocol=2, version="2.0.0")))
        self.enterContext(patch.object(workers, "bind_window", return_value=TARGET))
        self.enterContext(patch.object(workers, "geometry", return_value=(RECT, RECT, 96)))
        self.enterContext(patch.object(workers, "check_pointer_target"))
        self.worker = self.enterContext(patch.object(workers, "worker", side_effect=AssertionError))
        self.enterContext(patch.object(workers.frame_pool, "capture", new=self.capture))
        self.svc = Service(Path(self.enterContext(TemporaryDirectory())) / "state")
        self.addAsyncCleanup(self.svc.close)
        self.enterContext(patch.object(self.svc.native.input, "send", new=self.send))
        self.fixture = SyntheticListFixture()
        self.post = None
        self.reads = self.proofs = self.observes = 0
        self.acts = []
        await self.open(True)

    async def open(self, dynamic):
        opened = await self.svc.handle(
            envelope("session", dict(op="open", target="window", hwnd=21, dynamic=dynamic))
        )
        self.assertEqual(opened["status"], "done", opened)
        self.sid = opened["sid"]

    async def rpc(self, method, **args):
        if method == "observe":
            self.observes += 1
        else:
            self.acts.append(args)
        reply = await self.svc.handle(envelope(method, dict(sid=self.sid, **args)))
        if reply["status"] == "unknown":
            self.assertFalse({"observation", "result_ref"} & reply["data"].keys())
        return reply

    def capture(self, target, regions, since, *, proof=None):
        self.assertEqual(since, 0)
        stamp = time.perf_counter_ns() // 100
        frame = dict(
            target,
            client=RECT,
            bounds=RECT,
            dpi=96,
            width=160,
            height=120,
            screen=dict(x=0, y=0),
            focused=True,
            source_100ns=stamp,
            regions=[],
        )
        if proof:
            self.proofs += 1
            if proof == "source":
                return frame
            self.assertEqual(proof, "digest")
        else:
            self.reads += 1
        image = self.fixture.image()
        for box in regions or [[0, 0, 160, 120]]:
            part = dict(source_100ns=stamp, region=box, region_sha256=sha256(image.encode()).hexdigest())
            if not proof:
                part.update(png_base64=image, capture_scale=0.5, preview=(80, 60))
            frame["regions"].append(part)
        if self.post and not proof:
            self.post(frame)
        return frame

    def send(self, target, cmd, permit, deadline):
        permit()
        if hasattr(permit, "before_write"):
            permit.before_write()
        permit()
        self.fixture.dispatch(cmd["action"], cmd["y"])
        return True

    async def act(self, view, **opts):
        args = dict(
            steps=["mouse"],
            action="click",
            op_id=uid(),
            rev=view["rev"],
            expect=view["result_ref"],
            x=20,
            y=18,
            coord_space="client_physical",
            verify_after="frame",
        )
        return await self.rpc("act", **(args | opts))


Views = SyntheticViews


class Isolated(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        mock = self.mock
        mock("winpilot.core.service.NS", new="")
        mock("winpilot.core.workers.STOP_EVENT", new="Local\\Test." + uid())
        mock("winpilot.core.native_channel.NativeChannel.stop", return_value=dict(ok=True, signalled=False))
        self.worker = mock("winpilot.core.workers.worker", side_effect=AssertionError("no native worker"))
        mock("winpilot.native.bridge._worker", side_effect=AssertionError("no native bridge process"))
        self.svc = Service(Path(self.enterContext(TemporaryDirectory())) / "state")
        self.addAsyncCleanup(self.svc.close)
        self.bridge = self.svc.native.bridge
        self.input = self.svc.native.input
        self.input.last_meta = dict(input_stamp=7)
        self.keys = self.enterContext(patch.object(self.input, "send", return_value=True))
        for name in ("start_watchdog", "check_watchdog"):
            self.enterContext(patch.object(self.bridge, name))
        self.write = self.enterContext(patch.object(self.bridge, "uia_set_value", return_value=ACK))
        self.invoke = self.enterContext(patch.object(self.bridge, "uia_invoke", return_value=ACK))
        self.bind = self.enterContext(patch.object(self.bridge, "bind"))
        self.probe = self.enterContext(patch.object(self.bridge, "modal_candidates", return_value=([ROW], ROW)))
        self.snapshot = mock("winpilot.native.bridge._snapshot", return_value=dict(ok=True, nodes=[EDIT], focused_element=EDIT))
        self.inspect = mock("winpilot.core.workers.inspect_window", return_value=dict(uia=[]))
        mock("winpilot.core.workers.bind_window", side_effect=window)
        self.fast = mock(
            "winpilot.core.workers._query_window_fast",
            side_effect=lambda hwnd, **kw: dict(
                window(hwnd),
                focus=60,
                bounds=(-15, 0, 595, 425),
                client=(-10, 20, 590, 420),
                dpi=96,
                elevated=False,
                title="",
                class_name="Fixture",
            ),
        )
        self.classes = {21: "Fixture", 31: "#32770", 60: "Edit", 61: "ComboBox", 62: "ComboBoxEx32"}
        mock("win32gui.GetClassName", side_effect=self.classes.__getitem__)
        self.style = mock("win32gui.GetWindowLong", return_value=0)
        mock("winpilot.core.workers.last_input", return_value=7)
        self.now = 0
        self.appears = None
        self.closed = False
        self.triggered = False
        self.focus_first = False
        self.extra = set()
        self.owner = mock("win32gui.GetWindow", side_effect=lambda h, _: 21 if h in (31, 32) else 0)
        mock("win32gui.IsWindow", side_effect=lambda h: h == 21 or h == 31 and not self.closed)
        mock(
            "win32gui.IsWindowEnabled",
            side_effect=lambda h: h != 21 or not self.triggered or self.closed or self.focus_first and not self.dialogs(),
        )
        self.foreground = mock(
            "win32gui.GetForegroundWindow",
            side_effect=lambda: 31 if self.dialogs() or self.triggered and self.focus_first and not self.closed else 21,
        )
        mock("winpilot.core.workers.dialogs", side_effect=self.dialogs)
        mock("winpilot.core.service.time", wraps=time).monotonic.side_effect = lambda: self.now / 1000
        mock("winpilot.core.service.asyncio.sleep", new=self.advance)
        self.sid = (await self.call("session", op="open", target="window", hwnd=21))["sid"]
        self.s = self.svc.sessions[self.sid]

    def mock(self, name, **kwargs):
        return self.enterContext(patch(name, **kwargs))

    def dialogs(self, owner=None):
        if self.triggered and not self.closed and self.appears is not None and self.now >= self.appears:
            return {31} | self.extra
        return set()

    async def advance(self, delay):
        self.assertGreater(delay, 0)
        self.assertLessEqual(delay, 0.025)
        self.now += round(delay * 1000)

    async def call(self, method, **args):
        return await self.svc.handle(envelope(method, args))

    async def args(self, sid=None, **opts):
        sid = sid or self.sid
        obs = await self.call("observe", sid=sid, mode="uia", **(opts or dict(uia_view="focus")))
        self.assertEqual(obs["code"], "OK", obs)
        return dict(sid=sid, op_id=uid(), rev=obs["data"]["rev"], expect=obs["data"]["result_ref"])

    async def open_modal(self, delay=350):
        self.appears = delay

        def click(*_):
            self.triggered = True
            return True

        self.keys.side_effect = click
        args = await self.args()
        out = await self.call(
            "act",
            **args,
            steps=["mouse"],
            action="click",
            x=12,
            y=20,
            coord_space="client_physical",
        )
        self.keys.side_effect = None
        return out

    def live_process(self, started=3, alive=True):
        proc = MagicMock()
        proc.__int__.return_value = 1
        self.mock("win32api.OpenProcess", return_value=proc)

        def times(_, created, *rest):
            created._obj.value = started
            return 1

        self.enterContext(patch.object(workers._KERNEL32, "GetProcessTimes", side_effect=times))
        self.mock("win32event.WaitForSingleObject", return_value=workers.win32event.WAIT_TIMEOUT if alive else 0)

    def folder(self, combo=False):
        self.mock("win32gui.IsWindowVisible", return_value=True)
        self.mock("win32process.GetWindowThreadProcessId", return_value=(1, 32))
        self.mock("win32gui.GetParent", side_effect={60: 61 if combo else 31, 61: 62, 62: 31}.__getitem__)
        self.mock("win32gui.GetDlgItem", side_effect=lambda h, i: {1152: 60, 1148: 62}[i])
        self.field_id = self.mock("win32gui.GetDlgCtrlID", return_value=1152)
        self.enterContext(patch.object(workers._KERNEL32, "GetDriveTypeW", return_value=3))
        self.enterContext(patch.object(Path, "is_dir", return_value=True))


class Security(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.service = Service(self.root / "state")
        self.addAsyncCleanup(self.service.close)
        self.enterContext(patch("winpilot.core.service.NS", ""))
        self.enterContext(patch.object(self.service.native, "verify", return_value=True))
        self.service.native.v2 = True
        self.enterContext(patch.object(workers, "bind_window", return_value=TARGET))
        self.enterContext(patch.object(workers, "geometry", return_value=GEOM))
        self.send = self.enterContext(patch.object(self.service.native.input, "send", return_value=True))

    async def call(self, method, **args):
        return await self.service.handle(envelope(method, args))

    async def window(self, **options):
        return (await self.call("session", op="open", target="window", hwnd=21, **options))["sid"]

    async def observe(self, sid, t=1):
        with patch.object(workers, "inspect_window", return_value=frame(t, "A", "bg")):
            result = await self.call("observe", sid=sid, regions=BOXES)
        self.assertEqual(result["code"], "OK", result)
        data = result["data"]
        return dict(sid=sid, rev=data["rev"], expect=data["result_ref"], op_id=uid())

    def guarded_send(self):
        self.enterContext(patch.object(self.service.native.input, "send", workers.InputV2().send))
        self.enterContext(patch("win32gui.GetForegroundWindow", return_value=21))
        self.enterContext(patch("win32gui.WindowFromPoint", return_value=21))
        self.enterContext(patch("win32gui.GetAncestor", return_value=21))

        def pipe(part, **kw):
            kw["permit"]()
            self.send(part)
            return dict(ok=True, verified=True, held_keys_empty=True, in_flight_cleared=True, release_error=0)

        self.enterContext(patch.object(workers, "worker", side_effect=pipe))
        self.enterContext(patch.object(workers, "STOP_EVENT", "Local\\Test." + uid()))
