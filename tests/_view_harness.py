"""Synthetic in-memory service harness for offline view and post-frame tests."""

import base64
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import patch

from PIL import Image, ImageDraw

from winpilot.contract.schema import envelope, uid
from winpilot.core import workers
from winpilot.core.service import Service

TARGET = dict(hwnd=21, pid=8, start_ticks=1, exe_path="Fixture.exe")
RECT = (0, 0, 160, 120)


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
