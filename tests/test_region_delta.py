import base64
from hashlib import sha256
from io import BytesIO
import json

import pytest
from PIL import Image, ImageDraw

from winpilot.cli.__main__ import mcp_content
from winpilot.contract.schema import FRESHNESS, capability_matrix
from winpilot.core.freshness import region_delta
from ._view_harness import SyntheticViews

BOXES = [[0, 0, 80, 120], [80, 0, 80, 120]]


@pytest.mark.parametrize("count,mask", [(n, m) for n in range(2, 9) for m in range(1 << n)])
def test_all_subsets(count, mask):
    def frame(stamp, bits):
        return dict(
            binding=(1, 2, 3),
            complete_regions=True,
            source_100ns=stamp,
            regions=[
                dict(region=[i, 0, 1, 1], region_sha256=("a" if bits >> i & 1 else "b") * 64)
                for i in range(count)
            ],
        )

    view = dict(target_epoch="target", geometry_rev=2, frame_id=7)
    after = view | dict(frame_id=8)
    left, right = frame(1, 0), frame(2, mask)
    assert region_delta(view, after, left, right) == dict(
        base_frame_id=7, changed_indices=[i for i in range(count) if mask >> i & 1]
    )
    assert region_delta(view, after | dict(target_epoch="other"), left, right) is None
    assert region_delta(view, after, left, right | dict(binding=(4, 5, 6))) is None


class FrameTests(SyntheticViews):
    def send(self, target, cmd, permit, deadline):
        permit()
        if hasattr(permit, "before_write"):
            permit.before_write()
        permit()
        if cmd["y"] == 6:
            self.fixture.sends += 1
        else:
            self.fixture.dispatch(cmd["action"], cmd["y"])
        return True

    async def observe(self, boxes=BOXES):
        return (await self.rpc("observe", mode="frame", regions=boxes))["data"]

    async def test_invalid(self):
        for change in (
            lambda f: f["regions"].reverse(),
            lambda f: f.update(source_100ns=1),
            lambda f: f["regions"][1].pop("region_sha256"),
            lambda f: f.update(dpi=144),
            lambda f: f["regions"][1].update(source_100ns=1),
            lambda f: f["regions"][1].pop("png_base64"),
        ):
            self.post = None
            first = await self.observe()
            self.post = change
            data = (await self.act(first))["data"]
            assert data["frame_status"] == "no_frame"
            assert "region_delta" not in data

    async def test_unknown(self):
        assert "captured" in capability_matrix()["observe"]["dynamic_post_frame"]["frame_status"]
        assert "region_delta" not in FRESHNESS
        for key in ("rotation", "calibrated_screen", "physical_display_id"):
            self.post = None
            first = await self.observe()
            self.post = lambda frame, k=key: frame.update({k: 90})
            data = (await self.act(first))["data"]
            assert data["changed"] == "unknown" and data["frame_status"] == "captured"
            assert "region_delta" not in data

    async def test_exclusions(self):
        for dynamic in (True, False):
            if not dynamic:
                await self.open(False)
            data = (await self.act(await self.observe(BOXES[:1] if dynamic else BOXES)))["data"]
            assert "observation" in data, data
            assert "region_delta" not in data

    async def test_list_and_stopwatch(self):
        def draw(frame):
            timer = Image.new("RGB", (80, 60))
            ImageDraw.Draw(timer).text((5, 20), f"00:{min(1, self.fixture.sends):02}", fill="white")
            buf = BytesIO()
            timer.save(buf, format="PNG")
            frame["regions"][1].update(
                png_base64=base64.b64encode(buf.getvalue()).decode(),
                region_sha256=sha256(timer.tobytes()).hexdigest(),
            )

        self.post = draw
        first = await self.observe()
        for index in (1, 0):
            reply = await self.act(first, y=6 if index else 18)
            data = reply["data"]
            assert data["region_delta"] == dict(base_frame_id=first["frame_id"], changed_indices=[index])
            text, left, right = mcp_content(reply)
            assert json.loads(text.text)["data"]["region_delta"] == data["region_delta"]
            parts = data["observation"]["regions"]
            assert [p["image_index"] for p in parts] == [0, 1]
            assert [left.data, right.data] == [p["png_base64"] for p in parts]
            first = data
        assert (self.reads, self.proofs, self.fixture.sends) == (3, 2, 2)
