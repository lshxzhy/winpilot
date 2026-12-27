"""P2: closed view assertions and WGC geometry, with no desktop input."""
import json
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import pytest

from winpilot.cli import __main__ as cli
from winpilot.contract import schema
from winpilot.core import freshness
from winpilot.core.service import Service, Session, StaleView
from tests import _view_harness as fixtures


STATES = (True, False, "unknown")
VIEW = dict(sid="s", rev=1, expect="view", op_id="unique")
CLICK = dict(steps=["mouse"], action="click", x=33, y=49, coord_space="client_physical")
BOX = [40, 80, 20, 10]
SECRET = "synthetic-private-body"


@pytest.mark.parametrize("stored", STATES)
@pytest.mark.parametrize("supplied", (*STATES, None))
def test_view_matrix(stored, supplied):
    session = Session("window", "test", result=VIEW["expect"], freshness={"content_changed": stored})
    args = VIEW | CLICK
    if supplied is not None:
        args["content_changed"] = supplied
    schema.validate_for_target("act", args, "window")
    request = schema.envelope("act", args)
    params = schema.unpack(schema.decode(json.dumps(request).encode()))
    if supplied is None or supplied == stored:
        Service.check_view(session, request, params)
        schema.check_content_changed(params, expected=stored)
    else:
        with pytest.raises(StaleView, match="^STALE_OR_UNVERIFIED$") as err:
            Service.check_view(session, request, params)
        assert err.value.field == "content_changed"
        with pytest.raises(schema.ContractError, match="^STALE_OR_UNVERIFIED$") as diff:
            schema.check_content_changed(params, expected=stored)
        assert diff.value.details == dict(field="content_changed", expected_type=type(stored).__name__,
                                          got_type=type(supplied).__name__, expected=stored, got=supplied)


@pytest.mark.parametrize("bad", [0, 1, 0.0, 1.0, "true", "false", "0", "1", "UNKNOWN", None,
                                 SECRET, [SECRET], {"key": SECRET}])
def test_bad_state_never_reaches_transport_or_echoes_text(bad):
    args = dict(VIEW, steps=["type_text"], text=SECRET, content_changed=bad)
    with patch.object(cli, "call", side_effect=AssertionError):
        out = cli.invoke("act", args)
    assert out["code"] == "ARGUMENTS" and SECRET not in json.dumps(out)
    detail = out["data"]
    assert detail["field"] == "content_changed" and detail["got_type"] == type(bad).__name__
    assert detail["expected"] == list(STATES) and "bool" in detail["expected_type"]
    assert "sid" in detail["hint"] and "expect" in detail["hint"]
    raw = schema.envelope("act", VIEW | CLICK)
    raw["params"]["content_changed"] = bad
    with pytest.raises(schema.ContractError) as err:
        schema.unpack(raw)
    assert SECRET not in json.dumps(err.value.to_dict())
    with pytest.raises(schema.ContractError):
        schema.check_content_changed(args, expected=False)


def test_stale_reply_keeps_only_closed_state_diagnostics():
    before = dict(status="cancelled", code="STALE_OR_UNVERIFIED",
                  data=dict(field="content_changed", expected="unknown", got=SECRET, text=SECRET))
    out = schema.enrich_reply("act", dict(content_changed=False, text=SECRET), before)
    assert SECRET not in json.dumps(out)
    data = out["data"]
    assert data["got"] is False and data["expected"] == "unknown"
    assert data["expected_type"] == "str" and data["got_type"] == "bool"
    assert schema.content_changed_diagnostic(SECRET, expected=SECRET)["got"] is None
    for bad_expected in (0, 1, "true", "false", "0", "1"):
        diag = schema.content_changed_diagnostic(True, expected=bad_expected)
        assert diag["expected"] is None and diag["expected_type"] == 'bool | "unknown"'
        out_bad = schema.enrich_reply("act", dict(content_changed=True),
                                      dict(status="cancelled", code="STALE_OR_UNVERIFIED",
                                           data=dict(field="content_changed", expected=bad_expected)))
        assert out_bad["data"]["expected"] is None and out_bad["data"]["expected_type"] == 'bool | "unknown"'
    with pytest.raises(schema.ContractError) as err:
        schema.check_content_changed(dict(content_changed=True), expected=1)
    assert err.value.details["expected"] is None and err.value.details["expected_type"] == 'bool | "unknown"'


def test_default_view_and_region_contract():
    caps = schema.capability_matrix()
    example = caps["act_example"]
    assert {"sid", "rev", "expect"} <= example.keys() and not example.keys() & schema.FRESHNESS.keys()
    schema.validate_for_target("act", example, "window")
    assert caps["observe"]["region_space"] == "frame_physical"
    for key in ("region", "regions"):
        for rect in ([-1, 0, 1, 1], [0, -1, 1, 1], [0, 0, 513, 512], [0, 0, True, 1]):
            with pytest.raises(schema.ContractError):
                schema.envelope("observe", dict(sid="s", mode="frame", **{key: rect if key == "region" else [rect]}))
    schema.envelope("observe", dict(sid="s", mode="frame", region=[0, 0, 512, 512]))


def frame(dpi=120, stamp=1):
    # The WGC origin, outer window and client origins are all different.
    return dict(client=[-16, 40, 160, 140], bounds=[-30, 0, 170, 144], dpi=dpi,
                screen=dict(x=-24, y=8), width=192, height=136, preview=[10, 5],
                capture_scale=.5, source_100ns=stamp, region_sha256="a" * 64)


def observe(image, **opts):
    s = SimpleNamespace(dynamic=True, source="bound", geometry_rev=0, frame_id=0, view="",
                        source_stamp=None, freshness={}, native={}, observation=dict(mode="frame", **opts))
    freshness.remember(s, image, s.observation, schema.tick())
    return s


@pytest.mark.parametrize("dpi", [120, 144])
def test_preview_mapping_and_native_round_trip(dpi):
    image = frame(dpi)
    s = observe(image, region=BOX)
    meta = s.freshness["coord_meta"]
    assert "coord_meta" not in image and "coord_meta" not in schema.FRESHNESS
    assert meta == dict(region_space="frame_physical", frame_origin_screen=[-24, 8],
                        client_offset_in_frame=[8, 32], raw_frame_size=[192, 136], crop_rect=BOX,
                        preview_size=[10, 5], dpi=dpi, geometry_rev=s.geometry_rev)
    for u, v in [(0, 0), (9, 4)]:
        result = freshness.preview_point_to_frame_and_client(meta, u, v, geometry_rev=s.geometry_rev)
        assert result == dict(frame_point=[41+2*u, 81+2*v], screen_point=[17+2*u, 89+2*v],
                              client_point=[33+2*u, 49+2*v])
        x, y = result["client_point"]
        plan = freshness.prepare(s, dict(CLICK, x=x, y=y))
        assert plan.boxes == [BOX] and plan.screen_points == [tuple(result["screen_point"])]
    for u, v in [(10, 0), (0, 5), (-1, 2), (1, -1), (False, 0), (1, 1.0)]:
        with pytest.raises(ValueError, match="^COORDINATE$"):
            freshness.preview_point_to_frame_and_client(meta, u, v, geometry_rev=s.geometry_rev)


def test_actual_preview_size_not_scale_and_signed_screen_points():
    image = frame() | dict(preview=[7, 3], capture_scale=.34)
    s = observe(image, region=[0, 0, 20, 10])
    meta = s.freshness["coord_meta"]
    for u, v, xy in [(0, 0, [1, 1]), (3, 1, [10, 5]), (6, 2, [18, 8])]:
        out = freshness.preview_point_to_frame_and_client(meta, u, v, geometry_rev=s.geometry_rev)
        assert out["frame_point"] == xy and out["screen_point"] == [xy[0]-24, xy[1]+8]
    for box in ([-1, 0, 10, 10], [0, -1, 10, 10], [188, 0, 5, 5], [0, 132, 5, 5]):
        with pytest.raises(ValueError, match="^REGION$"):
            observe(frame(), region=box)


def test_full_frame_and_explicit_area_budget_are_separate():
    image = frame() | dict(width=1920, height=1080)
    image.pop("preview")
    s = observe(image)
    meta = s.freshness["coord_meta"]
    assert meta["preview_size"] == [960, 540]
    xy = freshness.preview_point_to_frame_and_client(meta, 959, 539, geometry_rev=s.geometry_rev)
    assert xy["frame_point"] == [1919, 1079]
    tuple_meta = meta | dict(crop_rect=tuple(meta["crop_rect"]), raw_frame_size=tuple(meta["raw_frame_size"]))
    assert freshness.preview_point_to_frame_and_client(tuple_meta, 959, 539, geometry_rev=s.geometry_rev) == xy
    for field in ("frame_origin_screen", "client_offset_in_frame"):
        for bad_vec in ([True, 0], [0, False], [1.5, 0], [0], [0, 1, 2]):
            with pytest.raises(ValueError, match="^COORDINATE$"):
                freshness.preview_point_to_frame_and_client(meta | {field: bad_vec}, 0, 0, geometry_rev=s.geometry_rev)
    with pytest.raises(ValueError, match="^REGION$"):
        observe(image, region=[0, 0, 1920, 1080])


def test_drag_across_two_crops_on_negative_monitor():
    boxes = [[8, 32, 3, 3], BOX]
    parts = [dict(region=rect, region_sha256=str(i)*64, preview=size)
             for i, (rect, size) in enumerate(zip(boxes, [[3, 3], [10, 5]]))]
    s = observe(frame() | dict(regions=parts), regions=boxes)
    metas = s.freshness["coord_meta"]
    assert [m["preview_size"] for m in metas] == [[3, 3], [10, 5]]
    drag = dict(CLICK, action="drag", x=0, y=0, x2=33, y2=49)
    plan = freshness.prepare(s, drag)
    assert plan.boxes == boxes and plan.screen_points == [(-16, 40), (17, 89)]
    assert plan.hashes == ["0"*64, "1"*64]
    with pytest.raises(schema.ContractError) as err:
        freshness.prepare(s, drag | dict(coord_space="client_logical", x2=42, y2=40))
    assert err.value.details == dict(region_space="frame_physical", input_coord_space="client_logical",
                                     input_point=[42, 40], mapped_frame_point=[60, 82], allowed_rects=boxes,
                                     failed_endpoint="end", geometry_rev=s.geometry_rev)


@pytest.mark.parametrize("dpi,logical,physical", [(120, (26, 40), (32, 50)), (144, (22, 33), (33, 50))])
def test_logical_and_norm_match_native_ties_to_even(dpi, logical, physical):
    s = observe(frame(dpi), region=BOX)
    for space, (x, y) in [("client_logical", logical), ("client_physical", physical),
                          ("norm", (physical[0]/175, physical[1]/99))]:
        plan = freshness.prepare(s, dict(CLICK, coord_space=space, x=x, y=y))
        assert plan.screen_points == [(physical[0]-16, physical[1]+40)]


@pytest.mark.parametrize("endpoint,opts,point,mapped", [
    ("point", dict(x=52), [52, 49], [60, 81]),
    ("start", dict(action="drag", x=52, x2=33, y2=49), [52, 49], [60, 81]),
    ("end", dict(action="drag", x2=33, y2=58), [33, 58], [41, 90]),
])
def test_both_proof_routes_report_outside(endpoint, opts, point, mapped):
    s = observe(frame(), region=BOX)
    action = CLICK | opts
    for fn, extra in [(freshness.prepare, ()), (freshness.verify, (lambda *_: frame(stamp=2),))]:
        with pytest.raises(schema.ContractError, match="^TARGET_OUTSIDE_REGION$") as err:
            fn(s, action, *extra)
        assert err.value.details == dict(region_space="frame_physical", input_coord_space="client_physical",
                                         input_point=point, mapped_frame_point=mapped, allowed_rects=[BOX],
                                         failed_endpoint=endpoint, geometry_rev=s.geometry_rev)


def test_moved_or_resized_preview_invalidates_old_geometry():
    image = frame()
    s = observe(image, region=BOX)
    old = s.freshness["coord_meta"]
    plan = freshness.prepare(s, CLICK)
    moved = frame(stamp=2) | dict(screen=dict(x=-25, y=8))
    with pytest.raises(ValueError, match="^STALE$"):
        freshness.verify(s, CLICK, lambda *_: moved)
    freshness.remember(s, moved, s.observation, schema.tick())
    moved_rev = s.geometry_rev
    with pytest.raises(ValueError, match="^STALE$"):
        freshness.preview_point_to_frame_and_client(old, 0, 0, geometry_rev=s.geometry_rev)
    with pytest.raises(ValueError, match="^STALE$"):
        freshness.prepare(s, dict(CLICK, geometry_rev=old["geometry_rev"]))
    with pytest.raises(ValueError, match="^STALE$"):
        freshness.verify_proof(s, plan, None, None)
    resized = moved | dict(preview=[8, 4], source_100ns=3)
    freshness.remember(s, resized, s.observation, schema.tick())
    assert s.freshness["coord_meta"]["geometry_rev"] > moved_rev > old["geometry_rev"]
    assert s.freshness["content_changed"] == "unknown"


def test_bad_assertion_stops_before_capture():
    s = observe(frame(), region=BOX)
    for fn, extra in [(freshness.prepare, ()), (freshness.verify, (None,))]:
        with pytest.raises(schema.ContractError, match="^STALE_OR_UNVERIFIED$") as err:
            fn(s, dict(CLICK, content_changed=False), *extra)
        assert err.value.details["expected"] == "unknown" and err.value.details["got"] is False
        with pytest.raises(schema.ContractError, match="^ARGUMENTS$"):
            fn(s, dict(CLICK, content_changed=0), *extra)


class EntryTests(unittest.IsolatedAsyncioTestCase):
    """Real RPC and MCP serialization; fixture replaces capture and input."""
    asyncSetUp = fixtures.Views.asyncSetUp
    open = fixtures.Views.open
    rpc = fixtures.Views.rpc
    act = fixtures.Views.act
    capture = fixtures.Views.capture

    def send(self, target, cmd, permit, deadline):
        permit()
        if hasattr(permit, "before_write"):
            permit.before_write()
        permit()
        self.fixture.dispatch(cmd["action"], cmd["y"])
        return True

    async def test_observe_and_refusals(self):
        boxes = [BOX, [0, 0, 30, 30]]
        first = await self.rpc("observe", mode="frame", regions=boxes)
        data = json.loads(cli.mcp_content(first)[0].text)["data"]
        metas = data["coord_meta"]
        assert [m["crop_rect"] for m in metas] == boxes
        assert all(m["geometry_rev"] == data["geometry_rev"] for m in metas)
        stale = await self.act(data, content_changed=False)
        assert stale["code"] == "STALE_OR_UNVERIFIED" and stale["data"]["field"] == "content_changed"
        assert stale["data"]["got_type"] == "bool" and stale["data"]["got"] is False
        out = await self.act(data, action="drag", x2=60, y2=80)
        assert out["code"] == "TARGET_OUTSIDE_REGION" and out["effect"] == "none"
        detail = json.loads(cli.mcp_content(out)[0].text)["data"]
        assert detail["allowed_rects"] == boxes and detail["failed_endpoint"] == "end"
        assert detail["mapped_frame_point"] == [60, 80] and detail["geometry_rev"] == data["geometry_rev"]
        assert detail["transport_state"] == "not_sent" and not self.fixture.sends and not self.proofs

    async def test_single_full_and_post_frame(self):
        single = (await self.rpc("observe", mode="frame", region=BOX))["data"]
        assert single["coord_meta"]["crop_rect"] == BOX
        current = (await self.rpc("observe", mode="frame"))["data"]
        post = (await self.act(current))["data"]
        for data in (current, post):
            meta = data["coord_meta"]
            assert meta["crop_rect"] == [0, 0, 160, 120] and meta["preview_size"] == [80, 60]
            assert meta["geometry_rev"] == data["geometry_rev"]
        assert self.fixture.sends == 1

    async def test_static_signature_does_not_include_derived_metadata(self):
        await self.open(False)
        for opts in ({}, dict(region=[0, 0, 50, 60]), dict(regions=[[0, 0, 50, 60], BOX])):
            first = (await self.rpc("observe", mode="frame", **opts))["data"]
            assert "coord_meta" in first and "coord_meta" not in first["observation"]
            reply = await self.act(first)
            assert reply["code"] == "OK", reply["code"]
            assert reply["data"]["coord_meta"] == first["coord_meta"]
