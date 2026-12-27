"""Server-held capture evidence; RPC callers cannot replace a digest or timestamp."""

import base64
from hashlib import sha256
from typing import NamedTuple
from io import BytesIO
import math

from winpilot.contract.schema import PROTOCOL, REGION_SPACE, ContractError, check_content_changed, tick, valid_region
from winpilot.web.verify import digest

KEYBOARD_STEPS = frozenset({"type_text", "hotkey", "key_hold", "key_up"})


def geometry(frame):
    return tuple(frame["client"]), tuple(frame["bounds"]), frame["dpi"]


def _frame_origin(screen, bounds):
    # Legacy window captures without a separate WGC rectangle use window bounds.
    origin = bounds[:2] if screen is None else (screen.get("x"), screen.get("y"))
    if not all(type(n) is int for n in origin):
        raise ValueError("COORDINATE")
    return origin


def _valid_size(size):
    return isinstance(size, (list, tuple)) and len(size) == 2 and all(type(n) is int and n > 0 for n in size)


def _valid_point(point):
    return isinstance(point, (list, tuple)) and len(point) == 2 and all(type(n) is int for n in point)


def _check_crop(box, width, height):
    if (
        not valid_region(box)
        or (width is not None and box[0] + box[2] > width)
        or (height is not None and box[1] + box[3] > height)
    ):
        raise ValueError("REGION")


def crops(frame, request):
    if "regions" in request:
        parts = frame.get("regions", [])
        if [p["region"] for p in parts] != request["regions"]:
            raise ValueError("REGION")
        result = [(p["region"], p.get("region_sha256")) for p in parts]
    else:
        result = [(request.get("region"), frame.get("region_sha256"))]
    for box, _ in result:
        if box is not None:
            _check_crop(box, frame.get("width"), frame.get("height"))
    return result


def _preview_size(part, rect):
    # Prefer the encoded dimensions: the two axes may have rounded differently.
    if "preview" in part:
        if not _valid_size(part["preview"]):
            raise ValueError("COORDINATE")
        return list(part["preview"])
    scale = part.get("capture_scale")
    if type(scale) in (int, float) and math.isfinite(scale) and scale > 0:
        return [max(1, round(n * scale)) for n in rect[2:]]
    return None


def _coord_meta(frame, request, parts):
    """One transform per actual preview. Do not infer pixels for UIA or hash-only views."""
    if request.get("mode") != "frame" or not {"width", "height", "client", "bounds", "dpi"} <= frame.keys():
        return []
    raw = [frame["width"], frame["height"]]
    if not _valid_size(raw):
        raise ValueError("REGION")
    origin = _frame_origin(frame.get("screen"), frame["bounds"])
    offset = [frame["client"][i] - origin[i] for i in range(2)]
    previews = frame["regions"] if "regions" in request else [frame]
    result = []
    for part, (box, _) in zip(previews, parts):
        rect = list(box) if box is not None else [0, 0, *raw]
        size = _preview_size(part, rect)
        if size is None:
            return []  # Never shift the index of a later preview.
        result.append(
            dict(
                region_space=REGION_SPACE,
                frame_origin_screen=list(origin),
                client_offset_in_frame=list(offset),
                raw_frame_size=list(raw),
                crop_rect=rect,
                preview_size=size,
                dpi=frame["dpi"],
            )
        )
    return result


def preview_point_to_frame_and_client(coord_meta, u, v, *, geometry_rev):
    """Map one preview pixel using the current view revision, not a caller-supplied scale."""
    if (
        type(geometry_rev) is not int
        or type(coord_meta["geometry_rev"]) is not int
        or coord_meta["geometry_rev"] != geometry_rev
    ):
        raise ValueError("STALE")
    if coord_meta["region_space"] != REGION_SPACE:
        raise ValueError("COORD_SPACE")
    if not _valid_size(coord_meta["preview_size"]):
        raise ValueError("COORDINATE")
    origin = coord_meta["frame_origin_screen"]
    offset = coord_meta["client_offset_in_frame"]
    if not (_valid_point(origin) and _valid_point(offset)):
        raise ValueError("COORDINATE")
    pw, ph = coord_meta["preview_size"]
    if type(u) is not int or type(v) is not int or not (0 <= u < pw and 0 <= v < ph):
        raise ValueError("COORDINATE")
    raw = coord_meta["raw_frame_size"]
    rect = coord_meta["crop_rect"]
    if not _valid_size(raw):
        raise ValueError("REGION")
    # Full-frame previews have no area budget; explicit crops were checked at capture.
    is_full = (
        isinstance(rect, (list, tuple))
        and len(rect) == 4
        and all(type(n) is int for n in rect)
        and list(rect) == [0, 0, *raw]
    )
    if not is_full:
        _check_crop(rect, *raw)
    left, top, width, height = rect
    # Exact floor((index + 1/2) * extent / preview), no intermediate DPI rounding.
    xy = [left + (2 * u + 1) * width // (2 * pw), top + (2 * v + 1) * height // (2 * ph)]
    return dict(
        frame_point=xy,
        screen_point=[xy[i] + origin[i] for i in range(2)],
        client_point=[xy[i] - offset[i] for i in range(2)],
    )


def region_delta(before, after, base, current):
    """Compare retained metadata only; absence is distinct from an empty change set."""
    left, right = base.get("regions", ()), current.get("regions", ())
    if (
        not 2 <= len(left) <= 8
        or len(left) != len(right)
        or not base.get("complete_regions")
        or not current.get("complete_regions")
        or not before.get("target_epoch")
        or before["target_epoch"] != after.get("target_epoch")
        or before.get("geometry_rev") != after.get("geometry_rev")
        or base["binding"] != current["binding"]
        or not 0 < base["source_100ns"] < current["source_100ns"]
        or not 0 < before["frame_id"] < after["frame_id"]
    ):
        return None
    changed = []
    for index, (old, new) in enumerate(zip(left, right)):
        if old["region"] != new["region"] or not old.get("region_sha256") or not new.get("region_sha256"):
            return None
        if old["region_sha256"] != new["region_sha256"]:
            changed.append(index)
    return dict(base_frame_id=before["frame_id"], changed_indices=changed)


def remember(s, frame, request, started):
    geom = geometry(frame) if s.dynamic or {"client", "bounds", "dpi"} <= frame.keys() else ()
    stamp = frame.get("source_100ns")
    if stamp and s.source_stamp is not None and stamp < s.source_stamp:
        raise ValueError("STALE")
    parts = crops(frame, request)
    previews = _coord_meta(frame, request, parts)
    view = digest(
        [
            geom,
            request.get("region"),
            request.get("regions"),
            [m["preview_size"] for m in previews],
            {
                k: frame.get(k)
                for k in (
                    "width",
                    "height",
                    "capture_scale",
                    "screen",
                    "rotation",
                    "calibrated_screen",
                    "physical_display_id",
                    "dpi",
                )
            },
        ]
    )
    if view != s.view:
        s.geometry_rev += 1
        s.geometry, s.view = geom, view
    fingerprint = (parts[0][1] if len(parts) == 1 else digest(parts)) if all(h for _, h in parts) else None
    same_view = s.geometry_rev == s.freshness.get("geometry_rev")
    previous = s.freshness.get("target_region_hash") if same_view else None
    changed = "unknown" if not (previous and fingerprint) else previous != fingerprint
    if stamp and stamp == s.source_stamp:
        started = s.freshness["captured_t0_ms"]
    else:
        s.frame_id += 1
    s.source_stamp = stamp
    s.freshness = dict(
        target_epoch=s.source,
        geometry_rev=s.geometry_rev,
        frame_id=s.frame_id,
        captured_t0_ms=started,
        content_changed=changed,
        target_region_hash=fingerprint,
    )
    if previews:
        # Output only, not part of FRESHNESS assertions. Static windows compare
        # the original capture against a new native frame, so never annotate it.
        for meta in previews:
            meta["geometry_rev"] = s.geometry_rev
        s.freshness["coord_meta"] = previews if "regions" in request else previews[0]
    # Do not alias the public response or retain unrelated UIA text in a write permit.
    keep = (
        "client",
        "bounds",
        "dpi",
        "screen",
        "source_100ns",
        "width",
        "height",
        "region_sha256",
        "capture_scale",
        "png_base64",
    )
    s.frame = {k: frame[k] for k in keep if k in frame} if s.dynamic else {}
    if s.frame.get("screen") is not None:
        s.frame["screen"] = dict(s.frame["screen"])
    if s.dynamic and "regions" in frame:
        s.frame["binding"] = tuple(frame.get(k) for k in ("hwnd", "pid", "start_ticks"))
        s.frame["complete_regions"] = type(stamp) is int and all(
            part.get("source_100ns") == stamp and (part.get("png_base64") or part.get("jpeg_base64"))
            for part in frame["regions"]
        )
        s.frame["regions"] = [dict(region=list(box), region_sha256=h) for box, h in parts]


def check_age(s):
    age = tick() - s.freshness["captured_t0_ms"]
    if not 0 <= age <= PROTOCOL["freshness"]["max_age_ms"]:
        raise ValueError("FRAME_EXPIRED")


def _check_action_view(s, action):
    check_age(s)
    if "geometry_rev" in action and (
        type(action["geometry_rev"]) is not int or action["geometry_rev"] != s.freshness["geometry_rev"]
    ):
        raise ValueError("STALE")
    check_content_changed(action, expected=s.freshness.get("content_changed"))


def _check_geometry(s, fresh):
    if geometry(fresh) != s.geometry or any(fresh.get(k) != s.frame.get(k) for k in ("screen", "width", "height")):
        raise ValueError("STALE")


def points(s, action):
    client, bounds, dpi = s.geometry
    origin = _frame_origin(s.frame.get("screen"), bounds)
    space = action["coord_space"]
    for suffix in ("", "2") if action.get("action") == "drag" else ("",):
        xy = []
        for i, axis in enumerate("xy"):
            size = client[i + 2] - client[i]
            value = action[axis + suffix]
            if space == "norm":
                if type(value) not in (int, float) or not 0 <= value <= 1:
                    raise ValueError("COORDINATE")
                value *= size - 1
            elif type(value) is not int or value < 0:
                raise ValueError("COORDINATE")
            elif space == "client_logical":
                value = value * dpi / 96
            elif space != "client_physical":
                raise ValueError("COORD_SPACE")
            pixel = round(value)  # Match the native client's ties-to-even transform.
            if not 0 <= pixel < size:
                raise ValueError("COORDINATE")
            xy.append(pixel + client[i] - origin[i])
        yield xy


def _select_targets(s, action, before):
    """The fast proof and the full verifier must admit exactly the same endpoints."""
    if action["steps"] != ["mouse"]:
        return [], set(range(len(before)))
    xy, selected = [], set()
    for index, (x, y) in enumerate(points(s, action)):
        xy.append([x, y])
        if before[0][0] is None:
            continue
        hits = [i for i, ((left, top, w, h), _) in enumerate(before) if left <= x < left + w and top <= y < top + h]
        if not hits:
            suffix = "2" if index else ""
            endpoint = ("start", "end")[index] if action.get("action") == "drag" else "point"
            raise ContractError(
                "TARGET_OUTSIDE_REGION",
                field="coord_space",
                rule="act.mouse.inside_region",
                hint="目标在已观察的裁片外。请核对 coord_meta 或重新观察包含目标的区域。",
                details=dict(
                    region_space=REGION_SPACE,
                    input_coord_space=action["coord_space"],
                    input_point=[action["x" + suffix], action["y" + suffix]],
                    mapped_frame_point=[x, y],
                    allowed_rects=[box for box, _ in before],
                    failed_endpoint=endpoint,
                    geometry_rev=s.freshness["geometry_rev"],
                ),
            )
        selected.update(hits)
    return xy, selected


def local_pixels(frame, x, y):
    # A resampled or lossy screenshot cannot establish exact equality.
    from PIL import Image

    if not frame.get("png_base64") or frame.get("capture_scale") != 1:
        raise ValueError("TARGET_REGION_REQUIRED")
    with Image.open(BytesIO(base64.b64decode(frame["png_base64"], validate=True))) as im:
        if im.size != (frame["width"], frame["height"]) or not (0 <= x < im.width and 0 <= y < im.height):
            raise ValueError("TARGET_REGION_REQUIRED")
        return im.crop((x - 16, y - 16, x + 17, y + 17)).convert("RGBA").tobytes()


def _is_lossless_full_frame(frame):
    return bool(frame.get("png_base64")) and frame.get("capture_scale") == 1


def _is_scaled_full_frame(frame):
    scale = frame.get("capture_scale")
    return (
        isinstance(scale, (int, float))
        and not isinstance(scale, bool)
        and math.isfinite(scale)
        and scale > 0
        and scale != 1
    )


class Proof(NamedTuple):
    mode: str
    boxes: list
    hashes: list
    screen_points: list
    geometry_rev: int | None = None


def prepare(s, action):
    """Plan only from server-held evidence; no capture or native IPC."""
    _check_action_view(s, action)
    args, old = s.observation, s.frame
    if args.get("mode") != "frame" or not old.get("source_100ns"):
        # Never authorize legacy views with a proof shortcut. The full verifier
        # rejects missing evidence before the pipe can be written.
        return None
    before = crops(old, args)
    rev = s.freshness["geometry_rev"]
    xy, selected = _select_targets(s, action, before)
    ox, oy = _frame_origin(old.get("screen"), s.geometry[1])
    absolute = [(x + ox, y + oy) for x, y in xy]
    if before[0][0] is not None:
        boxes, hashes = zip(*(before[i] for i in sorted(selected)))
        if not all(hashes):
            raise ValueError("TARGET_REGION_CHANGED")
        return Proof("digest", list(boxes), list(hashes), absolute, rev)
    if xy:
        w, h = old.get("width"), old.get("height")
        if w and h and any(not (0 <= x < w and 0 <= y < h) for x, y in xy):
            raise ValueError("COORDINATE")
        if _is_lossless_full_frame(old):
            from PIL import Image

            boxes, hashes = [], []
            with Image.open(BytesIO(base64.b64decode(old["png_base64"], validate=True))) as im:
                if im.size != (w, h):
                    raise ValueError("TARGET_REGION_REQUIRED")
                for x, y in xy:
                    left, top, right, bottom = max(0, x - 16), max(0, y - 16), min(w, x + 17), min(h, y + 17)
                    boxes.append([left, top, right - left, bottom - top])
                    raw = im.crop((left, top, right, bottom)).convert("RGB").convert("RGBA").tobytes("raw", "BGRA")
                    hashes.append(sha256(raw).hexdigest())
            return Proof("pointer", boxes, hashes, absolute, rev)
        if action.get("action") in ("click", "wheel") and _is_scaled_full_frame(old):
            return Proof("source", [], [], absolute, rev)
    # Preserve the existing keyboard, lossy 1:1 and scaled drag rules.
    return None


def verify_proof(s, plan, capture, check_target):
    check_age(s)
    if plan.geometry_rev is not None and plan.geometry_rev != s.freshness["geometry_rev"]:
        raise ValueError("STALE")
    fresh = capture(s.native, plan.boxes or None, 0, proof=plan.mode)
    old = s.frame
    _check_geometry(s, fresh)
    stamp = fresh.get("source_100ns", 0)
    # Only a live source probe can attest that the queue was empty.
    # It does not refresh the observation TTL or count as a post-action frame.
    if stamp < old["source_100ns"] or (
        stamp == old["source_100ns"] and not (plan.mode == "source" and fresh.get("unchanged") is True)
    ):
        raise ValueError("NO_NEW_FRAME")
    if [p["region_sha256"] for p in fresh["regions"]] != plan.hashes:
        raise ValueError("TARGET_REGION_CHANGED")
    check_target(s.native, plan.screen_points)
    check_age(s)


def verify(s, action, inspect):
    _check_action_view(s, action)
    args = s.observation
    old = s.frame
    if args.get("mode") != "frame" or not old.get("source_100ns"):
        raise ValueError("TARGET_REGION_REQUIRED")
    # Hot.Grab treats positive "since" as permission to reuse a cached frame.
    # Zero forces a capture newer than this request, not just newer than observation.
    fresh = inspect(s.native, args | {"since": 0})
    check_age(s)
    _check_geometry(s, fresh)
    if fresh.get("source_100ns", 0) <= old["source_100ns"]:
        raise ValueError("NO_NEW_FRAME")
    before, after = crops(old, args), crops(fresh, args)
    xy, selected = _select_targets(s, action, before)
    steps = action["steps"]
    if xy and before[0][0] is None:
        for x, y in xy:
            if _is_lossless_full_frame(old) and _is_lossless_full_frame(fresh):
                if local_pixels(old, x, y) != local_pixels(fresh, x, y):
                    raise ValueError("TARGET_REGION_CHANGED")
            else:
                width, height = old.get("width"), old.get("height")
                if width and height and not (0 <= x < width and 0 <= y < height):
                    raise ValueError("COORDINATE")
    elif (
        len(steps) == 1
        and steps[0] in KEYBOARD_STEPS
        and before[0][0] is None
        and "region" not in args
        and "regions" not in args
        and _is_scaled_full_frame(old)
        and _is_scaled_full_frame(fresh)
    ):
        # Scaled full-window previews drop whole-frame pixel equality for keyboard
        # input (e.g. blinking Electron caret) while keeping geometry/screen/TTL/frame checks.
        selected.clear()
    for i in selected:
        if not before[i][1] or before[i] != after[i]:
            raise ValueError("TARGET_REGION_CHANGED")
    check_age(s)
