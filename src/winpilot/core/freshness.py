"""Server-held capture evidence; RPC callers cannot replace a digest or timestamp."""

import base64
from hashlib import sha256
from typing import NamedTuple
from io import BytesIO
import math

from winpilot.contract.schema import PROTOCOL, tick
from winpilot.web.verify import digest

KEYBOARD_STEPS = frozenset({"type_text", "hotkey", "key_hold", "key_up"})


def geometry(frame):
    return tuple(frame["client"]), tuple(frame["bounds"]), frame["dpi"]


def crops(frame, request):
    if "regions" in request:
        parts = frame.get("regions", [])
        if [p["region"] for p in parts] != request["regions"]:
            raise ValueError("REGION")
        return [(p["region"], p.get("region_sha256")) for p in parts]
    return [(request.get("region"), frame.get("region_sha256"))]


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
        if (
            old["region"] != new["region"]
            or not old.get("region_sha256")
            or not new.get("region_sha256")
        ):
            return None
        if old["region_sha256"] != new["region_sha256"]:
            changed.append(index)
    return dict(base_frame_id=before["frame_id"], changed_indices=changed)


def remember(s, frame, request, started):
    geom = geometry(frame) if s.dynamic or {"client", "bounds", "dpi"} <= frame.keys() else ()
    view = digest(
        [
            geom,
            request.get("region"),
            request.get("regions"),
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
    parts = crops(frame, request)
    fingerprint = (parts[0][1] if len(parts) == 1 else digest(parts)) if all(h for _, h in parts) else None
    same_view = s.geometry_rev == s.freshness.get("geometry_rev")
    previous = s.freshness.get("target_region_hash") if same_view else None
    changed = "unknown" if not (previous and fingerprint) else previous != fingerprint
    stamp = frame.get("source_100ns")
    if stamp and s.source_stamp is not None and stamp < s.source_stamp:
        raise ValueError("STALE")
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


def points(s, action):
    client, bounds, dpi = s.geometry
    screen = s.frame.get("screen") or {}
    for suffix in ("", "2") if action.get("action") == "drag" else ("",):
        xy = []
        for i, axis in enumerate("xy"):
            size = client[i + 2] - client[i]
            value = action[axis + suffix]
            if action["coord_space"] == "norm":
                value *= size - 1
            elif action["coord_space"] == "client_logical":
                value *= dpi / 96
            if not 0 <= round(value) < size:
                raise ValueError("COORDINATE")
            xy.append(round(value) + client[i] - screen.get(axis, bounds[i]))
        yield xy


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


def prepare(s, action):
    """Plan only from server-held evidence; no capture or native IPC."""
    check_age(s)
    args, old = s.observation, s.frame
    if args.get("mode") != "frame" or not old.get("source_100ns"):
        # Never authorize legacy views with a proof shortcut. The full verifier
        # rejects missing evidence before the pipe can be written.
        return None
    before = crops(old, args)
    mouse = action["steps"] == ["mouse"]
    xy = list(points(s, action)) if mouse else []
    screen = old.get("screen") or {}
    absolute = [(x + screen.get("x", s.geometry[1][0]), y + screen.get("y", s.geometry[1][1])) for x, y in xy]
    if before[0][0] is not None:
        selected = set() if mouse else set(range(len(before)))
        for x, y in xy:
            hits = [i for i, ((l, t, w, h), _) in enumerate(before) if l <= x < l + w and t <= y < t + h]
            if not hits:
                raise ValueError("TARGET_OUTSIDE_REGION")
            selected.update(hits)
        boxes, hashes = zip(*(before[i] for i in sorted(selected)))
        if not all(hashes):
            raise ValueError("TARGET_REGION_CHANGED")
        return Proof("digest", list(boxes), list(hashes), absolute)
    if mouse:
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
                    l, t, r, b = max(0, x - 16), max(0, y - 16), min(w, x + 17), min(h, y + 17)
                    boxes.append([l, t, r - l, b - t])
                    raw = im.crop((l, t, r, b)).convert("RGB").convert("RGBA").tobytes("raw", "BGRA")
                    hashes.append(sha256(raw).hexdigest())
            return Proof("pointer", boxes, hashes, absolute)
        if action.get("action") in ("click", "wheel") and _is_scaled_full_frame(old):
            return Proof("source", [], [], absolute)
    # Preserve the existing keyboard, lossy 1:1 and scaled drag rules.
    return None


def verify_proof(s, plan, capture, check_target):
    check_age(s)
    fresh = capture(s.native, plan.boxes or None, 0, proof=plan.mode)
    old = s.frame
    if geometry(fresh) != s.geometry or any(
        fresh.get(k) != old.get(k) for k in ("screen", "width", "height")
    ):
        raise ValueError("STALE")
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
    check_age(s)
    args = s.observation
    old = s.frame
    if args.get("mode") != "frame" or not old.get("source_100ns"):
        raise ValueError("TARGET_REGION_REQUIRED")
    # Hot.Grab treats positive "since" as permission to reuse a cached frame.
    # Zero forces a capture newer than this request, not just newer than observation.
    fresh = inspect(s.native, args | {"since": 0})
    check_age(s)
    if geometry(fresh) != s.geometry or fresh.get("screen") != old.get("screen"):
        raise ValueError("STALE")
    if fresh.get("source_100ns", 0) <= old["source_100ns"]:
        raise ValueError("NO_NEW_FRAME")
    before, after = crops(old, args), crops(fresh, args)
    selected = set(range(len(before)))
    steps = action["steps"]
    if steps == ["mouse"]:
        selected.clear()
        for x, y in points(s, action):
            if before[0][0] is None:
                if _is_lossless_full_frame(old) and _is_lossless_full_frame(fresh):
                    if local_pixels(old, x, y) != local_pixels(fresh, x, y):
                        raise ValueError("TARGET_REGION_CHANGED")
                else:
                    width, height = old.get("width"), old.get("height")
                    if width and height and not (0 <= x < width and 0 <= y < height):
                        raise ValueError("COORDINATE")
                continue
            hits = [i for i, ((l, t, w, h), _) in enumerate(before) if l <= x < l + w and t <= y < t + h]
            if not hits:
                raise ValueError("TARGET_OUTSIDE_REGION")
            selected.update(hits)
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
