"""MCP and the local estimator must agree on what actually reaches the model."""

import base64
import binascii
from hashlib import sha256
from io import BytesIO
import struct


CONTENT_SOURCES = ("system_trusted", "local_verified", "external_readonly", "untrusted_remote")


IMAGES = {"png_base64": "image/png", "jpeg_base64": "image/jpeg"}


_JPEG_SOF = frozenset({0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7, 0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF})


def jpeg_dimensions(raw):
    """Parse width and height from JPEG SOF0/SOF2/... markers without external decoders."""
    if not isinstance(raw, (bytes, bytearray)) or len(raw) < 4 or raw[:2] != b"\xff\xd8":
        return None
    pos, end = 2, len(raw)
    while pos + 1 < end:
        if raw[pos] != 0xFF:
            pos += 1
            continue
        while pos < end and raw[pos] == 0xFF:
            pos += 1
        if pos >= end:
            break
        marker = raw[pos]
        pos += 1
        if marker in (0xD8, 0xD9, 0x01) or 0xD0 <= marker <= 0xD7:
            continue
        if marker == 0xDA:  # SOS: image scan data starts
            break
        if pos + 2 > end:
            break
        seg_len = struct.unpack_from(">H", raw, pos)[0]
        if seg_len < 2 or pos + seg_len > end:
            break
        if marker in _JPEG_SOF and seg_len >= 7:
            height, width = struct.unpack_from(">HH", raw, pos + 3)
            if 0 < width <= 65535 and 0 < height <= 65535:
                return width, height
            return None
        pos += seg_len
    return None


def image_dimensions(raw):
    """Return (width, height) for PNG or JPEG bytes, or None if unreadable."""
    if not isinstance(raw, (bytes, bytearray)):
        return None
    if len(raw) >= 24 and raw.startswith(b"\x89PNG\r\n\x1a\n"):
        w, h = struct.unpack_from(">II", raw, 16)
        if 0 < w <= 65535 and 0 < h <= 65535:
            return w, h
        return None
    return jpeg_dimensions(raw)


def prepare_web_screenshot(raw, *, crop=None, max_dim=960, quality=75):
    """Optionally crop (CSS rect + dpr/viewport) and scale a web JPEG to max_dim.

    Returns (jpeg_bytes, [width, height] or None). Non-JPEG test stubs pass through untouched.
    """
    dims = image_dimensions(raw)
    if dims is None:
        return raw, None
    w, h = dims
    need_crop = isinstance(crop, dict) and all(k in crop for k in ("x", "y", "w", "h"))
    need_scale = bool(max_dim and max(w, h) > max_dim)
    if not need_crop and not need_scale:
        return raw, [w, h]
    try:
        from PIL import Image

        with Image.open(BytesIO(raw)) as im:
            im = im.convert("RGB")
            iw, ih = im.size
            if need_crop:
                vw = float(crop.get("vw") or 0)
                vh = float(crop.get("vh") or 0)
                dpr = float(crop.get("dpr") or 1.0)
                sx = (iw / vw) if vw > 0 else dpr
                sy = (ih / vh) if vh > 0 else dpr
                left = max(0, min(iw - 1, int(round(float(crop["x"]) * sx))))
                top = max(0, min(ih - 1, int(round(float(crop["y"]) * sy))))
                right = max(left + 1, min(iw, int(round((float(crop["x"]) + float(crop["w"])) * sx))))
                bottom = max(top + 1, min(ih, int(round((float(crop["y"]) + float(crop["h"])) * sy))))
                im = im.crop((left, top, right, bottom))
                iw, ih = im.size
            if max_dim and max(iw, ih) > max_dim:
                scale = max_dim / max(iw, ih)
                nw = max(1, round(iw * scale))
                nh = max(1, round(ih * scale))
                im = im.resize((nw, nh), Image.Resampling.LANCZOS)
                iw, ih = im.size
            buf = BytesIO()
            im.save(buf, format="JPEG", quality=quality)
            return buf.getvalue(), [iw, ih]
    except Exception:
        return raw, [w, h]


def image_digest(image):
    """SHA-256 hex digest of the decoded PNG/JPEG bytes actually delivered to clients."""
    try:
        return sha256(base64.b64decode(image, validate=True)).hexdigest()
    except (binascii.Error, ValueError, TypeError):
        return None


def annotate_image_meta(frame, *, index=None):
    """Add backward-compatible image_sha256, mime_type and optional image_index in-place."""
    if not isinstance(frame, dict):
        return frame
    for key, mime_type in IMAGES.items():
        if key in frame and isinstance(frame[key], str):
            if "image_sha256" not in frame:
                digest_hex = image_digest(frame[key])
                if digest_hex:
                    frame["image_sha256"] = digest_hex
            frame.setdefault("mime_type", mime_type)
            break
    if index is not None:
        frame["image_index"] = index
    return frame


def split_frame(obj):
    """Return a copy without image bytes, preserving all producer metadata."""
    data = obj["data"]
    observation = data.get("observation")
    nested = isinstance(observation, dict) and IMAGES.keys() & observation.keys()
    frame = observation if nested else data
    for key, mime in IMAGES.items():
        if key in frame:
            meta = frame.copy()
            image = meta.pop(key)
            size = len(image) * 3 // 4 - (len(image) - len(image.rstrip("=")))
            meta.update(frame_included=True, frame_bytes=size)
            return obj | {"data": data | {"observation": meta} if nested else meta}, image, mime
    return obj, None, None


def split_content(obj):
    """One ordered projection for MCP blocks and the token ledger."""
    data = obj["data"]
    observation = data.get("observation")
    capture = observation if isinstance(observation, dict) else data
    if not capture.get("regions") or not isinstance(capture["regions"][0], dict):
        text, image, mime = split_frame(obj)
        return text, [] if image is None else [(image, mime, capture.get("preview"))]

    regions, frames = [], []
    for index, part in enumerate(capture["regions"]):
        text, image, mime = split_frame({"data": part})
        meta = text["data"]
        if image is not None:
            meta.setdefault("image_index", index)
            meta.setdefault("mime_type", mime)
            if "image_sha256" not in meta:
                meta["image_sha256"] = image_digest(image)
            frames.append((image, mime, part.get("preview")))
        regions.append(meta)
    capture = capture | {"regions": regions}
    return obj | {
        "data": data | {"observation": capture} if isinstance(observation, dict) else capture
    }, frames
