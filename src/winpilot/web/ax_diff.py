"""Incremental interactive DOM / AX diff between consecutive snapshots."""

from __future__ import annotations


DIFF_FIELDS = ("added", "changed", "removed", "focused_ref", "selected_text")


def _item_key(item: dict) -> tuple:
    return (
        item.get("tag", ""),
        item.get("type", ""),
        item.get("role", ""),
        item.get("checked"),
        item.get("name", ""),
        item.get("href", ""),
        item.get("form_action", ""),
        bool(item.get("disabled", False)),
    )


def _sanitize_item(item: dict, *, sensitive: bool) -> dict:
    clean = dict(item)
    if sensitive:
        clean.pop("href", None)
        clean.pop("form_action", None)
        clean["name"] = ""
    return clean


def compute_ax_diff(
    previous_items: list[dict] | None,
    current_items: list[dict],
    *,
    sensitive: bool = False,
    focused_ref: str | None = None,
    selected_text: str | None = None,
) -> dict:
    """Return structured diff matching protocol.json diff fields.

    Sensitive pages redact selected_text and never expose link targets or names.
    """
    prev_by_ref = {item["ref"]: item for item in (previous_items or []) if "ref" in item}
    curr_by_ref = {item["ref"]: item for item in current_items if "ref" in item}

    added: list[dict] = []
    changed: list[dict] = []
    removed: list[dict] = []

    for ref, item in curr_by_ref.items():
        old = prev_by_ref.get(ref)
        if old is None:
            added.append(_sanitize_item(item, sensitive=sensitive))
        elif _item_key(old) != _item_key(item):
            changed.append(
                {
                    "ref": ref,
                    "before": _sanitize_item(old, sensitive=sensitive),
                    "after": _sanitize_item(item, sensitive=sensitive),
                }
            )

    for ref, old in prev_by_ref.items():
        if ref not in curr_by_ref:
            removed.append(_sanitize_item(old, sensitive=sensitive))

    safe_selected = "" if sensitive else (selected_text or "")[:512]
    safe_focus = focused_ref if (focused_ref in curr_by_ref) else None
    return {
        "added": added,
        "changed": changed,
        "removed": removed,
        "focused_ref": safe_focus,
        "selected_text": safe_selected,
    }
