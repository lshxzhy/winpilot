"""Only five tools. Both adapters and the service use these closed schemas."""

import ctypes
import json
import re
import struct
import time
import uuid
from pathlib import Path
from urllib.parse import urlsplit

from winpilot.contract.content import CONTENT_SOURCES
from winpilot.contract.keymap import KEYMAP, canonical_hotkey, canonical_key_name

PROTOCOL = json.loads(Path(__file__).with_name("protocol.json").read_text("utf-8"))
LIMIT = PROTOCOL["frame"]["max_bytes"]
ID = {"type": "string", "pattern": "^[a-zA-Z0-9_-]{1,64}$"}
POS = {"type": "integer", "minimum": 1, "maximum": 2**53 - 1}
NATURAL = {**POS, "minimum": 0}
TEXT_LIMIT = PROTOCOL["native"]["methods"]["type_text"]["max_utf16_units"]
TYPE_TEXT_HINT = f"Use at most {TEXT_LIMIT} UTF-16 units and specify newline_mode for line breaks."
COMMON = {"v": {"const": 1}, "rid": ID, "timeout_ms": {**POS, "maximum": 120000}}


def choice(*values):
    return {"enum": list(values)}


def tool(required, **props):
    return {
        "type": "object",
        "additionalProperties": False,
        "properties": COMMON | props,
        "required": required.split(),
    }


WEB_MODES = (
    "dom_interactive",
    "table",
    "xhr_recent",
    "article",
    "records",
    "ax_diff",
    "tabs",
    "diagnostics",
    "downloads",
    "screenshot",
)
WEB_ACTIONS = (
    "goto",
    "click_ref",
    "fill_ref",
    "select_ref",
    "press",
    "wait_network_idle",
    "click_xy",
    "new_tab",
    "select_tab",
    "activate_tab",
    "close_tab",
    "back",
    "forward",
    "reload",
    "scroll",
    "select_option",
    "upload_files",
)
WINDOW_CONTROL_ACTIONS = ("activate_window", "uia_invoke", "uia_set_value")
UIA_FIELDS = ("uia_diff", "focused_element", "selected_text", "document_text", "owned_popups")
UIA_VIEWS = ("full", "focus", "find")
UIA_VIEW_FIELDS = ("uia_view", "uia_filter")
UIA_FILTER_MAX_LIMIT = 16
UIA_FILTER_DEFAULT_LIMIT = 6
UIA_FILTER_ROLE = {"type": "string", "minLength": 1, "maxLength": 64, "pattern": r"^[A-Za-z0-9._-]{1,64}$"}
UIA_FILTER = {
    "type": "object",
    "additionalProperties": False,
    "properties": {
        "roles": {
            "type": "array",
            "minItems": 1,
            "maxItems": 16,
            "uniqueItems": True,
            "items": UIA_FILTER_ROLE,
        },
        "name_contains": {"type": "string", "minLength": 1, "maxLength": 128},
        "auto_id": {"type": "string", "minLength": 1, "maxLength": 128},
        "limit": {**POS, "maximum": UIA_FILTER_MAX_LIMIT},
        "shell_only": {"type": "boolean"},
    },
}
EXTRACT_FILTER = {
    "type": "object",
    "additionalProperties": False,
    "properties": {
        "tags": {
            "type": "array",
            "minItems": 1,
            "maxItems": 16,
            "uniqueItems": True,
            "items": UIA_FILTER_ROLE,
        },
        "roles": {
            "type": "array",
            "minItems": 1,
            "maxItems": 16,
            "uniqueItems": True,
            "items": UIA_FILTER_ROLE,
        },
        "contains": {"type": "string", "minLength": 1, "maxLength": 128},
        "columns": {
            "type": "array",
            "minItems": 1,
            "maxItems": 32,
            "uniqueItems": True,
            "items": {"type": "string", "minLength": 1, "maxLength": 128},
        },
    },
}
WEB_SEQUENCE_OPS = ("fill_ref", "select_option", "select_ref", "scroll")
WINDOW_SEQUENCE_OPS = ("uia_set_value", "hotkey")
FLAG = {"type": "boolean", "default": False}
KEY_FIELDS = dict(business_key=ID, idempotency_key=ID, content_source=choice(*CONTENT_SOURCES))
CONTENT_STATES = tuple(PROTOCOL["wave7"]["freshness"]["content_changed"])
FRESHNESS = dict(
    target_epoch=ID,
    geometry_rev=NATURAL,
    frame_id=POS,
    captured_t0_ms=NATURAL,
    content_changed=choice(*CONTENT_STATES) | {"description": "默认省略"},
    target_region_hash={"type": "string", "pattern": "^[0-9a-fA-F]{64}$"},
)
WINDOW_ACTIONS = ("mouse", "hotkey", "key_hold", "type_text")
KEYBOARD = PROTOCOL["window_keyboard"]
HOLD = KEYBOARD["key_hold"]
WEB_PRESS_KEYS = (
    "Enter",
    "Tab",
    "Escape",
    "ArrowDown",
    "ArrowUp",
    "Space",
    "ArrowLeft",
    "ArrowRight",
    "Backspace",
    "Delete",
    "Home",
    "End",
    "PageUp",
    "PageDown",
)
VERIFIED_EDIT_HOTKEYS = tuple(map(canonical_hotkey, KEYBOARD["sequence"]["verified_edit"]))
SEQUENCE_HOTKEYS = VERIFIED_EDIT_HOTKEYS + tuple(map(canonical_hotkey, KEYBOARD["sequence"]["ordinary_extra"]))
HOTKEY_KEYS = tuple(name for name, key in KEYMAP.items() if key.native_name is not None)
KEY_HOLD_KEYS = tuple(name for name, key in KEYMAP.items() if key.legacy_scan is not None)
CREDENTIAL = "fill_credential"
URL = {"type": "string", "minLength": 9, "maxLength": 2048}
COORD = {"type": "number", "minimum": 0, "maximum": 65535}
KEY = {"type": "string", "pattern": "^[A-Za-z0-9]{1,20}$"}


def sequence_keys_schema(combinations):
    names = dict.fromkeys(name for chord in combinations for name in chord)
    return {"type": "array", "minItems": 1, "maxItems": 2, "items": {"type": "string", **choice(*names)}}


REGION_SPACE = PROTOCOL["wave7"]["region_space"]
REGION_MAX_AREA = 262144
MAX_REGIONS = 8
STATIC_TARGETS = ("example", "python", "ietf")
COMMON_OPEN_OPTIONS = (
    "mutation_policy",
    "allow_disk",
    "content_source",
    "business_key",
    "idempotency_key",
)
WEB_ONLY_OPEN_FIELDS = (
    "recipe",
    "fields",
    "pk",
    "source",
    "isolation",
    "visible",
    "network",
    "web_profile_mode",
    "surface",
)
DEFAULT_WEB_SURFACE = PROTOCOL["session"]["web_surface"]["default"]
SESSION_OPS = tuple(dict.fromkeys((*PROTOCOL["session"]["ops"], "list_windows")))
OPEN_CHANNELS = ("msedge", "chrome")
SESSION_OP_CONSTRAINTS = {
    "probe": {"required": (), "allowed": ()},
    "list_windows": {"required": (), "allowed": ("process", "title_contains")},
    "open": {
        "required": ("target",),
        "allowed": (
            "target",
            "book",
            "case",
            "channel",
            "hwnd",
            "url",
            "isolation",
            "visible",
            "network",
            "dynamic",
            "recipe",
            "fields",
            "pk",
            "source",
            *COMMON_OPEN_OPTIONS,
            "web_profile_mode",
            "surface",
        ),
    },
    "status": {"required": (), "allowed": ("sid", "op_id", "ticket", "wait_ms")},
    "reconcile": {"required": ("op_id",), "allowed": ("op_id",)},
    "close": {"required": ("sid",), "allowed": ("sid",)},
}
ORIGIN_POLICY = {
    "auto_allow_loopback": True,
    "requires_exact_origin": False,
    "allowed": ("HTTP(S) public host", "HTTP(S) loopback or LAN"),
    "hint": "Check the supplied arguments against the tool schema.",
}
TARGET_CONSTRAINTS = {
    **{
        name: {
            "required_open": (),
            "optional_open": COMMON_OPEN_OPTIONS,
            "observe_modes": (),
            "extract_supported": True,
            "extract_modes": (),
            "act_steps": (),
        }
        for name in STATIC_TARGETS
    },
    "lab": {
        "required_open": (),
        "optional_open": ("book", "case", "channel", *COMMON_OPEN_OPTIONS),
        "observe_modes": (),
        "extract_supported": True,
        "extract_modes": (),
        "act_steps": ("draft", "submit"),
    },
    "native_editor": {
        "required_open": ("hwnd",),
        "optional_open": COMMON_OPEN_OPTIONS,
        "observe_modes": (),
        "extract_supported": False,
        "extract_modes": (),
        "act_steps": ("type_text",),
    },
    "web": {
        "required_open": ("url",),
        "optional_open": ("channel", *WEB_ONLY_OPEN_FIELDS, *COMMON_OPEN_OPTIONS),
        "observe_modes": (),
        "extract_supported": True,
        "extract_modes": WEB_MODES,
        "act_steps": ("sequence", *WEB_ACTIONS, CREDENTIAL),
        "origin_policy": ORIGIN_POLICY,
    },
    "window": {
        "required_open": ("hwnd",),
        "optional_open": ("dynamic", *COMMON_OPEN_OPTIONS),
        "observe_modes": ("uia", "frame"),
        "extract_supported": False,
        "extract_modes": (),
        "act_steps": ("sequence", *WINDOW_ACTIONS, *WINDOW_CONTROL_ACTIONS, CREDENTIAL),
    },
}
OBSERVE_CONSTRAINTS = {
    "modes": ("uia", "frame"),
    "uia_views": UIA_VIEWS,
    "uia_only_fields": ("max_depth", "uia_cursor", *UIA_FIELDS, *UIA_VIEW_FIELDS),
    "frame_only_fields": ("region", "regions", "since"),
    "mutually_exclusive": (
        ("region", "regions"),
        ("ax_diff", "mode"),
        *(("max_depth", field) for field in ("uia_cursor", *UIA_FIELDS, *UIA_VIEW_FIELDS)),
    ),
    "limits": {
        "max_depth": 4,
        "uia_filter_limit_max": UIA_FILTER_MAX_LIMIT,
        "uia_filter_limit_default": UIA_FILTER_DEFAULT_LIMIT,
        "region_max_area_px": REGION_MAX_AREA,
        "max_regions": MAX_REGIONS,
    },
}
EXTRACT_CONSTRAINTS = {
    "modes": WEB_MODES,
    "records_only_fields": ("source", "fields", "dataset_ref"),
    "table_index_modes": ("table", "records"),
    "table_index_disallowed_sources": ("response",),
    "cursor_requires_dataset_ref": True,
}
# Variant requirements and examples share the same source as validation.
MOUSE_ACTIONS = {
    "click": ((), ("button",)),
    "double_click": ((), ("button",)),
    "right_click": ((), ("button",)),
    "hover": ((), ()),
    "drag": (("x2", "y2"), ("button", "duration_ms", "hold_before_ms", "hold_after_ms")),
    "wheel": (("delta",), ()),
}
ACT_REQUIRED_FIELDS = {
    "sequence": ("sequence",),
    "activate_window": ("hwnd",),
    "uia_invoke": ("uia_ref",),
    "uia_set_value": ("uia_ref", "text"),
    "type_text": ("text",),
    "mouse": ("action", "x", "y", "coord_space"),
    "hotkey": ("keys",),
    "key_hold": tuple(HOLD["required"]),
    CREDENTIAL: ("alias",),
    "goto": ("url",),
    "new_tab": ("url",),
    "select_tab": ("tab_ref",),
    "activate_tab": ("tab_ref",),
    "close_tab": ("tab_ref",),
    "select_option": ("ref", "text"),
    "upload_files": ("ref", "files"),
    "click_ref": ("ref",),
    "fill_ref": ("ref", "text"),
    "select_ref": ("ref", "text"),
    "press": ("key",),
    "click_xy": ("x", "y"),
}


def mouse_example(action="wheel"):
    values = dict(action=action, x=32, y=48, coord_space="client_physical", delta=-120, x2=64, y2=80)
    keys = ACT_REQUIRED_FIELDS["mouse"] + MOUSE_ACTIONS[action][0]
    return {"steps": ["mouse"], **{k: values[k] for k in keys}}


def _action_fields(op, action):
    required = set(ACT_REQUIRED_FIELDS.get(op, ()))
    optional = set(KEY_FIELDS)
    if op in WINDOW_ACTIONS:
        optional.add("verify_after")
    if op in (*WINDOW_ACTIONS, *WINDOW_CONTROL_ACTIONS, "sequence"):
        optional.update(FRESHNESS)
    elif op == CREDENTIAL:
        optional.update(("hwnd", "ref"))
    else:
        optional.add("allow_commit")
    if op == "mouse":
        need, opt = MOUSE_ACTIONS.get(action, ((), ())) if isinstance(action, str) else ((), ())
        required.update(need)
        optional.update(opt)
    elif op == "type_text":
        optional.add("newline_mode")
    elif op == "key_hold":
        for group in HOLD["one_of"]:
            optional.update(group)
    elif op == "scroll":
        optional.update(("ref", "pixels", "direction"))
    elif op in ("click_ref", "fill_ref", "select_ref", "select_option"):
        optional.update(("href", "form_action"))
    return required, optional


CONTRACT_ERROR_FIELDS = ("detail_code", "field", "rule", "allowed", "limit", "hint", "retryable")
REGISTERED_ERROR_CODES = frozenset(
    {
        "ACT",
        "ANCHORS",
        "ARGUMENTS",
        "DUPLICATE_FIELD",
        "ENVELOPE",
        "EXPIRED",
        "FIELDS",
        "FRAME",
        "HUMAN_ACTIVE_FOREGROUND",
        "INTEGER",
        "MODE",
        "NONFINITE",
        "NOT_SUPPORTED",
        "OBJECT",
        "OP_CONFLICT",
        "ORIGIN",
        "READ_ONLY",
        "RECIPE",
        "REGION",
        "SESSION",
        "SINGLE_LINE_ONLY",
        "SIZE",
        "STALE_OR_UNVERIFIED",
        "STRING",
        "TABLE_INDEX",
        "TARGET_OUTSIDE_REGION",
        "UNSAFE_URL",
        "WINDOW_NOT_FOCUSED",
    }
)


def sanitize_error_code(code):
    """Allow only static registered error codes; fold any unregistered text to ARGUMENTS."""
    return code if isinstance(code, str) and code in REGISTERED_ERROR_CODES else "ARGUMENTS"


def _copy_safe(value):
    if isinstance(value, (tuple, list)):
        return [_copy_safe(v) for v in value]
    if isinstance(value, dict):
        return {k: _copy_safe(v) for k, v in value.items()}
    return value


class ContractError(ValueError):
    """Backward-compatible ValueError carrying structured, zero-echo contract diagnostics."""

    def __init__(self, code, *, field=None, rule="", allowed=None, limit=None, hint="", retryable=True, details=None):
        safe_code = sanitize_error_code(code)
        super().__init__(safe_code)
        self.code = safe_code
        self.field = field
        self.rule = rule
        self.allowed = _copy_safe(allowed)
        self.limit = _copy_safe(limit)
        self.hint = hint
        self.retryable = bool(retryable)
        self.details = _copy_safe(details or {})

    def to_dict(self):
        return _copy_safe(self.details) | {
            "detail_code": sanitize_error_code(self.code),
            "field": self.field,
            "rule": self.rule,
            "allowed": _copy_safe(self.allowed),
            "limit": _copy_safe(self.limit),
            "hint": self.hint,
            "retryable": self.retryable,
        }


_UNSET = object()
_VIEW_DEFAULT = "视图引用默认只传 sid + rev + expect，不必抄回派生字段。"


def _is_content_state(value):
    return type(value) is bool or (type(value) is str and value == "unknown")


def content_changed_diagnostic(got, *, expected=_UNSET):
    """Closed field-only diagnostic; never stringify arbitrary input or a request."""

    def safe(value):
        if (
            _is_content_state(value)
            or (type(value) is int and value in (0, 1))
            or (type(value) is str and value in ("true", "false", "0", "1"))
        ):
            return value
        return None

    known = _is_content_state(expected)
    json_types = (bool, str, int, float, list, dict, type(None))
    return dict(
        field="content_changed",
        expected_type=type(expected).__name__ if known else 'bool | "unknown"',
        got_type=type(got).__name__ if type(got) in json_types else "other",
        expected=list(CONTENT_STATES) if expected is _UNSET else (expected if known else None),
        got=safe(got),
    )


def check_content_changed(args, *, expected=_UNSET):
    """Omission makes no assertion. In particular 0 == False is not a match."""
    if "content_changed" not in args:
        return
    got = args["content_changed"]
    if not _is_content_state(got):
        raise ContractError(
            "ARGUMENTS",
            field="content_changed",
            rule="schema.enum",
            allowed=CONTENT_STATES,
            details=content_changed_diagnostic(got),
            hint='content_changed 只接受布尔 true、false 或字符串 "unknown"。' + _VIEW_DEFAULT,
        )
    if expected is not _UNSET and (type(got) is not type(expected) or got != expected):
        raise ContractError(
            "STALE_OR_UNVERIFIED",
            field="content_changed",
            rule="act.view_match",
            details=content_changed_diagnostic(got, expected=expected),
            hint=_VIEW_HINTS["content_changed"],
        )


def _fail(code, *, field=None, rule="", allowed=None, limit=None, hint="", retryable=True):
    raise ContractError(
        code,
        field=field,
        rule=rule,
        allowed=allowed,
        limit=limit,
        hint=hint,
        retryable=retryable,
    )


def require_visible(visible=True):
    if visible is not True:
        _fail(
            "SESSION",
            field="visible",
            rule="session.open.visible_required",
            allowed=[True],
            hint="A visible browser is required.",
        )


class BeforeSend(ValueError):
    """A fresh intent was refused before dispatch, never an uncertain write."""


FIELD = {"type": "string", "pattern": r"^[\w-]{1,64}$"}
FIELDS = {"type": "array", "minItems": 1, "maxItems": 64, "uniqueItems": True, "items": FIELD}
SOURCE = choice("auto", "response", "dom")
# A CSS subset: no script, attribute probing, pseudo-class or selector engines.
CSS = {
    "type": "string",
    "minLength": 1,
    "maxLength": 160,
    "pattern": r'^[\w.# >-]+$|^\[role="?(?:grid|table|row|cell|gridcell)"?\]$',
}
RECIPE = {
    "type": "object",
    "additionalProperties": False,
    "properties": {
        "path": {"type": "string", "pattern": r"^/[\w./~-]*$", "maxLength": 512},
        "filters": {
            "type": "object",
            "maxProperties": 16,
            "propertyNames": FIELD,
            "additionalProperties": {"type": "string", "maxLength": 128},
        },
        "account": ID,
        "rows_key": FIELD,
        "fields": FIELDS,
        "pk": FIELD,
        "source": SOURCE,
        "selector": CSS,
        "columns": {
            "type": "object",
            "maxProperties": 64,
            "propertyNames": FIELD,
            "additionalProperties": CSS,
        },
        "allow_disk": {"type": "boolean"},
    },
}


REGION = {"type": "array", "minItems": 4, "maxItems": 4, "items": {**NATURAL, "maximum": 2**31 - 1}}
REGIONS = {"type": "array", "minItems": 1, "maxItems": MAX_REGIONS, "items": REGION}


WEB_REF = {"type": "string", "pattern": "^@e[1-9][0-9]{0,15}$"}
ACT_EXPECT = "Use the actual data.result_ref from the last observation; omit derived freshness fields by default."
ACT_REV = "Revision from the same observation."
ACT_VIEW_ARGS = f"expect {ACT_EXPECT} rev {ACT_REV} "
ACT_OP_ID = "Unique operation ID. Reuse only for the same intent."
ACT_ALLOW_COMMIT = "Explicitly authorize a remote commit."
TOOLS = {
    "session": tool(
        "op",
        op=choice(*SESSION_OPS),
        process={
            "type": "string",
            "minLength": 1,
            "maxLength": 128,
            "description": "Process name for list_windows",
        },
        title_contains={
            "type": "string",
            "minLength": 1,
            "maxLength": 128,
            "description": "Title substring for list_windows",
        },
        target=choice("example", "python", "ietf", "lab", "native_editor", "web", "window"),
        url=URL,
        recipe=RECIPE,
        fields=FIELDS,
        pk=FIELD,
        source=SOURCE,
        ticket=ID,
        wait_ms={**NATURAL, "maximum": 5000},
        mutation_policy=choice("interactive", "read_only") | {"default": "interactive"},
        allow_disk={"type": "boolean", "default": True},
        **KEY_FIELDS,
        web_profile_mode=choice("strict", "standard_spa") | {"default": "strict"},
        surface=choice("work") | {"default": "work"},
        isolation=choice("ephemeral") | {"default": "ephemeral"},
        visible={"type": "boolean", "const": True, "default": True},
        network=choice("browser", "direct", "system_proxy"),
        dynamic={"type": "boolean"},
        hwnd=POS,
        sid=ID,
        op_id=ID,
        book=ID,
        channel=choice(*OPEN_CHANNELS),
        case=choice("normal", "duplicate", "mixed", "swap", "redirect", "empty", "fake", "drop", "async", "repeated"),
    ),
    "observe": tool(
        "sid",
        sid=ID,
        since_rev=POS,
        mode=choice("uia", "frame"),
        uia_cursor=ID,
        ax_diff=FLAG,
        **dict.fromkeys(UIA_FIELDS, FLAG),
        uia_view=choice(*UIA_VIEWS) | {"default": "full"},
        uia_filter=UIA_FILTER,
        max_depth={**NATURAL, "maximum": 4},
        since=NATURAL,
        region=REGION,
        regions=REGIONS,
    ),
    "extract": tool(
        "sid",
        sid=ID,
        rev=POS,
        source_ref=ID,
        since_rev=POS,
        mode=choice(*WEB_MODES),
        ref=WEB_REF,
        ax_diff=FLAG,
        fields=FIELDS,
        source=SOURCE,
        dataset_ref=ID,
        table_index=NATURAL,
        since_digest=ID,
        compact=FLAG,
        limit=POS,
        cursor=NATURAL,
        filter=EXTRACT_FILTER,
    ),
    "act": tool(
        "sid op_id rev steps expect",
        sid=ID,
        op_id={**ID, "description": ACT_OP_ID},
        rev={**POS, "description": ACT_REV},
        steps={
            "type": "array",
            "minItems": 1,
            "maxItems": 1,
            "items": {
                "type": "string",
                "enum": [
                    "sequence",
                    "draft",
                    "submit",
                    *WEB_ACTIONS,
                    *WINDOW_ACTIONS,
                    *WINDOW_CONTROL_ACTIONS,
                    CREDENTIAL,
                ],
            },
        },
        sequence={
            "type": "array",
            "minItems": 1,
            "maxItems": 8,
            "description": "Same-window (<=4) or same-page web (<=8) local edits only; stops at first failure, no rollback.",
            "items": {
                "type": "object",
                "additionalProperties": False,
                "required": ["op"],
                "properties": {
                    "op": choice("uia_set_value", "hotkey", *WEB_SEQUENCE_OPS),
                    "uia_ref": ID,
                    "ref": WEB_REF,
                    "direction": choice("up", "down", "left", "right"),
                    "pixels": {**POS, "maximum": 100000},
                    "text": {"type": "string", "minLength": 1, "maxLength": TEXT_LIMIT},
                    "keys": sequence_keys_schema(VERIFIED_EDIT_HOTKEYS),
                },
            },
        },
        **KEY_FIELDS,
        **FRESHNESS,
        href=URL,
        form_action=URL,
        uia_ref=ID,
        expect={**ID, "description": ACT_EXPECT},
        url=URL,
        ref=WEB_REF,
        tab_ref=ID,
        direction=choice("up", "down", "left", "right"),
        pixels={**POS, "maximum": 100000},
        files={
            "type": "array",
            "minItems": 1,
            "maxItems": 32,
            "items": {"type": "string", "minLength": 1, "maxLength": 4096},
        },
        key=KEY | {"description": "web press; key_hold: duration_ms + (key OR scancode + extended)"},
        alias={"type": "string", "pattern": "^cred://[A-Za-z0-9_-]{1,48}$"},
        newline_mode=choice("reject", "enter", "shift_enter"),
        hwnd=POS,
        verify_after=choice("none", "uia", "frame"),
        action=choice(*MOUSE_ACTIONS),
        button=choice("left", "right", "middle"),
        x=COORD,
        y=COORD,
        x2=COORD,
        y2=COORD,
        delta={"type": "integer", "minimum": -12000, "maximum": 12000, "not": {"const": 0}},
        coord_space=choice("client_logical", "client_physical", "norm"),
        keys={"type": "array", "minItems": 1, "maxItems": 8, "uniqueItems": True, "items": KEY},
        scancode={**POS, "maximum": HOLD["scancode"][1]},
        extended={"type": "boolean"},
        duration_ms={**POS, "maximum": HOLD["duration_ms"][1]},
        hold_before_ms={**NATURAL, "maximum": 300},
        hold_after_ms={**NATURAL, "maximum": 300},
        text={"type": "string", "minLength": 1, "maxLength": TEXT_LIMIT},
        allow_commit={"type": "boolean", "default": False, "description": ACT_ALLOW_COMMIT},
    ),
    "stop": tool("", sid=ID),
}
assert list(TOOLS) == PROTOCOL["methods"]
if hasattr(ctypes, "windll"):
    _tick = ctypes.windll.kernel32.GetTickCount64
    _tick.restype = ctypes.c_ulonglong
else:

    def _tick():
        return time.monotonic_ns() // 1_000_000


def tick():
    return _tick()


def uid():
    return uuid.uuid4().hex


def unique(pairs):
    d = dict(pairs)
    if len(d) != len(pairs):
        raise ValueError("DUPLICATE_FIELD")
    return d


def reject(_):
    raise ValueError("NONFINITE")


def decode(raw):
    if not 0 < len(raw) <= LIMIT:
        raise ValueError("SIZE")
    obj = json.loads(raw.decode("utf-8"), object_pairs_hook=unique, parse_constant=reject)
    if not isinstance(obj, dict):
        raise ValueError("OBJECT")
    return obj


def frame(obj):
    raw = json.dumps(obj, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode()
    if not isinstance(obj, dict) or not 0 < len(raw) <= LIMIT:
        raise ValueError("FRAME")
    return struct.pack("<I", len(raw)) + raw


def receive(read):
    def exact(n):
        data = bytearray()
        while len(data) < n:
            part = read(n - len(data))
            if not part or len(part) > n - len(data):
                raise EOFError
            data.extend(part)
        return bytes(data)

    (n,) = struct.unpack("<I", exact(4))
    if not 0 < n <= LIMIT:
        raise ValueError("SIZE")
    return decode(exact(n))


DRAG_GUARD_MARGIN_MS = 100


def _drag_within_guard_budget(duration_ms, hold_before_ms, hold_after_ms):
    steps_ms = 20 * (6 if duration_ms == 0 else max(1, duration_ms // 20))
    guard_limit_ms = max(500, duration_ms + 200)
    return hold_before_ms + steps_ms + hold_after_ms + 6 <= guard_limit_ms - DRAG_GUARD_MARGIN_MS


def valid_region(rect):
    return (
        isinstance(rect, (list, tuple))
        and len(rect) == 4
        and all(type(n) is int and 0 <= n < 2**31 for n in rect)
        and 0 < rect[2] * rect[3] <= REGION_MAX_AREA
    )
def _known_schema_keys(method):
    props = TOOLS.get(method, {}).get("properties", {})
    keys = set(props.keys())
    if "recipe" in props:
        keys.update(RECIPE["properties"].keys())
    if "uia_filter" in props:
        keys.update(UIA_FILTER["properties"].keys())
    if "filter" in props:
        keys.update(EXTRACT_FILTER["properties"].keys())
    if "sequence" in props:
        keys.add("op")
    return keys


def _safe_field_path(method, raw_path):
    known = _known_schema_keys(method)
    parts = []
    for seg in raw_path:
        if isinstance(seg, int):
            parts.append(f"[{seg}]")
        elif isinstance(seg, str) and seg in known:
            parts.append(seg)
        else:
            parts.append("<key>")
    if not parts:
        return None
    out = parts[0]
    for part in parts[1:]:
        out += part if part.startswith("[") else "." + part
    return out


def _schema_error(method, args, err):
    validator = err.validator
    vval = err.validator_value
    field = _safe_field_path(method, list(err.absolute_path))
    if validator == "required" and isinstance(args, dict):
        schema_req = list(vval) if isinstance(vval, (list, tuple)) else []
        missing = [k for k in schema_req if k not in args]
        field = missing[0] if missing else field
        _fail(
            "ARGUMENTS",
            field=field,
            rule="schema.required",
            allowed=schema_req or None,
            hint="Check schema required.",
        )
    if validator == "additionalProperties":
        parent_props = err.schema.get("properties") if isinstance(err.schema, dict) else None
        allowed = sorted(parent_props.keys()) if isinstance(parent_props, dict) else None
        target_field = f"{field}.<unknown>" if field else "<unknown>"
        _fail(
            "ARGUMENTS",
            field=target_field,
            rule="schema.additional_properties",
            allowed=allowed,
            hint="Check schema additional properties.",
        )
    if method == "session" and args.get("op") == "reconcile" and "propertyNames" in err.schema_path:
        _fail(
            "SESSION",
            field=err.instance,
            rule="session.reconcile.allowed_fields",
            allowed=list(SESSION_OP_CONSTRAINTS["reconcile"]["allowed"]),
            hint="Check session reconcile allowed fields.",
        )
    if validator == "enum":
        if method == "session" and field == "channel" and args.get("op") == "open":
            vval = OPEN_CHANNELS
        allowed = list(vval) if isinstance(vval, (list, tuple)) else None
        _fail(
            "ARGUMENTS",
            field=field,
            rule="schema.enum",
            allowed=allowed,
            hint="Check schema enum.",
        )
    if validator == "const":
        if method == "session" and field in ("visible",):
            require_visible(args.get("visible", True))
        _fail(
            "ARGUMENTS",
            field=field,
            rule="schema.const",
            allowed=[vval],
            hint="Check schema const.",
        )
    if validator in (
        "minimum",
        "maximum",
        "exclusiveMinimum",
        "minLength",
        "maxLength",
        "minItems",
        "maxItems",
        "minProperties",
        "maxProperties",
    ):
        limit = {validator: vval}
        _fail(
            "ARGUMENTS",
            field=field,
            rule=f"schema.{validator}",
            limit=limit,
            hint=(
                TYPE_TEXT_HINT
                if method == "act"
                and field == "text"
                and validator == "maxLength"
                and args.get("steps") == ["type_text"]
                else f"Invalid {field or 'arguments'}: {validator}."
            ),
        )
    if validator == "type":
        allowed = [vval] if isinstance(vval, str) else list(vval)
        _fail(
            "ARGUMENTS",
            field=field,
            rule="schema.type",
            allowed=allowed,
            hint="Check schema type.",
        )
    if validator == "pattern":
        _fail(
            "ARGUMENTS",
            field=field,
            rule="schema.pattern",
            hint="Check schema pattern.",
        )
    if validator == "uniqueItems":
        _fail(
            "ARGUMENTS",
            field=field,
            rule="schema.unique_items",
            hint="Check schema unique items.",
        )
    if validator == "propertyNames":
        _fail(
            "ARGUMENTS",
            field=f"{field}.<key>" if field else "<key>",
            rule="schema.property_names",
            hint="Check schema property names.",
        )
    _fail(
        "ARGUMENTS",
        field=field,
        rule=f"schema.{validator or 'invalid'}",
        hint="Check the supplied arguments against the tool schema.",
    )


def _try_key_name(value):
    if isinstance(value, str):
        try:
            return canonical_key_name(value)
        except ValueError:
            pass
    return value


def _key_name(value, field, *, allowed=None):
    try:
        return canonical_key_name(value)
    except ValueError:
        _fail(
            "ARGUMENTS",
            field=field,
            rule="schema.enum",
            allowed=list(KEYMAP) if allowed is None else list(allowed),
            hint="未知窗口键名；请使用键表中的标准名或别名。",
        )


def _check_keyboard(op, args):
    if op == "press":
        if args["key"] not in WEB_PRESS_KEYS:
            _fail(
                "ARGUMENTS",
                field="key",
                rule="schema.enum",
                allowed=WEB_PRESS_KEYS,
                hint="press 仅支持网页按键；窗口请用 hotkey 或 key_hold。",
            )
    elif op == "key_hold":
        named, raw = HOLD["one_of"]
        present = args.keys() & {*named, *raw}
        if present not in (set(named), set(raw)):
            field = "key" if not present or "key" in present else next(k for k in raw if k not in present)
            _fail(
                "ACT",
                field=field,
                rule="key_hold.one_of",
                allowed=HOLD["one_of"],
                hint="key_hold 除 duration_ms 外，必须只传 key 或同时传 scancode 和 extended。",
            )
        if "key" in present and KEYMAP[_key_name(args["key"], "key", allowed=KEY_HOLD_KEYS)].legacy_scan is None:
            _fail(
                "NOT_SUPPORTED",
                field="key",
                rule="key_hold.unrepresentable",
                hint="旧扫描码格式不能表示 E1 或多字节按键；未派发。",
                retryable=False,
            )
    elif op == "hotkey":
        for i, value in enumerate(args["keys"]):
            field = f"keys[{i}]"
            if KEYMAP[_key_name(value, field, allowed=HOTKEY_KEYS)].native_name is None:
                _fail(
                    "NOT_SUPPORTED",
                    field=field,
                    rule="hotkey.unrepresentable",
                    hint="当前 hotkey 无法准确表示该按键；未派发。",
                    retryable=False,
                )
        try:
            canonical_hotkey(args["keys"])
        except ValueError:
            _fail("ARGUMENTS", field="keys", rule="schema.unique_items", hint="同一按键的不同别名不能重复按下。")


def _check_action_fields(args, errors):
    steps = args.get("steps")
    spec = TOOLS["act"]
    if not isinstance(steps, list) or len(steps) != 1 or steps[0] not in spec["properties"]["steps"]["items"]["enum"]:
        return
    op = steps[0]
    required, optional = _action_fields(op, args.get("action"))
    supplied = args.keys() - COMMON.keys() - set(spec["required"])
    if args.get("allow_commit") is False:
        supplied.discard("allow_commit")
    missing = sorted(required - supplied)
    unexpected = sorted((supplied & spec["properties"].keys()) - required - optional)
    unknown = supplied - spec["properties"].keys()
    if not (missing or unexpected or unknown or errors):
        return
    # Never reflect untrusted parameter names/values, even in multi-error diagnostics.
    missing += sorted(set(spec["required"]) - args.keys())
    invalid = sorted({e.path[0] for e in errors if e.path and e.path[0] in spec["properties"]})
    if unknown:
        unexpected.append("<unknown>")
    details = [
        f"{label}: {', '.join(keys)}"
        for label, keys in (("missing", missing), ("unexpected", unexpected), ("invalid", invalid))
        if keys
    ]
    hint = f"{op}: " + " ".join(details) + " "
    if "allow_commit" in unexpected:
        hint += "Only use allow_commit for supported commit actions. "
    if op == "mouse":
        if args.get("delta") == 0:
            hint += "Use a nonzero delta. "
        hint += "Example: " + json.dumps(mouse_example(), separators=(",", ":"))
    if errors:
        try:
            _schema_error("act", args, errors[0])
        except ContractError as exc:
            exc.hint = hint + exc.hint
            raise
    _fail(
        "ACT",
        field=(missing or unexpected)[0],
        rule="act.step.required_fields" if missing else "act.step.allowed_fields",
        allowed=sorted(required | optional),
        hint=hint,
    )


def validate(method, args, *, ordinary_window=False):
    """ordinary_window is a trusted target decision, never a field on the wire."""
    if method == "session" and isinstance(args, dict) and args.get("op") == "open" and args.get("target") == "web":
        check_web(args)
    if method == "stop":
        # Do not wait for a concurrent cold import of the ordinary validator.
        if not isinstance(args, dict):
            _fail(
                "ARGUMENTS",
                field="arguments",
                rule="schema.type",
                allowed=["object"],
                hint="Check schema type.",
            )
        allowed_stop = sorted(TOOLS["stop"]["properties"].keys())
        if args.keys() - TOOLS["stop"]["properties"].keys():
            _fail(
                "ARGUMENTS",
                field="<unknown>",
                rule="schema.additional_properties",
                allowed=allowed_stop,
                hint="Check schema additional properties.",
            )
        if type(args.get("v", 1)) is not int or args.get("v", 1) != 1:
            _fail("ARGUMENTS", field="v", rule="schema.const", allowed=[1], hint="Check schema const.")
        if type(args.get("timeout_ms", 1)) is not int or not 1 <= args.get("timeout_ms", 1) <= 120000:
            _fail(
                "ARGUMENTS",
                field="timeout_ms",
                rule="schema.range",
                limit={"minimum": 1, "maximum": 120000},
                hint="Check schema range.",
            )
        for key in ("rid", "sid"):
            if key in args and (not isinstance(args[key], str) or not re.fullmatch(ID["pattern"], args[key])):
                _fail("ARGUMENTS", field=key, rule="schema.pattern", hint="Check schema pattern.")
        return
    if method not in TOOLS:
        _fail(
            "ARGUMENTS",
            field="method",
            rule="tool.unknown",
            allowed=list(TOOLS),
            hint="Check tool unknown.",
        )
    from jsonschema import Draft202012Validator

    spec = TOOLS[method]
    # An indeterminate classifier result (e.g. "unknown") is not confirmation.
    ordinary_window = ordinary_window is True
    if method == "act" and ordinary_window:
        # The current service still assumes Enter has a preceding verified edit.
        # Do not widen unclassified/modal plans or mutate the shared MCP schema.
        props = spec["properties"]
        sequence = props["sequence"]
        child = sequence["items"]
        fields = child["properties"] | {"keys": sequence_keys_schema(SEQUENCE_HOTKEYS)}
        sequence = sequence | {"items": child | {"properties": fields}}
        spec = spec | {"properties": props | {"sequence": sequence}}
    validator = Draft202012Validator(spec)
    errors = validator.iter_errors(args)
    if method == "act" and isinstance(args, dict):
        check_content_changed(args)
        errors = list(errors)
        _check_action_fields(args, errors)
    err = next(iter(errors), None)
    if err is not None:
        _schema_error(method, args, err)
    for k in (
        "timeout_ms",
        "rev",
        "v",
        "since_rev",
        "geometry_rev",
        "frame_id",
        "captured_t0_ms",
        "hwnd",
        "max_depth",
        "since",
        "limit",
        "cursor",
        "table_index",
        "wait_ms",
    ):
        if type(args.get(k, 1)) is not int:
            _fail(
                "INTEGER",
                field=k,
                rule="type.strict_integer",
                allowed=["integer"],
                hint="Check type strict integer.",
            )
    for k, v in args.items():
        if k != "text" and isinstance(v, str) and ("\n" in v or "\r" in v or "\0" in v):
            _fail(
                "SINGLE_LINE_ONLY",
                field=k,
                rule="string.single_line_only",
                hint="Check string single line only.",
            )
    if method == "session":
        op = args["op"]
        op_spec = SESSION_OP_CONSTRAINTS[op]
        required = op_spec["required"]
        allowed = op_spec["allowed"]
        missing = [k for k in required if k not in args]
        if missing:
            _fail(
                "SESSION",
                field=missing[0],
                rule=f"session.{op}.required",
                allowed=list(required),
                hint="Check the supplied arguments against the tool schema.",
            )
        extra_op = sorted(args.keys() - COMMON.keys() - {"op"} - set(allowed))
        if extra_op:
            bad = extra_op[0]
            hint = f"Unexpected field {bad} for session operation {op}."
            _fail(
                "SESSION",
                field=bad,
                rule=f"session.{op}.allowed_fields",
                allowed=list(allowed),
                hint=hint,
            )
        target = args.get("target")
        if "wait_ms" in args and "ticket" not in args:
            _fail(
                "SESSION",
                field="wait_ms",
                rule="session.status.wait_ms_requires_ticket",
                allowed=["ticket"],
                hint="Check session status wait ms requires ticket.",
            )
        if "ticket" in args and ("sid" not in args or "op_id" in args):
            _fail(
                "SESSION",
                field="ticket",
                rule="session.status.ticket_requires_sid_only",
                allowed=["sid", "ticket", "wait_ms"],
                hint="Check session status ticket requires sid only.",
            )
        if op == "open":
            if (target in ("native_editor", "window")) != ("hwnd" in args):
                _fail(
                    "SESSION",
                    field="hwnd",
                    rule="session.open.hwnd_target_match",
                    allowed=["window", "native_editor"],
                    hint="Check session open hwnd target match.",
                )
            if (target == "web") != ("url" in args):
                _fail(
                    "SESSION",
                    field="url",
                    rule="session.open.url_target_match",
                    allowed=["web"],
                    hint="Web sessions require a URL.",
                )
            if target == "web" and "url" in args:
                try:
                    if urlsplit(args["url"]).port == 0:
                        raise ValueError
                except ValueError:
                    _fail(
                        "ORIGIN",
                        field="url",
                        rule="web.url.port",
                        retryable=False,
                        limit={"port_min": 1, "port_max": 65535},
                        hint="Check web url port.",
                    )
            if "dynamic" in args and target != "window":
                _fail(
                    "SESSION",
                    field="dynamic",
                    rule="session.open.window_only_option",
                    allowed=["window"],
                    hint="Check session open window only option.",
                )
            web_only_hit = [k for k in WEB_ONLY_OPEN_FIELDS if k in args]
            if web_only_hit and target != "web":
                bad_field = web_only_hit[0]
                _fail(
                    "SESSION",
                    field=bad_field,
                    rule="session.open.web_only_option",
                    allowed=["web"],
                    hint="Check session open web only option.",
                )
            if target not in ("web", "lab") and "channel" in args:
                _fail(
                    "SESSION",
                    field="channel",
                    rule="session.open.channel_targets",
                    allowed=["web", "lab"],
                    hint="Check session open channel targets.",
                )
            lab_only = sorted({"book", "case"} & args.keys())
            if target != "lab" and lab_only:
                _fail(
                    "SESSION",
                    field=lab_only[0],
                    rule="session.open.lab_only_option",
                    allowed=["lab"],
                    hint="Check session open lab only option.",
                )
        if args.keys() & {"recipe", "fields", "pk", "source"}:
            recipe = args.get("recipe", {})
            fields = args.get("fields", recipe.get("fields", []))
            pk = args.get("pk", recipe.get("pk"))
            source = args.get("source", recipe.get("source", "auto"))
            if (
                pk not in fields
                or recipe.get("pk", pk) != pk
                or not set(fields) <= set(recipe.get("fields", fields))
                or recipe.get("source", "auto") not in ("auto", source)
                or source == "response"
                and not recipe.get("path")
                or recipe.get("filters")
                and not recipe.get("path")
                or recipe.get("columns")
                and not recipe.get("selector")
                or recipe.get("selector")
                and not set(fields) <= recipe.get("columns", {}).keys()
            ):
                _fail(
                    "RECIPE",
                    field="recipe",
                    rule="session.open.recipe_consistency",
                    allowed=["fields", "pk", "source", "recipe"],
                    hint="Check session open recipe consistency.",
                )
    elif method == "extract":
        if "ref" in args and args.get("mode") != "screenshot":
            _fail("MODE", field="ref", rule="extract.screenshot", hint="Check extract screenshot.")
        if (
            "table_index" in args
            and args.get("mode") == "records"
            and args.get("source") in EXTRACT_CONSTRAINTS["table_index_disallowed_sources"]
        ):
            _fail(
                "TABLE_INDEX",
                field="table_index",
                rule="extract.records.table_index_disallowed_for_response",
                allowed=["auto", "dom"],
                hint="Check extract records table index disallowed for response.",
            )
        if "table_index" in args and args.get("mode") not in EXTRACT_CONSTRAINTS["table_index_modes"]:
            _fail(
                "MODE",
                field="table_index",
                rule="extract.table_index.mode_required",
                allowed=list(EXTRACT_CONSTRAINTS["table_index_modes"]),
                hint="Check extract table index mode required.",
            )
        rec_only = [k for k in EXTRACT_CONSTRAINTS["records_only_fields"] if k in args]
        if rec_only and args.get("mode") != "records":
            _fail(
                "MODE",
                field=rec_only[0],
                rule="extract.records_only_field",
                allowed=["records"],
                hint="Check extract records only field.",
            )
        if args.get("mode", "dom_interactive") == "dom_interactive" and args.get("cursor"):
            for field in ("rev", "source_ref"):
                if field not in args:
                    _fail(
                        "ARGUMENTS",
                        field=field,
                        rule="extract.dom_interactive.cursor_requires_source",
                        hint="Check extract dom interactive cursor requires source.",
                    )
        if args.get("mode") == "records" and args.get("cursor") and "dataset_ref" not in args:
            _fail(
                "MODE",
                field="dataset_ref",
                rule="extract.records.cursor_requires_dataset_ref",
                allowed=["dataset_ref"],
                hint="Check extract records cursor requires dataset ref.",
            )
        if "filter" in args:
            eff_mode = args.get("mode", "dom_interactive")
            if eff_mode not in ("dom_interactive", "table", "records"):
                _fail(
                    "MODE",
                    field="filter",
                    rule="extract.filter.mode",
                    allowed=["dom_interactive", "table", "records"],
                    hint="Check extract filter mode.",
                )
            flt = args["filter"]
            if isinstance(flt.get("contains"), str) and (
                "\n" in flt["contains"] or "\r" in flt["contains"] or "\0" in flt["contains"]
            ):
                _fail(
                    "SINGLE_LINE_ONLY",
                    field="filter.contains",
                    rule="string.single_line_only",
                    hint="Check string single line only.",
                )
            for fk in ("tags", "roles", "columns"):
                for item in flt.get(fk, ()):
                    if isinstance(item, str) and ("\n" in item or "\r" in item or "\0" in item):
                        _fail(
                            "SINGLE_LINE_ONLY",
                            field=f"filter.{fk}",
                            rule="string.single_line_only",
                            hint="Check string single line only.",
                        )
    elif method == "observe":
        uia_ext = [k for k in ("uia_cursor", *UIA_FIELDS, *UIA_VIEW_FIELDS) if k in args]
        if uia_ext and (args.get("mode") != "uia" or "ax_diff" in args):
            _fail(
                "MODE",
                field=uia_ext[0],
                rule="observe.uia_fields.mode_required",
                allowed=["uia"],
                hint="Check observe uia fields mode required.",
            )
        if "ax_diff" in args and "mode" in args:
            _fail(
                "MODE",
                field="ax_diff",
                rule="observe.ax_diff.mutually_exclusive_with_mode",
                allowed=["ax_diff", "mode"],
                hint="Check observe ax diff mutually exclusive with mode.",
            )
        if "max_depth" in args and args.get("mode") != "uia":
            _fail(
                "MODE",
                field="max_depth",
                rule="observe.max_depth.uia_only",
                allowed=["uia"],
                limit={"max_depth": OBSERVE_CONSTRAINTS["limits"]["max_depth"]},
                hint="Check observe max depth uia only.",
            )
        if "max_depth" in args and uia_ext:
            _fail(
                "MODE",
                field="max_depth",
                rule="observe.max_depth.mutually_exclusive_with_deep_uia",
                allowed=["max_depth", "uia_cursor", *UIA_FIELDS, *UIA_VIEW_FIELDS],
                limit={"max_depth": OBSERVE_CONSTRAINTS["limits"]["max_depth"]},
                hint=("Check observe max depth mutually exclusive with deep uia."),
            )
        uia_view = args.get("uia_view", "full")
        if "uia_filter" in args:
            flt = args["uia_filter"]
            if "limit" in flt and type(flt["limit"]) is not int:
                _fail(
                    "INTEGER",
                    field="uia_filter.limit",
                    rule="type.strict_integer",
                    allowed=["integer"],
                    limit={"minimum": 1, "maximum": UIA_FILTER_MAX_LIMIT},
                    hint="Check type strict integer.",
                )
            for fk in ("name_contains", "auto_id"):
                fv = flt.get(fk)
                if isinstance(fv, str) and ("\n" in fv or "\r" in fv or "\0" in fv):
                    _fail(
                        "SINGLE_LINE_ONLY",
                        field=f"uia_filter.{fk}",
                        rule="string.single_line_only",
                        hint="Check string single line only.",
                    )
            for rv in flt.get("roles", ()):
                if isinstance(rv, str) and ("\n" in rv or "\r" in rv or "\0" in rv):
                    _fail(
                        "SINGLE_LINE_ONLY",
                        field="uia_filter.roles",
                        rule="string.single_line_only",
                        hint="Check string single line only.",
                    )
            if uia_view != "find":
                _fail(
                    "MODE",
                    field="uia_filter",
                    rule="observe.uia_filter.find_view_required",
                    allowed=["find"],
                    hint="Check observe uia filter find view required.",
                )
        if uia_view in ("focus", "find"):
            if "uia_cursor" in args:
                _fail(
                    "MODE",
                    field="uia_cursor",
                    rule="observe.uia_cursor.full_view_only",
                    allowed=["full"],
                    hint="Check observe uia cursor full view only.",
                )
            if args.get("uia_diff"):
                _fail(
                    "MODE",
                    field="uia_diff",
                    rule="observe.uia_diff.full_view_only",
                    allowed=["full"],
                    hint="Check observe uia diff full view only.",
                )
        if "region" in args and "regions" in args:
            _fail(
                "MODE",
                field="region",
                rule="observe.region_regions_mutually_exclusive",
                allowed=["region", "regions"],
                hint="Check observe region regions mutually exclusive.",
            )
        frame_only = [k for k in OBSERVE_CONSTRAINTS["frame_only_fields"] if k in args]
        if frame_only and args.get("mode") != "frame":
            _fail(
                "MODE",
                field=frame_only[0],
                rule="observe.frame_only_field",
                allowed=["frame"],
                hint="Check observe frame only field.",
            )
        region_field = "region" if "region" in args else "regions"
        for rect in [args["region"]] if "region" in args else args.get("regions", []):
            if not valid_region(rect):
                _fail(
                    "REGION",
                    field=region_field,
                    rule="observe.frame.region_area_max",
                    allowed=[
                        f"region (w*h <= {REGION_MAX_AREA})",
                        f"regions (1..{MAX_REGIONS} rects, each w*h <= {REGION_MAX_AREA})",
                    ],
                    limit={"max_area_px": REGION_MAX_AREA, "max_regions": MAX_REGIONS},
                    hint=("Check observe frame region area max."),
                )
    elif method == "act":
        (op,) = args["steps"]
        _check_keyboard(op, args)
        if op == "sequence":
            plan = args.get("sequence", [])
            combinations = SEQUENCE_HOTKEYS if ordinary_window else VERIFIED_EDIT_HOTKEYS
            has_win = any(c["op"] in WINDOW_SEQUENCE_OPS for c in plan)
            has_web = any(c["op"] in WEB_SEQUENCE_OPS for c in plan)
            if has_win and has_web:
                _fail("ACT", field="sequence", rule="sequence.mixed_target", hint="Check sequence mixed target.")
            if has_win and len(plan) > 4:
                _fail(
                    "ARGUMENTS",
                    field="sequence",
                    rule="schema.maxItems",
                    limit={"maxItems": 4},
                    hint="Check schema maxItems.",
                )
            for index, child in enumerate(plan):
                cop = child["op"]
                if cop in WINDOW_SEQUENCE_OPS:
                    required_child = set(ACT_REQUIRED_FIELDS[cop]) | {"op"}
                    if set(child) != required_child:
                        _fail("ACT", field="sequence", rule="sequence.local_fields")
                    if cop == "hotkey" and tuple(child["keys"]) not in combinations:
                        _fail(
                            "ACT",
                            field="sequence",
                            rule="sequence.local_keys",
                            allowed=combinations,
                            hint="Check sequence local keys.",
                        )
                    if child.get("keys") == ["Enter"]:
                        if index != len(plan) - 1:
                            _fail("ACT", field="sequence", rule="sequence.enter_last")
                        if not ordinary_window and (not index or plan[index - 1]["op"] != "uia_set_value"):
                            _fail("ACT", field="sequence", rule="sequence.verified_edit_before_enter")
                    text = child.get("text", "")
                    if (
                        len(text.encode("utf-16-le", "surrogatepass")) > 2 * TEXT_LIMIT
                        or "cred://" in text.lower()
                        or re.search(r"[\x00-\x1f\x7f-\x9f\ud800-\udfff]", text)
                    ):
                        _fail(
                            "ACT",
                            field="sequence",
                            rule="sequence.safe_text",
                            hint="Check sequence safe text.",
                        )
                else:
                    if cop == "scroll":
                        allowed_scroll = {"op", "ref", "direction", "pixels"}
                        if set(child) - allowed_scroll:
                            _fail("ACT", field="sequence", rule="sequence.web_fields")
                        if "ref" in child and ("pixels" in child or "direction" in child):
                            _fail("ACT", field="sequence", rule="scroll.target", hint="Check scroll target.")
                        if "pixels" in child and type(child["pixels"]) is not int:
                            _fail(
                                "INTEGER",
                                field="sequence",
                                rule="type.strict_integer",
                                allowed=["integer"],
                                hint="Check type strict integer.",
                            )
                    else:
                        required_child = set(ACT_REQUIRED_FIELDS[cop]) | {"op"}
                        if set(child) != required_child:
                            _fail("ACT", field="sequence", rule="sequence.web_fields")
                        multiline = cop == "fill_ref"
                        text = child["text"].replace("\r\n", "\n") if multiline else child["text"]
                        if (
                            len(text.encode("utf-16-le")) > 2 * TEXT_LIMIT
                            or "cred://" in text.lower()
                            or any(
                                (ord(c) < 32 and not (multiline and c in "\n\t")) or 127 <= ord(c) < 160 for c in text
                            )
                        ):
                            _fail(
                                "SINGLE_LINE_ONLY",
                                field="sequence",
                                rule="act.text.safe_text_policy",
                                limit={"max_utf16_units": TEXT_LIMIT},
                                hint="Check act text safe text policy.",
                            )
        if op == "scroll" and "ref" in args and ("pixels" in args or "direction" in args):
            _fail("ACT", field="ref", rule="scroll.target", hint="Check scroll target.")
        if op == "wait_network_idle" and args.get("allow_commit"):
            _fail(
                "READ_ONLY",
                field="allow_commit",
                rule="act.wait_network_idle.read_only",
                allowed=[False],
                hint="Check act wait network idle read only.",
            )
        if op in ("fill_ref", "select_ref", "select_option") and args.get("allow_commit"):
            _fail(
                "READ_ONLY",
                field="allow_commit",
                rule="act.local_edit.no_commit",
                allowed=[False],
                hint="Check act local edit no commit.",
            )
        extra = args.keys() - COMMON.keys() - set(TOOLS["act"]["required"])
        for k in ("scancode", "delta", "duration_ms", "hold_before_ms", "hold_after_ms"):
            if k in extra and type(args[k]) is not int:
                _fail(
                    "ACT",
                    field=k,
                    rule="act.integer_required",
                    allowed=["integer"],
                    hint="Check act integer required.",
                )
        for k in ("x", "y", "x2", "y2"):
            if k in extra:
                val = args[k]
                if args.get("coord_space") != "norm" and type(val) is not int:
                    _fail(
                        "ACT",
                        field=k,
                        rule="act.coord_integer_required",
                        allowed=["integer"],
                        hint="Check act coord integer required.",
                    )
                if args.get("coord_space") == "norm" and not 0 <= val <= 1:
                    _fail(
                        "ACT",
                        field=k,
                        rule="act.coord_norm_range",
                        limit={"minimum": 0, "maximum": 1},
                        hint="Check act coord norm range.",
                    )
        if (
            op == "mouse"
            and args.get("action") == "drag"
            and not _drag_within_guard_budget(
                args.get("duration_ms", 0), args.get("hold_before_ms", 0), args.get("hold_after_ms", 0)
            )
        ):
            _fail(
                "ACT",
                field="duration_ms",
                rule="act.mouse.drag_guard_budget",
                limit={"guard_margin_ms": DRAG_GUARD_MARGIN_MS},
                hint="Check act mouse drag guard budget.",
            )
        if "text" in args:
            multiline = op == "fill_ref" or (op == "type_text" and args.get("newline_mode", "reject") != "reject")
            text = args["text"].replace("\r\n", "\n") if multiline else args["text"]
            if "cred://" in text.lower():
                _fail(
                    "SINGLE_LINE_ONLY",
                    field="text",
                    rule="act.text.safe_text_policy",
                    hint="Check act text safe text policy.",
                )
            if any(0xD800 <= ord(c) <= 0xDFFF for c in text):
                _fail("ARGUMENTS", field="text", rule="act.text.unicode", hint="Check act text unicode.")
            if len(text.encode("utf-16-le")) > 2 * TEXT_LIMIT:
                _fail(
                    "ARGUMENTS",
                    field="text",
                    rule="act.text.safe_text_policy",
                    limit={"max_utf16_units": TEXT_LIMIT},
                    hint=TYPE_TEXT_HINT if op == "type_text" else f"Text limit: {TEXT_LIMIT} UTF-16 units.",
                )
            if op == "type_text" and not multiline and ("\n" in text or "\t" in text):
                _fail(
                    "ARGUMENTS",
                    field="newline_mode",
                    rule="act.type_text.newline_mode",
                    hint="Check act type text newline mode.",
                )
            if any((ord(c) < 32 and not (multiline and c in "\n\t")) or 127 <= ord(c) < 160 for c in text):
                _fail(
                    "ARGUMENTS",
                    field="text",
                    rule="act.text.safe_text_policy",
                    hint=("Check act text safe text policy."),
                )


def validate_for_target(method, args, target, *, ordinary_window=False):
    """Validate request arguments against target-specific constraints from the single spec."""
    if not isinstance(args, dict):
        _fail("ARGUMENTS", field="arguments", rule="schema.type", allowed=["object"], hint="Check schema type.")
    params = dict(args)
    normalize(method, params)
    validate(method, params, ordinary_window=target == "window" and ordinary_window)
    if target not in TARGET_CONSTRAINTS:
        return
    spec = TARGET_CONSTRAINTS[target]
    if method == "act":
        (op,) = params["steps"]
        if op not in spec["act_steps"]:
            _fail(
                "ACT",
                field="steps[0]",
                rule="act.target_step",
                allowed=spec["act_steps"],
                hint="该目标不支持此动作。网页 press 和窗口 hotkey、key_hold 不可混用。",
            )
        if op == "sequence":
            ops = WINDOW_SEQUENCE_OPS if target == "window" else WEB_SEQUENCE_OPS
            if any(child["op"] not in ops for child in params["sequence"]):
                _fail("ACT", field="sequence", rule="sequence.mixed_target", allowed=ops)
    elif method == "extract":
        if not spec["extract_supported"]:
            allowed_targets = [name for name, cfg in TARGET_CONSTRAINTS.items() if cfg["extract_supported"]]
            _fail(
                "NOT_SUPPORTED",
                field="method",
                rule="extract.target_not_supported",
                allowed=allowed_targets,
                hint="Check extract target not supported.",
                retryable=False,
            )
        if "mode" in params and not spec["extract_modes"]:
            _fail(
                "MODE",
                field="mode",
                rule="extract.mode.web_only",
                allowed=[],
                hint=("Check extract mode web only."),
            )
    elif method == "observe":
        if "mode" in params and params["mode"] not in spec["observe_modes"]:
            allowed_modes = list(spec["observe_modes"])
            hint = (
                f"Observation mode not supported for {target}."
                if not allowed_modes
                else f"Choose an observation mode for {target}: {allowed_modes}."
            )
            _fail(
                "MODE",
                field="mode",
                rule="observe.target_mode",
                allowed=allowed_modes,
                hint=hint,
            )


_VIEW_HINTS = {
    key: (f"View mismatch: {key}. Run observe or extract again. Use data.result_ref for expect and data.rev for rev.")
    for key in (*FRESHNESS, "expect", "rev")
}
_VIEW_HINTS["content_changed"] += " " + _VIEW_DEFAULT


def view_reason(detail):
    return detail["hint"]


def view_error(field=None):
    if not isinstance(field, str) or field not in _VIEW_HINTS:
        field = None
    return dict(
        detail_code="STALE_OR_UNVERIFIED",
        field=field,
        rule="act.view_match",
        allowed=None,
        limit=None,
        retryable=True,
        hint=_VIEW_HINTS.get(field, "View unavailable or unverified. Run observe or extract again."),
    )


def _view_diagnostic(detail, args, expected=None):
    # The view gate may report only the failed field. Never invent the saved state.
    if detail.get("field") == "content_changed" and isinstance(args, dict) and "content_changed" in args:
        return detail | content_changed_diagnostic(args["content_changed"], expected=expected)
    return detail


def describe_error(code, *, method=None, args=None, target=None):
    """Return zero-echo structured diagnostics from the single constraint specification."""
    safe_code = sanitize_error_code(code)
    safe_args = args if isinstance(args, dict) else {}
    safe_target = target if target in TARGET_CONSTRAINTS else None
    if safe_code == "UNSAFE_URL":
        return {
            "detail_code": "UNSAFE_URL",
            "field": "url",
            "rule": "web.origin.unsafe_url",
            "allowed": list(ORIGIN_POLICY["allowed"]),
            "limit": None,
            "hint": ORIGIN_POLICY["hint"],
            "retryable": False,
        }
    if safe_code == "ORIGIN":
        return {
            "detail_code": "ORIGIN",
            "field": "url",
            "rule": "web.url.port",
            "allowed": [],
            "limit": {"port_min": 1, "port_max": 65535},
            "hint": "Check web url port.",
            "retryable": False,
        }
    if safe_code == "MODE" and method == "extract":
        if safe_target is not None and not TARGET_CONSTRAINTS[safe_target]["extract_modes"]:
            return {
                "detail_code": "MODE",
                "field": "mode",
                "rule": "extract.mode.web_only",
                "allowed": [],
                "limit": None,
                "hint": ("Check extract mode web only."),
                "retryable": True,
            }
        if "mode" in safe_args:
            return {
                "detail_code": "MODE",
                "field": "mode",
                "rule": "extract.mode.web_only",
                "allowed": [],
                "limit": None,
                "hint": ("Check extract mode web only."),
                "retryable": True,
            }
        return {
            "detail_code": "MODE",
            "field": "mode",
            "rule": "extract.mode_combination",
            "allowed": list(EXTRACT_CONSTRAINTS["modes"]),
            "limit": None,
            "hint": "Check extract mode combination.",
            "retryable": True,
        }
    if safe_code == "MODE" and method == "observe":
        allowed = (
            list(TARGET_CONSTRAINTS[safe_target]["observe_modes"])
            if safe_target is not None
            else list(OBSERVE_CONSTRAINTS["modes"])
        )
        return {
            "detail_code": "MODE",
            "field": "mode",
            "rule": "observe.target_mode",
            "allowed": allowed,
            "limit": _copy_safe(OBSERVE_CONSTRAINTS["limits"]),
            "hint": "Check observe target mode.",
            "retryable": True,
        }
    if safe_code == "REGION":
        return {
            "detail_code": "REGION",
            "field": "region" if "region" in safe_args else "regions",
            "rule": "observe.frame.region_area_max",
            "allowed": [
                f"region (w*h <= {REGION_MAX_AREA})",
                f"regions (1..{MAX_REGIONS} rects, each w*h <= {REGION_MAX_AREA})",
            ],
            "limit": {"max_area_px": REGION_MAX_AREA, "max_regions": MAX_REGIONS},
            "hint": ("Check observe frame region area max."),
            "retryable": True,
        }
    if safe_code == "TABLE_INDEX":
        return {
            "detail_code": "TABLE_INDEX",
            "field": "table_index",
            "rule": "extract.records.table_index_disallowed_for_response",
            "allowed": ["auto", "dom"],
            "limit": None,
            "hint": "Check extract records table index disallowed for response.",
            "retryable": True,
        }
    if safe_code == "OP_CONFLICT":
        return {
            "detail_code": safe_code,
            "field": "op_id",
            "rule": "act.op_id_unique",
            "allowed": None,
            "limit": None,
            "hint": "Check act op id unique.",
            "retryable": True,
        }
    if safe_code == "STALE_OR_UNVERIFIED":
        return view_error()
    if safe_code == "WINDOW_NOT_FOCUSED":
        return {
            "detail_code": "WINDOW_NOT_FOCUSED",
            "field": "hwnd",
            "rule": "window.foreground.focus_required",
            "allowed": ["foreground target window"],
            "limit": None,
            "hint": "Check window foreground focus required.",
            "retryable": True,
        }
    if safe_code == "HUMAN_ACTIVE_FOREGROUND":
        return {
            "detail_code": "HUMAN_ACTIVE_FOREGROUND",
            "field": "hwnd",
            "rule": "window.activation.human_idle_guard",
            "allowed": ["idle >= 3000ms before activation"],
            "limit": {"min_idle_ms": 3000},
            "hint": "Check window activation human idle guard.",
            "retryable": True,
        }
    if safe_code == "NOT_SUPPORTED" and method == "extract":
        allowed_targets = [name for name, cfg in TARGET_CONSTRAINTS.items() if cfg["extract_supported"]]
        return {
            "detail_code": "NOT_SUPPORTED",
            "field": "method",
            "rule": "extract.target_not_supported",
            "allowed": allowed_targets,
            "limit": None,
            "hint": "Check extract target not supported.",
            "retryable": False,
        }
    return {
        "detail_code": safe_code,
        "field": None,
        "rule": "contract.validation",
        "allowed": None,
        "limit": None,
        "hint": "Check contract validation.",
        "retryable": safe_code not in {"UNSAFE_URL", "ORIGIN"},
    }


def enrich_reply(method, args, response, *, target=None):
    """Attach zero-echo structured contract hints to non-done replies without altering primary code."""
    if not isinstance(response, dict) or response.get("status") == "done":
        return response
    code = response.get("code", "")
    if code not in {
        "UNSAFE_URL",
        "MODE",
        "REGION",
        "TABLE_INDEX",
        "SESSION",
        "RECIPE",
        "ACT",
        "ORIGIN",
        "NOT_SUPPORTED",
        "ARGUMENTS",
        "WINDOW_NOT_FOCUSED",
        "HUMAN_ACTIVE_FOREGROUND",
        "STALE_OR_UNVERIFIED",
        "OP_CONFLICT",
    }:
        return response
    if code == "STALE_OR_UNVERIFIED" and response.get("status") == "cancelled":
        old = response.get("data") or {}
        data = _view_diagnostic(view_error(old.get("field")), args, old.get("expected"))
        data["reobserve"] = True
        if old.get("stale_reason") in ("target", "geometry", "frame", "focus"):
            data["stale_reason"] = old["stale_reason"]
        if old.get("transport_state") == "not_sent":
            data["transport_state"] = "not_sent"
        if old.get("business_result") == "none":
            data["business_result"] = "none"
        return response | {"data": data, "reason": view_reason(data)}
    detail = describe_error(code, method=method, args=args, target=target)
    data = dict(response.get("data") or {})
    for key in CONTRACT_ERROR_FIELDS:
        data.setdefault(key, detail[key])
    if code == "OP_CONFLICT":
        # reply() mirrors request identifiers even when the ledger rejects the action.
        response = response | {key: "" for key in ("rid", "sid", "op_id") if key in response and key in (args or {})}
    return response | {"data": data}


def capability_matrix():
    """Read-only capability matrix generated directly from the single contract constraints."""
    return {
        "version": "1.0.0",
        "tools": list(TOOLS.keys()),
        "act_example": _copy_safe(PROTOCOL["wave7"]["act_example"]),
        "error_fields": list(CONTRACT_ERROR_FIELDS),
        "session_ops": {
            op: {
                "required": list(spec["required"]),
                "allowed": list(spec["allowed"]),
            }
            for op, spec in SESSION_OP_CONSTRAINTS.items()
        },
        "targets": {
            name: {
                "open": {
                    "required": list(spec["required_open"]),
                    "optional": list(spec["optional_open"]),
                    **(
                        {"surface": _copy_safe(PROTOCOL["session"]["web_surface"]), "work_required": ["url"]}
                        if name == "web"
                        else {}
                    ),
                },
                "observe": {
                    "modes": list(spec["observe_modes"]),
                },
                "extract": {
                    "supported": bool(spec["extract_supported"]),
                    "modes": list(spec["extract_modes"]),
                    "omit_mode": bool(spec["extract_supported"] and not spec["extract_modes"]),
                },
                "act": {
                    "steps": list(spec["act_steps"]),
                },
                **({"origin_policy": _copy_safe(spec["origin_policy"])} if "origin_policy" in spec else {}),
            }
            for name, spec in TARGET_CONSTRAINTS.items()
        },
        "observe": {
            "modes": list(OBSERVE_CONSTRAINTS["modes"]),
            "region_space": REGION_SPACE,
            "uia_views": list(OBSERVE_CONSTRAINTS["uia_views"]),
            "uia_result": {
                "controls": "nodes",
                "legacy_shallow": "uia",
                "fields": ["uia_depth", "uia_available", "supports_uia_ref", "truncated"],
            },
            "dynamic_post_frame": {
                "request": "act.verify_after=frame",
                "frame_status": ["changed", "unchanged_new_frame", "captured", "no_frame"],
            },
            "uia_only_fields": list(OBSERVE_CONSTRAINTS["uia_only_fields"]),
            "frame_only_fields": list(OBSERVE_CONSTRAINTS["frame_only_fields"]),
            "mutually_exclusive": [list(pair) for pair in OBSERVE_CONSTRAINTS["mutually_exclusive"]],
            "limits": _copy_safe(OBSERVE_CONSTRAINTS["limits"]),
        },
        "extract": {
            "modes": list(EXTRACT_CONSTRAINTS["modes"]),
            "records_only_fields": list(EXTRACT_CONSTRAINTS["records_only_fields"]),
            "table_index_modes": list(EXTRACT_CONSTRAINTS["table_index_modes"]),
            "table_index_disallowed_sources": list(EXTRACT_CONSTRAINTS["table_index_disallowed_sources"]),
            "cursor_requires_dataset_ref": bool(EXTRACT_CONSTRAINTS["cursor_requires_dataset_ref"]),
        },
        "act": {
            step: {
                "required": list(req),
                **({"one_of": _copy_safe(HOLD["one_of"])} if step == "key_hold" else {}),
                **(
                    {
                        "variants": {
                            name: {
                                "required": list(need),
                                "optional": list(opt),
                                "example": mouse_example(name),
                            }
                            for name, (need, opt) in MOUSE_ACTIONS.items()
                        }
                    }
                    if step == "mouse"
                    else {}
                ),
            }
            for step, req in ACT_REQUIRED_FIELDS.items()
        },
        "origin_policy": _copy_safe(ORIGIN_POLICY),
    }


def check_web(args):
    for key, expected in (("surface", "work"), ("isolation", "ephemeral"), ("visible", True)):
        value = args.get(key, expected)
        if type(value) is not type(expected) or value != expected:
            _fail(
                "SESSION",
                field=key,
                rule="session.open.browser",
                allowed=[expected],
                hint=f"Unsupported browser settings: require {key}={expected}.",
            )
    url = args.get("url")
    try:
        parts = urlsplit(url) if isinstance(url, str) else None
        valid = (
            parts
            and parts.scheme in ("http", "https")
            and parts.hostname
            and parts.username is None
            and parts.port != 0
        )
    except ValueError:
        valid = False
    if not valid:
        _fail(
            "SESSION",
            field="url",
            rule="session.open.browser",
            hint="Unsupported browser settings: supply an explicit HTTP(S) URL without credentials.",
        )


def normalize(method, args):
    if method == "session" and args.get("op") == "open" and args.get("target") == "web":
        check_web(args)
        args.update(surface="work", isolation="ephemeral", visible=True)
    if method == "observe" and {"regions"} & args.keys():
        args.setdefault("mode", "frame")
    if method == "act" and isinstance(args.get("steps"), str) and args["steps"]:
        args["steps"] = [args["steps"]]
    if method == "act":
        steps = args.get("steps")
        if steps == ["key_hold"] and "key" in args:
            args["key"] = _try_key_name(args["key"])
        elif steps == ["hotkey"] and isinstance(args.get("keys"), list):
            args["keys"] = [_try_key_name(value) for value in args["keys"]]
        elif steps == ["sequence"] and isinstance(args.get("sequence"), list):
            # The envelope makes a shallow copy. Do not rewrite the caller's plan.
            args["sequence"] = [
                child | {"keys": [_try_key_name(value) for value in child["keys"]]}
                if isinstance(child, dict) and child.get("op") == "hotkey" and isinstance(child.get("keys"), list)
                else child
                for child in args["sequence"]
            ]
    if (
        method == "act"
        and args.get("allow_commit") is False
        and isinstance(args.get("steps"), list)
        and len(args["steps"]) == 1
        and args["steps"][0] in (*WINDOW_ACTIONS, *WINDOW_CONTROL_ACTIONS, "sequence", CREDENTIAL)
    ):
        # Omitted and explicit defaults share a new native intent. Do not alter
        # the hash of previously accepted web intents in an existing ledger.
        args.pop("allow_commit")
    if (
        method == "act"
        and args.get("steps") == ["type_text"]
        and args.get("newline_mode") in ("enter", "shift_enter")
        and isinstance(args.get("text"), str)
    ):
        args["text"] = args["text"].replace("\r\n", "\n")


FOCUS_POLICIES = ("auto_when_idle", "keep_background", "require_focused")
FOCUS_POLICY_STEPS = (*WINDOW_ACTIONS, *WINDOW_CONTROL_ACTIONS, "sequence", CREDENTIAL)


def _pack_frame(method, params, epoch=0, seq=1):
    ttl = params.pop("timeout_ms", 30000)
    params.pop("v", None)
    return dict(
        v=1,
        rid=params.pop("rid", uid()),
        sid=params.pop("sid", ""),
        op_id=params.pop("op_id", ""),
        rev=params.pop("rev", 0),
        epoch=epoch,
        seq=seq,
        deadline_ms=tick() + ttl,
        method=method,
        params=params,
    )


def envelope(method, args, epoch=0, seq=1):
    if not isinstance(args, dict):
        _fail("ARGUMENTS", field="arguments", rule="schema.type", allowed=["object"], hint="参数必须为对象。")
    params = dict(args)
    normalize(method, params)
    validate(method, params)
    return _pack_frame(method, params, epoch=epoch, seq=seq)


def client_envelope(method, args, epoch=0, seq=1, *, target=None):
    """CLI/MCP framing: validate focus_policy and defer window-class sequence checks to service."""
    if method != "act" or not isinstance(args, dict):
        return envelope(method, args, epoch=epoch, seq=seq)
    params = dict(args)
    has_policy = "focus_policy" in params
    policy = params.pop("focus_policy", None)
    if has_policy and (type(policy) is not str or policy not in FOCUS_POLICIES):
        _fail(
            "ARGUMENTS",
            field="focus_policy",
            rule="schema.enum",
            allowed=FOCUS_POLICIES,
            hint="focus_policy 仅支持 auto_when_idle、keep_background 或 require_focused。",
        )
    normalize("act", params)
    allow_ordinary = params.get("steps") == ["sequence"] and target in (None, "window")
    validate("act", params, ordinary_window=allow_ordinary)
    if has_policy:
        (op,) = params["steps"]
        web_seq = op == "sequence" and any(c.get("op") in WEB_SEQUENCE_OPS for c in params.get("sequence", ()))
        if op not in FOCUS_POLICY_STEPS or web_seq or target not in (None, "window"):
            _fail(
                "ARGUMENTS",
                field="focus_policy",
                rule="act.focus_policy.window_only",
                allowed=list(FOCUS_POLICY_STEPS),
                hint="focus_policy 仅支持窗口动作。",
            )
        params["focus_policy"] = policy
    return _pack_frame("act", params, epoch=epoch, seq=seq)


def unpack(f):
    if f.keys() != PROTOCOL["frame"]["request"].keys() or f["v"] != 1:
        raise ValueError("ENVELOPE")
    for name in ("v", "rev", "epoch", "seq", "deadline_ms"):
        if type(f[name]) is not int or not 0 <= f[name] < 2**53:
            raise ValueError("INTEGER")
    if f["seq"] < 1 or not 0 < f["deadline_ms"] - tick() <= 120000:
        raise ValueError("EXPIRED")
    if not all(isinstance(f[k], str) for k in ("rid", "sid", "op_id", "method")):
        raise ValueError("STRING")
    p = f["params"]
    reserved = {"sid", "op_id", "rev", *COMMON}
    if not f["rid"] or not isinstance(p, dict) or reserved & p.keys():
        raise ValueError("FIELDS")
    args = p | {k: f[k] for k in ("sid", "op_id", "rev", "rid") if f[k]}
    normalize(f["method"], args)
    validate(f["method"], args)
    if f["method"] == "act" and args["steps"] == ["hotkey"]:
        # Only the standalone VK path needs the legacy native spelling.
        args["keys"] = [KEYMAP[name].native_name for name in args["keys"]]
    return args


def reply(f, status="done", code="OK", *, verified="", data=None, **extra):
    assert status in PROTOCOL["status"]
    if code == "STALE_OR_UNVERIFIED" and isinstance(data, dict):
        data = _view_diagnostic(data, f.get("params"), data.get("expected"))
    out = {k: f.get(k, "") for k in ("rid", "sid", "op_id")}
    out.update(
        v=1,
        status=status,
        code=code,
        last_verified=verified,
        effect="possibly_written" if status == "unknown" else "none",
        data=data or {},
    )
    if status == "unknown":
        out.update(
            reason="Unconfirmed operation",
            user_steps=["Check the outcome before retrying."],
            resume_check="session.reconcile",
        )
    elif status != "done":
        out.update(reason="Request stopped", user_steps=[], resume_check="session.status")
    return out | extra
