"""Window keyboard contract, including both sides of the service cutover."""
import json
import os
from pathlib import Path
import subprocess
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from jsonschema import Draft202012Validator

from winpilot.cli import __main__ as cli
from winpilot.contract import schema
from winpilot.contract.keymap import KEYMAP, Key, ScanPrefix, canonical_hotkey, canonical_key_name, native_key_conflicts
from winpilot.core.service import Service


BASE = dict(sid="s", op_id="op", rev=1, expect="view")
NATIVE = Path(__file__).resolve().parents[1] / "src" / "winpilot" / "native"


def act(op, **fields):
    return dict(BASE, steps=[op], **fields)


def plan(*chords):
    return act("sequence", sequence=[dict(op="hotkey", keys=chord.split("+")) for chord in chords])


@pytest.mark.parametrize("name,vk,scan,prefix", [
    ("W", 0x57, 0x11, "none"), ("D1", 0x31, 0x02, "none"), ("NumPad1", 0x61, 0x4F, "none"),
    ("LShift", 0xA0, 0x2A, "none"), ("RShift", 0xA1, 0x36, "none"),
    ("LCtrl", 0xA2, 0x1D, "none"), ("RCtrl", 0xA3, 0x1D, "E0"),
    ("LAlt", 0xA4, 0x38, "none"), ("RAlt", 0xA5, 0x38, "E0"),
    ("Enter", 0x0D, 0x1C, "none"), ("NumPadEnter", 0x0D, 0x1C, "E0"),
    ("Home", 0x24, 0x47, "E0"), ("Pause", 0x13, 0x1D45, "E1"),
])
def test_set1_and_legacy_encoding(name, vk, scan, prefix):
    key = KEYMAP[name]
    assert (key.vk, key.scancode, key.prefix) == (vk, scan, ScanPrefix(prefix))
    expected = None if prefix == "E1" else (scan, prefix == "E0")
    assert key.legacy_scan == expected


def test_aliases_are_closed_ordered_and_do_not_rewrite_the_callers_plan():
    assert canonical_hotkey(["control", "eSc"]) == ("Ctrl", "Escape")
    assert canonical_hotkey(["w", "RControlKey"]) == ("W", "RCtrl")
    for name, key in KEYMAP.items():
        for spelling in (name, *key.aliases):
            assert canonical_key_name(spelling.swapcase()) == name
        if key.native_name:
            assert canonical_key_name(key.native_name) == name
    for bad in ("Ctrl+Z", [], ["Ctrl", "LCtrl"], ["Esc", "Escape"], ["w", "W"], ["NOTAKEY"]):
        with pytest.raises(ValueError):
            canonical_hotkey(bad)
    args = plan("Control+a")
    assert schema.envelope("act", args)["params"]["sequence"] == plan("Ctrl+A")["sequence"]
    assert args == plan("Control+a")


def native_bindings():
    """Emit the checked-in native snapshot; the worker needs no Python or file I/O."""
    for key in KEYMAP.values():
        prefix = {ScanPrefix.NONE: 0, ScanPrefix.E0: 0xE000, ScanPrefix.E1: 0xE10000}[key.prefix]
        names = dict.fromkeys(filter(None, (key.name, key.native_name, *key.aliases)))
        flag = "" if key.native_name else ",false"
        yield f'        Add({key.vk:#04x},{prefix | key.scancode:#04x},"{" ".join(names)}"{flag});'
    for field, chords in (("verifiedChords", schema.VERIFIED_EDIT_HOTKEYS),
                          ("ordinaryChords", schema.SEQUENCE_HOTKEYS)):
        names = ",".join(json.dumps("+".join(chord)) for chord in chords)
        yield f"        {field}=new HashSet<string>{{{names}}};"


def test_native_switch_aliases_match_source():
    text = (NATIVE / "Input.cs").read_text("utf-8")
    rows = text.split("        // BEGIN KEYMAP\n", 1)[1].split("        // END KEYMAP", 1)[0]
    assert rows.splitlines() == list(native_bindings())


def native_probe(tmp_path, commands):
    """Compile the actual permit parser, validation and layout resolver. Never arm a guard."""
    source = tmp_path / "KeyProbe.cs"
    source.write_text("""
        using System;
        using System.Runtime.InteropServices;
        using System.Web.Script.Serialization;
        class KeyProbe {
            [DllImport("user32")] static extern IntPtr GetKeyboardLayout(int tid);
            static void Main() {
                var json=new JavaScriptSerializer();
                string line;
                while((line=Console.ReadLine())!=null) {
                    try {
                        var p=json.Deserialize<Input.InputPermit>(line);
                        Input.Validate(p);
                        var key=p.op=="key_hold"?Input.ResolveHold(p,GetKeyboardLayout(0)):Input.VirtualKey(p.keys[0]);
                        Console.WriteLine(json.Serialize(new {key.vk,scan=key.scan&255,extended=key.Extended}));
                    } catch(InvalidOperationException e) {Console.WriteLine(json.Serialize(e.Message));}
                }
            }
        }""", "utf-8")
    fx = Path(os.environ["WINDIR"]) / "Microsoft.NET/Framework64/v4.0.30319"
    exe = source.with_suffix(".exe")
    subprocess.run([fx / "csc.exe", "/nologo", "/unsafe+", "/platform:x64", "/optimize+", "/warnaserror+",
                    "/codepage:65001", "/main:KeyProbe", "/r:System.Windows.Forms.dll", "/r:System.Drawing.dll",
                    "/r:System.Web.Extensions.dll", "/r:System.Security.dll",
                    *(f"/r:{fx / 'WPF' / (lib + '.dll')}" for lib in ("UIAutomationClient", "UIAutomationTypes", "WindowsBase")),
                    f"/out:{exe}", source, *(NATIVE / f"{unit}.cs" for unit in ("Common", "Guard", "Vault", "Input"))],
                   cwd=tmp_path, creationflags=subprocess.CREATE_NO_WINDOW, check=True)
    output = subprocess.check_output([exe], input="".join(json.dumps(cmd) + "\n" for cmd in commands),
                                     cwd=tmp_path, creationflags=subprocess.CREATE_NO_WINDOW, text=True)
    return [json.loads(line) for line in output.splitlines()]


@pytest.mark.skipif(os.name != "nt", reason="Windows input ABI")
def test_native_virtual_key_and_extended_flag(tmp_path):
    names = [k.native_name for k in KEYMAP.values() if k.native_name]
    other = ["NOTAKEY", "Packet", "OemClear", "65", "K", "Enter ", "Pause", "NumPadEnter"]
    rows = native_probe(tmp_path, [dict(op="hotkey", keys=[name]) for name in names + other])
    bindings = {name: (row["vk"], row["extended"]) for name, row in zip(names, rows)}
    assert native_key_conflicts(bindings) == ()
    assert native_key_conflicts(bindings | {"RControlKey": (0xA3, False)}) == ("RCtrl",)
    assert rows[len(names):] == ["KEY_NAME"] * 6 + ["NOT_SUPPORTED"] * 2


@pytest.mark.parametrize("keys", [
    ["NOTAKEY"], ["Ctrl", "NOTAKEY"], ["Enter "], ["65"], ["A\n"], ["K"], ["Packet"],
    ["Ctrl", "Control"], ["Ctrl", "LControlKey"], ["Enter", "Return"], ["a", "A"],
    ["NumPadEnter"], ["Pause"], [], list("ABCDEFGHI"),
])
def test_invalid_hotkey_never_reaches_transport_or_raw_wire(keys):
    args = act("hotkey", keys=keys)
    with patch.object(cli, "call") as send:
        result = cli.invoke("act", args)
        send.assert_not_called()
    assert result["code"] == "ARGUMENTS" and "NOTAKEY" not in json.dumps(result)
    wire = schema.envelope("act", act("hotkey", keys=["Enter"]))
    wire["params"]["keys"] = keys
    with pytest.raises(schema.ContractError):
        schema.unpack(wire)
    with pytest.raises(schema.ContractError):
        schema.validate("act", args)


def test_intent_uses_canonical_names_and_preserves_the_hold_variant():
    def intent(args):
        frame = schema.envelope("act", args)
        return Service.intent(SimpleNamespace(book="book"), frame, schema.unpack(frame))

    for a, b in (("w", "W"), ("Return", "Enter"), ("RMenu", "RAlt"), ("KPEnter", "NumPadEnter")):
        assert intent(act("key_hold", key=a, duration_ms=150)) == intent(act("key_hold", key=b, duration_ms=150))
    assert intent(act("hotkey", keys=["control", "s"])) == intent(act("hotkey", keys=["Ctrl", "S"]))
    assert intent(act("key_hold", key="Enter", duration_ms=1)) != intent(act("key_hold", key="KPEnter", duration_ms=1))
    assert intent(act("key_hold", key="W", duration_ms=150)) != intent(
        act("key_hold", scancode=17, extended=False, duration_ms=150))
    frame = schema.envelope("act", act("hotkey", keys=["RCtrl", "Backspace"]))
    assert frame["params"]["keys"] == ["RCtrl", "Backspace"]
    assert schema.unpack(frame)["keys"] == ["RControlKey", "Back"]


def test_named_hold_and_all_existing_scan_encodings():
    named = schema.unpack(schema.envelope("act", act("key_hold", key="w", duration_ms=150)))
    assert named["key"] == "W" and {"scancode", "extended"}.isdisjoint(named)
    assert KEYMAP[named["key"]].legacy_scan == (17, False)
    for scan in range(1, 128):
        for extended in (True, False):
            args = act("key_hold", scancode=scan, extended=extended, duration_ms=5000)
            frame = schema.envelope("act", args)
            assert schema.unpack(frame) == args | {"rid": frame["rid"]}


@pytest.mark.parametrize("fields,field,rule", [
    ({}, "key", "key_hold.one_of"),
    (dict(scancode=17), "extended", "key_hold.one_of"),
    (dict(extended=False), "scancode", "key_hold.one_of"),
    (dict(key="W", scancode=17), "key", "key_hold.one_of"),
    (dict(key="W", extended=False), "key", "key_hold.one_of"),
    (dict(key="W", scancode=17, extended=False), "key", "key_hold.one_of"),
    (dict(key="W", scancode=30, extended=True), "key", "key_hold.one_of"),
    (dict(key="NOTAKEY"), "key", "schema.enum"),
    (dict(key="Pause"), "key", "key_hold.unrepresentable"),
    (dict(key="PauseBreak"), "key", "key_hold.unrepresentable"),
])
def test_hold_contract_diagnostics_before_transport(fields, field, rule):
    args = act("key_hold", duration_ms=150, **fields)
    with patch.object(cli, "call") as send:
        result = cli.invoke("act", args)
        send.assert_not_called()
    assert result["status"] == "cancelled" and result["effect"] == "none"
    assert (result["data"]["field"], result["data"]["rule"]) == (field, rule)
    if rule == "key_hold.unrepresentable":
        assert result["data"]["detail_code"] == "NOT_SUPPORTED"


@pytest.mark.parametrize("fields", [
    dict(key="W"), dict(scancode=17, extended=False),
    *(dict(key="W", duration_ms=n) for n in (False, 0, 1.0, 5001, None)),
    *(dict(scancode=n, extended=False, duration_ms=150) for n in (False, 0, 17.0, 128)),
    *(dict(scancode=17, extended=b, duration_ms=150) for b in (0, 1, None, "false")),
])
def test_hold_still_requires_strict_types_and_limits(fields):
    with pytest.raises(schema.ContractError):
        schema.envelope("act", act("key_hold", **fields))


def test_mcp_discovery_and_web_press_are_not_window_authority():
    public = Draft202012Validator(next(t.inputSchema for t in cli.mcp_tools() if t.name == "act"))
    for fields in (dict(key="W"), dict(scancode=17, extended=False)):
        args = act("key_hold", duration_ms=150, **fields)
        public.validate(args)
        schema.validate_for_target("act", args, "window")
        with pytest.raises(schema.ContractError):
            schema.validate_for_target("act", args, "web")
    web = act("press", key="ArrowDown")
    schema.validate_for_target("act", web, "web")
    with pytest.raises(schema.ContractError):
        schema.validate_for_target("act", web, "window")
    for name in ("W", "Down", "Ctrl", "NOTAKEY"):
        with pytest.raises(schema.ContractError):
            schema.envelope("act", act("press", key=name))
    with pytest.raises(schema.ContractError):
        schema.validate_for_target("act", plan("Home"), "web")


def ordinary(args):
    schema.validate_for_target("act", args, "window", ordinary_window=True)


def test_ordinary_profile_and_verified_edit_are_separate():
    for chord in ("Ctrl+Z", "Ctrl+Y", "Ctrl+C", "Ctrl+V", "Ctrl+X", "Ctrl+A", "Backspace",
                  "Delete", "Tab", "Shift+Tab", "Escape", "Left", "Right", "Up", "Down",
                  "Home", "End", "PageUp", "PageDown", "Enter"):
        ordinary(plan(chord))
    ordinary(plan("Control+z", "Return"))
    for args in (plan("Enter"), plan("Ctrl+Z", "Enter"), plan("Ctrl+V"), plan("Home", "Return")):
        with pytest.raises(schema.ContractError):
            schema.envelope("act", args)
    verified = plan("Enter")
    verified["sequence"].insert(0, dict(op="uia_set_value", text="folder", uia_ref="edit"))
    schema.envelope("act", verified)
    with pytest.raises(schema.ContractError, match="ARGUMENTS"):
        schema.envelope("act", plan("Enter") | {"ordinary_window": True})


@pytest.mark.parametrize("chords", [
    ("Ctrl+S",), ("Alt+F4",), ("Win+R",), ("RWin+D",), ("Ctrl+Alt+Del",), ("Ctrl+Enter",),
    ("Ctrl+NOTAKEY",), ("Enter", "Tab"), ("Return", "Ctrl+V"), ("NumPadEnter",), ("Tab",) * 5,
])
def test_even_ordinary_sequences_refuse_unapproved_chords_and_early_enter(chords):
    with pytest.raises(schema.ContractError):
        ordinary(plan(*chords))


@pytest.mark.parametrize("decision", [False, None, "unknown", "false", 1, {"ordinary": False}])
def test_only_confirmed_ordinary_window_can_relax_verified_edit(decision):
    with pytest.raises(schema.ContractError) as enter:
        schema.validate_for_target("act", plan("Enter"), "window", ordinary_window=decision)
    assert enter.value.rule == "sequence.verified_edit_before_enter"
    with pytest.raises(schema.ContractError) as undo:
        schema.validate("act", plan("Ctrl+Z"), ordinary_window=decision)
    assert undo.value.rule == "schema.enum"


def test_diagnostics_keep_exact_allowed_sets_and_schema_precedence():
    with pytest.raises(schema.ContractError) as seq_def:
        schema.envelope("act", plan("Ctrl+NOTAKEY"))
    assert (seq_def.value.field, seq_def.value.rule) == ("sequence[0].keys[1]", "schema.enum")
    assert seq_def.value.allowed == ["Ctrl", "A", "Home", "End", "Left", "Right", "Enter"]

    with pytest.raises(schema.ContractError) as seq_ord:
        ordinary(plan("Ctrl+NOTAKEY"))
    assert (seq_ord.value.field, seq_ord.value.rule) == ("sequence[0].keys[1]", "schema.enum")
    assert "Pause" not in seq_ord.value.allowed and "LWin" not in seq_ord.value.allowed
    assert set(seq_ord.value.allowed) == {k for chord in schema.SEQUENCE_HOTKEYS for k in chord}

    for bad_args, field in (
        (act("hotkey", keys=[123]), "keys[0]"),
        (act("sequence", sequence=[dict(op="hotkey", keys=["Ctrl", 123])]), "sequence[0].keys[1]"),
    ):
        with pytest.raises(schema.ContractError) as type_err:
            schema.envelope("act", bad_args)
        assert (type_err.value.field, type_err.value.rule, type_err.value.allowed) == (field, "schema.type", ["string"])

    with pytest.raises(schema.ContractError) as mixed_hold:
        schema.envelope("act", act("key_hold", key="NOTAKEY", scancode=17, extended=False, duration_ms=150))
    assert (mixed_hold.value.code, mixed_hold.value.field, mixed_hold.value.rule) == ("ACT", "key", "key_hold.one_of")

    with pytest.raises(schema.ContractError) as over_len:
        schema.envelope("act", act("hotkey", keys=[*"ABCDEFGH", "NOTAKEY"]))
    assert (over_len.value.field, over_len.value.rule) == ("keys", "schema.maxItems")

    with pytest.raises(schema.ContractError) as missing_req:
        schema.envelope("act", dict(steps=["hotkey"], keys=["NOTAKEY"]))
    assert missing_req.value.rule == "schema.required"

    with pytest.raises(schema.ContractError) as hk_err:
        schema.envelope("act", act("hotkey", keys=["NOTAKEY"]))
    assert "Pause" not in hk_err.value.allowed and "NumPadEnter" not in hk_err.value.allowed

    with pytest.raises(schema.ContractError) as hold_err:
        schema.envelope("act", act("key_hold", key="NOTAKEY", duration_ms=150))
    assert "Pause" not in hold_err.value.allowed and "NumPadEnter" in hold_err.value.allowed

    with patch("winpilot.contract.keymap.KEYMAP", {"Pause": Key("Pause", 0x13, 0x1D45, ScanPrefix.E1, native="Pause")}):
        assert native_key_conflicts({"Pause": (0x13, False)}) == ("Pause",)
