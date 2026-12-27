"""P3B: real service/SQLite and compiled input resolver, without physical input."""
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import pytest

from winpilot.contract import schema
from winpilot.contract.keymap import KEYMAP, canonical_key_name
from winpilot.core import workers
from tests import _view_harness as lab
from tests.test_keymap_and_sequences import native_probe
from winpilot.web.verify import digest


def hotkey(*keys):
    return dict(op="hotkey", keys=list(keys))


UNDO = hotkey("Ctrl", "Z")
ENTER = hotkey("Enter")


def frame(view, steps="sequence", **params):
    # The target-blind public envelope deliberately retains the restricted
    # profile. Exercise the real inbound frame, not a monkeypatched validator.
    return dict(v=1, epoch=0, seq=1, method="act", rid=schema.uid(),
                sid=view["sid"], op_id=view["op_id"], rev=view["rev"],
                deadline_ms=schema.tick() + 10000,
                params=dict(steps=[steps], expect=view["expect"], **params))


class Runtime(unittest.IsolatedAsyncioTestCase):
    # The same modal/clock/UIA doubles and real guards as the picker regressions.
    asyncSetUp = lab.Isolated.asyncSetUp
    mock = lab.Isolated.mock
    dialogs = lab.Isolated.dialogs
    advance = lab.Isolated.advance
    args = lab.Isolated.args
    call = lab.Isolated.call
    open_modal = lab.Isolated.open_modal
    folder = lab.Isolated.folder
    live_process = lab.Isolated.live_process

    async def plan(self, view, *items, **extra):
        return await self.svc.handle(frame(view, sequence=list(items), **extra))

    async def test_named_hold_and_raw_reach_same_native_binding(self):
        view = await self.args()
        args = dict(steps=["key_hold"], duration_ms=150)
        for name in ("w", "W"):
            result = await self.call("act", **view, **args, key=name)
            assert result["code"] == "OK", result
        self.keys.assert_called_once()
        named = self.keys.call_args.args[1]
        assert named["guard_report"] is True
        assert named["key"] == "W" and not {"scancode", "extended"} & named.keys()
        assert (await self.call("act", **view, **args, scancode=17, extended=False))["code"] == "OP_CONFLICT"
        raw = await self.call("act", **await self.args(), **args, scancode=17, extended=False)
        assert raw["code"] == "OK", raw
        physical = self.keys.call_args.args[1]
        assert "key" not in physical and physical["duration_ms"] == named["duration_ms"] == 150
        with TemporaryDirectory() as root:
            assert native_probe(Path(root), [named, physical]) == [dict(vk=87, scan=17, extended=False)] * 2

    async def test_no_dispatch_for_unrepresentable_or_ambiguous_hold(self):
        view = await self.args()
        for fields in [dict(key="Pause"), dict(key="PauseBreak"), dict(key="NOTAKEY"),
                       dict(key="W", extended=False), dict(key="W", extended=False, scancode=17)]:
            result = await self.svc.handle(frame(view, "key_hold", duration_ms=150, **fields))
            expected = "NOT_SUPPORTED" if fields["key"].startswith("Pause") else "INVALID_FRAME"
            assert result["code"] == expected and result["effect"] == "none", result
        self.keys.assert_not_called()
        assert self.svc.ledger.get(digest(view["op_id"])) is None

    async def test_plain_enter_and_undo_enter_on_non_edit(self):
        self.classes[60] = "Canvas"
        self.snapshot.return_value = dict(ok=True, nodes=[])
        with patch.object(workers, "local_folder", side_effect=AssertionError) as check:
            for plan in ([ENTER], [hotkey("control", "z"), hotkey("Return")]):
                view = await self.args()
                self.keys.reset_mock()
                out = await self.plan(view, *plan)
                assert out["code"] == "OK" and out["data"]["completed_prefix"] == len(plan), out
                assert out["data"]["result_ref"] != view["expect"]
                commands = [c.args[1] for c in self.keys.call_args_list]
                assert [c["keys"] for c in commands] == ([["Ctrl", "Z"], ["Enter"]][-len(plan):])
                assert all(c["ordinary_window"] is True and c["guard_report"] is True and "expected_value" not in c
                           and c["sequence_identity"] and c["input_stamp"] == 7 for c in commands)
            check.assert_not_called()
        assert out["last_verified"] == "dispatch"
        assert out["data"]["readback_required"] is True and out["data"]["auto_replay"] is False
        assert (await self.plan(view, UNDO, ENTER))["code"] == "OK"
        assert self.keys.call_count == 2

    async def test_each_ordinary_chord_and_private_focus_policy(self):
        for keys in schema.SEQUENCE_HOTKEYS:
            out = await self.plan(await self.args(), hotkey(*keys), focus_policy="require_focused")
            assert out["code"] == "OK", (keys, out)
            cmd = self.keys.call_args.args[1]
            assert cmd["ordinary_window"] is True and cmd["keys"] == list(keys)
        assert self.keys.call_count == len(schema.SEQUENCE_HOTKEYS)

    async def test_reserved_fields_early_enter_and_non_batch_chords_never_start(self):
        view = await self.args()
        for items in ([ENTER, lab.SET], [UNDO, hotkey("Return"), hotkey("Tab")], [hotkey("Ctrl", "S")],
                      [hotkey("Alt", "F4")], [hotkey("Win", "R")], [hotkey("Ctrl", "Alt", "Del")]):
            assert (await self.plan(view, *items))["code"] == "INVALID_FRAME"
        for field in ("ordinary_window", "sid", "timeout_ms", "expected_value", "sequence_identity"):
            assert (await self.plan(view, UNDO, **{field: True}))["code"] == "INVALID_FRAME"
        self.write.assert_not_called()
        self.keys.assert_not_called()
        assert self.svc.ledger.get(digest(view["op_id"])) is None

    async def test_only_a_positively_identified_root_can_use_ordinary_sequences(self):
        view = await self.args()
        with patch.object(workers, "ordinary_window") as classify:
            out = await self.svc.handle(frame(view, sequence=[UNDO]), peer=("foreign",))
            assert out["status"] == "cancelled"
            classify.assert_not_called()
        for cls in ("#32770", ""):
            self.classes[21] = cls
            assert (await self.plan(view, ENTER))["code"] == "INVALID_FRAME"
            assert (await self.plan(view, UNDO))["code"] == "INVALID_FRAME"
        self.classes[21] = "Canvas"
        self.s.modal_parent = lab.window(31)
        assert (await self.plan(view, ENTER))["code"] == "INVALID_FRAME"
        self.s.modal_parent = None
        with patch("win32gui.GetWindow", return_value=31):
            assert (await self.plan(view, ENTER))["code"] == "INVALID_FRAME"
        with patch("win32gui.GetClassName", side_effect=OSError):
            assert (await self.plan(view, ENTER))["code"] == "INVALID_FRAME"
        for value in (1, "false", None):
            with patch.object(workers, "ordinary_window", return_value=value):
                assert (await self.plan(view, ENTER))["code"] == "INVALID_FRAME"
        self.style.return_value = 1  # WS_EX_DLGMODALFRAME
        assert (await self.plan(view, ENTER))["code"] == "INVALID_FRAME"
        self.keys.assert_not_called()

    async def test_standalone_enter_cannot_bypass_picker_verification(self):
        self.classes[21] = "#32770"
        for args in [dict(steps=["hotkey"], keys=["Return"]),
                     dict(steps=["key_hold"], key="KPEnter", duration_ms=50),
                     dict(steps=["key_hold"], scancode=28, extended=False, duration_ms=50)]:
            out = await self.call("act", **await self.args(), **args)
            assert out["code"] == "MANUAL_ONLY", out
        self.keys.assert_not_called()

    async def test_picker_still_requires_verified_local_directory_and_closed_dialog(self):
        sid = (await self.open_modal())["data"]["modal_sid"]
        self.keys.reset_mock()
        view = await self.args(sid)
        assert (await self.plan(view, ENTER))["code"] == "INVALID_FRAME"
        assert (await self.plan(view, UNDO, ENTER))["code"] == "INVALID_FRAME"
        self.keys.assert_not_called()
        self.write.assert_not_called()
        self.folder()
        self.live_process()
        with patch.object(Path, "is_dir", return_value=False):
            out = await self.plan(view, lab.SET, ENTER)
            assert out["data"]["stop_reason"] == "MANUAL_ONLY", out
        self.keys.assert_not_called()

        def confirm(*_):
            self.input.last_meta = dict(input_stamp=8, confirmation=True)
            self.closed = True
            return True

        self.keys.side_effect = confirm
        out = await self.plan(await self.args(sid), lab.SET, ENTER)
        assert out["last_verified"] == "dialog_closed", out
        self.keys.assert_called_once()
        cmd = self.keys.call_args.args[1]
        assert cmd["ordinary_window"] is False and cmd["expected_value"] == lab.SET["text"]

    async def test_undo_lost_ack_status_and_same_op_do_not_send_again(self):
        view = await self.args()
        self.keys.side_effect = EOFError("lost ACK")
        out = await self.plan(view, UNDO, ENTER)
        assert out["status"] == "unknown" and out["code"] == "UNVERIFIED", out
        op = digest(view["op_id"])
        assert self.svc.ledger.get(op)["receipt"] is None
        info = self.svc.ledger.sequence_outcome(op)
        assert info["stateful_edit"] and info["readback_required"] and not info["auto_replay"]
        assert (info["completed_prefix"], info["stopped_at"]) == (0, 1)
        self.keys.side_effect = None
        status = await self.call("session", op="status", op_id=view["op_id"])
        retry = await self.plan(view, UNDO, ENTER)
        for result in (status, retry):
            assert result["status"] == "unknown" and result["data"]["stateful_edit"], result
            assert result["data"]["pending_op"] == out["data"]["pending_op"]
        assert (await self.plan(view, ENTER))["code"] == "OP_CONFLICT"
        new_op = await self.plan(await self.args(), UNDO, ENTER)
        assert new_op["code"] == "ERR_UNRECONCILED_MUTATION", new_op
        # Even an idle worker ACK only proves release, not the editor's stack.
        ack = await self.call("session", op="reconcile", op_id=view["op_id"])
        assert ack["data"]["readback_required"] and ack["data"]["business_result"] == "unknown", ack
        assert (await self.plan(view, UNDO, ENTER))["data"]["auto_replay"] is False
        self.keys.assert_called_once()
        assert self.keys.call_args.args[1]["keys"] == ["Ctrl", "Z"]

    async def test_lost_enter_receipt_does_not_replay_completed_undo(self):
        view = await self.args()
        self.keys.side_effect = [True, EOFError()]
        for _ in range(2):
            result = await self.plan(view, UNDO, ENTER)
            assert result["status"] == "unknown" and result["data"]["completed_prefix"] == 1
            assert result["data"]["readback_required"] and not result["data"]["auto_replay"]
        assert [c.args[1]["keys"] for c in self.keys.call_args_list] == [["Ctrl", "Z"], ["Enter"]]

    async def test_lost_classification_stops_after_first_key(self):
        def change(*_):
            self.classes[21] = "#32770"
            return True

        self.keys.side_effect = change
        result = await self.plan(await self.args(), UNDO, ENTER)
        assert result["data"]["completed_prefix"] == 1 and result["data"]["stop_reason"] == "TARGET_CHANGED"
        assert result["data"]["readback_required"]
        self.keys.assert_called_once()


def test_native_hold_prefixes_and_strict_xor(tmp_path):
    hold = dict(op="key_hold", duration_ms=150)
    names = ["W", "LeftShift", "RShift", "LCtrl", "RControlKey", "LAlt", "RAlt", "Enter", "KPEnter",
             "Home", "NumPad7", "Divide", "PrintScreen"]
    invalid = [dict(key="Pause"), dict(key="PauseBreak"), dict(key="NOTAKEY"),
               dict(key="W", extended=False), dict(key="W", scancode=17, extended=False),
               dict(scancode=17, extended=0), dict(scancode=128, extended=True)]
    rows = native_probe(tmp_path, [hold | dict(key=name) for name in names] + [hold | bad for bad in invalid])
    for name, row in zip(names, rows):
        key = KEYMAP[canonical_key_name(name)]
        assert (row["vk"], row["scan"], row["extended"]) == (key.vk, *key.legacy_scan), name
    assert rows[len(names):] == ["NOT_SUPPORTED"] * 2 + ["KEY_NAME", "KEYS", "KEYS", "HOLD_LIMIT", "HOLD_LIMIT"]


@pytest.mark.parametrize("ordinary", [True, False])
def test_native_sequence_permit_is_closed(tmp_path, ordinary):
    base = dict(op="hotkey", sequence_identity="bound", input_stamp=7, ordinary_window=ordinary)
    chords = schema.SEQUENCE_HOTKEYS
    rows = native_probe(tmp_path, [base | dict(keys=keys) for keys in chords] + [
        base | dict(keys=["Enter"], expected_value="folder"),
        base | dict(keys=["Ctrl", "S"]), base | dict(keys=["Enter"], ordinary_window=1),
        base | dict(keys=["Home"], input_stamp=None)])
    for keys, row in zip(chords, rows):
        accepted = ordinary or keys in schema.VERIFIED_EDIT_HOTKEYS and keys != ("Enter",)
        assert isinstance(row, dict) is accepted, (keys, row)
    assert isinstance(rows[-4], dict) is not ordinary
    assert rows[-3:] == ["MANUAL_ONLY"] * 3
