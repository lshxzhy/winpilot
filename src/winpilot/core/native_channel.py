"""Trusted coordinator for ABI v2 and the disposable editor."""

import asyncio
from contextlib import closing
import ctypes
from hashlib import sha256
from pathlib import Path
import tempfile
import threading
import time

import win32api
import win32con
import win32gui
import win32process

from winpilot.contract.native import ABI
from winpilot.contract.schema import BeforeSend, tick
from winpilot.native import bridge
from winpilot.core import workers
from winpilot.core.endpoints import NS

SMTO_ERRORONEXIT = 0x20


def check_editor(target, hwnd):
    # Bind alone accepts other top-level windows. Never trust a caption, an
    # HWND or a client-supplied path as authority to capture or type there.
    pid, field = target["pid"], target["focus"]
    if (
        target["hwnd"] != hwnd
        or not field
        or not target["started"]
        or not target["identity"]
        or any(win32process.GetWindowThreadProcessId(h)[1] != pid for h in (hwnd, field))
        or win32gui.GetAncestor(field, win32con.GA_ROOT) != hwnd
        or not win32gui.GetClassName(hwnd).startswith("WindowsForms10.Window.")
        or not win32gui.GetClassName(field).startswith("WindowsForms10.EDIT.")
        or win32gui.GetWindowText(hwnd) not in ("Scratch Editor", "*Scratch Editor")
        or not win32gui.IsWindowEnabled(field)
        or win32gui.GetWindowLong(field, win32con.GWL_STYLE) & (0x20 | 0x800)
    ):
        raise ValueError("EDITOR_DENIED")
    with closing(win32api.OpenProcess(0x1010, False, pid)) as process:
        image = Path(win32process.GetModuleFileNameEx(process, 0)).resolve(strict=True)
    if (
        image.parent.parent != Path(tempfile.gettempdir()).resolve()
        or not image.parent.name.startswith("scratch-")
        or image.name != "Scratch.exe"
    ):
        raise ValueError("EDITOR_DENIED")


def editor_digest(target, append=""):
    # Only the lab's checked, non-password Scratch EDIT. Compare the entire
    # append locally; never return its value via UIA, IPC or the ledger.
    check_editor(target, target["hwnd"])
    buffer = ctypes.create_unicode_buffer(32769)
    ok, units = win32gui.SendMessageTimeout(
        target["focus"],
        win32con.WM_GETTEXT,
        len(buffer),
        ctypes.addressof(buffer),
        win32con.SMTO_ABORTIFHUNG | SMTO_ERRORONEXIT,
        200,
    )
    extra = append.encode("utf-16-le")
    if not ok or units < 0 or units + len(extra) // 2 >= len(buffer) - 1:
        raise ValueError("EDITOR_READBACK_FAILED")  # never compare a truncated prefix
    return sha256(ctypes.string_at(buffer, 2 * units) + extra).hexdigest()


def error_code(result):
    code = result.get("code")
    return code if isinstance(code, str) and code.isidentifier() and len(code) <= 64 else "NATIVE_FAILED"


class NativeChannel:
    CANCEL_WAIT_S = 1.0
    DRAIN_WAIT_S = 1.0

    def __init__(self):
        self.input = workers.InputV2()
        self.v2 = False
        self.bridge = None
        self._verify_lock = threading.Lock()
        self.jobs = set()
        self.reads = set()
        self.released = True
        self.verify()

    def verify(self):
        with self._verify_lock:
            try:
                bridge.verify()
                if self.bridge is None:
                    self.bridge = bridge.NativeBridge()
                self.v2 = True
                return True
            except Exception:
                self.v2 = False
                # Keep any existing live bridge reachable by stop, never by new work.
                return False

    def stop(self):
        v2 = self.input.stop()
        if not v2["ok"] or v2["signalled"]:
            return v2
        return self.stop_editor()

    def stop_editor(self):
        if NS or self.bridge is None:
            return {"ok": True, "signalled": False}
        try:
            result = self.bridge.stop()
            sent = result["signalled"]
            # Framed editor bridges can omit ok on an explicit idle receipt, including
            # when tested alongside a v2 line worker. A bare signal is never a release.
            idle = sent is False and result.get("busy") is False and self.released
            ok = result.get("ok", idle and "code" not in result) is True and type(sent) is bool
            return {"ok": ok, "signalled": sent is True}
        except Exception:
            return {"ok": False, "signalled": False}

    async def drain(self):
        if self.jobs:
            await asyncio.wait(self.jobs.copy(), timeout=self.DRAIN_WAIT_S)
        if self.jobs:
            self.released = False
        return not self.jobs and self.released and self.input.cleared

    async def run(self, fn, *, writing=False):
        # Cancelling asyncio.to_thread alone loses the worker, and could ACK
        # a freeze while a frame capture or an input is still in flight.
        cancelled = threading.Event()

        def invoke():
            if not cancelled.is_set():
                return fn()
            if writing:
                raise BeforeSend("LEASE_REVOKED")

        job = asyncio.get_running_loop().run_in_executor(None, invoke)
        self.jobs.add(job)
        if not writing:
            self.reads.add(job)

        def finished(future):
            self.jobs.discard(future)
            self.reads.discard(future)
            if not future.cancelled():
                future.exception()  # consume failures even after the client disconnects

        job.add_done_callback(finished)
        try:
            return await asyncio.shield(job)
        except asyncio.CancelledError:
            cancelled.set()
            if writing:
                # Cover the small race between checking the lease and the
                # worker arming its watchdog, while never deadlocking indefinitely.
                cancel_deadline = time.monotonic() + self.CANCEL_WAIT_S
                while not job.done():
                    remaining = cancel_deadline - time.monotonic()
                    if remaining <= 0:
                        self.released = False
                        break
                    sent = self.stop()["signalled"]
                    await asyncio.wait([job], timeout=min(remaining, 0.2 if sent else 0.02))
                # Cancellation raced a proven refusal, not an in-flight send.
                if job.done() and not job.cancelled() and isinstance(job.exception(), BeforeSend):
                    raise job.exception()
            raise

    def bind(self, hwnd):
        try:
            result = self.bridge.bind(hwnd)
            if result.get("ok") is not True:
                raise ValueError(error_code(result))
            target = result["target"]
            check_editor(target, hwnd)
            return target
        except ValueError:
            raise
        except Exception:
            raise ValueError("BIND_FAILED") from None

    def observe(self, target, args):
        check_editor(target, target["hwnd"])
        result = self.bridge.observe(
            target,
            args.get("mode", "uia"),
            max_depth=args.get("max_depth", 4),
            region=args.get("region"),
            since=args.get("since", 0),
        )
        if self.v2 and result.get("code") == "UIA_TIMEOUT":
            # The bridge kills a cold UIA reader at 500 ms. One bounded new
            # read on the checked Scratch handle only; never retry any input.
            check_editor(target, target["hwnd"])
            packet = bridge._packet(
                mode="uia", target=target, max_depth=args.get("max_depth", 4), region=None, since=0
            )
            result = bridge._finish(bridge._worker("Observe"), packet, 2)
        if result.get("ok") is not True:
            raise ValueError(error_code(result))
        if any(node.get("password") for node in result.get("nodes", [])):
            raise ValueError("SENSITIVE")
        return result

    def write(self, target, text, deadline, permit):
        if NS:
            raise BeforeSend("TEST_NAMESPACE_NO_PHYSICAL_INPUT")
        try:
            check_editor(target, target["hwnd"])
            permit()
            units = len(text.encode("utf-16-le")) // 2
            remaining = min(
                deadline - tick(), ABI["methods"]["type_text"]["timeout_ms"][1], bridge._text_budget_ms(units)
            )
            if remaining <= 0:
                raise ValueError("LEASE_REVOKED")
        except ValueError as exc:
            raise BeforeSend(str(exc)) from exc
        except (win32gui.error, OSError) as exc:
            raise BeforeSend("EDITOR_DENIED") from exc
        self.released = False
        result = self.bridge.type_text(target, text, timeout_ms=remaining)
        # Neither success nor stop.signalled establishes a release or readback.
        self.released = (
            result.get("state") == 0
            and result.get("release_error") == 0
            and (result.get("ok") is True or result.get("t1", 0) > 0)
            or result.get("effect") == "none"
            and result.get("code") in {"BUSY", "LOCKED", "BUSY_OR_LOCKED"}
        )
        if (
            result.get("ok") is True
            and self.released
            and result.get("inflight") == 0
            and result.get("downs") == result.get("ups") == units
            and result.get("sent") == 2 * units
        ):
            return result, editor_digest(target)
        return result, None
