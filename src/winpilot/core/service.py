"""The only implementation of the tools. Never trust a client receipt or page message."""

import asyncio
from contextlib import closing
import ctypes
import inspect
import re
import sqlite3
import threading
import time
from contextlib import asynccontextmanager, suppress
from winpilot.contract import schema
from winpilot.contract.content import IMAGES, annotate_image_meta, image_digest
from winpilot.contract.keymap import KEYMAP, canonical_key_name
from winpilot.core.arbiter import Arbiter, Busy
from winpilot.core.endpoints import NS
from winpilot.core.pipe import ME, peer_alive
from dataclasses import dataclass, field
from pathlib import Path

import httpx
import pywintypes
import win32api
import win32gui
import win32process
import win32security

from winpilot.contract.schema import (
    ContractError,
    PROTOCOL,
    TARGET_CONSTRAINTS,
    BeforeSend,
    CREDENTIAL,
    FRESHNESS,
    UIA_FIELDS,
    UIA_VIEW_FIELDS,
    WINDOW_CONTROL_ACTIONS,
    WEB_ACTIONS,
    WEB_SEQUENCE_OPS,
    WINDOW_ACTIONS,
    decode,
    envelope,
    reply,
    require_visible,
    tick,
    uid,
    unpack,
    view_error,
    view_reason,
)
from winpilot.core import freshness, workers
from winpilot.core.gates import check_mutation
from winpilot.core.reconciler import Readback, Registry
from winpilot.core.taint_gate import check_source
from winpilot.core.budget import TokenBudgetGuard, input_cost, text_tokens
from winpilot.core.gates import GlobalStopGate, ForegroundPauseGate, SensitiveFreezeGate
from winpilot.core.ledger import Ledger, MutationBlocked, lookup, ref
from winpilot.core.native_channel import NativeChannel, editor_digest, error_code
from winpilot.native import bridge
from winpilot.web.browser import Browser, Tab, json_size
from winpilot.web.hybrid import RESOLVE_LINK, FORM_ACTION, NAVIGATION, SECRET, Hybrid, check_url, paginate
from winpilot.web.lab import Lab
from winpilot.web.probe import BROWSERS, inventory
from winpilot.web.records import Records
from winpilot.web.static import Blocked, Direct
from winpilot.web.tabs import TabRegistry
from winpilot.web.verify import Gap, digest, evidence


from winpilot._version import __version__ as BUILD
from winpilot.contract.schema import check_web

CONTRACT_VERSION = PROTOCOL["v"]
WEB_READ = ["table", "records.dom", "records.same_origin_get", "dataset_ref"]


def _runtime_reply(result):
    # The inventory has a closed data schema; protected reads require empty
    # data. Use the same envelope metadata on every response path.
    result.setdefault("meta", {}).update(
        service_build=BUILD, contract_version=CONTRACT_VERSION, native_build_id=workers.native_build_id()
    )
    return result


def probe(request):
    """Read installed capabilities without opening a ledger or starting a daemon."""
    from concurrent.futures import ThreadPoolExecutor

    with ThreadPoolExecutor(max_workers=len(BROWSERS)) as pool:
        browsers = [
            {k: item[k] for k in ("channel", "installed", "trusted", "denied") if k in item}
            for item in pool.map(inventory, BROWSERS)
        ]
    try:
        bridge.verify()
        native = True
    except (OSError, ValueError, KeyError, TypeError):
        native = False
    return _runtime_reply(
        reply(
            request,
            verified="inventory",
            data=dict(
                build=BUILD,
                web_read=WEB_READ,
                browsers=browsers,
                native=native,
                surface="work",
                isolation="ephemeral",
                visible=True,
            ),
        )
    )


def _ordinary_window(s):
    return (
        s is not None
        and s.target == "window"
        and s.modal_parent is None
        and s.native is not None
        and workers.ordinary_window(s.native) is True
    )


def _unpack_request(f, session=None):
    # The v1 shared schema is closed. Validate this window-only extension
    # separately without relaxing validation of the envelope or any other key.
    params = f.get("params")
    if f.get("method") != "act" or not isinstance(params, dict):
        return unpack(f)
    params = params.copy()
    policy = params.pop("focus_policy", None)
    try:
        a = unpack(f | {"params": params})
    except ContractError:
        # unpack has already checked the complete envelope (including reserved
        # fields). Only its target-blind argument validator can raise ContractError.
        # Revalidate the actual plan, never a placeholder or a client-supplied flag.
        if params.get("steps") not in ("sequence", ["sequence"]) or session is None or session.target != "window":
            raise
        a = params | {k: f[k] for k in ("sid", "op_id", "rev", "rid") if f[k]}
        schema.normalize("act", a)
        schema.validate_for_target("act", a, "window", ordinary_window=_ordinary_window(session))
    if "focus_policy" not in f["params"]:
        return a
    if policy not in workers.FOCUS_POLICIES or a["steps"][0] not in (
        *WINDOW_ACTIONS,
        *WINDOW_CONTROL_ACTIONS,
        "sequence",
        CREDENTIAL,
    ):
        raise ValueError("FOCUS_POLICY")
    # Explicit defaults and locked credentials retain their original op_id digest.
    if policy != "auto_when_idle" and a["steps"] != [CREDENTIAL]:
        a["focus_policy"] = policy
    return a
def target_signature(tab, legacy):
    # Older adapters only return the snapshot signature.
    return tab.target_signature() if hasattr(type(tab), "target_signature") else legacy


def page_facts(data):
    facts = {}
    current = next((t for t in data.get("tabs", ()) if t.get("selected")), data)
    for key in ("url", "title", "status", "h1", "controls_total", "blocked_counts"):
        if key in current:
            facts[key] = current[key]
    if "tabs" in data:
        facts["tab_count"] = len(data["tabs"])
    if "items" in data:
        facts.setdefault("controls_total", data.get("total", len(data["items"])))
    return facts


def compact_uia(query):
    return query.get("uia_query", {}).get("uia_view") in ("focus", "find")


class StaleView(ValueError):
    def __init__(self, reason, code="STALE", field: str | None = None):
        self.field = field
        super().__init__(code)
        self.reason = reason


def focus_stamp(observed):
    # Do not retain UIA text. Distinguish a changed field from a changed label.
    nodes = observed.get("nodes") or observed.get("uia") or []
    focus = observed.get("focused_element") or next((n for n in nodes if n.get("focused")), {})
    return digest([observed.get("focused"), focus.get("id"), focus.get("auto_id"), focus.get("role")])


def window_change(s, observed):
    if s.geometry and {"client", "bounds", "dpi"} <= observed.keys() and freshness.geometry(observed) != s.geometry:
        return "geometry"
    if s.focus_stamp and focus_stamp(observed) != s.focus_stamp:
        return "focus"
    return "frame" if s.observation.get("mode") == "frame" else "target"


def window_signature(observation):
    # A new capture time alone must not invalidate an unchanged action target.
    ignored = {"source_100ns", "source_ts_ms", "image_index"}
    if "nodes" in observation:
        # Deep UIA allocates a snapshot UUID and continuation token per read.
        ignored.update(("rev", "next_cursor"))
    if "regions" in observation:
        observation = observation | {"regions": [window_signature(part) for part in observation["regions"]]}
    if observation.get("region_sha256"):
        # native already hashed the exact unscaled pixels
        ignored.update(("png_base64", "jpeg_base64", "image_sha256", "mime_type"))
    return digest({k: v for k, v in observation.items() if k not in ignored})


def usable_post_frame(s, observed, query, after_100ns):
    # WGC SystemRelativeTime and Windows perf_counter use QPC, unlike tick() (TTL).
    stamp = observed.get("source_100ns")
    if (
        type(stamp) is not int
        or not s.source_stamp
        or stamp <= max(s.source_stamp, after_100ns)
        or not {"client", "bounds", "dpi"} <= observed.keys()
        or freshness.geometry(observed) != s.geometry
        or not observed.get("screen")
        or any(observed.get(k) != s.frame.get(k) for k in ("screen", "width", "height", "capture_scale"))
        or not s.freshness.get("target_region_hash")
    ):
        return False
    # A proof-only response has no pixels. Check every part before mutating the session.
    parts = observed.get("regions", [observed])
    if not parts or any(
        part.get("source_100ns") != stamp
        or not part.get("region_sha256")
        or not (part.get("png_base64") or part.get("jpeg_base64"))
        for part in parts
    ):
        return False
    if "regions" in query:
        return [part.get("region") for part in parts] == query["regions"]
    return "regions" not in observed


def frame_times(obs):
    if "regions" in obs:
        # FramePool already checked the order and exact 100 ns timestamp of each part.
        obs["source_ts_ms"] = obs["source_100ns"] // 10000
        for idx, part in enumerate(obs["regions"]):
            part["source_ts_ms"] = obs["source_ts_ms"]
            annotate_image_meta(part, index=idx)
    else:
        if "source_100ns" in obs and type(obs["source_100ns"]) is int:
            obs.setdefault("source_ts_ms", obs["source_100ns"] // 10000)
        annotate_image_meta(obs)
    return obs


_LIST_WINDOWS_TITLE_MAX = 80
_LIST_WINDOWS_LIMIT = 64
_DWMWA_CLOAKED = 14
_DWMAPI = None
with suppress(OSError):
    _DWMAPI = ctypes.WinDLL("dwmapi", use_last_error=True)
    _DWMAPI.DwmGetWindowAttribute.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_void_p,
        ctypes.c_uint32,
    ]
    _DWMAPI.DwmGetWindowAttribute.restype = ctypes.c_long


def _truncate_window_title(raw, limit=_LIST_WINDOWS_TITLE_MAX):
    text = re.sub(r"[\x00-\x1f\x7f]+", " ", raw or "").strip()
    if len(text) <= limit:
        return text
    return text[: max(1, limit - 1)].rstrip() + "…"


def _is_window_cloaked(hwnd):
    if _DWMAPI is None:
        return False
    cloaked = ctypes.c_uint32(0)
    hr = _DWMAPI.DwmGetWindowAttribute(
        ctypes.c_void_p(hwnd), _DWMWA_CLOAKED, ctypes.byref(cloaked), ctypes.sizeof(cloaked)
    )
    return hr == 0 and bool(cloaked.value)


def _list_desktop_windows(*, process=None, title_contains=None, limit=_LIST_WINDOWS_LIMIT):
    """Read-only enumeration of visible top-level user desktop windows in the current logon session."""
    proc_filter = process.casefold() if isinstance(process, str) and process else None
    title_filter = title_contains.casefold() if isinstance(title_contains, str) and title_contains else None
    desktop = workers._USER32.GetDesktopWindow()
    shell = workers._USER32.GetShellWindow()
    fg_hwnd = 0
    with suppress(Exception):
        fg_hwnd = int(win32gui.GetForegroundWindow() or 0)

    old_ctx = workers._USER32.SetThreadDpiAwarenessContext(ctypes.c_void_p(-4))
    rows = []
    truncated = False
    try:
        hwnds = []

        def _collect(hwnd, _):
            hwnds.append(hwnd)
            return True

        win32gui.EnumWindows(_collect, None)
        for hwnd in hwnds:
            if hwnd in (desktop, shell):
                continue
            w = ctypes.c_void_p(hwnd)
            if (
                not workers._USER32.IsWindow(w)
                or not workers._USER32.IsWindowVisible(w)
                or workers._USER32.GetAncestor(w, 2) != hwnd
                or _is_window_cloaked(hwnd)
            ):
                continue
            try:
                cls = win32gui.GetClassName(hwnd)
                if not cls or cls in workers._SHELL_CLASSES:
                    continue
                tid, pid = win32process.GetWindowThreadProcessId(hwnd)
                if not tid or pid <= 0:
                    continue
                bounds = list(win32gui.GetWindowRect(hwnd))
                if not workers._USER32.IsIconic(w) and (bounds[2] - bounds[0] <= 0 or bounds[3] - bounds[1] <= 0):
                    continue
                raw_title = win32gui.GetWindowText(hwnd) or ""
                title = _truncate_window_title(raw_title)
                if not title and not workers._USER32.IsIconic(w):
                    continue
                proc_name = ""
                with closing(win32api.OpenProcess(0x1000, False, pid)) as proc:
                    handle = ctypes.c_void_p(int(proc))
                    buf = ctypes.create_unicode_buffer(32768)
                    size = ctypes.c_uint(len(buf))
                    if not workers._KERNEL32.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(size)):
                        continue
                    proc_name = Path(buf.value).name
                    if not proc_name or proc_name.lower().startswith("winpilot"):
                        continue
                    with suppress(pywintypes.error, OSError):
                        with closing(win32security.OpenProcessToken(proc, 8)) as token:
                            if win32security.GetTokenInformation(token, win32security.TokenSessionId) != ME[2]:
                                continue
                if proc_filter and proc_filter not in proc_name.casefold():
                    continue
                if title_filter and title_filter not in title.casefold():
                    continue
                dpi = int(workers._USER32.GetDpiForWindow(w) or 96)
                if len(rows) >= limit:
                    truncated = True
                    break
                rows.append(
                    dict(
                        hwnd=int(hwnd),
                        process=proc_name,
                        title=title,
                        dpi_scale=round(dpi / 96.0, 2) if dpi > 0 else 1.0,
                        bounds=bounds,
                        focused=(int(hwnd) == fg_hwnd),
                    )
                )
            except (OSError, pywintypes.error, ValueError):
                continue
    finally:
        if old_ctx:
            workers._USER32.SetThreadDpiAwarenessContext(old_ctx)
    return dict(windows=rows, count=len(rows), truncated=truncated)


@dataclass
class Session:
    target: str
    book: str
    tab: Tab | Hybrid | None = None
    rev: int = 1
    source: str = field(default_factory=uid)
    result: str = ""
    restore_ref: str = ""
    signature: str = ""
    last_extracted: tuple[int, str, str, int | None, int] | None = None
    page_version: tuple | None = None
    ref_targets: dict = field(default_factory=dict)
    dom_rev: int | None = None
    last_view_digests: dict = field(default_factory=dict)
    records_digest: str = ""
    observation: dict = field(default_factory=dict)
    rows: list = field(default_factory=list)
    busy: asyncio.Lock = field(default_factory=asyncio.Lock)
    native: dict | None = None
    peer: tuple | None = None
    release: object = None
    dynamic: bool = False
    exclusive: str = ""
    geometry: tuple = ()
    geometry_rev: int = 0
    # surface_ref -> (observation token, geometry revision, private native stamp)
    surfaces: dict = field(default_factory=dict)
    focus_stamp: str = ""
    view: str = ""
    frame_id: int = 0
    source_stamp: int | None = None
    freshness: dict = field(default_factory=dict)
    frame: dict = field(default_factory=dict)
    mutation_policy: str = "interactive"
    allow_disk: bool = True
    content_source: str = "local_verified"
    scopes: tuple = ()
    uia_target: dict | None = None
    uia_refs: frozenset = frozenset()
    focused_edit_ref: str | None = None
    cancel_refs: frozenset = frozenset()
    modal_parent: dict | None = None
    rebind: bool = False
    visible: bool = True
    isolation: str = "ephemeral"
    network: str = "direct"
    closing: bool = False
    _tab_closed: bool = False


class _SensitiveAt(ValueError):
    """Tag a local boundary, never carry a worker payload into diagnostics."""

    def __init__(self, stage, candidate=None):
        super().__init__("SENSITIVE")
        self.stage = stage
        self.candidate = candidate


@dataclass(frozen=True)
class _FrozenWindow:
    hwnd: int
    book: str
    source: str
    op: str | None
    candidate: int | None
    credential: bool


class _ThreadWriter:
    """Completion handle for a running worker thread; cancel() signals intent without clearing proof."""

    __slots__ = ("_done", "_on_cancel")

    def __init__(self, done_future, on_cancel=None):
        self._done = done_future
        self._on_cancel = on_cancel

    def done(self):
        return self._done.done()

    def add_done_callback(self, fn):
        self._done.add_done_callback(fn)

    def cancel(self):
        if self._on_cancel is not None:
            with suppress(Exception):
                self._on_cancel()
        return False


def _alive(hwnd):
    if not hwnd:
        return None
    try:
        exists = win32gui.IsWindow(hwnd)
        return bool(exists) if exists in (0, 1) else None
    except Exception:
        return None  # an unavailable check is not evidence of destruction


class Service:
    def __init__(self, directory, lab=False, *, allow_disk=True):
        if type(allow_disk) is not bool or lab and not allow_disk:
            raise ValueError("DISK_REQUIRED")
        self.allow_disk = allow_disk
        if allow_disk:
            directory.mkdir(exist_ok=True, parents=True)
        self.stop_gate = GlobalStopGate(directory)
        self.lease = ForegroundPauseGate(directory, self.stop_gate)
        self.arbiter = Arbiter(self.stop_gate)
        self.panel = None
        self.panel_sync = None
        self._opening_sessions = 0
        self.gate = SensitiveFreezeGate()
        self.native = NativeChannel()
        self._native_verify_lock = threading.Lock()
        self._native_verify_cache = None
        self._native_verify_inflight = {}
        self._pending_cleanup = []
        self._guard_reports = {}  # bounded, redacted telemetry for status and exact op_id replay
        self.close_drained = None
        self._loop = None
        if self.native.bridge:
            self.native.bridge.on_physical_double_esc = self._physical_stop
        self.gate.interrupt = self.freeze_native
        self.gate.channels["native"] = self.native.drain
        self.gate.channels["web"] = self.pause
        checkpoints_path = directory / "winpilot-mcp.checkpoints.db"
        if allow_disk and checkpoints_path.exists():
            if not checkpoints_path.is_file() or checkpoints_path.stat().st_size == 0:
                raise sqlite3.DatabaseError(f"checkpoints db is invalid or empty (0 bytes): {checkpoints_path}")
        self.ledger = Ledger(checkpoints_path if allow_disk else ":memory:")
        self.lab = Lab(directory) if lab else None
        self.browser, self.direct = Browser(), Direct()
        # Neither local approval nor the endpoint can be supplied by an RPC caller.
        self.sessions = {}
        self.attached_peers = set()
        self.recent = {}
        self.writers = set()
        self.inflight = {}
        self.reconcilers = Registry(self.lab_readback)
        self.reconcilers.register("desktop", self.desktop_readback)
        self.channels = {}
        self.rid_lock = threading.Lock()
        self.sensitive_owner = None
        self.sensitive_meta = None
        self._frozen_window = None
        self._watchdog_released = False
        self._freeze_lock = asyncio.Lock()
        self.credential_lock = asyncio.Lock()
        # The daemon owns HOME/state; test instances use isolated directories.
        self.home = directory.parent if directory.name == "state" else directory
        try:
            self.budget = TokenBudgetGuard(
                directory / "winpilot-mcp.meter.db",
                self.home / "budget.json",
                legacy_db=self.ledger.db,
                allow_disk=allow_disk,
            )
        except BaseException:
            self.ledger.close()
            if self.lab:
                self.lab.close()
            raise

    async def pause(self):
        for session in list(self.sessions.values()):
            session.result = session.signature = session.restore_ref = ""
            session.last_extracted = session.page_version = None
            session.dom_rev = None
            session.last_view_digests.clear()
            session.records_digest = ""
            session.rows.clear()
            session.observation.clear()
            session.uia_target = None
            session.uia_refs = frozenset()
            session.focused_edit_ref = None
            session.cancel_refs = frozenset()
            session.frame = {}
            session.freshness.clear()
            session.source_stamp = None
            if session.target == "web":
                if not await session.tab.pause():
                    return False
            elif session.target == "lab" and session.tab:
                session.tab.first = None
        return True

    async def _release_session_resources(self, s, *, deadline):
        tab_ok = True
        if s.tab and not s._tab_closed:
            if s.target == "lab" and self.lab and isinstance(getattr(s.tab, "url", None), str):
                self.lab.revoke(s.tab.url)
            rem = max(0.0, deadline - time.monotonic())
            if rem <= 0:
                tab_ok = False
            else:
                try:
                    async with asyncio.timeout(rem):
                        try:
                            res = await s.tab.close(deadline=deadline)
                        except TypeError:
                            res = await s.tab.close()
                except Exception:
                    tab_ok = False
                else:
                    if res is False:
                        tab_ok = False
                    else:
                        tabs_reg = getattr(s.tab, "tabs", None)
                        if isinstance(tabs_reg, TabRegistry):
                            if not tabs_reg.closed or tabs_reg.tabs:
                                tab_ok = False
                            else:
                                s._tab_closed = True
                        else:
                            page = getattr(s.tab, "page", None)
                            is_closed = getattr(page, "is_closed", None)
                            if (
                                callable(is_closed)
                                and not asyncio.iscoroutinefunction(is_closed)
                                and is_closed() is False
                            ):
                                tab_ok = False
                            else:
                                s._tab_closed = True
        ctx_ok = True
        if s.release:
            try:
                res = await s.release(deadline=deadline)
                if res is False:
                    ctx_ok = False
            except TypeError:
                rem = max(0.0, deadline - time.monotonic())
                if rem <= 0:
                    ctx_ok = False
                else:
                    try:
                        async with asyncio.timeout(rem):
                            res = await s.release()
                        if res is False:
                            ctx_ok = False
                    except Exception:
                        ctx_ok = False
            except Exception:
                ctx_ok = False
        return tab_ok and ctx_ok

    def _record_pending_cleanup(self, session):
        if not any(item is session for item in self._pending_cleanup):
            self._pending_cleanup.append(session)

    def _clear_pending_cleanup(self, session):
        self._pending_cleanup = [item for item in self._pending_cleanup if item is not session]

    async def purge(self):
        seen = set()
        for sid, session in list(self.sessions.items()):
            self.arbiter.drop(sid)
            session.closing = True
            seen.add(id(session))
            ok = await self._release_session_resources(session, deadline=time.monotonic() + 3.0)
            if ok:
                self.sessions.pop(sid, None)
                self._clear_pending_cleanup(session)
            else:
                self._record_pending_cleanup(session)
                self.sessions.pop(sid, None)
        for session in list(self._pending_cleanup):
            if id(session) in seen:
                continue
            seen.add(id(session))
            if await self._release_session_resources(session, deadline=time.monotonic() + 3.0):
                self._clear_pending_cleanup(session)
        if self.lab:
            self.lab.sites.clear()
        browser_ok = await self.browser.close()
        await self._sync_panel()
        return (
            not self._pending_cleanup
            and not self.sessions
            and browser_ok is not False
            and not self.browser._pending_close
            and not self.browser.contexts
        )

    async def _ensure_panel(self, s):
        if self.panel and s and s.target in ("web", "window"):
            await self.panel()

    async def _sync_panel(self):
        if self.panel_sync:
            result = self.panel_sync()
            if inspect.isawaitable(result):
                await result

    async def reap_dead_peers(self):
        """Reclaim sessions whose owning client process has exited, without touching ledger state."""
        self.attached_peers = {peer for peer in self.attached_peers if peer_alive(peer)}
        reaped = []
        for sid, s in list(self.sessions.items()):
            if s.busy.locked() or sid == self.sensitive_owner:
                continue
            if not s.closing and (not s.peer or peer_alive(s.peer)):
                continue
            if self.sessions.get(sid) is not s or s.busy.locked() or sid == self.sensitive_owner:
                continue
            s.closing = True
            self.arbiter.drop(sid)
            ok = await self._release_session_resources(s, deadline=time.monotonic() + 3.0)
            if ok:
                self.sessions.pop(sid, None)
                self._clear_pending_cleanup(s)
                reaped.append(sid)
        for s in list(self._pending_cleanup):
            if await self._release_session_resources(s, deadline=time.monotonic() + 3.0):
                self._clear_pending_cleanup(s)
        await self.browser.drain_pending(deadline=time.monotonic() + 3.0)
        await self._sync_panel()
        return reaped

    def freeze_native(self):
        # Invalidate queued callbacks synchronously, before the first await.
        # Unlike an explicit stop, a trusted freeze is not a persistent latch.
        self.arbiter.cancel()
        self.lease.revoke()
        stopped = self.native.stop()  # signal input before any filesystem cleanup
        if (
            self._frozen_window
            and not self.native.jobs
            and not self.writers
            and not self.native.input.active
            and not self.native.input.cleared
        ):
            self._watchdog_released = self._verified_release(stopped)
        for sid, session in list(self.sessions.items()):
            if session.target == "web" and isinstance(session.tab, Hybrid):
                session.tab.clear_records()
            if session.target == "native_editor":
                self.arbiter.drop(sid)
                del self.sessions[sid]
        return stopped["ok"]

    def cancel_writers(self):
        try:
            current = asyncio.current_task()
        except RuntimeError:
            current = None
        for task in self.writers.copy():
            if task is not current:
                task.cancel()

    @staticmethod
    def _verified_release(stopped):
        # A bare signal, an idle editor or last_meta from a previous send is not proof.
        return (
            all(stopped.get(k) is True for k in ("ok", "signalled", "verified", "in_flight_cleared", "held_keys_empty"))
            and stopped.get("release_error") == 0
            and not stopped.get("inflight")
            and stopped.get("keys_released", True) is True
        )

    async def _freeze_sensitive(self, f, s, stage, candidate=None):
        async with self._freeze_lock:
            if self.gate.frozen:
                raise ValueError("SENSITIVE")
            kind = s.target if s else None
            if kind in ("window", "web"):
                self.sensitive_owner = f["sid"]
            hwnd = s.native.get("hwnd") if kind == "window" and s.native else None
            cls = "unknown"
            if hwnd:
                op = digest(f["op_id"]) if f["op_id"] else None
                self._frozen_window = _FrozenWindow(hwnd, s.book, s.source, op, candidate, stage == "credential")
                # Class names are application-controlled. Never echo arbitrary strings.
                try:
                    name = win32gui.GetClassName(candidate or hwnd)
                    if name in ("#32770", "Chrome_WidgetWin_1", "Edit", "MozillaWindowClass"):
                        cls = name
                except Exception:
                    pass
            reason = {"window": "native_sensitive", "web": "web_sensitive"}.get(kind, "sensitive")
            if stage == "credential":
                reason = "credential"
            self.sensitive_meta = dict(
                reason_tag=reason, source_stage=stage, window_class=cls, owner_hwnd_alive=_alive(hwnd)
            )
            return await self.gate.freeze()

    def _freeze_state(self):
        if not self.gate.frozen:
            return {}
        meta = self.sensitive_meta or dict(reason_tag="sensitive", source_stage="gate")
        if self._frozen_window:
            meta["owner_hwnd_alive"] = _alive(self._frozen_window.hwnd)
        return dict(sensitive_frozen=True, sensitive_meta=meta.copy())

    def _leave_sensitive(self, generation):
        self.gate.leave_sensitive_area(generation, cleared=True)
        self.sensitive_owner = self.sensitive_meta = self._frozen_window = None
        self._watchdog_released = False

    def _control_state(self, sid=None, *, s=None, pending_op=None, block=None):
        session = s or self.sessions.get(sid)
        if session and pending_op is None and block is None:
            block = self.ledger.blocker(session.book, session.scopes)
        state = {k: v for k, v in block.details().items() if v is not None} if block else {}
        if pending_op:
            state["pending_op"] = pending_op
        return state

    def _read_state(self, s, a):
        return dict(
            rev=s.rev, result_ref=s.result, observed_ms=tick(), changed=s.rev != a.get("since_rev")
        ) | self._control_state(s=s)

    def pause_foreground(self):
        self.lease.revoke()
        self.arbiter.cancel(key="foreground")

    def halt(self):
        # Lightweight cancellation of currently in-flight work only:
        # release held keys and revoke current grants, never persist human-stop or latch a global lock.
        self.lease.revoke(latch=True)
        self.arbiter.cancel()
        self.native.stop()
        self.cancel_writers()

    def accept(self, f, urgent, *, peer=None):
        sid = f.get("sid")
        session = self.sessions.get(sid) if f.get("method") == "act" and isinstance(sid, str) else None
        a = _unpack_request(f, session if session and session.peer == peer else None)
        if urgent != (f["method"] == "stop") or f["seq"] != 1 or f["epoch"] != 0:
            raise ValueError("CHANNEL")
        with self.rid_lock:
            if not urgent and len(self.recent) > 512:
                now = tick()
                self.recent = {k: t for k, t in self.recent.items() if t > now}
            if f["rid"] in self.recent or (not urgent and len(self.recent) >= 8192):
                raise ValueError("REPLAY")
            self.recent[f["rid"]] = f["deadline_ms"]
        return a

    @staticmethod
    def invalid(f):
        rid = f.get("rid")
        return _runtime_reply(
            reply({"rid": rid} if isinstance(rid, str) and len(rid) <= 64 else {}, "cancelled", "INVALID_FRAME")
        )

    def stop_now(self, f, loop=None):
        started = time.perf_counter()
        try:
            self.accept(f, True)
        except (ValueError, TypeError, KeyError):
            return self.invalid(f)
        deadline = started + 0.045
        # Lightweight cancellation: revoke in-flight lease/grants and release held keys,
        # never latch a global deadlock and never write `state/human-stop`.
        generation = self.lease.revoke(latch=True)
        sealed_ms = (time.perf_counter() - started) * 1000
        native = {"ok": False, "signalled": False}
        channels = ("native", "web", "observe")
        done = {k: threading.Event() for k in channels}
        ack = {}
        target_sid = f.get("sid") or ""

        def acknowledge(channel, verified=True):
            if verified:
                ack[channel] = time.perf_counter()
            done[channel].set()

        def release():
            try:
                result = self.native.stop()
                if result.get("ok") and not result.get("verified"):
                    while not self.native.released and time.perf_counter() < deadline:
                        time.sleep(0.0004)
                native.update(result)
            finally:
                acknowledge("native")

        def interrupt():
            if target_sid and target_sid in self.sessions:
                self.arbiter.cancel(owner=target_sid)
                sessions = [self.sessions[target_sid]]
            else:
                self.arbiter.cancel()
                sessions = list(self.sessions.values())
            active = self.gate.readers.copy() | self.writers.copy()
            for session in sessions:
                if isinstance(session.tab, (Hybrid, Tab)):
                    if isinstance(session.tab, Hybrid):
                        session.tab.clear_records()
                    active.update(session.tab.routing)
                    session.tab.permit = None
            if loop:
                active.discard(asyncio.current_task())
            reads = self.native.reads.copy()
            if reads:

                def observed(_):
                    if all(t.done() for t in reads):
                        acknowledge("observe")

                for future in reads:
                    future.add_done_callback(observed)
            else:
                acknowledge("observe")
            for task in active:
                task.cancel()
            active = {task for task in active if self.channels.get(task) not in ("window", "native_editor")}
            if not active:
                acknowledge("web")
            else:

                def drained(_):
                    if all(t.done() for t in active):
                        acknowledge("web")

                for task in active:
                    task.add_done_callback(drained)

        if loop and (self.gate.readers or self.writers or self.sessions or self.arbiter.queue or self.native.reads):
            loop.call_soon_threadsafe(interrupt)
        elif loop:
            acknowledge("web")
            acknowledge("observe")
        else:
            interrupt()

        threading.Thread(target=release, daemon=True).start()
        for event in done.values():
            # Windows millisecond waits may round up to a full scheduler
            # tick. Finish the shared deadline with Python's high-res timer.
            event.wait(max(0, deadline - time.perf_counter() - 0.016))
            while not event.is_set() and time.perf_counter() < deadline:
                time.sleep(0.0004)
        missing = [key for key in channels if ack.get(key, float("inf")) > deadline]
        if not self.native.released and not native.get("verified"):
            native["ok"] = False
        if not native["ok"] and "native" not in missing:
            missing.append("native")
        data = dict(
            scope="operation" if target_sid else "session",
            cancelled=True,
            stop_gen=generation,
            sealed_ms=sealed_ms,
            sid_valid=target_sid in self.sessions,
            missing=missing,
            native=native.copy(),
            persisted=False,
            pending=list(self.ledger.snapshot),
        )
        if missing:
            return reply(
                f,
                "needs_user_action",
                "STOP_UNVERIFIED",
                verified="revoked",
                data=data,
                reason="Request stopped; check session status.",
            )
        return reply(f, verified="cancelled", data=data)

    async def close(self):
        self.gate.frozen = True
        active = self.gate.readers.copy()
        for task in active:
            task.cancel()
        self.freeze_native()
        await asyncio.gather(*active, return_exceptions=True)
        drained = await self.native.drain()
        if not drained:
            self.native.released = False
        if self.native.bridge:
            await asyncio.to_thread(self.native.bridge.close_watchdog)
        purged = await self.purge()
        self.close_drained = (
            drained
            and purged
            and not self.writers
            and not self.inflight
            and not self._pending_cleanup
            and not self.browser._pending_close
        )
        await self.direct.close()
        self.budget.close()
        self.ledger.close()
        if self.lab:
            await asyncio.to_thread(self.lab.close)

    def disk_allowed(self, a, session=None):
        return (
            self.allow_disk
            and (session is None or session.allow_disk)
            and a.get("allow_disk", True)
            and a.get("recipe", {}).get("allow_disk", True)
        )

    def _physical_stop(self, captured_t0_ms):
        # Called on the private watchdog thread, never accepted as an RPC event.
        return self.stop_now(envelope("stop", {}), self._loop)

    async def handle(self, f, stop_lane=False, peer=None):
        self._loop = asyncio.get_running_loop()
        if stop_lane:
            loop = asyncio.get_running_loop()
            answer = loop.create_future()

            def urgent():
                result = self.stop_now(f, loop)
                loop.call_soon_threadsafe(answer.set_result, result)

            threading.Thread(target=urgent, daemon=True).start()
            result = await asyncio.shield(answer)
            return _runtime_reply(result) if result["status"] != "done" else result
        try:
            a = self.accept(f, False, peer=peer)
            method = f["method"]
        except ContractError as exc:
            if exc.rule in {"key_hold.unrepresentable", "hotkey.unrepresentable"}:
                return _runtime_reply(reply(f, "cancelled", "NOT_SUPPORTED", data=exc.to_dict()))
            return self.invalid(f)
        except (ValueError, TypeError, KeyError):
            return self.invalid(f)
        session = self.sessions.get(f["sid"])
        if (
            session
            and session.peer != peer
            and not (
                session.target in {"python", "ietf", "example"}
                and (method in ("observe", "extract") or a.get("op") == "status" and "ticket" not in a)
            )
        ):
            return _runtime_reply(reply(f, "cancelled", "NO_SESSION"))
        if peer and not NS:
            # Legacy MCP wrappers retain the launch directory for their
            # lifetime. Keep the current endpoint even after session.close.
            self.attached_peers.add(peer)
        self.budget.refresh()
        op = a.get("op") if method == "session" else None
        task = asyncio.current_task()
        self.channels[task] = session.target if session else a.get("target")
        try:
            result = await self.dispatch(f, method, a, peer)
        finally:
            self.channels.pop(task, None)
        data = result["data"]
        if method == "act" and (a["steps"] == [CREDENTIAL] or session and session.target == "window"):
            policy = (
                "require_focused"
                if a["steps"][0] in (CREDENTIAL, "sequence")
                else a.get("focus_policy", "auto_when_idle")
            )
            # Also cover explicit activation, native refusals and refreshed frame replies.
            if result["code"] == "HUMAN_ACTIVE_FOREGROUND":
                data.update(focus_stage="human_active_foreground", stage_reason="idle_not_confirmed")
            elif result["code"] == "ACTIVATION_FAILED":
                data.update(focus_stage="activate_failed", stage_reason="foreground_not_acquired")
            elif result["code"] == "TARGET_REGION_CHANGED":
                data.setdefault("focus_stage", "region_changed")
                data.setdefault("stage_reason", "frame_or_hit_test")
            elif result["code"] == "WINDOW_NOT_FOCUSED":
                data.setdefault("focus_stage", "not_allowed")
                data.setdefault("stage_reason", policy)
            if (
                result["status"] == "done"
                or "focus_stage" in data
                or data.get("activated")
                or a["steps"] == [CREDENTIAL]
            ):
                data["focus_policy"] = policy
        if result["code"] == "WINDOW_NOT_FOCUSED":
            # CLI enrich_reply preserves the service hint via setdefault.
            hint = (
                "Kept window in background as requested; observation can continue without sending input."
                if data.get("focus_policy") == "keep_background"
                else "Target window is not focused; bring it to foreground and re-observe."
            )
            data.update(hint=hint, retryable=False)
        # Hot-frame and credential reads return zero payload, even diagnostics.
        # Freeze metadata remains available through status.
        empty_read = method == "observe" and (
            session
            and (session.target == "native_editor" or session.dynamic and a.get("mode") == "frame")
            or (self.sensitive_meta or {}).get("reason_tag") == "credential"
        )
        if op in ("status", "probe") or method == "act" or result["status"] != "done":
            _runtime_reply(result)
        if (
            not empty_read
            and self.gate.frozen
            and (op in ("status", "reconcile", "close") or method == "act" or result["code"] == "SENSITIVE")
        ):
            data.update(self._freeze_state())
        saved = 0
        if method == "extract" and result["status"] == "done":
            s = self.sessions[f["sid"]]
            # Background XHR updates the view digest without advancing the action rev.
            if data.get("mode") == "records":
                if s.records_digest and s.records_digest != data["data_digest"]:
                    data["changed"] = True
                s.records_digest = data["data_digest"]
            mode = data.get("mode", "")
            content = data.get("view_digest", data.get("digest", ""))
            view = (s.rev, mode, content, a.get("limit"), a.get("cursor", 0))
            # A different reader may have seen the newest image. Do not assume
            # the caller has it merely because our last view matches.
            previous = a.get("since_digest", None if mode == "screenshot" else content)
            if (
                a.get("compact")
                and "cursor" not in a
                and not data["changed"]
                and content
                and previous == content
                and s.last_extracted == view
            ):
                if s.target == "web":
                    payload = {
                        "items",
                        "article",
                        "tables",
                        "records",
                        "tabs",
                        "xhr_recent",
                        "ax_diff",
                        "events",
                        "downloads",
                        "observation",
                        *IMAGES,
                    }
                    small = {k: v for k, v in data.items() if k not in payload}
                    small["payload_omitted"] = True
                else:
                    small = {
                        k: data[k]
                        for k in ("changed", "rev", "result_ref", "pending_op", "blocking_op", "block_reason")
                        if k in data
                    }
                saved = max(0, input_cost(result)[0] - text_tokens(result | {"data": small}))
                result["data"] = small
            s.last_extracted = view
        if op == "status":
            if "ticket" not in a and result["status"] == "done":
                data["foreground"] = "busy" if self.lease.owner else "idle"
            if result["last_verified"] != "bound" and "pending_op" not in data:
                data.update(self._control_state(None if f["op_id"] else f["sid"]))
            if not f["sid"] and not f["op_id"]:
                data["daemon_generation"] = 1
                data["pending_count"] = self.ledger.pending_count()
            data["budget"] = self.budget.summary(f["sid"])
        if method in ("observe", "extract") and result["status"] == "done" and session:
            result["content_source"] = "external_readonly" if session.target == "window" else "untrusted_remote"
        if method == "act":
            outcome = result["data"]
            if "observation" in outcome and session and session.target == "window":
                result["content_source"] = "external_readonly"
            outcome.setdefault(
                "transport_state",
                "unknown"
                if result["effect"] == "possibly_written"
                else "resolved"
                if result["effect"] == "confirmed"
                else "not_sent",
            )
            outcome.setdefault("business_result", "none" if outcome["transport_state"] == "not_sent" else "unknown")
            if (
                session
                and session.target == "window"
                and a["steps"] == ["type_text"]
                and outcome["transport_state"] == "not_sent"
            ):
                outcome.setdefault("text_state", "not_sent")
        self.budget.record(method, a, result, saved, volatile=not self.disk_allowed(a, session))
        if op == "status":
            data["budget"] = self.budget.summary(f["sid"])
        elif op == "probe" and result["status"] == "done":
            # Never expose another peer's ref on an unscoped probe.
            if pending := self.ledger.pending_count():
                result["pending_count"] = pending
        return result

    async def dispatch(self, f, method, a, peer):
        # A freeze can remove the session while a write is in flight.
        bound = self.sessions.get(f["sid"])
        try:
            async with asyncio.timeout((f["deadline_ms"] - tick()) / 1000):
                if method == "act":
                    if bound:
                        if "focus_policy" in a and bound.target != "window":
                            raise ValueError("ACT")
                        check_mutation(bound.mutation_policy, a["steps"], self.disk_allowed(a, bound))
                        check_source(bound.content_source, a.get("content_source", "local_verified"))
                        if (bound.dynamic) and a["steps"] == [CREDENTIAL]:
                            raise ValueError("MANUAL_ONLY")
                if method == "act" and a["steps"] == [CREDENTIAL]:
                    if self.credential_lock.locked():
                        raise ValueError("MANUAL_ONLY")
                    async with self.credential_lock:
                        s = self.sessions.get(f["sid"])
                        if (
                            s
                            and not s.closing
                            and s.target in ("web", "window")
                            and not self.gate.frozen
                            and not s.busy.locked()
                            and (s.target == "web") == ("hwnd" in a)
                        ):
                            await self._ensure_panel(s)
                        return await self.credential(f, a)
                if method == "session":
                    # Inventory and ledger status do not observe the protected surface.
                    if a["op"] in ("status", "probe", "list_windows"):
                        return await self.session(f, a, peer)
                    if self.gate.frozen:
                        if a["op"] == "close" and self.sensitive_owner == f["sid"]:
                            return await self.close_sensitive(f)
                        if a["op"] == "reconcile":
                            return await self.session(f, a, peer)
                with self.gate.observe():
                    if method == "session":
                        return await self.session(f, a, peer)
                    s = self.sessions.get(f["sid"])
                    if not s or s.closing:
                        raise ValueError("NO_SESSION")
                    # Two stdio clients may observe the same sid while a digest refresh is
                    # awaiting HTTP. Serialize those reads, never queue a write or a stop.
                    if s.busy.locked() and method != "observe" and a.get("steps") != ["wait_network_idle"]:
                        raise ValueError("SESSION_BUSY")
                    async with s.busy:
                        if self.sessions.get(f["sid"]) is not s:
                            raise ValueError("NO_SESSION")
                        if (
                            (a.get("mode") == "ax_diff" or a.get("ax_diff"))
                            and s.target != "web"
                            or a.keys() & {"uia_cursor", *UIA_FIELDS, *UIA_VIEW_FIELDS}
                            and s.target != "window"
                        ):
                            raise ValueError("NOT_SUPPORTED")
                        await self._ensure_panel(s)
                        if method == "observe":
                            if s.native is not None:
                                return await self.observe_native(f, a, s)
                            if "mode" in a:
                                raise ValueError("MODE")
                            if s.target == "web":
                                return await self.web_read(f, a, s, observe=True)
                            page = {}
                            if s.tab:
                                s.tab.guard()
                                page["page"] = await s.tab.page.locator("#page").input_value()
                                s.tab.guard()
                            else:
                                direct = await self.direct.read(s.target)
                                self.version(s, direct.get("business_digest") or digest(direct))
                            return reply(f, verified="target", data=self._read_state(s, a) | page)
                        if method == "extract":
                            if s.native is not None:
                                raise ValueError("NOT_SUPPORTED")
                            return await self.extract(f, a, s)
                        if s.target in ("web", "window"):
                            try:
                                return await self.action_v2(f, a, s)
                            except ValueError as exc:
                                if (
                                    str(exc) not in {"FRAME_EXPIRED", "TARGET_REGION_CHANGED"}
                                    or s.target != "window"
                                    or s.observation.get("mode") != "frame"
                                    or not self.can_refresh_frame()
                                ):
                                    raise
                                out = await self.refreshed_refusal(f, s, str(exc))
                                if getattr(exc, "_stage_reason", None):
                                    out["data"]["stage_reason"] = exc._stage_reason
                                return out
                        return await self.act(f, a, s)
        except Busy as exc:
            return reply(f, "cancelled", "BUSY", data=exc.data)
        except Gap as exc:
            return reply(f, "cancelled", "EVIDENCE_GAP", data=exc.report | {"evidence_gap": True})
        except Blocked as exc:
            return reply(f, "needs_user_action", exc.code, reason=exc.step, user_steps=[exc.step])
        except (TimeoutError, asyncio.CancelledError, httpx.HTTPError) as exc:
            if isinstance(exc, TimeoutError) and method == "extract" and a.get("mode") == "screenshot":
                return reply(f, "cancelled", "SCREENSHOT_TIMEOUT", reason="Request stopped; check session status.")
            if isinstance(exc, TimeoutError) and a.get("steps") == ["wait_network_idle"]:
                return reply(f, "cancelled", "WAIT_TIMEOUT")
            return reply(f, "cancelled", type(exc).__name__)
        except ContractError as exc:
            detail = exc.to_dict()
            return reply(f, "cancelled", exc.code, data=detail, reason=detail["hint"] or "Invalid arguments.")
        except ValueError as exc:
            code = str(exc)
            if code == "STALE_OR_UNVERIFIED":
                detail = view_error(getattr(exc, "field", None))
                category = getattr(exc, "reason", "target")
                if category not in ("geometry", "frame", "target", "focus"):
                    category = "target"
                return reply(
                    f,
                    "cancelled",
                    code,
                    data=detail | dict(stale_reason=category, reobserve=True),
                    reason=view_reason(detail),
                )
            if code == "STALE":
                reason = getattr(exc, "reason", "target")
                label = {
                    "geometry": "Geometry or DPI",
                    "frame": "Frame",
                    "focus": "Focus",
                    "target": "Target",
                }[reason]
                return reply(
                    f,
                    "cancelled",
                    code,
                    data=dict(stale_reason=reason, reobserve=True),
                    reason=label + " changed; observe again.",
                )
            if code == "AUTHORIZATION" and a.get("steps") == ["click_ref"] and not a.get("allow_commit"):
                return reply(
                    f,
                    "cancelled",
                    code,
                    data=dict(field="allow_commit"),
                    reason="Submission requires allow_commit=true.",
                )
            if code == "PAGE_LOADING":
                return reply(
                    f,
                    "cancelled",
                    code,
                    data={"retryable": True, "status": "loading"},
                    reason="Wait for tab load to complete.",
                )
            if method == "session" and a.get("target") == "web":
                network = a.get("network", "direct")
                if code in {"SYSTEM_PROXY_UNAVAILABLE", "PROXY_PUBLIC_HTTPS_ONLY", "PROXY_CONNECT_REJECTED"}:
                    return reply(f, "cancelled", code, data={"network": network}, reason="HTTPS is required.")
                if code.startswith("NAVIGATION_") and code.isidentifier() and code.isupper():
                    return reply(
                        f,
                        "cancelled",
                        code,
                        data={"network": network},
                        reason="Insecure HTTP is unsupported.",
                    )
            if (
                bound
                and bound.target == "window"
                and method in ("observe", "act")
                and code in ("SENSITIVE", "MANUAL_ONLY", "UIA_TIMEOUT")
            ):
                # Invalidate only this view on an ordinary refusal. Neither
                # a credential signal nor an uncertain send can use this path.
                bound.result = bound.signature = bound.restore_ref = ""
                bound.uia_target = None
                bound.observation = {}
                bound.uia_refs = frozenset()
                bound.focused_edit_ref = None
                bound.cancel_refs = frozenset()
                if (
                    code == "SENSITIVE"
                    and isinstance(exc, _SensitiveAt)
                    and exc.stage == "before_send"
                    and not self.gate.frozen
                    and not isinstance(exc.__cause__, workers.ProtectedRefusal)
                    and not bound.dynamic
                    and not bound.exclusive
                    and not self.credential_lock.locked()
                    and not self.gate.readers
                    and not self.native.jobs
                    and not self.writers
                    and not self.native.input.active
                    and self.native.input.cleared
                    and self.native.released
                    and not self.ledger.pending_count()
                    and not any(
                        other is not bound and other.native and other.native["hwnd"] == bound.native["hwnd"]
                        for other in self.sessions.values()
                    )
                ):
                    return reply(
                        f,
                        "needs_user_action",
                        code,
                        data=dict(
                            reobserve=True,
                            sensitive_meta=dict(source_stage="before_send", reason_tag="target_refusal"),
                        ),
                    )
            if code == "SENSITIVE" and not self.gate.frozen:
                # Run outside observe(): this task must not wait for itself.
                try:
                    stage = exc.stage if isinstance(exc, _SensitiveAt) else method
                    candidate = exc.candidate if isinstance(exc, _SensitiveAt) else None
                    await self._freeze_sensitive(f, bound, stage, candidate)
                except (TimeoutError, ValueError):
                    pass  # still frozen, no ACK
                if not self.native.input.cleared and not self.native.input.active:
                    self.halt()
            if code == "SENSITIVE" and method == "act" and bound and f["op_id"] and a["steps"] != ["wait_network_idle"]:
                # The gate may freeze before dispatch or after a real send.
                # Only recover the exact request, never a bare operation id.
                try:
                    if bound.target in ("window", "web"):
                        row = self.ledger.replay(*self.intent(bound, f, a), owner=bound.source)
                    else:
                        (step,) = a["steps"]
                        stage = "type_text:" + digest(a["expect"]) if bound.native else step
                        content = digest(a.get("text") if bound.native else bound.rows)
                        row = self.ledger.replay(digest(f["op_id"]), bound.book, stage, content, f["rev"])
                except ValueError:
                    row = None
                if row and (
                    row["stage"].startswith("v2:sequence:")
                    or not (row["receipt"] or "").startswith("cancelled_not_sent:")
                ):
                    return self.receipt(f, row)
            if (
                code
                in {
                    "MANUAL_ONLY",
                    "CONFIRM_REQUIRED",
                    "CONFIRM_TIMEOUT",
                    "NATIVE_V2_REQUIRED",
                    "UNSAFE_URL",
                    "NOT_CLEARED",
                }
                or code == "SENSITIVE"
                and self.sensitive_owner
            ):
                reason = "Manual action required. Check the target and close the session when safe."
                user_steps = ["Handle sensitive input manually. Do not retry uncertain actions."]
                return reply(f, "needs_user_action", code, reason=reason, user_steps=user_steps)
            if isinstance(exc, MutationBlocked):
                reason = "An earlier operation is unresolved: " + exc.reason
                blk_row = self.ledger.get(exc.op)
                blk_channel = self.ledger.state(blk_row)[0] if blk_row else None
                ctrl = self._control_state(block=exc)
                if blk_channel == "web":
                    ctrl.update(block_channel="web", reconcile_supported=False)
                    blocking_op = ctrl.get("blocking_op", "")
                    return reply(
                        f,
                        "cancelled",
                        code,
                        data=ctrl,
                        reason=reason,
                        resume_check="winpilot.cli.ack_pending",
                        user_steps=[
                            f"Verify the outcome manually before using winpilot ack-pending for {blocking_op}.",
                        ],
                    )
                return reply(
                    f,
                    "cancelled",
                    code,
                    data=ctrl,
                    reason=reason,
                    resume_check="session.reconcile",
                    user_steps=["Check the blocking operation by ID."],
                )
            if code == "LEASE_REVOKED":
                ctrl = self._control_state(f["sid"])
                return reply(f, "cancelled", code, data=ctrl, reason="Request stopped; check session status.")
            extra = {"stage_reason": exc._stage_reason} if getattr(exc, "_stage_reason", None) else None
            return reply(f, "cancelled", code if code.isidentifier() and code.isupper() else "INVALID", data=extra)
        except Exception as exc:
            return reply(f, "cancelled", type(exc).__name__)
        finally:
            if not self.sessions and not self._opening_sessions:
                with suppress(Exception):
                    await self._sync_panel()

    @staticmethod
    def _web_window_state_cached(s):
        if s.target != "web" or not s.tab:
            return None
        if isinstance(s.tab, Hybrid) and isinstance(s.tab.last_window_state, dict):
            return dict(s.tab.last_window_state)
        return None

    async def _web_window_state_live(self, s):
        if s.target != "web" or not s.tab:
            return None
        if isinstance(s.tab, Hybrid) and hasattr(s.tab, "window_state"):
            return await s.tab.window_state()
        return self._web_window_state_cached(s)

    async def _active_sessions_for_peer(self, peer):
        items = []
        candidates = [(sid, s) for sid, s in list(self.sessions.items()) if not s.closing and s.peer == peer]
        for sid, s in candidates:
            entry = dict(sid=sid, target=s.target)
            if s.target == "web":
                entry.update(surface="work", isolation="ephemeral")
                ident = s.tab.identity() if isinstance(s.tab, Hybrid) else {}
                if ident.get("url"):
                    entry["url"] = ident["url"]
                if isinstance(s.tab, Hybrid) and s.tab.tabs:
                    entry["tab_count"] = len(s.tab.tabs.tabs)
                ws = None
                client_lock = None
                busy = s.busy.locked() or (client_lock is not None and client_lock.locked())
                if not busy:
                    with suppress(Exception):
                        async with asyncio.timeout(0.8):
                            if isinstance(s.tab, Hybrid) and hasattr(s.tab, "window_state"):
                                ws = await s.tab.window_state()
                if isinstance(ws, dict) and "window_visible" in ws:
                    entry["window_visible"] = ws["window_visible"]
                    entry["window_state"] = ws.get("window_state", "unknown")
                else:
                    entry["window_visible"] = None
                    entry["window_state"] = "unknown"
            items.append(entry)
        return items

    def summary(self, s):
        capabilities = {
            "native_editor": ["observe", "type_text"],
            "lab": ["observe", "extract", *TARGET_CONSTRAINTS["lab"]["act_steps"]],
            "window": ["observe", "sequence", *WINDOW_ACTIONS, *WINDOW_CONTROL_ACTIONS, CREDENTIAL],
            "web": ["observe", "extract", "sequence", *WEB_ACTIONS, CREDENTIAL],
        }
        ctrl = self._control_state(s=s)
        info = (
            dict(
                target=s.target,
                rev=s.rev,
                source_ref=s.source,
                allow_disk=s.allow_disk,
                mutation_policy=s.mutation_policy,
                capabilities=capabilities.get(s.target, ["observe", "extract"]),
            )
            | ctrl
        )
        if s.target == "web":
            ws = self._web_window_state_cached(s)
            info.update(
                visible=ws["window_visible"] if ws is not None else s.visible,
                isolation=s.isolation,
                network=s.network,
            )
            if ws is not None:
                info.update(ws)
            if isinstance(s.tab, Hybrid):
                info.update(s.tab.identity(), result_ref=s.result)
        return info

    @staticmethod
    def version(s, signature):
        if s.target == "web":
            signature = target_signature(s.tab, signature)
        if s.signature != signature:
            s.signature = signature
            s.rev += 1
            s.result = uid()
            s.ref_targets.clear()
            s.dom_rev = None
            s.last_view_digests.clear()

    def _native_file_stamp(self):
        root = bridge.HERE
        files = (
            root / "MANIFEST.json",
            *(root / f"WinPilot{part}.exe" for part in ("Input", "Watchdog", "Observe")),
            *bridge.source_files(),
        )
        stamps = []
        for path in files:
            if path.is_symlink():
                return None
            st = path.stat()
            stamps.append((str(path), st.st_mtime_ns, st.st_size))
        return tuple(stamps)

    def _verify_native_cached(self):
        verify_fn = self.native.verify
        bridge_fn = bridge.verify
        try:
            stamp = self._native_file_stamp()
        except OSError:
            stamp = None
        if stamp is None:
            ok = verify_fn()
            with self._native_verify_lock:
                self._native_verify_cache = None
            return ok
        key = (stamp, verify_fn, bridge_fn)
        with self._native_verify_lock:
            if self._native_verify_cache == key and self.native.v2 and self.native.bridge is not None:
                return True
            entry = self._native_verify_inflight.get(key)
            if entry is None:
                entry = (threading.Event(), [False])
                self._native_verify_inflight[key] = entry
                leader = True
            else:
                leader = False
        if not leader:
            done, box = entry
            done.wait()
            return box[0]
        done, box = entry
        try:
            ok = verify_fn()
            try:
                after_stamp = self._native_file_stamp()
            except OSError:
                after_stamp = None
            valid = bool(ok and after_stamp == stamp and self.native.v2 and self.native.bridge is not None)
            with self._native_verify_lock:
                if valid:
                    self._native_verify_cache = key
                elif self._native_verify_cache == key:
                    self._native_verify_cache = None
                box[0] = valid
            return valid
        finally:
            with self._native_verify_lock:
                if self._native_verify_inflight.get(key) is entry:
                    del self._native_verify_inflight[key]
            done.set()

    async def _verify_native_async(self):
        return await asyncio.to_thread(self._verify_native_cached)

    def require_v2(self):
        if not self._verify_native_cached() or not self.native.v2:
            raise ValueError("NATIVE_V2_REQUIRED")

        # verify() can create the bridge after an initially unavailable backend.
        self.native.bridge.on_physical_double_esc = self._physical_stop

    async def _require_v2(self):
        if not await self._verify_native_async() or not self.native.v2:
            raise ValueError("NATIVE_V2_REQUIRED")
        self.native.bridge.on_physical_double_esc = self._physical_stop

    async def _require_native(self):
        if not await self._verify_native_async():
            raise ValueError("NATIVE_UNAVAILABLE")

    def bind_uia(self, s, *, compact=False, restore=False):
        if compact:
            target = workers.compact_target(s.native)
            if target is not None:
                return target
        # Keep the old policy-checked target for workers and the uncertainty lock.
        # The bridge also needs the complete identity, focus and geometry.
        hwnd = s.native["hwnd"]
        if workers.bind_window(hwnd) != s.native:
            raise ValueError("TARGET_CHANGED")
        bind = self.native.bridge.bind_activation if restore else self.native.bridge.bind
        bound = workers.observe_call(bind, hwnd)
        if bound.get("ok") is not True:
            code = error_code(bound)
            raise ValueError("NOT_SUPPORTED" if code in {"WINDOW_UNAVAILABLE", "BIND_FAILED"} else code)
        target = bound["target"]
        if (
            not target.get("identity")
            or target.get("hwnd") != hwnd
            or target.get("pid") != s.native["pid"]
            or target.get("started") != s.native["start_ticks"]
        ):
            raise ValueError("TARGET_CHANGED")
        return target

    async def observe_uia(self, s, a):
        if "max_depth" in a or s.dynamic:
            raise ValueError("MODE")
        options = {k: a[k] for k in (*UIA_FIELDS, *UIA_VIEW_FIELDS, "uia_cursor") if k in a}
        if "uia_cursor" not in a:
            compact = options.get("uia_view") in ("focus", "find")
            s.uia_target = await self.native.run(lambda: self.bind_uia(s, compact=compact))
        elif not s.uia_target or s.observation.get("uia_cursor") != a["uia_cursor"]:
            raise ValueError("UIA_CURSOR")
        page = await self.read_uia_page(s.uia_target, options)
        self.remember_controls(s, page)
        # A continuation reads cached rows; only the initial query can be repeated.
        self.record_uia_query(s, options, page)
        return page

    @staticmethod
    def record_uia_query(s, options, page):
        # Replace, not merge: a fresh read may have shrunk to a single page.
        s.observation = dict(uia_query=options)
        if page.get("next_cursor"):
            s.observation["uia_cursor"] = page["next_cursor"]

    @staticmethod
    def remember_controls(s, page):
        s.uia_refs = Service.control_refs(page)
        focus = page.get("focused_element") or {}
        s.focused_edit_ref = (
            focus.get("uia_ref")
            if focus.get("role") == "ControlType.Edit" and focus.get("enabled") is True and focus.get("focused", True)
            else None
        )
        if s.modal_parent:
            s.cancel_refs = frozenset(
                n["uia_ref"]
                for n in [*page["nodes"], focus]
                if n.get("uia_ref") in s.uia_refs
                and n.get("role") == "ControlType.Button"
                and n.get("auto_id") == "2"
                and n.get("enabled") is True
            )

    @staticmethod
    def control_refs(page):
        nodes = list(page["nodes"])
        if page.get("uia_view") not in ("focus", "find"):
            return frozenset(n["uia_ref"] for n in nodes if n.get("uia_ref"))
        if page.get("focused_element"):
            nodes.append(page["focused_element"])
        return frozenset(n["uia_ref"] for n in nodes if n.get("uia_ref") and n.get("enabled", True))

    async def read_uia_page(self, target, options):
        bridge = self.native.bridge
        read = bridge.uia_query if options.keys() & set(UIA_VIEW_FIELDS) else bridge.uia_page
        page = await self.native.run(lambda: workers.observe_call(read, target, **options))
        if page.get("ok") is not True:
            raise ValueError(error_code(page))
        if not isinstance(page.get("nodes"), list):
            raise ValueError("UIA_FAILED")
        return workers.uia_view(page, deep=True)

    def can_refresh_frame(self):
        return (
            not self.gate.frozen
            and not self.credential_lock.locked()
            and not self.writers
            and not self.native.input.active
            and self.native.input.cleared
            and self.native.released
            and not (self.native.jobs - self.native.reads)
            and not self.ledger.pending_count()
        )

    async def refreshed_refusal(self, f, s, code):
        # Called under the same session lock and observation gate, after admission
        # has unwound. Do not recurse into handle or issue a second action.
        self.stop_gate.check(f["deadline_ms"])
        old_rev, old_stamp = s.rev, s.source_stamp
        try:
            observed = await self.observe_native(f, dict(s.observation), s)
        except ValueError as exc:
            if str(exc) in {"SENSITIVE", "MANUAL_ONLY", "UIA_TIMEOUT"}:
                raise
            return reply(f, "cancelled", code, data=dict(reobserve=True))
        self.stop_gate.check(f["deadline_ms"])
        if not self.can_refresh_frame() or not s.source_stamp or old_stamp is not None and s.source_stamp <= old_stamp:
            s.result = ""
            return reply(f, "cancelled", code, data=dict(reobserve=True))
        s.rev = max(old_rev + 1, s.rev)
        data = observed["data"] | dict(rev=s.rev, changed=True, transport_state="not_sent")
        result = reply(f, "cancelled", code, data=data)
        result["content_source"] = "external_readonly"
        return result

    async def observe_native(self, f, a, s):
        if "regions" in a and s.target not in ("window"):
            raise ValueError("MODE")
        if s.exclusive:
            self.stop_gate.check(f["deadline_ms"])
            self.arbiter.touch(s.exclusive, f["sid"], s.peer, claim=True)
        if s.target == "window":
            await self._require_v2()
            if workers.minimized(s.native["hwnd"]):
                # Keep only the binding token for restore, never a view for input.
                s.restore_ref = s.result or s.restore_ref
                self.require_rebind(s)
                s.uia_refs = frozenset()
                raise ValueError("WINDOW_UNAVAILABLE")
            s.restore_ref = ""
            s.result = ""
            s.surfaces.clear()
            args = a | {"no_uia": True} if "regions" in a or (s.dynamic and s.exclusive) else a
            if not s.allow_disk:
                args = args | {"allow_disk": False}
            started = tick()
            s.uia_refs = frozenset()
            # Stamp before the capture: a replacement between the capture and
            # dispatch must not inherit authority over the old pixels.
            surfaces = await self.native.run(lambda: workers.surface_snapshot(s.native))
            deep = bool(a.keys() & {"uia_cursor", *UIA_FIELDS, *UIA_VIEW_FIELDS})
            if deep:
                observed = await self.observe_uia(s, a)
            else:
                s.uia_target = None
                if s.rebind:
                    s.uia_target = await self.native.run(lambda: self.bind_uia(s))
                observed = await self.native.run(lambda: workers.inspect_window(s.native, args))
            s.rebind = False
            try:
                freshness.remember(s, observed, args, started)
            except ValueError as exc:
                if str(exc) == "STALE":
                    raise StaleView("frame") from exc
                raise
            if s.dynamic:
                self.version(s, digest(s.geometry))
            else:
                s.focus_stamp = focus_stamp(observed)
                self.version(s, window_signature(observed))
            # Recheck the same crops before a static window action, without the original since.
            fields = ("region", "regions", "mode", "max_depth", "no_uia", "allow_disk")
            if not deep:
                s.observation = {k: args[k] for k in fields if k in args}
            frame_times(observed)
            s.result = uid()
            data = self._read_state(s, a) | s.freshness | dict(observation=observed)
            if surfaces:
                s.surfaces = {uid(): (s.result, s.geometry_rev, surface) for surface in surfaces}
                data["surfaces"] = [
                    dict(surface_ref=token, client_rect=list(surface["rect"]), coord_space="client_physical")
                    for token, (_, _, surface) in s.surfaces.items()
                ]
            return reply(f, verified="target", data=data)
        s.result = ""  # a failed refresh cannot authorize a later write
        await self._require_native()
        observed = await self.native.run(lambda: self.native.observe(s.native, a))
        s.rev += 1
        s.result = uid()
        return reply(f, verified="target", data=self._read_state(s, a) | dict(observation=observed))

    async def session(self, f, a, peer=None):
        op = a["op"]
        if op == "list_windows":
            data = await asyncio.to_thread(
                _list_desktop_windows,
                process=a.get("process"),
                title_contains=a.get("title_contains"),
            )
            return reply(f, verified="inventory", data=data)
        if op == "probe":
            return await asyncio.to_thread(probe, f)
        if op == "open":
            if a.get("target") == "web":
                check_web(a)
            require_visible(a.get("visible", True))
            if len(self.sessions) >= 32:
                await self.reap_dead_peers()
            if len(self.sessions) >= 32:
                raise ValueError("SESSION_LIMIT")
            sid = uid()
            s = Session(a["target"], digest(["lab", "fixture", a.get("book", sid)]))
            s.peer = peer
            s.allow_disk = self.disk_allowed(a)
            s.mutation_policy = a.get("mutation_policy", "interactive")
            s.content_source = a.get("content_source", "local_verified")
            s.scopes = tuple(a[k] for k in ("business_key", "idempotency_key") if k in a)
            if not s.allow_disk and s.target in ("web", "lab", "native_editor"):
                raise ValueError("DISK_REQUIRED")
            self._opening_sessions += 1
            try:
                if s.target == "window":
                    s.dynamic = a.get("dynamic", False)
                    await self._require_v2()
                    s.native = await self.native.run(lambda: workers.bind_window(a["hwnd"]))
                    if self.panel:
                        await self.panel()
                    s.book = digest(["window", s.native])
                    s.result = uid()  # credential-only handle before a sensitive observation
                elif s.target == "web":
                    profile = a.get("web_profile_mode", "strict")
                    local = await check_url(a["url"])
                    s.network = a.get("network", "browser")
                    if s.network == "system_proxy" and local:
                        raise ValueError("PROXY_PUBLIC_HTTPS_ONLY")
                    self.stop_gate.check(f["deadline_ms"])
                    if self.panel:
                        await self.panel()
                    records = Records(a) if "recipe" in a or "fields" in a else None
                    ctx, _, s.release = await self.browser.acquire(
                        a.get("channel", "msedge"),
                        None,
                        False,
                        visible=s.visible,
                        allow_disk=s.allow_disk,
                        network=s.network,
                    )
                    try:
                        s.tab = Hybrid(ctx, a["url"], self.gate, web_profile_mode=profile)
                        s.tab.records = records
                        # Share uncertainty locks across profiles on the same origin.
                        signature, opened = await s.tab.open(deadline_ms=f["deadline_ms"], lightweight=True)
                        await self._web_window_state_live(s)
                        self.version(s, signature)
                        s.book = digest(["web", s.tab.origin])
                        self.stop_gate.check(f["deadline_ms"])
                    except BaseException:
                        s.closing = True
                        if not await self._release_session_resources(s, deadline=time.monotonic() + 3.0):
                            self._pending_cleanup.append(s)
                        raise
                elif s.target == "native_editor":
                    if not self.lab:
                        raise ValueError("LAB_DISABLED")
                    await self._require_native()
                    target = await self.native.run(lambda: self.native.bind(a["hwnd"]))
                    s.native = target
                    # A new sid, title, window size or observation must not bypass an
                    # uncertain write against this same editor instance.
                    s.book = digest(["native_editor", target["pid"], target["started"], target["hwnd"]])
                elif s.target == "lab":
                    if not self.lab:
                        raise ValueError("LAB_DISABLED")
                    ctx = await self.browser.context(a.get("channel", "msedge"))
                    s.tab = Tab(sid, *ctx, self.lab.site(s.book, a.get("case", "normal")))
                    try:
                        await s.tab.open()
                    except BaseException:
                        s.closing = True
                        if not await self._release_session_resources(s, deadline=time.monotonic() + 3.0):
                            self._pending_cleanup.append(s)
                        raise
                if s.native and s.native.get("exe_path"):
                    s.scopes += ("application:" + s.native["exe_path"].casefold(),)
                if s.target == "native_editor":
                    s.scopes += ("editor:" + digest([target["pid"], target["started"]]),)
                self.arbiter.tenants[sid] = peer or sid
                self.sessions[sid] = s
            finally:
                self._opening_sessions -= 1
                if sid not in self.sessions and not self.gate.readers:
                    with suppress(Exception):
                        await self._sync_panel()
            data = self.summary(s)
            if s.target == "window":
                data["result_ref"] = s.result
            if s.target == "web":
                data = page_facts(opened) | data
            data["build"] = BUILD
            if s.target == "web":
                data.update(web_profile_mode=profile)
                records = s.tab.records
                data["web_read"] = list(TARGET_CONSTRAINTS["web"]["extract_modes"])
                if records:
                    if records.path:
                        data["web_read"].append("records.same_origin_get")
                    if records.dom:
                        data["web_read"].append("records.dom")
                    data["web_read"].append("dataset_ref")
                else:
                    data["web_read"].append("records.requires_open_recipe")
            else:
                data["backend"] = s.target
            return reply(f, sid=sid, verified="bound", data=data)
        s = self.sessions.get(f["sid"])
        if "ticket" in a:
            if not s:
                raise ValueError("NO_SESSION")
            return reply(
                f,
                verified="queue",
                data=await self.arbiter.status(a["ticket"], f["sid"], a.get("wait_ms", 0)),
            )
        if op == "reconcile" or f["op_id"]:
            row = lookup(self.ledger, f["op_id"])
            if not row:
                raise ValueError("NO_OPERATION")
            if f["sid"] and (not s or s.book != row["book"]):
                raise ValueError("NO_OPERATION")
            owner = self.ledger.owner(row)
            # Keep global recovery of unresolved sends and legacy rows, not
            # unscoped access to a live session's completed actions.
            if owner:
                if s and s.source != owner:
                    raise ValueError("NO_OPERATION")
                if op == "reconcile" and not self.gate.frozen and (row["receipt"] or "").startswith("navigation:"):
                    return self.receipt(f, row)
                if not s and row["receipt"] and not row["receipt"].startswith(("cancelled_not_sent:", "acknowledged:")):
                    raise ValueError("NO_OPERATION")
            if op == "reconcile" and self.gate.frozen:
                return await self._reconcile_sensitive(f, row, owner)
            if (
                op == "reconcile"
                and row["op"] not in self.inflight
                and (not row["receipt"] or self.ledger.state(row)[1] == "unknown")
            ):
                return await self.reconcile(f, row)
            return self.receipt(f, row)
        if op == "status" and not f["sid"]:
            return reply(f, verified="budget", data=dict(active_sessions=await self._active_sessions_for_peer(peer)))
        if not s:
            raise ValueError("NO_SESSION")
        if op == "close":
            if s.busy.locked():
                raise ValueError("SESSION_BUSY")
            s.closing = True
            self.arbiter.drop(f["sid"])
            rpc_rem = max(0.0, (f["deadline_ms"] - tick()) / 1000)
            budget = min(3.0, max(0.0, rpc_rem - 0.05))
            ok = await self._release_session_resources(s, deadline=time.monotonic() + budget)
            if not ok:
                return reply(
                    f,
                    "cancelled",
                    "CLOSE_PENDING",
                    data=dict(pending_close=True, tab_closed=s._tab_closed),
                    reason="Request stopped; check session status.",
                )
            self.sessions.pop(f["sid"], None)
            if not self.gate.readers:
                await self._sync_panel()
            return reply(f, verified="closed")
        if s.target == "web":
            await self._web_window_state_live(s)
        return reply(f, verified="bound", data=self.summary(s))

    async def extract(self, f, a, s):
        if a.get("source_ref", s.source) != s.source or a.get("rev", s.rev) != s.rev:
            raise ValueError("STALE")
        if s.target == "web":
            return await self.web_read(f, a, s)
        if "mode" in a:
            raise ValueError("MODE")
        if not s.tab:
            data = await self.direct.read(s.target)
            self.version(s, data.get("business_digest") or digest(data))
            return reply(
                f,
                verified="read",
                data=data | dict(rev=s.rev, changed=s.rev != a.get("since_rev"), result_ref=s.result),
            )
        s.rows = await s.tab.extract()
        self.version(s, digest(s.rows))
        return reply(
            f,
            verified="1000_rows",
            data=dict(
                rev=s.rev,
                result_ref=s.result,
                changed=s.rev != a.get("since_rev"),
                snapshot="v1",
                count=len(s.rows),
                unique=len(s.rows),
                digest=digest(s.rows),
                sample=s.rows[:5],
                fields=list(s.rows[0]),
                gaps=[],
                conflicts=[],
                snapshot_consistent=True,
            ),
        )

    async def web_read(self, f, a, s, observe=False):
        mode = s.tab.mode if observe else a.get("mode", "dom_interactive")
        diff = mode == "ax_diff" or a.get("ax_diff", False)
        if diff:
            if not observe and mode not in ("dom_interactive", "ax_diff"):
                raise ValueError("MODE")
            signature, data = await s.tab.snapshot("dom_interactive", {"ax_diff": True})
            mode = "dom_interactive"
            data = {
                k: data[k]
                for k in (
                    "ax_diff",
                    "sensitive",
                    "blocked_counts",
                    "dom_rev",
                    "frames_total",
                    "frames_scanned",
                    "frames_skipped",
                )
                if k in data
            }
        else:
            try:
                signature, data = await s.tab.snapshot(mode, a)
            except Blocked:
                raise
        # An action/observe snapshot must not create another dataset or switch its source.
        s.tab.mode = (
            "dom_interactive" if mode in ("records", "screenshot", "tabs", "diagnostics", "downloads") else mode
        )
        if isinstance(s.tab, Hybrid) and s.tab.tabs:
            s.book = digest(["web", s.tab.origin])
        self.version(s, signature)
        if a.get("cursor") and a.get("rev", s.rev) != s.rev:
            raise ValueError("STALE")
        state = self._read_state(s, a) | page_facts(data) | s.tab.identity()
        if observe or mode == "tabs":
            data.pop("window", None)  # do not also expose unverified renderer focus
            ws = await self._web_window_state_live(s)
            if ws is not None:
                state = state | ws | {"visible": ws["window_visible"]}
        if observe and not diff:
            return reply(f, verified="target", data=state)
        if diff:
            mode = "ax_diff"
        view = s.tab.view_digest
        if mode in ("article", "dom_interactive", "table"):
            # Legacy adapters return the entire list. New producers page at source:
            # their snapshot version spans pages, unlike the digest of one page.
            if "returned" not in data and "next_cursor" not in data and mode != "table":
                snapshot = digest(data["items"] if mode == "dom_interactive" else data["article"])
                data["mode"] = mode
                paginate(data, a)
                view = digest([mode, a.get("cursor", 0), a.get("limit"), data])
            else:
                snapshot = data.get("snapshot_id", data.get("snapshot_digest", data.get("snapshot_version", signature)))
            version = (s.rev, mode, a.get("table_index", 0), snapshot, data.get("total"))
            if a.get("cursor") and s.page_version != version:
                if not (s.page_version is None and a.get("since_rev") == s.rev):
                    raise ValueError("STALE")
            s.page_version = version
            if mode == "dom_interactive" and data.get("next_cursor") is not None:
                state["source_ref"] = s.source
            if mode == "dom_interactive" and isinstance(s.tab, Hybrid) and isinstance(data.get("items"), list):
                if not a.get("cursor"):
                    s.ref_targets.clear()
                if data.get("dom_rev") is not None:
                    s.dom_rev = data["dom_rev"]
                for item in data["items"]:
                    if isinstance(item, dict) and item.get("ref"):
                        s.ref_targets[item["ref"]] = dict(
                            href=item.get("href", ""),
                            form_action=item.get("form_action", ""),
                            disabled=bool(item.get("disabled")),
                            check_fields=bool(data.get("sensitive")),
                            sensitive=SensitiveFreezeGate.protected_target(item),
                            requires_commit=bool(item.get("requires_commit")),
                            local_control=(
                                item.get("tag") == "button"
                                and item.get("type") == "button"
                                or item.get("role") in {"tab", "switch", "checkbox", "radio", "menuitem"}
                                or item.get("aria_expanded", False)
                            ),
                        )
        elif mode == "screenshot":
            frame = data.get("observation", data)
            key = next(k for k in IMAGES if k in frame)
            content = image_digest(frame[key])
            view = digest([mode, a.get("ref"), key, content]) if content else ""
        prev_view = s.last_view_digests.get(mode)
        view_changed = bool(prev_view is not None and prev_view != view)
        s.last_view_digests[mode] = view
        return reply(
            f,
            verified="target" if observe else "read",
            data=data | state | dict(mode=mode, digest=view, view_digest=view, view_changed=view_changed),
        )

    def begin_write(self, task, op):
        self.writers.add(task)
        self.inflight[op] = task

    def end_write(self, task, op):
        self.writers.discard(task)
        if self.inflight.get(op) is task:
            self.inflight.pop(op)

    def reserve(self, s, a, *intent, **kwargs):
        channel = s.target if s.target in ("lab", "web") else "desktop"
        return self.ledger.reserve(
            *intent,
            scopes=s.scopes,
            channel=channel,
            owner=s.source if intent[2].startswith("v2:") else None,
            business_key=a.get("business_key"),
            idempotency_key=a.get("idempotency_key"),
            **kwargs,
        )

    @staticmethod
    def strict_business(s, a):
        return bool(s.scopes or a.get("business_key") or a.get("idempotency_key"))

    @staticmethod
    def intent(s, f, a):
        (step,) = a["steps"]
        if f["op_id"].startswith("ref_"):
            raise ValueError("AUTHORIZATION")
        fields = {k: v for k, v in a.items() if k not in {"sid", "op_id", "rid", "timeout_ms", "v"}}
        # Input values are intentionally absent from the view digest. A new
        # local edit may correct the same field (even A -> B -> A). Replays
        # still use op_id, and any unresolved write still blocks the whole book.
        local_edit = (step in WEB_ACTIONS or step == "sequence") and not a.get("allow_commit")
        # Distinct controls can share an unchanged DOM view. Pending writes still block the book.
        if step == "click_ref" and not Service.strict_business(s, a):
            local_edit = True
        key = [a["expect"], a.get("ref"), f["op_id"]] if local_edit else a["expect"]
        return (digest(f["op_id"]), s.book, "v2:" + step + ":" + digest(key), digest(fields), f["rev"])

    @staticmethod
    def check_view(s, f, a, *, restore=False):
        for key in FRESHNESS:
            if key in a and a[key] != s.freshness.get(key):
                reason = {"geometry_rev": "geometry", "target_epoch": "target"}.get(key, "frame")
                raise StaleView(reason, "STALE_OR_UNVERIFIED", key)
        expected = (s.restore_ref or s.result) if restore else s.result
        Service.check_reference(s, f, a, expected)

    @staticmethod
    def check_reference(s, f, a, expected):
        if not expected:
            raise StaleView("target", "STALE_OR_UNVERIFIED")
        if a["expect"] != expected:
            raise StaleView("target", "STALE_OR_UNVERIFIED", "expect")
        if f["rev"] != s.rev:
            raise StaleView("target", "STALE_OR_UNVERIFIED", "rev")

    @asynccontextmanager
    async def admission(self, f, s, physical=False, credential=False, *, restore=False):
        keys = {"book:" + s.book}
        if physical:
            if NS:
                raise ValueError("TEST_NAMESPACE_NO_PHYSICAL_INPUT")
            keys.add("foreground")
            keys.add("window:" + str((s.native or f["params"])["hwnd"]))
        if s.exclusive:
            keys.add(s.exclusive)
        grant = await self.arbiter.acquire_many(keys, f["sid"], f["deadline_ms"])
        try:
            if s.exclusive:
                self.arbiter.touch(s.exclusive, f["sid"], s.peer, claim=restore)

            def check():
                self.arbiter.check(grant)
                if self.gate.frozen and not credential:
                    raise ValueError("SENSITIVE")

            check()
            if physical and not credential:
                with self.lease.take(f["rid"], f["deadline_ms"]) as local:

                    def permit():
                        local()
                        check()

                    yield permit
            else:
                yield check
        finally:
            self.arbiter.release(grant)

    async def wait_ready(self, f, a, s):
        if a.get("allow_commit"):
            raise ValueError("STALE_OR_UNVERIFIED")
        self.check_reference(s, f, a, s.result)
        self.stop_gate.check(f["deadline_ms"])
        signature, _ = await s.tab.wait_ready()
        if isinstance(s.tab, Hybrid) and s.tab.tabs:
            s.book = digest(["web", s.tab.origin])
        self.stop_gate.check(f["deadline_ms"])
        self.version(s, signature)
        return reply(f, verified="ready", data=self._read_state(s, a))

    @staticmethod
    def require_rebind(s):
        s.rebind = True
        s.result = s.signature = ""
        s.observation = {}
        s.uia_target = None
        return dict(reobserve=True, rebind=True)

    @staticmethod
    def _has_frame_image(observed):
        if not isinstance(observed, dict):
            return False
        parts = observed.get("regions", [observed])
        return bool(parts) and all(isinstance(part, dict) and any(part.get(key) for key in IMAGES) for part in parts)

    async def post_action_view(self, s, a, permit, *, rebind=False, sequence=False):
        # Invalidate the static view before the first await. Never re-use
        # a UIA cursor or control as evidence for a subsequent write.
        target, query = s.uia_target, s.observation
        s.uia_refs = frozenset()
        s.uia_target = None
        mode = query.get("mode", "uia")
        verify = a.get("verify_after", "none" if s.dynamic else mode)
        post_frame = s.dynamic and verify == "frame"
        want_frame = a.get("verify_after") == "frame"
        fallback = dict(reobserve=True, rebind=False)
        if want_frame:
            # Hot.cs may return a buffered pre-input frame after its repaint grace period.
            after_100ns = time.perf_counter_ns() // 100
            fallback["frame_status"] = "no_frame"
        if rebind:
            return fallback | self.require_rebind(s)
        if not s.dynamic or post_frame:
            s.result = ""
        if post_frame and mode != "frame":
            return fallback
        if verify == "none":
            return fallback
        started = tick()
        try:
            if "uia_query" in query or "uia_cursor" in query:
                if want_frame:
                    args = dict(mode="frame", allow_disk=s.allow_disk)
                    observed = await self.native.run(lambda: workers.inspect_window(s.native, args))
                else:
                    options = query.get("uia_query")
                    if options is None or "uia_cursor" in options:
                        return fallback
                    if target is None:
                        target = await self.native.run(lambda: self.bind_uia(s))
                    observed = await self.read_uia_page(target, options)
            else:
                args = query if verify == mode else dict(mode=verify, allow_disk=s.allow_disk)
                observed = await self.native.run(lambda: workers.inspect_window(s.native, args))
            if not observed or observed.get("ok") is False:
                return fallback
            if observed.get("focused") is False:
                return fallback | self.require_rebind(s)
            if post_frame:
                if not usable_post_frame(s, observed, query, after_100ns):
                    return fallback
                frame_times(observed)
            elif want_frame:
                stamp = observed.get("source_100ns")
                if type(stamp) is not int or stamp <= max(s.source_stamp or 0, after_100ns):
                    return fallback
                if not self._has_frame_image(observed):
                    return fallback
                frame_times(observed)
                if verify != mode:
                    permit()
                    return fallback | dict(observation=observed, frame_status="captured")
            elif s.dynamic or verify != mode:
                return fallback
            if not want_frame and s.source_stamp and (observed.get("source_100ns") or 0) <= s.source_stamp:
                return fallback
            permit()
            if post_frame:
                # remember replaces both dictionaries rather than updating them in place.
                before, base = s.freshness, s.frame
            freshness.remember(s, observed, query, started)
        except ValueError as exc:
            if str(exc) == "SENSITIVE":
                raise _SensitiveAt("post_action") from exc
            if str(exc) in {"TARGET_CHANGED", "WINDOW_UNAVAILABLE", "FOCUS", "FOCUS_UNKNOWN"}:
                return fallback | self.require_rebind(s)
            if str(exc) in {
                "BLACK_FRAME",
                "NO_NEW_FRAME",
                "FRAME_UNAVAILABLE",
                "STALE",
                "REGION",
                "UIA_TIMEOUT",
                "UIA_FAILED",
            }:
                return fallback
            raise
        if post_frame:
            # Dynamic observe versions geometry only; each post-frame starts a new action stage.
            s.rev += 1
            s.result = uid()
        else:
            if not want_frame and "uia_query" in query:
                self.record_uia_query(s, query["uia_query"], observed)
                s.uia_target = target
                if sequence or compact_uia(query):
                    self.remember_controls(s, observed)
            s.focus_stamp = focus_stamp(observed)
            self.version(s, window_signature(observed))
            # Even identical pixels represent a new observation and a new action stage.
            s.result = uid()
        out = dict(rev=s.rev, result_ref=s.result) | s.freshness
        if want_frame:
            changed = s.freshness.get("content_changed", "unknown")
            frame_status = "changed" if changed is True else "unchanged_new_frame" if changed is False else "captured"
            out.update(observation=observed, reobserve=False, changed=changed, frame_status=frame_status)
            if post_frame:
                delta = freshness.region_delta(before, s.freshness, base, s.frame)
                if delta is not None:
                    out["region_delta"] = delta
        return out

    async def modal_view(self, s, a, permit, before, *, rebind=False, confirmed=False):
        if s.modal_parent and confirmed:
            if await self.native.run(lambda: workers.dialog_closed(s.modal_parent, s.native)):
                permit()
                return self.require_rebind(s) | dict(dialog_closed=True, parent_hwnd=s.modal_parent["hwnd"])
        if before is not None:
            # The owner can be disabled a few message-loop turns before the dialog becomes visible.
            hwnd = s.native["hwnd"]
            end = time.monotonic() + 1
            while True:
                permit()
                added = (await asyncio.to_thread(workers.dialogs)) - before
                if len(added) > 1 or not win32gui.IsWindow(hwnd):
                    break
                enabled = win32gui.IsWindowEnabled(hwnd)
                fg = win32gui.GetForegroundWindow()
                # rebind here means a released, guarded focus handoff. A successful
                # dispatch can also leave focus on an owned window before disable.
                if enabled and not rebind:
                    if fg == hwnd or not workers.owned_by(fg, hwnd):
                        break
                if added:
                    (candidate,) = added
                    # Visibility can precede activation. Wait cheaply before the
                    # single native enumeration, policy check and privacy walk.
                    if not enabled and fg == candidate and win32gui.IsWindowEnabled(candidate):
                        break
                    if not workers.owned_by(candidate, hwnd):
                        break
                remaining = end - time.monotonic()
                if remaining <= 0:
                    if added:
                        break
                    return self.require_rebind(s)
                await asyncio.sleep(min(0.025, remaining))
        if before is not None and added:
            started = tick()
            try:
                rows, unique = await self.native.run(
                    lambda: workers.observe_call(self.native.bridge.modal_candidates, s.native, before)
                )
            except ValueError as exc:
                if str(exc) == "SENSITIVE":
                    raise _SensitiveAt("modal_candidates", next(iter(added)) if len(added) == 1 else None) from exc
                raise
            if rows:
                result = self.require_rebind(s) | dict(modal_candidates=rows)
                ready = (unique or {}).get("ready")
                if ready:
                    unique = {k: v for k, v in unique.items() if k != "ready"}
                if (
                    unique
                    and rows == [unique]
                    and added == {unique["hwnd"]}
                    and unique["pid"] != s.native["pid"]
                    and len(self.sessions) < 32
                ):

                    def child_target():
                        child = workers.bind_window(unique["hwnd"])
                        if any(child[k] != unique[k] for k in workers.IDENTITY):
                            raise ValueError("TARGET_CHANGED")
                        workers.check_modal(s.native, child)
                        return child

                    child = await self.native.run(child_target)
                    permit()
                    sid = uid()
                    session = Session(
                        "window",
                        digest(["window", child]),
                        native=child,
                        modal_parent=s.native,
                        peer=s.peer,
                        allow_disk=s.allow_disk,
                        content_source=s.content_source,
                        mutation_policy=s.mutation_policy,
                        scopes=s.scopes + ("application:" + child["exe_path"].casefold(),),
                    )
                    if ready and (ready.get("edit") or ready.get("confirm")):
                        # Rebind by HWND/PID/start, then match the native identity
                        # (including focus). Never trust a candidate as a grant.
                        target = await self.native.run(lambda: self.bind_uia(session))
                        await asyncio.to_thread(workers.check_modal, s.native, child)
                        permit()
                        if target["identity"] == ready["identity"]:
                            session.uia_target = target
                            session.observation = dict(uia_query=dict(uia_view="focus"))
                            session.focused_edit_ref = ready.get("edit")
                            session.uia_refs = frozenset(filter(None, (ready.get("edit"), ready.get("confirm"))))
                            freshness.remember(session, {}, session.observation, started)
                            self.version(session, digest(ready))
                            result["modal_ready"] = dict(
                                rev=session.rev,
                                result_ref=session.result,
                                focused_edit_ref=ready.get("edit"),
                                confirm_ref=ready.get("confirm"),
                            )
                    self.sessions[sid] = session
                    self.arbiter.tenants[sid] = s.peer or sid
                    result["modal_sid"] = sid
                return result
        return await self.post_action_view(s, a, permit, rebind=rebind)

    def control_status(self, result, step):
        code = workers.normalize_native_code(error_code(result))
        if result.get("signalled") or workers._button_timestamp(result) or code in {"STOP", "BUTTON"}:
            self.halt()
        elif result.get("manual") or code in {"LOCKED", "HUMAN"}:
            self.pause_foreground()
        if workers._refused_before_send(result, {"op": step}):
            raise BeforeSend(code)
        released = (
            result.get("verified") is True
            and result.get("held_keys_empty") is True
            and result.get("in_flight_cleared") is True
            and result.get("release_error") == 0
            and not result.get("inflight")
            and result.get("cleared", True) is True
            and result.get("keys_released", True) is True
        )
        if not released:
            self.native.released = False
            self.halt()
            raise ValueError("UNVERIFIED")
        if code == "SENSITIVE":
            raise ValueError(code)
        # Semantic counts attempts before SetForegroundWindow. Only an explicit
        # negative outcome with a clean release can close this reservation.
        if (
            step == "activate_window"
            and code == "ACTIVATION_FAILED"
            and result.get("ok") is False
            and result.get("activated") is False
            and not workers._button_timestamp(result)
            and not any(result.get(k) for k in ("manual", "signalled", "downs", "ups"))
        ):
            raise BeforeSend(code)
        if result.get("sent") != 1 or result.get("effect") == "none" or result.get("manual"):
            return False
        if step == "uia_set_value" and result.get("value_verified") is False:
            return False
        if step == "activate_window" and code == "FOCUS" and result.get("activated") is True:
            return True
        return result.get("ok") is True

    async def _same_window_view(self, s, f, a, target):
        """A refusal is not a fresh observation. Recheck binding, foreground and original TTL."""
        if not target or not s.signature or not s.freshness or s.dynamic or self.gate.frozen:
            return False
        try:
            live = await self.native.run(lambda: self.bind_uia(s, compact=True))
            self.check_view(s, f, a)
            freshness.check_age(s)
            return (
                live == target
                and not workers.minimized(target["hwnd"])
                and win32gui.GetForegroundWindow() == target["hwnd"]
            )
        except (OSError, ValueError, TimeoutError):
            return False

    async def window_control(self, f, a, s, permit, intent, *, restore=False):
        (step,) = a["steps"]
        activate = step == "activate_window"
        if activate:
            await asyncio.to_thread(workers.check_activation, s.native)
        elif a["uia_ref"] not in s.uia_refs:
            raise ValueError("UIA_REF_STALE")
        target = s.uia_target
        if restore or target is None:
            target = await self.native.run(lambda: self.bind_uia(s, restore=restore))

        def verify():
            if s.modal_parent:
                workers.check_modal(s.modal_parent, s.native)
            if restore:
                if not workers.minimized(a["hwnd"]):
                    raise ValueError("TARGET_CHANGED")
                workers.check_activation(s.native)
                return
            freshness.check_age(s)
            if s.dynamic:
                freshness.verify(s, a, workers.inspect_window)
            elif "uia_query" not in s.observation and not activate:
                if window_signature(workers.inspect_window(s.native, s.observation)) != s.signature:
                    raise ValueError("TARGET_REGION_CHANGED")
            if activate:
                workers.check_activation(s.native)

        before = (
            await asyncio.to_thread(workers.modal_before, s.native) if step == "uia_invoke" and not s.dynamic else None
        )
        metrics = {}
        if s.dynamic and not restore:
            freshness.check_age(s)
            if s.geometry != await self.native.run(lambda: workers.geometry(s.native)):
                raise StaleView("geometry")
        else:
            await self.native.run(verify)
        permit.before_write = verify
        permit()
        old = self.reserve(s, a, *intent)
        if old:
            return self.receipt(f, old)
        task, op = asyncio.current_task(), intent[0]
        self.begin_write(task, op)
        result = None
        keep_view = False
        try:
            send = getattr(self.native.bridge, step)
            args = {k: a[k] for k in ("uia_ref", "text") if k in a}
            deadline = min(f["deadline_ms"], tick() + 30000)
            start = time.perf_counter()
            result = await self.native.run(
                lambda: workers.bridge_call("Input", send, target, **args, permit=permit, deadline_ms=deadline),
                writing=True,
            )
            if step == "uia_set_value":
                metrics = workers.write_metrics(result, start)
            ok = self.control_status(result, step)
            if activate and ok and result.get("activated") is True:
                metrics["activated"] = True
            raw_code = error_code(result)
            code = workers.normalize_native_code(raw_code)
            explicit_refresh_code = isinstance(raw_code, str) and raw_code.lower() in {
                "focus",
                "unavailable",
                "input_unavailable",
            }
            invoked_refreshed = (
                not s.modal_parent
                and step == "uia_invoke"
                and result.get("invoked") is True
                and result.get("sent") == 1
                and not result.get("manual")
                and not result.get("signalled")
                and result.get("effect") != "none"
                and explicit_refresh_code
            )
            confirmed = (
                s.modal_parent
                and step == "uia_invoke"
                and (result.get("confirmation") is True or a["uia_ref"] in s.cancel_refs)
                and result.get("invoked") is True
                and result.get("sent") == 1
                and not result.get("manual")
                and not result.get("signalled")
                and result.get("effect") != "none"
                and (ok or explicit_refresh_code)
            )
            if ok or confirmed or invoked_refreshed:
                permit()
                view = await self.modal_view(s, a, permit, before, rebind=activate or not ok, confirmed=confirmed)
                permit()
                if (
                    ok
                    or invoked_refreshed
                    or view.get("dialog_closed")
                    or (not s.modal_parent and view.get("modal_candidates"))
                ):
                    proof = digest([s.book, op, step, target["identity"]])
                    self.ledger.confirm(op, ("dialog_closed:" if view.get("dialog_closed") else "") + proof)
                    if invoked_refreshed and not ok:
                        s.result = ""
                        metrics["reobserve"] = True
            if not self.ledger.get(op)["receipt"]:
                s.result = ""
                metrics["stop_reason"] = code
        except BeforeSend as exc:
            self.ledger.cancel_unstarted(op, reason=str(exc) or "before_send")
            # ACTIVATION_FAILED may be folded back from sent=1, or follow SW_RESTORE.
            if (
                not restore
                and str(exc) not in {"SENSITIVE", "MANUAL_ONLY", "UIA_REF_STALE"}
                and (
                    result is None
                    or result.get("sent") == 0
                    and result.get("effect") == "none"
                    and not result.get("activated")
                    and not result.get("restored")
                )
            ):
                keep_view = await self._same_window_view(s, f, a, target)
            if not keep_view:
                s.result = ""
            raise
        except (Exception, asyncio.CancelledError) as exc:
            # Never retry or erase an uncertain send.
            s.result = ""
            if isinstance(exc, ValueError) and str(exc) == "SENSITIVE":
                raise
            self.halt()
        finally:
            self.end_write(task, op)
            if not keep_view and (not s.result or not compact_uia(s.observation)):
                s.uia_refs = frozenset()
            if activate and not keep_view:
                s.restore_ref = ""
                if not s.rebind:
                    self.require_rebind(s)
        out = self.receipt(f, self.ledger.get(op))
        out["data"].update(metrics)
        if out["status"] == "done":
            out["data"].update(view)
        else:
            out["data"].update(reobserve=True, rebind=activate)
        return out

    async def sequence(self, f, a, s, permit, intent):
        """One lease, one pending lock. Positions are one-based; no rollback or continuation."""
        if s.dynamic or s.exclusive:
            raise ValueError("NOT_SUPPORTED")
        # Decide again under the foreground lease, before reserving or writing
        # even the first step. A lost classification never widens a later step.
        ordinary = _ordinary_window(s)
        args = a.copy()
        args.pop("focus_policy", None)
        schema.validate_for_target("act", args, "window", ordinary_window=ordinary)
        plan = a["sequence"]
        op = intent[0]
        if old := self.reserve(s, a, *intent):
            return self.receipt(f, old)
        task = asyncio.current_task()
        self.begin_write(task, op)
        completed, position = 0, 1
        uncertain = False
        reason = child = stale_reason = None
        metrics = []
        view = dict(rev=s.rev, result_ref=s.result)
        verified_path = None
        try:
            stamp = workers.last_input()
            prior = await asyncio.to_thread(workers.dialogs, s.native["hwnd"])
            await self.native.run(self.native.bridge.start_watchdog)
            target = s.uia_target or await self.native.run(lambda: self.bind_uia(s))
            original = target["identity"]
            if "uia_query" not in s.observation:
                observed = await self.native.run(lambda: workers.inspect_window(s.native, s.observation))
                if window_signature(observed) != s.signature:
                    raise StaleView(window_change(s, observed))

            def guard():
                permit()
                self.stop_gate.check(f["deadline_ms"])
                self.native.bridge.check_watchdog()
                freshness.check_age(s)
                workers.sequence_guard(s.native, stamp, prior, s.modal_parent)
                if ordinary and not _ordinary_window(s):
                    raise ValueError("TARGET_CHANGED")

            permit.before_write = guard
            for position, item in enumerate(plan, 1):
                guard()
                if target["identity"] != original:
                    raise ValueError("FOCUS")
                if item["op"] == "uia_set_value":
                    if item["uia_ref"] not in s.uia_refs:
                        raise ValueError("UIA_REF_STALE")
                else:
                    cmd = dict(
                        item,
                        sid=f["sid"],
                        sequence_identity=original,
                        input_stamp=stamp,
                        ordinary_window=ordinary,
                        guard_report=True,
                    )
                    if item["keys"] == ["Enter"] and not ordinary:
                        path = verified_path
                        if (
                            not s.modal_parent
                            or not path
                            or not re.fullmatch(r"[a-zA-Z]:\\[^:*?<>|]+", path)
                            or not await self.native.run(lambda: workers.local_folder(path, target))
                        ):
                            raise ValueError("MANUAL_ONLY")
                        cmd["expected_value"] = path
                    verified_path = None
                child = self.ledger.start_step(op, position, item)
                deadline = min(f["deadline_ms"], tick() + 8000)
                guard()
                uncertain = True
                if item["op"] == "uia_set_value":
                    start = time.perf_counter()
                    result = await self.native.run(
                        lambda: workers.bridge_call(
                            "Input",
                            self.native.bridge.uia_set_value,
                            target,
                            item["uia_ref"],
                            item["text"],
                            permit=permit,
                            deadline_ms=deadline,
                        ),
                        writing=True,
                    )
                    metrics.append(workers.write_metrics(result, start))
                    ok = self.control_status(result, item["op"])
                    if result.get("value_verified") is not True:
                        code = workers.normalize_native_code(error_code(result))
                        raise ValueError("VALUE_MISMATCH" if result.get("ok") else code)
                    verified_path = item["text"] if result.get("focused_edit") is True else None
                    if not ok and (
                        result.get("sent") != 1
                        or result.get("manual")
                        or workers.normalize_native_code(error_code(result)) != "FOCUS"
                    ):
                        raise ValueError("UNVERIFIED")
                else:
                    cmd["op_id"] = child
                    ok = await self.native.run(
                        lambda: self.native.input.send(s.native, cmd, permit, deadline), writing=True
                    )
                    meta = self.native.input.last_meta
                    if meta.get("global_stop"):
                        raise ValueError("STOP")
                    if meta.get("manual_lock"):
                        raise ValueError("HUMAN")
                    if "expected_value" in cmd:
                        if not meta.get("confirmation") or not await self.native.run(
                            lambda: workers.dialog_closed(s.modal_parent, s.native)
                        ):
                            raise ValueError("UNVERIFIED")
                        view = self.require_rebind(s) | dict(dialog_closed=True)
                    elif not ok:
                        raise ValueError("UNVERIFIED")
                    # A guarded hotkey itself advances GetLastInputInfo.
                    if type(meta.get("input_stamp")) is not int:
                        raise ValueError("UNVERIFIED")
                    stamp = meta["input_stamp"]
                self.ledger.finish_step(child, "ok:" + digest([op, child, position]))
                child, uncertain, completed = None, False, position
                if view.get("dialog_closed"):
                    break
                position = min(completed + 1, len(plan))
                if not ok:
                    raise ValueError("FOCUS")
                guard()
                # Only skip the intermediate view for selection in an observed
                # focused Edit. The next write rechecks identity and resolves
                # the same bound UIA reference again. Never publish the
                # pre-selection view as fresh, or skip the final read / pre-Enter read.
                local_edit = item.get("keys") in (["Ctrl", "A"], ["Home"], ["End"], ["Left"], ["Right"])
                if (
                    completed < len(plan)
                    and local_edit
                    and plan[completed]["op"] == "uia_set_value"
                    and plan[completed]["uia_ref"] == s.focused_edit_ref
                    and s.focused_edit_ref in s.uia_refs
                ):
                    continue
                updated = await self.post_action_view(s, a, permit, sequence=True)
                if not updated.get("result_ref"):
                    raise ValueError("OBSERVE_REQUIRED")
                view = updated
                guard()
                if completed < len(plan):
                    if s.observation.get("uia_cursor"):
                        raise ValueError("OBSERVE_REQUIRED")
                    target = s.uia_target or await self.native.run(lambda: self.bind_uia(s))
        except (Exception, asyncio.CancelledError) as exc:
            if isinstance(exc, BeforeSend):
                uncertain = False
            reason = (
                "STOP"
                if isinstance(exc, asyncio.CancelledError)
                else workers.normalize_native_code(str(exc))
                if isinstance(exc, ValueError)
                else "UNVERIFIED"
            )
            if isinstance(exc, StaleView):
                stale_reason = exc.reason
            if child:
                self.ledger.finish_step(child, ("unknown:" if uncertain else "not_sent:") + reason)
            if reason in {"STOP", "BUTTON"} or not self.native.input.cleared:
                self.halt()
            elif reason in {"LOCKED", "HUMAN"}:
                self.pause_foreground()
            if not (
                isinstance(exc, BeforeSend)
                and position == 1
                and not completed
                and reason not in {"SENSITIVE", "MANUAL_ONLY", "UIA_REF_STALE"}
                and await self._same_window_view(s, f, a, s.uia_target)
            ):
                self.require_rebind(s)
                view.update(reobserve=True, rebind=True)
        finally:
            self.end_write(task, op)
            if not s.result or (completed and not compact_uia(s.observation)):
                s.uia_refs = frozenset()
        info = dict(
            completed_prefix=completed,
            stopped_at=position if reason else None,
            stop_reason=reason,
            writes=metrics,
        )
        # A key ACK and a fresh view do not prove the undo/redo stack changed.
        # Persist this on the parent so status and retries return the same warning.
        if any(item.get("keys") in (["Ctrl", "Z"], ["Ctrl", "Y"]) for item in plan[: completed + int(uncertain)]):
            info.update(stateful_edit=True, readback_required=True, auto_replay=False)
        info.update({k: view[k] for k in ("rev", "result_ref", "reobserve", "rebind", "dialog_closed") if k in view})
        self.ledger.finish_sequence(op, info, uncertain)
        if reason == "SENSITIVE":
            raise ValueError(reason)
        out = self.receipt(f, self.ledger.get(op))
        if stale_reason:
            out["data"]["stale_reason"] = stale_reason
        return out

    @staticmethod
    async def _web_control(s, action, step):
        seen = s.ref_targets.get(action["ref"])
        if not seen or seen["disabled"]:
            raise ValueError("STALE")
        if step == "scroll":
            return seen
        if seen.get("sensitive"):
            raise ValueError("SENSITIVE")
        if step == "click_ref" and seen.get("requires_commit") and not action.get("allow_commit"):
            raise ValueError("AUTHORIZATION")
        # Hybrid's compact items omit autocomplete and aria-expanded. Only probe when needed.
        if isinstance(s.tab, Hybrid) and (
            seen.get("check_fields")
            or step == "click_ref"
            and not seen["href"]
            and (seen.get("form_action") or action.get("allow_commit"))
        ):
            node = await s.tab.node(action["ref"])
            try:
                flags = await node.evaluate(
                    """e=>{
                    const secret = """
                    + SECRET
                    + """;
                    const form = ("""
                    + FORM_ACTION
                    + """)(e, """
                    + RESOLVE_LINK
                    + """);
                    return {form, sensitive:secret(e) || (e.form && ['submit','image'].includes(e.type)
                            && Array.from(e.form.elements).some(secret)),
                            post:e.form && ['submit','image'].includes(e.type) &&
                                 (e.hasAttribute('formmethod') ? e.formMethod :
                                  Object.getOwnPropertyDescriptor(HTMLFormElement.prototype,'method').get.call(e.form)) === 'post',
                            expanded:e.hasAttribute('aria-expanded')};
                }"""
                )
            finally:
                await s.tab.dispose(node)
            form = flags.get("form")
            if step == "click_ref" and form and (form["invalid"] or form["url"] != seen["form_action"]):
                raise ValueError("TARGET_CHANGED")
            if flags.get("sensitive"):
                raise ValueError("SENSITIVE")
            if step == "click_ref" and flags.get("post") and not action.get("allow_commit"):
                raise ValueError("AUTHORIZATION")
            if flags.get("expanded"):
                return seen | {"local_control": True}
        return seen

    async def web_sequence(self, f, a, s, permit, intent):
        """Execute up to 8 pure local non-commit web edits in one RPC turn without receipt=NULL locking."""
        plan = a["sequence"]
        if any(item["op"] not in WEB_SEQUENCE_OPS for item in plan):
            raise ValueError("ACT")
        if not hasattr(s.tab, "perform_sequence"):
            raise ValueError("NOT_SUPPORTED")
        if isinstance(s.tab, Hybrid):
            for item in plan:
                if "ref" in item:
                    await self._web_control(s, item, item["op"])
            if s.tab.target_signature() != s.signature:
                raise ValueError("STALE")
        permit()
        op = intent[0]
        task = asyncio.current_task()
        self.begin_write(task, op)
        try:
            signature, seq_data = await s.tab.perform_sequence(plan, permit)
            permit()
        finally:
            self.end_write(task, op)
        completed = seq_data.get("completed_prefix", 0)
        stopped_at = seq_data.get("stopped_at")
        stop_reason = seq_data.get("stop_reason")
        self.version(s, signature)
        if isinstance(s.tab, Hybrid):
            s.book = digest(["web", s.tab.origin])
        seq_info = dict(
            completed_prefix=completed,
            stopped_at=stopped_at,
            stop_reason=stop_reason,
            rev=s.rev,
            result_ref=s.result,
        )
        if seq_data.get("reobserve"):
            seq_info["reobserve"] = True
        proof = digest([s.book, op, signature, completed, stop_reason])
        row = self.ledger.record_local(*intent, proof, channel="web", owner=s.source, sequence_outcome=seq_info)
        out = self.receipt(f, row)
        if isinstance(s.tab, Hybrid):
            out["data"].update(s.tab.identity())
        if stop_reason:
            out.update(
                status="cancelled",
                code=stop_reason if stop_reason.isidentifier() and stop_reason.isupper() else "STALE",
            )
        return out

    async def action_v2(self, f, a, s):
        (step,) = a["steps"]
        web = s.target == "web"
        strict_business = step == "click_ref" and self.strict_business(s, a)
        local_click = False
        control_action = not web and step in WINDOW_CONTROL_ACTIONS
        restore = False
        if step not in ((*WEB_ACTIONS, "sequence") if web else (*WINDOW_ACTIONS, *WINDOW_CONTROL_ACTIONS, "sequence")):
            raise ValueError("ACT")
        if web:
            if step == "wait_network_idle":
                return await self.wait_ready(f, a, s)
        intent = self.intent(s, f, a)
        op = intent[0]
        old = self.ledger.replay(*intent, owner=s.source)
        if old:
            return self.receipt(f, old)
        if web:
            if step in ("close_tab", "activate_tab", "select_tab"):
                s.tab.tabs.check(a["tab_ref"], closing=step == "close_tab")
        else:
            await self._require_v2()
            restore = step == "activate_window" and workers.minimized(s.native["hwnd"])
            if not s.signature and not restore:
                raise ValueError("OBSERVE_REQUIRED")
        # A child token is an alternative expect, never a caller-supplied HWND.
        # Root references keep the original same-process authorization only.
        surface = None
        view_args = a
        if not web and step in ("mouse", "hotkey", "key_hold", "type_text") and a["expect"] in s.surfaces:
            observed_ref, geometry_rev, surface = s.surfaces[a["expect"]]
            if not s.result or observed_ref != s.result or geometry_rev != s.geometry_rev:
                raise StaleView("target", "STALE_OR_UNVERIFIED", "expect")
            freshness.check_age(s)
            view_args = a | {"expect": observed_ref}
        self.check_view(s, f, view_args, restore=restore)
        if step == "activate_window" and a["hwnd"] != s.native["hwnd"]:
            raise ValueError("TARGET_CHANGED")
        async with self.admission(f, s, physical=not web, restore=restore) as permit:
            if surface is not None:
                # A queued writer must not inherit a newer observation or a
                # sibling's view after this one-shot selection was consumed.
                if a["expect"] not in s.surfaces or observed_ref != s.result or geometry_rev != s.geometry_rev:
                    raise StaleView("target", "STALE_OR_UNVERIFIED", "expect")
                freshness.check_age(s)
            if not web and a.get("focus_policy") in ("keep_background", "require_focused"):
                # Neither UIA control action has a verified background write path.
                if step == "activate_window" or (
                    (control_action or step == "sequence") and win32gui.GetForegroundWindow() != s.native["hwnd"]
                ):
                    raise BeforeSend("WINDOW_NOT_FOCUSED")
            if web and step == "sequence":
                return await self.web_sequence(f, a, s, permit, intent)
            if web:
                if "ref" in a and isinstance(s.tab, Hybrid):
                    # Require an observation record in the current target rev (no stale tail-ref reuse),
                    # check observed destinations in O(1), then let the bound adapter check the live node.
                    seen = await self._web_control(s, a, step)
                    if any(a[k] != seen[k] for k in ("href", "form_action") if k in a):
                        raise ValueError("TARGET_CHANGED")
                    if step == "click_ref":
                        a = a | {"href": seen["href"], "form_action": seen["form_action"]}
                        local_click = not seen["href"] and not seen["form_action"] and seen.get("local_control")
                        if s.dom_rev is not None:
                            a = a | {"expected_dom_rev": s.dom_rev}
                    current = s.tab.target_signature()
                elif "ref" in a:
                    current, data = await s.tab.snapshot("dom_interactive")
                    item = next((i for i in data.get("items", []) if i["ref"] == a["ref"]), None)
                    if not item or item.get("disabled"):
                        raise ValueError("STALE")
                    if item.get("relocated") or any(a[k] != item.get(k) for k in ("href", "form_action") if k in a):
                        raise ValueError("TARGET_CHANGED")
                    if step == "click_ref":
                        # Supply both expectations even for older callers; absence can drift too.
                        a = a | {k: item.get(k, "") for k in ("href", "form_action")}
                    current = target_signature(s.tab, current)
                elif step in ("scroll", "activate_tab", "select_tab", "goto", "new_tab") and isinstance(s.tab, Hybrid):
                    current = s.tab.target_signature()
                else:
                    current, data = await s.tab.snapshot()
                    current = target_signature(s.tab, current)
            elif control_action:
                return await self.window_control(f, a, s, permit, intent, restore=restore)
            elif s.observation.get("uia_cursor") or "uia_cursor" in s.observation.get("uia_query", {}):
                raise ValueError("OBSERVE_REQUIRED")
            elif step == "sequence":
                return await self.sequence(f, a, s, permit, intent)
            elif "uia_query" in s.observation:
                observed = await self.read_uia_page(s.uia_target, s.observation["uia_query"])
                # The signature excludes rotating tokens, not pagination risk.
                if observed.get("next_cursor"):
                    raise ValueError("OBSERVE_REQUIRED")
                current = window_signature(observed)
            elif s.dynamic:
                if s.geometry != await self.native.run(lambda: workers.geometry(s.native)):
                    raise StaleView("geometry")
                plan = freshness.prepare(s, a)
                current = s.signature
            else:
                observed = await self.native.run(lambda: workers.inspect_window(s.native, s.observation))
                current = window_signature(observed)
            if current != s.signature:
                raise StaleView("target" if web else window_change(s, observed))
            permit()
            if (
                web
                and step
                in (
                    "scroll",
                    "new_tab",
                    "select_tab",
                    "activate_tab",
                    "close_tab",
                    "goto",
                    "back",
                    "forward",
                    "reload",
                )
                and not a.get("allow_commit")
            ):
                # Browsing has no business receipt. In particular a failed navigation
                # must not create a permanent pending mutation on the previous site.
                signature, action_data = await s.tab.perform(step, a, permit, deadline_ms=f["deadline_ms"])
                self.version(s, signature)
                s.book = digest(["web", s.tab.origin])
                data = self._read_state(s, a) | s.tab.identity() | dict(stage=step)
                if step == "scroll":
                    data.update(action_data.get("scroll", {}))
                if step == "activate_tab":
                    ws = await self._web_window_state_live(s)
                    if ws is not None:
                        data.update(ws, visible=ws["window_visible"])
                    if action_data.get("activation_deferred_reason"):
                        data["activation_deferred_reason"] = action_data["activation_deferred_reason"]
                permit()
                return reply(f, verified="local_action", effect="confirmed", data=data)
            if web and step in ("fill_ref", "select_ref", "select_option") and not a.get("allow_commit"):
                # Pure local DOM edits retain op_id idempotency and OP_CONFLICT checks
                # without creating a receipt=NULL lock or being blocked by unrelated pending writes.
                task = asyncio.current_task()
                self.begin_write(task, op)
                try:
                    permit()
                    signature, action_data = await s.tab.perform(step, a, permit)
                    permit()
                except ValueError as exc:
                    if str(exc) == "SENSITIVE" and not isinstance(exc, BeforeSend):
                        with suppress(MutationBlocked, ValueError):
                            self.reserve(s, a, *intent)
                    raise
                finally:
                    self.end_write(task, op)
                proof = digest([s.book, op, signature])
                row = self.ledger.record_local(*intent, proof, channel="web", owner=s.source)
                out = self.receipt(f, row)
                if isinstance(s.tab, Hybrid):
                    self.version(s, signature)
                    s.book = digest(["web", s.tab.origin])
                    out["data"].update(s.tab.identity(), rev=s.rev, result_ref=s.result)
                if action_data.get("reobserve"):
                    out["data"]["reobserve"] = True
                return out
            before = None
            cancelling = False
            if not web and not s.dynamic:
                if s.modal_parent:
                    await asyncio.to_thread(workers.check_modal, s.modal_parent, s.native)

                    def modal_guard():
                        nonlocal cancelling
                        workers.check_modal(s.modal_parent, s.native)
                        cancelling = (
                            step == "mouse"
                            and workers.cancel_click(s.native, a)
                            or step == "hotkey"
                            and len(a["keys"]) == 1
                            and a["keys"][0].lower() in {"esc", "escape"}
                        )

                    permit.before_write = modal_guard
                if step in ("mouse", "hotkey"):
                    before = await asyncio.to_thread(workers.modal_before, s.native)
            old = self.reserve(s, a, *intent)
            if old:
                return self.receipt(f, old)
            signature = None
            prefix = ""
            meta = {}
            task = asyncio.current_task()
            self.begin_write(task, op)
            try:
                try:
                    permit()
                except ValueError as exc:
                    raise BeforeSend(str(exc)) from exc
                if web:
                    options = {"deadline_ms": f["deadline_ms"]} if step in ("goto", "new_tab") else {}
                    signature, action_data = await s.tab.perform(step, a, permit, **options)
                    commit = a.get("allow_commit")
                    # Reserve before dispatch even for a local click: a lost ACK must never replay.
                    navigation = action_data.get(NAVIGATION) is True
                    if isinstance(s.tab, Hybrid) and not commit:
                        navigation = signature != current
                    if step == "click_ref" and navigation and not strict_business:
                        prefix = "navigation:"
                    elif strict_business or (commit and not local_click):
                        # Browser delivery alone cannot prove a business submission.
                        return self.receipt(f, self.ledger.get(op))
                else:
                    keys = (
                        "text",
                        "action",
                        "x",
                        "y",
                        "x2",
                        "y2",
                        "delta",
                        "coord_space",
                        "scancode",
                        "extended",
                        "duration_ms",
                        "hold_before_ms",
                        "hold_after_ms",
                        "button",
                        "keys",
                        "newline_mode",
                        "focus_policy",
                    )
                    cmd = dict(op=step, sid=f["sid"], op_id=f["op_id"], guard_report=True)
                    cmd.update({k: a[k] for k in keys if k in a})
                    if step == "key_hold" and "key" in a:
                        # Native resolves the focused thread's HKL after binding,
                        # not the coordinator's layout at intent/replay time.
                        key = KEYMAP[canonical_key_name(a["key"])]
                        if key.legacy_scan is None:
                            raise BeforeSend("NOT_SUPPORTED")
                        cmd["key"] = key.name
                    # Standalone aliases and physical Enter must not bypass a
                    # dialog's verified sequence by changing the action kind.
                    if (
                        step == "hotkey"
                        and "Enter" in cmd["keys"]
                        or step == "key_hold"
                        and (
                            cmd.get("key") in ("Enter", "NumPadEnter")
                            or cmd.get("scancode") == KEYMAP["Enter"].scancode
                        )
                    ):
                        if not _ordinary_window(s):
                            raise BeforeSend("MANUAL_ONLY")
                    if surface is not None:
                        cmd["surface"] = surface
                    s.surfaces.clear()
                    if step == "type_text":
                        cmd.setdefault("newline_mode", "reject")
                    limit = max(15000, 5000 + 4 * len(cmd["text"].encode("utf-16-le"))) if step == "type_text" else 8000
                    deadline = min(f["deadline_ms"], tick() + limit)
                    if surface is not None:
                        deadline = min(
                            deadline, s.freshness["captured_t0_ms"] + PROTOCOL["wave7"]["freshness"]["max_age_ms"]
                        )
                    if s.dynamic:
                        # Last check after process creation, immediately before the first pipe byte.
                        def verify_frame():
                            if plan is None:
                                freshness.verify(s, a, workers.inspect_window)
                            else:

                                def check(native, points):
                                    if surface is None:
                                        return workers.check_pointer_target(native, points)
                                    return workers.check_pointer_target(native, points, surface)

                                freshness.verify_proof(s, plan, workers.capture_frame, check)
                                return bool(plan.screen_points and plan.hashes)

                        permit.before_write = verify_frame

                    def send():
                        nonlocal meta
                        try:
                            return self.native.input.send(s.native, cmd, permit, deadline)
                        finally:
                            # A cancelled lease before send() has no metadata.
                            # Never borrow the previous action's switch or stop flags.
                            meta = self.native.input.last_meta

                    try:
                        ok = await self.native.run(send, writing=True)
                    except ValueError as exc:
                        if str(exc) == "SENSITIVE" and not isinstance(exc, BeforeSend):
                            raise _SensitiveAt("input") from exc
                        raise
                    confirmed = (
                        surface is None
                        and s.modal_parent
                        and (meta.get("confirmation") or cancelling and meta.get("paired"))
                    )
                    if not ok and not confirmed:
                        code = self.native.input.last_code or meta.get("code")
                        if (
                            surface is not None
                            or "requested_utf16" in meta
                            or meta.get("first_reason") != "FOCUS"
                            or meta.get("keys_released") is not True
                            or meta.get("global_stop")
                            or meta.get("manual_lock")
                            or meta.get("stop_signalled")
                            or code in {"BUTTON", "STOP", "LOCKED", "HUMAN"}
                        ):
                            raise ValueError("UNVERIFIED")
                        # A modal dialog can take focus before the old window can be inspected.
                        signature = "focus_changed"
                    permit()
                    view = await self.modal_view(
                        s, a, permit, before, rebind=not ok or bool(meta.get("activated")), confirmed=confirmed
                    )
                    if confirmed and not ok and not view.get("dialog_closed"):
                        raise ValueError("UNVERIFIED")
                    if ok:
                        signature = s.signature if "result_ref" in view else "dispatch"
                permit()
                proof = digest([s.book, op, signature])
                if not web and view.get("dialog_closed"):
                    prefix = "dialog_closed:"
                self.ledger.confirm(op, prefix + proof)
            except BeforeSend as exc:
                self.ledger.cancel_unstarted(op, reason=str(exc) or "before_send")
                code = str(exc)
                if not web and (
                    meta.get("activated")
                    or code in {"SENSITIVE", "MANUAL_ONLY", "UIA_REF_STALE"}
                    or not await self._same_window_view(s, f, a, s.uia_target)
                ):
                    s.result = ""
                    s.uia_refs = frozenset()
                meta_fields = {
                    k: meta[k]
                    for k in (
                        *workers.GUARD_FIELDS,
                        "button_time",
                        "stop_signalled",
                        "focus_stage",
                        "stage_reason",
                        "activated",
                        "focus_changed",
                    )
                    if k in meta
                }
                if surface is not None:
                    meta_fields["reobserve"] = True
                if meta.get("activated"):
                    meta_fields.update(self.require_rebind(s))
                if meta.get("global_stop") or code in {"BUTTON", "STOP"}:
                    self.halt()
                    out_code = "BUTTON" if (code == "BUTTON" or meta.get("button_time", 0) > 0) else "STOP"
                    ctrl = self._control_state(f["sid"])
                    return reply(
                        f,
                        "cancelled",
                        out_code,
                        data=ctrl | meta_fields,
                        reason="Request stopped; check session status.",
                    )
                if meta.get("manual_lock") or code in {"LOCKED", "HUMAN", "STALE_LEASE"}:
                    self.pause_foreground()
                    out_code = (
                        code if code in {"LOCKED", "HUMAN", "STALE_LEASE"} else meta.get("first_reason", "CANCELLED")
                    )
                    ctrl = self._control_state(f["sid"])
                    return reply(
                        f,
                        "cancelled",
                        out_code,
                        data=ctrl | meta_fields,
                        reason="Request stopped; check session status.",
                    )
                # SENSITIVE, MANUAL_ONLY, LEASE_REVOKED etc. must reach dispatch() / handle() after leaving gate.observe().
                if code == "SENSITIVE":
                    raise _SensitiveAt("before_send") from exc
                if code in {
                    "MANUAL_ONLY",
                    "LEASE_REVOKED",
                    "CONFIRM_REQUIRED",
                    "CONFIRM_TIMEOUT",
                    "NATIVE_V2_REQUIRED",
                    "UNSAFE_URL",
                    "NOT_CLEARED",
                }:
                    raise
                if meta_fields and (code != "TARGET_REGION_CHANGED" or meta.get("activated")):
                    ctrl = self._control_state(f["sid"])
                    return reply(
                        f,
                        "cancelled",
                        code if code.isidentifier() and code.isupper() else "INPUT_UNAVAILABLE",
                        data=ctrl | meta_fields,
                    )
                if code == "TARGET_REGION_CHANGED" and meta.get("stage_reason"):
                    exc._stage_reason = meta["stage_reason"]
                raise
            except Blocked as exc:
                if exc.code == "SENSITIVE":
                    raise ValueError("SENSITIVE") from exc
                return reply(
                    f,
                    "needs_user_action",
                    exc.code,
                    reason=exc.step,
                    effect="possibly_written",
                    data=self._control_state(f["sid"], pending_op=ref(op)),
                    resume_check="session.reconcile",
                )
            except (Exception, asyncio.CancelledError) as exc:
                if isinstance(exc, ValueError) and str(exc) == "SENSITIVE":
                    # Unwind observe() immediately: handle() freezes all readers
                    # and returns this intent's receipt without replaying the send.
                    raise
                if not web:
                    s.result = ""
                    if meta.get("global_stop") or self.native.input.last_code in {"BUTTON", "STOP"}:
                        self.halt()
                    elif meta.get("manual_lock") or self.native.input.last_code in {"HUMAN", "LOCKED"}:
                        self.pause_foreground()
                    if not self.native.input.cleared:
                        self.halt()
            finally:
                self.end_write(task, op)
                if not web and "stage" in meta:
                    if len(self._guard_reports) >= 256:
                        self._guard_reports.pop(next(iter(self._guard_reports)))
                    self._guard_reports[op] = {k: meta[k] for k in workers.GUARD_FIELDS if k in meta}
            out = self.receipt(f, self.ledger.get(op))
            if meta.get("activated"):
                out["data"].update(activated=True, focus_changed=True)
                if not s.rebind:
                    out["data"].update(self.require_rebind(s))
            if web and out["status"] == "done" and isinstance(s.tab, Hybrid):
                self.version(s, signature)
                s.book = digest(["web", s.tab.origin])
                if step == "click_ref" and action_data.get("dom_changed"):
                    s.result = uid()
                    s.ref_targets.clear()
                    out["data"]["dom_changed"] = True
                if action_data.get("dom_rev") is not None:
                    s.dom_rev = action_data["dom_rev"]
                    out["data"]["dom_rev"] = s.dom_rev
                if action_data.get("reobserve"):
                    out["data"]["reobserve"] = True
                out["data"].update(s.tab.identity(), rev=s.rev, result_ref=s.result)
                if step == "scroll":
                    out["data"].update(action_data.get("scroll", {}))
            if not web and out["status"] == "done":
                out["data"].update(view)
                if "timing_ms" in meta:
                    out["data"]["timing_ms"] = meta["timing_ms"]
                if signature == "focus_changed":
                    out["data"].update(first_reason="FOCUS", keys_released=True, focus_changed=True)
            if surface is not None:
                out["data"]["reobserve"] = True
            if not web and step == "type_text":
                for key in ("requested_utf16", "verified_utf16"):
                    if key in meta:
                        out["data"][key] = meta[key]
            if not web and out["status"] == "unknown":
                out["data"].update(reobserve=True, rebind=s.rebind)
                for key in ("first_reason", "button_time", "stop_signalled", "keys_released"):
                    if key in meta:
                        out["data"][key] = meta[key]
            return out

    async def credential(self, f, a):
        s = self.sessions.get(f["sid"])
        if (
            not s
            or s.target not in ("web", "window")
            or self.gate.frozen
            or s.busy.locked()
            or (s.target == "web") != ("hwnd" in a)
        ):
            raise ValueError("MANUAL_ONLY")
        if s.target == "web" and not s.tab.origin.startswith("https://"):
            raise Blocked("CREDENTIAL_HTTPS_REQUIRED", "HTTPS is required.")
        intent = self.intent(s, f, a)
        old = self.ledger.replay(*intent, owner=s.source)
        if old:
            return self.receipt(f, old)
        self.check_view(s, f, a)
        await self._require_v2()
        alias = a["alias"].removeprefix("cred://")
        if not s.tab and (
            "ref" in a
            or Path(s.native["exe_path"]).name.lower() in {"msedge.exe", "chrome.exe", "firefox.exe", "brave.exe"}
        ):
            raise ValueError("MANUAL_ONLY")
        await self._ensure_panel(s)
        async with s.busy, self.admission(f, s, physical=True, credential=True) as check:
            if s.tab:
                with self.gate.observe():
                    signature, data = await s.tab.snapshot()
                    if target_signature(s.tab, signature) != s.signature or not data["sensitive"]:
                        raise ValueError("STALE")
                    epoch = s.tab.epoch
                    if "ref" in a:
                        with self.lease.take(f["rid"], f["deadline_ms"]) as focus_permit:
                            check()
                            await s.tab.focus_password(a["ref"], data["items"])
                            focus_permit()
                            if epoch != s.tab.epoch:
                                raise ValueError("TARGET_CHANGED")
            generation = await self._freeze_sensitive(f, s, "credential")
            token = None
            try:
                with self.lease.take(f["rid"], f["deadline_ms"]) as permit:
                    target = s.native or await self.native.run(lambda: workers.bind_window(a["hwnd"]))
                    expected = s.tab.origin if s.tab else target["exe_path"]
                    if s.tab:
                        await s.tab.password_focus(target)
                        if s.tab.epoch != epoch:
                            raise ValueError("TARGET_CHANGED")
                    permit()
                    token = await self.native.run(lambda: workers.confirm(alias, expected, f["deadline_ms"]))
                    if s.tab:
                        await s.tab.password_focus(target)

                    def final_check():
                        check()
                        permit()
                        if s.tab and s.tab.epoch != epoch:
                            raise ValueError("TARGET_CHANGED")

                    final_check()
                    old = self.reserve(s, a, *intent)
                    if old:
                        return self.receipt(f, old)
                    task = asyncio.current_task()
                    op = intent[0]
                    self.begin_write(task, op)
                    try:
                        cmd = dict(
                            op=CREDENTIAL,
                            focus_policy="require_focused",
                            sid=f["sid"],
                            op_id=f["op_id"],
                            alias=alias,
                            expected_target=expected,
                            confirm_token=token,
                        )
                        ok = await self.native.run(
                            lambda: self.native.input.send(target, cmd, final_check, f["deadline_ms"]),
                            writing=True,
                        )
                        permit()
                        if ok:
                            self.ledger.confirm(intent[0], digest([intent[0], "native_cleared"]))
                    except BeforeSend as exc:
                        self.ledger.cancel_unstarted(intent[0], reason=str(exc) or "before_send")
                        raise
                    except (Exception, asyncio.CancelledError):
                        if not self.native.input.cleared:
                            self.halt()
                    finally:
                        self.end_write(task, op)
                    return self.receipt(f, self.ledger.get(intent[0]))
            finally:
                # Only a completed freeze followed by a proven pre-token failure is reversible.
                if token is None:
                    self._leave_sensitive(generation)

    async def _reconcile_sensitive(self, f, row, owner):
        # No unscoped provider reads. Only the original desktop intent (or
        # its opaque pending ref) can stand in for the lost session id.
        w = self._frozen_window
        if (
            not w
            or not owner
            or (row["op"], row["book"], owner) != (w.op, w.book, w.source)
            or self.ledger.state(row)[0] != "desktop"
        ):
            raise ValueError("SENSITIVE")
        return await self.close_sensitive(f, row)

    def _check_clearance(self, s):
        native = self.native
        if (
            self.gate.readers
            or native.jobs
            or self.writers
            or native.input.active
            or not native.released
            or s
            and s.busy.locked()
        ):
            raise ValueError("NOT_CLEARED")
        w = self._frozen_window
        if w:
            readonly_observe = w.op is None and not w.credential
            if (
                s
                and (s.source != w.source or s.book != w.book)
                or w.op in self.inflight
                or (not readonly_observe and _alive(w.hwnd) is not False)
                or w.candidate
                and _alive(w.candidate) is not False
            ):
                raise ValueError("NOT_CLEARED")
        elif not s or s.target != "web" or not s.tab:
            raise ValueError("NOT_CLEARED")
        if not native.input.cleared:
            # Only after verified destruction and quiescence. A credential
            # operation also requires its own explicit field-clear receipt.
            if not w or w.credential or not (self._watchdog_released or self._verified_release(native.stop())):
                raise ValueError("NOT_CLEARED")
            native.input.cleared = True

    async def close_sensitive(self, f, row=None):
        # A successful native fill does not mean the field has disappeared.
        if self._freeze_lock.locked():
            raise ValueError("NOT_CLEARED")
        async with self._freeze_lock:
            sid = self.sensitive_owner
            s = self.sessions.get(sid)
            self._check_clearance(s)
            generation = self.gate.ack
            if generation is None:
                # A transient failure to drain must not strand the daemon.
                # Obtain a fresh interrupt + all channel ACKs, never forge one.
                try:
                    generation = await self.gate.freeze()
                except (TimeoutError, ValueError):
                    raise ValueError("NOT_CLEARED") from None
                self._check_clearance(s)
            if generation != self.gate.generation:
                raise ValueError("NOT_CLEARED")
            if s and (s.tab or s.release):
                if not await self._release_session_resources(s, deadline=time.monotonic() + 3.0):
                    raise ValueError("NOT_CLEARED")
            if row:
                result = await self.reconcile(f, row)
                if result["code"] not in ("ACKNOWLEDGED_STALE", "CANCELLED_NOT_SENT"):
                    raise ValueError("NOT_CLEARED")
            else:
                result = reply(f, verified="closed")
            self._check_clearance(s)
            self._leave_sensitive(generation)
            self.sessions.pop(sid, None)
            self.arbiter.drop(sid)
            await self._sync_panel()
            result["data"]["sensitive_frozen"] = False
            return result

    def receipt(self, f, row):
        out = self._receipt(f, row)
        if row["stage"].startswith("v2:sequence:"):
            info = self.ledger.sequence_outcome(row["op"])
            if not f.get("sid"):
                info.pop("result_ref", None)
            out["data"].update(info, stage="sequence", rollback=False)
            if info.get("stateful_edit") and out["last_verified"] == "local_action":
                out["last_verified"] = "dispatch"
            if info.get("stop_reason") and row["receipt"] and not row["receipt"].startswith("acknowledged:"):
                out.update(status="cancelled", code=info["stop_reason"])
        if (row.get("receipt") or "").startswith("dialog_closed:") or out["data"].get("dialog_closed"):
            out.update(last_verified="dialog_closed")
            out["data"]["dialog_closed"] = True
        channel, business = self.ledger.state(row)
        receipt = row.get("receipt") or ""
        if channel == "web" and not receipt and out["code"] == "UNVERIFIED":
            out["data"].update(block_channel="web", reconcile_supported=False)
            out["reason"] = "The browser action is unconfirmed. Do not repeat it."
            out["resume_check"] = "winpilot.cli.ack_pending"
            pending_ref = out["data"].get("pending_op", ref(row["op"]))
            out["user_steps"] = [
                f"Check the outcome manually before acknowledging {pending_ref}.",
            ]
        if receipt.startswith("navigation:"):
            out["last_verified"] = "navigation"
        if receipt.startswith("acknowledged:"):
            transport = "unknown"
            business = "unknown"
        elif receipt.startswith("cancelled_not_sent:"):
            transport = "not_sent"
            business = "unknown"
        else:
            transport = out["data"].get("dispatch_state", "resolved" if receipt else "unknown")
            if not receipt and row["op"] in self.inflight and self.inflight[row["op"]] is not asyncio.current_task():
                transport = "sent_pending"
            if out["code"] == "BUSY":
                transport = "not_sent"
        out["data"].update(transport_state=transport, business_result=business)
        report = self._guard_reports.get(row["op"])
        if report and not receipt.startswith("acknowledged:"):
            out["data"].update(report)
            if report.get("focus_only"):
                out["data"]["reobserve"] = True
                if out["status"] == "done":
                    out["last_verified"] = "focus_acquired" if report.get("focus_acquired") else "dispatch"
            if out["status"] == "done" and "text_state" in report:
                out["last_verified"] = "readback" if report["text_state"] == "verified" else "dispatch"
        return out

    def _receipt(self, f, row):
        receipt = row.get("receipt") or ""
        if not receipt:
            pending_ref = ref(row["op"])
            lock = {}
            return reply(
                f,
                "unknown",
                "UNVERIFIED",
                verified="intent",
                data=self._control_state(f.get("sid"), pending_op=pending_ref) | lock,
            )
        if receipt.startswith("acknowledged:"):
            stage_name = (
                row["stage"].split(":")[1]
                if row["stage"].startswith("v2:")
                else "type_text"
                if row["stage"].startswith("type_text:")
                else row["stage"]
            )
            return reply(
                f,
                "done",
                "ACKNOWLEDGED_STALE",
                verified="",
                effect="acknowledged_stale",
                evidence_ref=receipt,
                data=dict(stage=stage_name, original=ref(row["op"]), archived=True),
            )
        if receipt.startswith("cancelled_not_sent:"):
            stage_name = (
                row["stage"].split(":")[1]
                if row["stage"].startswith("v2:")
                else "type_text"
                if row["stage"].startswith("type_text:")
                else row["stage"]
            )
            return reply(
                f,
                "cancelled",
                "CANCELLED_NOT_SENT",
                verified="",
                effect="none",
                evidence_ref=receipt,
                data=dict(stage=stage_name, original=ref(row["op"]), sent=False),
            )
        if row["stage"].startswith("v2:"):
            return reply(
                f,
                verified="local_action",
                effect="confirmed",
                evidence_ref=receipt,
                data=dict(stage=row["stage"].split(":")[1], original=ref(row["op"])),
            )
        if row["stage"].startswith("type_text:"):
            return reply(
                f,
                verified="readback",
                effect="confirmed",
                evidence_ref=receipt,
                data=dict(stage="type_text", original=ref(row["op"])),
            )
        return reply(
            f,
            verified="readback",
            effect="confirmed",
            evidence_ref=receipt,
            data=dict(stage=row["stage"], records=1, count=1000, original=ref(row["op"])),
        )

    async def desktop_readback(self, row):
        # A native_editor append requires its own EDIT readback. An idle
        # InputV2 worker says nothing about that separate writer.
        if (
            row["stage"].startswith("type_text:")
            or row["receipt"]
            or row["op"] in self.inflight
            or self.native.input.active
            or not self.native.input.cleared
        ):
            return None
        return dict(op=row["op"], snapshot=row["snapshot"], ack=True, business_result="unknown")

    async def reconcile(self, f, row):
        receipt = row.get("receipt") or ""
        if receipt.startswith(("acknowledged:", "cancelled_not_sent:")):
            return self.receipt(f, self.ledger.get(row["op"]) or row)
        channel, _ = self.ledger.state(row)
        proof = await self.reconcilers.read(channel, row)
        if proof:
            if row["receipt"]:
                self.ledger.record_business(row["op"], proof[1])
            elif channel == "desktop" and proof[1] == "unknown":
                # Bind the ACK even for legacy rows without mutation_result. Never claim delivery.
                token = "acknowledged:" + proof[0]
                ack = Readback(row["op"], row["snapshot"], row["content"], channel, "unknown", token)
                self.ledger.confirm(row["op"], token, business=ack)
            elif proof[1] != "unknown":
                self.ledger.confirm(row["op"], proof[0], business=proof[1])
        return self.receipt(f, self.ledger.get(row["op"]) or row)

    async def lab_readback(self, row):
        if not self.lab or row["stage"] not in ("draft", "submit"):
            return None
        site = self.lab.site(row["book"], "normal")
        try:
            http = await self.direct.client()
            r = await http.get(site + "read/" + row["stage"])
            r.raise_for_status()
            if json_size(r.headers) != len(r.content):
                raise Gap("readback")
            proof = evidence(decode(r.content)["records"], row)
            return dict(
                op=row["op"],
                snapshot=row["snapshot"],
                ack=True,
                business_result="confirmed",
                content=row["content"],
                evidence=proof,
            )
        finally:
            self.lab.revoke(site)

    async def act(self, f, a, s):
        stage = a["steps"][0]
        if stage not in ("draft", "submit", "type_text"):
            raise ValueError("ACT")
        native = s.native is not None
        if native != (stage == "type_text") or (not native and (not s.tab or not s.rows)):
            raise ValueError("STALE_OR_UNVERIFIED")
        self.check_reference(s, f, a, s.result)
        if (stage == "submit") != a.get("allow_commit", False) or f["op_id"].startswith("ref_"):
            raise ValueError("AUTHORIZATION")
        if native:
            if a.get("newline_mode", "reject") != "reject":
                raise ValueError("NATIVE_V2_REQUIRED")
            await self._require_native()
        else:
            s.tab.guard()
        op = digest(f["op_id"])
        content = digest(a["text"] if native else s.rows)
        async with self.admission(f, s, physical=native) as permit:
            if native:
                # One confirmed append per observation. The pending lock stays
                # editor-wide, including across fresh observations and sessions.
                stage = "type_text:" + digest(s.result)
                # A replay returns the original receipt even if the editor
                # disappeared. Neither a readback nor a new intent is needed.
                old = self.ledger.replay(op, s.book, stage, content, s.rev)
                if old:
                    return self.receipt(f, old)
                expected = await self.native.run(lambda: editor_digest(s.native, a["text"]))
                permit()
            old = self.reserve(s, a, op, s.book, stage, content, s.rev)
            if old:
                return self.receipt(f, old)
            task = asyncio.current_task()
            self.begin_write(task, op)
            try:
                if native:
                    result, actual = await self.native.run(
                        lambda: self.native.write(s.native, a["text"], f["deadline_ms"], permit), writing=True
                    )
                    code = workers.normalize_native_code(error_code(result))
                    button_time = workers._button_timestamp(result)
                    if (
                        not self.native.released
                        or code in {"BUTTON", "STOP"}
                        or button_time > 0
                        or result.get("signalled") is True
                    ):
                        self.halt()
                    elif code in {"HUMAN", "LOCKED"} or result.get("manual") is True:
                        self.pause_foreground()
                    if actual is not None and actual == expected:
                        self.ledger.confirm(op, digest([s.book, op, actual]))
                    out = self.receipt(f, self.ledger.get(op))
                    out["data"]["native"] = {"code": error_code(result)} | {
                        k: result[k]
                        for k in ("state", "t1", "release_error", "downs", "ups")
                        if type(result.get(k)) is int
                    }
                    return out
                record = dict(book=s.book, stage=stage, op=op, snapshot="v1", rows=s.rows)
                await s.tab.save(record, permit)
                permit()
                proof = await s.tab.reopen(self.ledger.get(op))
                s.tab.guard()
                self.ledger.confirm(op, proof)
            except BeforeSend as exc:
                self.ledger.cancel_unstarted(op, reason=str(exc) or "before_send")
                raise
            except (Exception, asyncio.CancelledError):
                # Once dispatched, neither a stop nor a lost reply can clear intent.
                if native and not self.native.released:
                    self.halt()
                return self.receipt(f, self.ledger.get(op))
            finally:
                self.end_write(task, op)
            return self.receipt(f, self.ledger.get(op))
