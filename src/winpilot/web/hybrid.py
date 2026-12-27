"""Browser-native work profiles; no user scripts, cookies or raw diagnostic payloads."""

import asyncio
import base64
from collections import deque
from contextlib import suppress
import ctypes
from hashlib import sha256
from importlib.resources import files
import inspect
import ipaddress
import json
from pathlib import Path
import time
from urllib.parse import parse_qs, urlsplit

from winpilot.contract.content import annotate_image_meta, prepare_web_screenshot
from winpilot.contract.schema import BeforeSend, tick
from winpilot.core import workers
from winpilot.web.ax_diff import compute_ax_diff
from winpilot.web.diagnostics import Diagnostics
from winpilot.web.records import Records, table, view_hash
from winpilot.web.static import Blocked, MAX_BYTES, canonical, public_host
from winpilot.web.tabs import TabRegistry
from winpilot.web.verify import digest


MAX_FRAMES = 16


def _monitor_dip_rects():
    """Return monitor bounds aligned to Chromium DIP coordinates."""
    try:
        import win32api

        monitors = win32api.EnumDisplayMonitors()
    except Exception:
        return []
    awareness = 0
    try:
        u32 = ctypes.windll.user32
        ctx = u32.GetThreadDpiAwarenessContext()
        awareness = int(u32.GetAwarenessFromDpiAwarenessContext(ctx))
    except Exception:
        awareness = 0
    rects = []
    shcore = None
    if awareness in (1, 2):
        with suppress(Exception):
            shcore = ctypes.windll.shcore
    for hmon, _hdc, rect in monitors:
        left, top, right, bottom = rect
        if awareness in (1, 2) and shcore is not None:
            dx = ctypes.c_uint(96)
            dy = ctypes.c_uint(96)
            with suppress(Exception):
                if (
                    shcore.GetDpiForMonitor(ctypes.c_void_p(int(hmon)), 0, ctypes.byref(dx), ctypes.byref(dy))
                    == 0
                ):
                    sx = max(1.0, dx.value / 96.0)
                    sy = max(1.0, dy.value / 96.0)
                    left, top, right, bottom = left / sx, top / sy, right / sx, bottom / sy
        rects.append((left, top, right, bottom))
    return rects


def _rect_on_screen(bounds):
    if not isinstance(bounds, dict):
        return False
    w = bounds.get("width", 0)
    h = bounds.get("height", 0)
    if not (isinstance(w, (int, float)) and isinstance(h, (int, float)) and w > 0 and h > 0):
        return False
    left = bounds.get("left", 0)
    top = bounds.get("top", 0)
    right = left + w
    bottom = top + h
    rects = _monitor_dip_rects()
    if not rects:
        return left > -10000 and top > -10000
    for ml, mt, mr, mb in rects:
        if min(right, mr) - max(left, ml) > 8 and min(bottom, mb) - max(top, mt) > 8:
            return True
    return False


def _foreground_pid():
    try:
        import win32gui
        import win32process

        hwnd = win32gui.GetForegroundWindow()
        if not hwnd or ctypes.windll.user32.IsIconic(ctypes.c_void_p(hwnd)):
            return None
        _, pid = win32process.GetWindowThreadProcessId(hwnd)
        return pid if isinstance(pid, int) and pid > 0 else None
    except Exception:
        return None


def _norm_nav_url(url):
    base = (url or "").split("#", 1)[0]
    parts = urlsplit(base)
    path = parts.path.rstrip("/") or "/"
    return parts.scheme, parts.netloc, path, parts.query


def _filter_items_py(items, flt):
    if not isinstance(flt, dict):
        return items
    tags = {s.lower() for s in flt["tags"]} if flt.get("tags") else None
    roles = {s.lower() for s in flt["roles"]} if flt.get("roles") else None
    needle = (flt.get("contains") or "").lower()
    out = []
    for it in items:
        if tags and str(it.get("tag") or it.get("type") or "").lower() not in tags:
            continue
        if roles:
            vals = {
                str(it.get("role") or "").lower(),
                str(it.get("type") or "").lower(),
                str(it.get("tag") or "").lower(),
            }
            if not (vals & roles):
                continue
        if needle:
            hay = " ".join(
                str(it.get(k) or "")
                for k in ("name", "placeholder", "href", "form_action", "role", "type", "tag")
            ).lower()
            if needle not in hay:
                continue
        out.append(it)
    return out


async def check_url(url):
    host = urlsplit(canonical(url)).hostname
    try:
        local = not ipaddress.ip_address(host).is_global
    except ValueError:
        local = "." not in host or host.endswith((".local", ".localhost", ".internal"))
    if local:
        await public_host(url)
    return local


def local_files(paths):
    result = []
    for name in paths:
        p = Path(name)
        if (
            not p.is_absolute()
            or len(p.drive) != 2
            or ":" in name[2:]
            or "\0" in name
            or any(x.is_symlink() or x.is_junction() for x in (p, *p.parents))
            or not p.is_file()
        ):
            raise BeforeSend("LOCAL_FILE_REQUIRED")
        result.append(str(p.resolve(strict=True)))
    return result


# Python-only marker: no field in page-supplied snapshot JSON can assert a receipt.
NAVIGATION = object()

INTERACTIVE = "a[href],button,input:not([type=hidden]),textarea,select,[role=button],[contenteditable]:not([contenteditable=false])"
VISIBLE = """e=>!!e.getClientRects().length && getComputedStyle(e).visibility==='visible'
    && (!e.checkVisibility || e.checkVisibility({opacityProperty:true,visibilityProperty:true}))"""
SECRET = r"""e=>e.matches('input[type=password]') ||
    /(?:^|\s)(?:(?:current-|new-)?password|one-time-code|cc-[\w-]+)(?:\s|$)/i.test(e.getAttribute('autocomplete')||'')"""

PAGER = files("winpilot.resources").joinpath("pager.js").read_text("utf-8")
RESOLVE_LINK = r"""(raw, base=document.baseURI || location.href)=>{
    if (!raw) return '';
    try {
      const u=new URL(raw, base);
      u.username=u.password='';
      return u.href;
    } catch { return ''; }
}"""
FORM_ACTION = r"""(e, resolveLink)=>{
    if (!e.form || !['submit','image'].includes(e.type)) return {url:'', invalid:false};
    const formGet = Object.getOwnPropertyDescriptor(HTMLFormElement.prototype, 'action')?.get;
    const ctrlProto = e.localName === 'input' ? HTMLInputElement.prototype : HTMLButtonElement.prototype;
    const ctrlGet = Object.getOwnPropertyDescriptor(ctrlProto, 'formAction')?.get;
    const raw = e.hasAttribute('formaction')
      ? (ctrlGet ? ctrlGet.call(e) : e.formAction)
      : (formGet ? formGet.call(e.form) : e.form.action);
    const shown = resolveLink(raw);
    return {url:shown, invalid:!!raw && !shown};
}"""
SCROLL_POSITION = r"""() => {
    const root = document.scrollingElement || document.documentElement;
    const max_scroll_y = Math.max(0, root.scrollHeight - root.clientHeight);
    return {scroll_x:scrollX, scroll_y:scrollY, max_scroll_y,
      at_top:scrollY <= 0, at_bottom:Math.ceil(scrollY) >= max_scroll_y};
  }"""

LIGHT_OPEN = r"""() => {
  const h1 = (document.querySelector('h1')?.innerText || '').trim().slice(0, 160);
  return {
    title: document.title,
    active: !document.hidden,
    status: document.readyState === 'complete' ? 'complete' : 'loading',
    ...(h1 ? {h1} : {}),
  };
}"""

DOM_REV_SCRIPT = (
    PAGER
    + r"""
return winPilotDomState().rev;
"""
)

SETTLE_CLICK_SCRIPT = (
    PAGER
    + r"""
return await winPilotSettleAfterClick(beforeRev);
"""
)

SNAPSHOT = (
    r"""async ([sel,mode,recipe,view={}])=>{
 """
    + PAGER
    + r"""
 const visible="""
    + VISIBLE
    + r""";
 const text=e=>(e?.innerText||'').trim();
 const state=view.nodes;
 const domState=winPilotDomState();
 const data={title:document.title, active:!document.hidden,
             status:document.readyState==='complete'?'complete':'loading',
             dom_rev:domState.rev};
 if(mode==='article'){
   const mainEl=document.querySelector('article,main');
   let bodyText=mainEl ? winPilotDeepText(mainEl).trim() : '';
   const hasExternalDialog=mainEl && Array.from(document.querySelectorAll('[role="dialog"],dialog[open]')).some(
     d=>visible(d) && !mainEl.contains(d));
   if(!bodyText || hasExternalDialog) bodyText=winPilotDeepText(document.body).trim();
   if(view.raw) return {...data, text:bodyText};
   const part=await winPilotPage(bodyText,mode,view,state.snapshots);
   if(part.error) return part;
   part.article.title=data.title;
   return {...data,...part};
 }
 const password="""
    + SECRET
    + r""";
 if(mode==='dom_interactive' || mode==='ax_diff'){
   const resolveTarget="""
    + RESOLVE_LINK
    + r""";
   const formAction="""
    + FORM_ACTION
    + r""";
   const controls=winPilotControls(sel,visible);
   if(typeof view.startRef==='number' && view.startRef>state.next) state.next=view.startRef;
   state.current.clear();
   const allItems=controls.map(e=>{
     if(!state.ids.has(e)) state.ids.set(e,'@e'+(++state.next));
     const ref=state.ids.get(e);
     state.current.set(ref,e);
     const item={ref,tag:e.localName,type:e.type||'',
       name:(winPilotLabel(e)||e.name||'').slice(0,160)};
     if(e.placeholder) item.placeholder=e.placeholder.slice(0,160);
     const role=winPilotRole(e);
     if(role) item.role=role;
     const checked=winPilotChecked(e);
     if(checked!==undefined) item.checked=checked;
     if(!!e.disabled || e.getAttribute("aria-disabled")==="true") item.disabled=true;
     if(e.matches('a[href]')) {
       const h=resolveTarget(e.href);
       if(h) item.href=h;
     }
     const fa=formAction(e,resolveTarget).url;
     if(fa) item.form_action=fa;
     return item;
   });
   const sensitive=controls.some(password);
   if(view.raw){
     return {...data, items:allItems, nextRef:state.next, sensitive,
       focused_ref:state.ids.get(document.activeElement)||null,
       selected_text:sensitive?'':String(window.getSelection()||'').trim().slice(0,512)};
   }
   const filtered=view.filter ? winPilotFilterItems(allItems,view.filter) : allItems;
   const part=mode==='ax_diff'
     ? {items:allItems, total:allItems.length, total_known:true, returned:allItems.length, truncated:false, next_cursor:null}
     : await winPilotPage(filtered,mode,view,state.snapshots);
   if(part.error) return part;
   if(view.ax_diff || mode==='ax_diff'){
     data.focused_ref=state.ids.get(document.activeElement)||null;
     data.selected_text=sensitive?'':String(window.getSelection()||'').trim().slice(0,512);
   }
   return {...data,...part,nextRef:state.next,sensitive,controls_total:allItems.length,
           controls_truncated:part.returned<part.total,
           ...(part.items.length!==allItems.length || view.filter ? {_full_items:allItems} : {})};
 }
 if(mode==='table'){
   const tables=Array.from(document.querySelectorAll('table')).filter(visible);
   data.virtual_grid_detected=tables.length ?
     tables.some(t=>t.matches('[role="grid"]') || Number(t.getAttribute('aria-rowcount'))>t.rows.length) :
     !!document.querySelector('[role="grid"],[role="table"],[role="row"]');
   const {index=0,limit=80}=view;
   data.table_counts=tables.map((t,index)=>({index,rows:t.rows.length,
     columns:Array.from(t.rows).reduce((n,r)=>Math.max(n,r.cells.length),0)}));
   if(!tables.length) data.mounted_rows=document.querySelectorAll('[role="row"]').length;
   const selected=tables[index];
   const rows=selected ? Array.from(selected.rows,r=>Array.from(r.cells,c=>visible(c)?text(c):null)) : [];
   const effView=view.filter ? {...view, cursor:0, limit:Math.max(rows.length, 1)} : {...view, limit};
   const part=await winPilotPage(rows,mode,effView,state.snapshots);
   if(part.error) return part;
   data.snapshot_id=part.snapshot_id;
   data.tables=selected ? [part.items] : [];
 }
 if(mode==='records' && recipe){
   const read=e=>{
     if(!e || !visible(e)) return null;
     if(password(e) || Array.from(e.querySelectorAll('input,textarea,select')).some(password)){
       data.secret=true;
       return null;
     }
     return !e.closest('script,style,template,textarea,select,input') &&
       !e.querySelector('textarea,select,input') ? text(e) : null;
   };
   const fields=Object.keys(recipe.columns);
   try{
     if(recipe.selector){
       data.dom=Array.from(document.querySelectorAll(recipe.selector)).filter(visible).map(
         row=>Object.fromEntries(fields.map(k=>[k,read(row.querySelector(recipe.columns[k]))])));
     }else{
       const t=Array.from(document.querySelectorAll('table')).filter(visible)[view.index];
       if(!t && view.index) return {table_error:true};
       const rows=t?Array.from(t.rows).filter(visible):[];
       const names=rows.length?Array.from(rows.shift().cells,read):[];
       data.dom=rows.map(row=>Object.fromEntries(fields.map(k=>[k,read(row.cells[names.indexOf(k)])])));
     }
   }catch{return {selector_error:true}}
 }
 return data
}"""
)


# Inspect only the prospective activation target and its submission context.
# A page title, article, hidden field or unrelated link is not an instruction.
TARGET = (
    r"""(node, args)=>{
 const raw=args.steps?.[0]==='click_xy'?document.elementFromPoint(args.x,args.y):
           args.steps?.[0]==='press'?document.activeElement:node;
 if(!raw?.isConnected) return {stale:true};
 const e=raw.closest('button,a,input,select,textarea,[role=button],[role=radio],[role=checkbox],[role=switch],[role=option],[contenteditable],label')||raw;
 const resolveLink="""
    + RESOLVE_LINK
    + r""";
 const formAction="""
    + FORM_ACTION
    + r""";
 const secret="""
    + SECRET
    + r""";
 if(args.steps?.[0]==='press' && args.key==='Enter' &&
    (secret(e) || (e.form && Array.from(e.form.elements).some(secret)))) return {manual:true};
 const fa=formAction(e,resolveLink);
 const hrefRaw=e.matches('a[href]')?e.href:'';
 const href=resolveLink(hrefRaw);
 const method=fa.url && (e.hasAttribute("formmethod") ? e.formMethod :
   Object.getOwnPropertyDescriptor(HTMLFormElement.prototype,"method").get.call(e.form));
 const allFields=method==="get" ? Array.from(e.form.elements).filter(
   x=>x.matches("input:enabled:not([type=hidden]):not([type=submit]):not([type=button]):not([type=image]):not([type=reset]),textarea:enabled,select:enabled")) : [];
 const safeGet=allFields.length>0 && allFields.every(
   x=>x.localName==="select" || x.localName==="textarea" ||
      ["search","text","email","tel","url","number","radio","checkbox",""].includes(x.type));
 const queryFields=safeGet ? allFields.map(x=>x.name).filter(Boolean) : [];
 return {popup:e.matches('a[target="_blank" i]:not([download])') ||
   /window\.open\s*\(/.test(e.getAttribute('onclick')||''),
   queryField:queryFields[0]||undefined, queryFields,
   link:!!href && !e.hasAttribute("download"),
   href, form_action:fa.url, invalid:fa.invalid || (!!hrefRaw && !href)};
}"""
)


def paginate(data, args):
    if "snapshot_id" in data:
        return
    article = data["mode"] == "article"
    source = data["article"]["text"] if article else data["items"]
    cursor = args.get("cursor", 0)
    limit = args.get("limit")
    if article:
        # Cursor and explicit limits count Unicode characters; compact's byte cap
        # must never split a UTF-8 character. Keep even a large request pipe-safe.
        total = data["article"]["characters"] = len(source)
        chunk = source[cursor : cursor + min(limit or 6000, 120000)]
        if args.get("compact") and limit is None:
            chunk = chunk.encode()[:3072].decode(errors="ignore")
        data["article"]["text"] = chunk
    else:
        total = len(source)
        chunk = source[cursor : cursor + min(limit or (20 if args.get("compact") else 200), 999)]
        data["items"] = chunk
    end = cursor + len(chunk)
    data.update(
        total=total, returned=len(chunk), truncated=end < total, next_cursor=end if end < total else None
    )


class Hybrid:
    def __init__(self, ctx, url, gate, *, web_profile_mode="strict"):
        self.ctx, self.url, self.gate = ctx, url, gate
        self.origin = canonical(url)
        self.web_profile_mode = web_profile_mode
        self.view_digest = ""
        self.page = self.nodes = None
        self.frame_nodes = {}
        self.ref_frames = {}
        self._multi_snapshots = {}
        self.recent = deque(maxlen=32)
        self._last_delivered_items = None
        self._baselines = {}
        self.epoch = self.next_ref = 0
        self.mode = "dom_interactive"
        self.permit = None
        self.business_action = False
        self.routing = set()
        self.records: Records | None = None
        self.diagnostics = Diagnostics()
        self.tabs = None
        self.last_window_state = None
        self._cached_browser_pids = None

    def _get_baseline(self):
        entry = self.tabs and self.tabs.active
        if entry:
            rec = self._baselines.get(entry.tab_ref)
            return rec[1] if rec and rec[0] == entry.document_id else None
        return self._last_delivered_items

    def _set_baseline(self, items):
        self._last_delivered_items = items
        entry = self.tabs and self.tabs.active
        if entry:
            self._baselines[entry.tab_ref] = (entry.document_id, items)
            live = self.tabs.tabs
            for k in [k for k in self._baselines if k not in live]:
                self._baselines.pop(k, None)

    @property
    def _last_items(self):
        return self._get_baseline()

    @_last_items.setter
    def _last_items(self, value):
        self._set_baseline(value)

    def guard(self):
        if self.gate.stopped:
            raise ValueError("LEASE_REVOKED")
        if self.gate.frozen:
            raise ValueError("SENSITIVE")
        if not self.page or self.page.is_closed():
            raise ValueError("TARGET_CHANGED")
        if self.page.url != "about:blank":
            canonical(self.page.url)

    def identity(self):
        entry = self.tabs and self.tabs.active
        return entry.info(True) if entry else {}

    def target_signature(self):
        entry = self.tabs and self.tabs.active
        return digest([entry.tab_ref if entry else None, entry.document_id if entry else None, self.page.url])

    def changed(self, page):
        self.page = page
        self.clear_records()
        self.recent.clear()
        self._last_delivered_items = self._get_baseline() if (self.tabs and self.tabs.active) else None
        self._multi_snapshots.clear()
        self.ref_frames.clear()
        self.epoch += 1
        handles = list(self.frame_nodes.values())
        if self.nodes is not None and all(h is not self.nodes for h in handles):
            handles.append(self.nodes)
        self.frame_nodes.clear()
        self.nodes = None
        for h in handles:
            asyncio.create_task(self.dispose(h))
        self.origin = ""
        with suppress(ValueError):
            self.origin = canonical(page.url)

    @staticmethod
    async def dispose(handle):
        with suppress(Exception):
            async with asyncio.timeout(3.0):
                await handle.dispose()

    def clear_records(self):
        if self.records:
            self.records.clear()

    def _evict_frame(self, frame):
        handle = self.frame_nodes.pop(frame, None)
        if handle is not None:
            if self.nodes is handle:
                self.nodes = None
            with suppress(RuntimeError):
                asyncio.create_task(self.dispose(handle))
        for ref in [k for k, owner in self.ref_frames.items() if owner is frame]:
            self.ref_frames.pop(ref, None)

    def _prune_frames(self):
        raw_frames = getattr(self.page, "frames", None) if self.page else None
        live = set(raw_frames) if isinstance(raw_frames, (list, tuple)) else set()
        if self.page is not None:
            main = getattr(self.page, "main_frame", None)
            if main is not None:
                live.add(main)
        for frame in list(self.frame_nodes):
            detached = False
            is_det = getattr(frame, "is_detached", None)
            if callable(is_det):
                with suppress(Exception):
                    detached = bool(is_det())
            if detached or (live and frame not in live):
                self._evict_frame(frame)
        for ref, frame in list(self.ref_frames.items()):
            detached = False
            is_det = getattr(frame, "is_detached", None)
            if callable(is_det):
                with suppress(Exception):
                    detached = bool(is_det())
            if detached or (live and frame not in live):
                self.ref_frames.pop(ref, None)

    def watch(self, page, ref):
        self.diagnostics.listen(page, ref)

        async def response(r):
            if page is self.page:
                await self.response(r)

        def framenavigated(frame):
            if page is self.page and frame != page.main_frame:
                self._evict_frame(frame)

        page.on("response", response)
        page.on("framenavigated", framenavigated)

    async def _get_browser_pids(self, cdp=None):
        if self._cached_browser_pids:
            return self._cached_browser_pids
        pids = set()
        browser = getattr(self.ctx, "browser", None)
        if browser is not None and inspect.iscoroutinefunction(
            getattr(browser, "new_browser_cdp_session", None)
        ):
            session = None
            try:
                async with asyncio.timeout(2.0):
                    session = await browser.new_browser_cdp_session()
                    info = await session.send("SystemInfo.getProcessInfo")
                    for proc in info.get("processInfo", ()):
                        if proc.get("type") == "browser" and isinstance(proc.get("id"), int):
                            pids.add(proc["id"])
            except Exception:
                pass
            finally:
                if session is not None:
                    with suppress(Exception):
                        await session.detach()
        if not pids and cdp is not None:
            with suppress(Exception):
                async with asyncio.timeout(1.5):
                    info = await cdp.send("SystemInfo.getProcessInfo")
                    for proc in info.get("processInfo", ()):
                        if proc.get("type") == "browser" and isinstance(proc.get("id"), int):
                            pids.add(proc["id"])
        if pids:
            self._cached_browser_pids = frozenset(pids)
        return self._cached_browser_pids or frozenset()

    async def window_state(self):
        """Return real OS window visibility via CDP + Win32, never trusting document.hidden/hasFocus."""
        if (
            not self.ctx
            or not self.page
            or self.page.is_closed()
            or not inspect.iscoroutinefunction(getattr(self.ctx, "new_cdp_session", None))
        ):
            return None
        cdp = None
        try:
            async with asyncio.timeout(2.0):
                cdp = await self.ctx.new_cdp_session(self.page)
                res = await cdp.send("Browser.getWindowForTarget")
                bounds = res.get("bounds") or {}
                state = str(bounds.get("windowState") or "normal")
                minimized = state == "minimized"
                on_screen = (not minimized) and _rect_on_screen(bounds)
                fg_pid = _foreground_pid()
                pids = (
                    await self._get_browser_pids(cdp)
                    if (fg_pid and not minimized and on_screen)
                    else frozenset()
                )
                foreground = bool(not minimized and on_screen and fg_pid and fg_pid in pids)
                ws = dict(
                    window_state=state,
                    minimized=minimized,
                    on_screen=on_screen,
                    foreground=foreground,
                    window_visible=(not minimized) and on_screen,
                )
                self.last_window_state = ws
                return dict(ws)
        except Exception:
            return None
        finally:
            if cdp is not None:
                with suppress(Exception):
                    await cdp.detach()

    async def _restore_window_bounds(self, ws):
        """Restore minimized/off-screen browser window via CDP without force-stealing active human focus."""
        if (
            not self.ctx
            or not self.page
            or self.page.is_closed()
            or not inspect.iscoroutinefunction(getattr(self.ctx, "new_cdp_session", None))
        ):
            return False
        cdp = None
        try:
            async with asyncio.timeout(2.0):
                cdp = await self.ctx.new_cdp_session(self.page)
                res = await cdp.send("Browser.getWindowForTarget")
                win_id = res["windowId"]
                bounds = res.get("bounds") or {}
                if ws.get("minimized"):
                    await cdp.send(
                        "Browser.setWindowBounds", {"windowId": win_id, "bounds": {"windowState": "normal"}}
                    )
                    res2 = await cdp.send("Browser.getWindowForTarget")
                    bounds = res2.get("bounds") or bounds
                if not _rect_on_screen(bounds):
                    rects = _monitor_dip_rects()
                    ml, mt = (int(rects[0][0]) + 40, int(rects[0][1]) + 40) if rects else (40, 40)
                    await cdp.send(
                        "Browser.setWindowBounds",
                        {
                            "windowId": win_id,
                            "bounds": {"windowState": "normal", "left": ml, "top": mt},
                        },
                    )
                return True
        except Exception:
            return False
        finally:
            if cdp is not None:
                with suppress(Exception):
                    await cdp.detach()

    async def response(self, r):
        """Passive observer: no route, no resends. Only eligible JSON has a body reader."""
        task = asyncio.current_task()
        self.routing.add(task)
        ticket = None
        try:
            self.guard()
            req = r.request
            if req.resource_type not in ("fetch", "xhr") or req.frame != self.page.main_frame:
                return
            length = r.headers.get("content-length", "")
            self.recent.append(
                dict(
                    kind=req.resource_type,
                    method=req.method,
                    status=r.status,
                    bytes=int(length) if length.isdecimal() else None,
                )
            )
            if req.method != "GET" or req.redirected_from or canonical(req.url) != self.origin:
                return
            if self.records:
                ticket = self.records.begin(req.url)
            if ticket is None:
                return
            epoch, generation = self.epoch, self.gate.generation
            headers = r.headers
            mime = headers.get("content-type", "").partition(";")[0].strip().lower()
            private = "no-store" in headers.get("cache-control", "").lower()
            body = b""
            if (
                not private
                and r.status == 200
                and mime == "application/json"
                and int(headers.get("content-length", "0")) <= MAX_BYTES
            ):
                async with asyncio.timeout(5.0):
                    body = await r.body()
            self.guard()
            if epoch != self.epoch or generation != self.gate.generation:
                return
            if ticket is not None:
                self.records.receive(ticket, body, r.status, mime, private)
        except Exception:
            if ticket is not None and self.records.serial == ticket:
                self.records.clear("RESPONSE_BLOCKED")
        finally:
            self.routing.discard(task)

    async def pause(self):
        self.clear_records()
        self.recent.clear()
        self.view_digest = ""
        self.permit = None
        if self.routing:
            await asyncio.wait(self.routing.copy(), timeout=0.8)
        return not self.routing

    async def open(self, *, deadline_ms=None, lightweight=False):
        self.tabs = TabRegistry(self.ctx, self.changed, self.watch)
        self.tabs.register(await self.ctx.new_page())
        await self.goto(self.url, deadline_ms=deadline_ms)
        if not lightweight:
            return await self.snapshot()
        self.guard()
        data = {}
        with suppress(Exception):
            async with asyncio.timeout(3.0):
                data = await self.page.evaluate(LIGHT_OPEN)
        if not isinstance(data, dict):
            data = {}
        if isinstance(data.get("items"), list):
            self._set_baseline(data["items"])
        if self.tabs and self.tabs.active:
            entry = self.tabs.active
            entry.title = data.get("title", "")
            entry.status = data.get("status", "complete")
            entry.active = data.get("active", True)
        data["blocked_counts"] = {}
        signature = self.target_signature()
        self.view_digest = view_hash("tabs", {}, data, signature)
        return signature, data

    async def goto(self, url, *, deadline_ms=None):
        canonical(url)
        remaining = deadline_ms - tick() if deadline_ms is not None else 15000
        if remaining <= 0:
            raise ValueError("NAVIGATION_TIMEOUT")
        self.guard()
        try:
            await self.page.goto(url, wait_until="domcontentloaded", timeout=remaining)
        except Exception as exc:
            code = "NAVIGATION_TIMEOUT" if type(exc).__name__ == "TimeoutError" else "NAVIGATION_FAILED"
            raise ValueError(code) from None
        self.guard()

    async def snapshot(self, mode=None, args=None):
        # Late popup/redirect: retry only a read, never the action that opened it.
        epoch = self.epoch
        try:
            return await self._snapshot(mode, args)
        except Blocked:
            raise
        except Exception:
            if epoch == self.epoch or mode in ("records", "screenshot") or not self.tabs:
                raise
            self.guard()
            await self.page.wait_for_load_state("domcontentloaded")
            return await self._snapshot(mode, args)

    async def _snapshot(self, mode=None, args=None):
        self.guard()
        mode = mode or self.mode
        args = args or {}
        epoch = self.epoch
        data = {}
        if mode == "tabs":
            data["tabs"] = await self.tabs.listing()
        elif mode == "diagnostics":
            data["events"] = list(self.diagnostics.events)
        elif mode == "downloads":
            data["downloads"] = [dict(item) for item in self.diagnostics.downloads]
        elif mode == "xhr_recent":
            data["xhr_recent"] = list(self.recent)
        elif mode == "screenshot":
            data["observation"] = await self.screenshot(args.get("ref"))
        else:
            data = await self._content(mode, args, epoch)
        self.guard()
        if self.epoch != epoch:
            raise ValueError("TARGET_CHANGED")
        data["blocked_counts"] = {}
        signature = self.target_signature()
        self.view_digest = view_hash(mode, args, data, signature)
        if mode in ("table", "records"):
            data["view_digest"] = self.view_digest
        return signature, data

    async def _visible_frames(self):
        raw_frames = getattr(self.page, "frames", None)
        if not isinstance(raw_frames, (list, tuple)) or len(raw_frames) <= 1:
            return [self.page.main_frame], 1, 0
        main = self.page.main_frame
        live = [f for f in raw_frames if f is not main and not f.is_detached()]
        visible = [main]
        skipped = 0
        for frame in live:
            url = getattr(frame, "url", "") or ""
            if not (url.startswith(("http://", "https://")) or url == "about:srcdoc"):
                continue
            is_vis = True
            fe = None
            try:
                async with asyncio.timeout(0.5):
                    fe = await frame.frame_element()
                    box = await fe.bounding_box()
                    if not box or box["width"] <= 0 or box["height"] <= 0:
                        is_vis = False
            except Exception:
                is_vis = True
            finally:
                if fe is not None:
                    await self.dispose(fe)
            if not is_vis:
                continue
            if len(visible) < MAX_FRAMES:
                visible.append(frame)
            else:
                skipped += 1
        return visible, len(visible) + skipped, skipped

    async def _ensure_frame_nodes(self, frame, epoch):
        if frame is self.page.main_frame and self.nodes is not None:
            self.frame_nodes[frame] = self.nodes
            return self.nodes
        handle = self.frame_nodes.get(frame)
        if handle is not None:
            return handle
        evaluator = self.page if frame is self.page.main_frame else frame
        async with asyncio.timeout(5.0):
            handle = await evaluator.evaluate_handle(
                "next=>({next, ids:new WeakMap(), current:new Map(), snapshots:new Map()})", self.next_ref
            )
        if epoch != self.epoch:
            await self.dispose(handle)
            raise ValueError("STALE")
        self.frame_nodes[frame] = handle
        if frame is self.page.main_frame:
            self.nodes = handle
        return handle

    async def _eval_subframe(self, frame, epoch, mode, start_ref=None):
        view_base = dict(raw=True)
        if start_ref is not None:
            view_base["startRef"] = start_ref
        for attempt in range(2):
            fnodes = await self._ensure_frame_nodes(frame, epoch)
            try:
                async with asyncio.timeout(2.5):
                    return await frame.evaluate(
                        SNAPSHOT, [INTERACTIVE, mode, None, dict(view_base, nodes=fnodes)]
                    )
            except Exception:
                detached = False
                is_det = getattr(frame, "is_detached", None)
                if callable(is_det):
                    with suppress(Exception):
                        detached = bool(is_det())
                self._evict_frame(frame)
                if attempt == 0 and not detached:
                    continue
                raise

    def _paginate_multi(self, source, mode, args):
        article = mode == "article"
        start = args.get("cursor", 0)
        limit = args.get("limit") or (6000 if article else (20 if args.get("compact") else 200))
        version = json.dumps(
            [self.target_signature(), mode, args.get("filter"), source],
            ensure_ascii=False,
            separators=(",", ":"),
        ).encode("utf-8")
        snapshot_id = sha256(version).hexdigest()
        last = self._multi_snapshots.get(mode)
        expected = args.get("snapshot_id") or (start and last)
        if expected and expected != snapshot_id:
            raise ValueError("STALE")
        self._multi_snapshots[mode] = snapshot_id
        budget = 3072 if (article and args.get("compact") and not args.get("limit")) else 480000
        if article:
            total = len(source)
            out_chars = []
            for ch in source[start:]:
                if len(out_chars) >= limit:
                    break
                enc = len(ch.encode("utf-8"))
                budget -= enc
                if budget < 0:
                    break
                out_chars.append(ch)
            text = "".join(out_chars)
            returned = len(text)
            end = start + returned
            return dict(
                article=dict(text=text, characters=total),
                total=total,
                total_known=True,
                returned=returned,
                truncated=end < total,
                next_cursor=end if end < total else None,
                snapshot_id=snapshot_id,
            )
        total = len(source)
        items = []
        for item in source[start : start + limit]:
            budget -= len(json.dumps(item, ensure_ascii=False, separators=(",", ":")).encode("utf-8")) + 1
            if budget < 0:
                break
            items.append(item)
        if not items and start < total:
            raise ValueError("SIZE")
        returned = len(items)
        end = start + returned
        return dict(
            items=items,
            total=total,
            total_known=True,
            returned=returned,
            truncated=end < total,
            next_cursor=end if end < total else None,
            snapshot_id=snapshot_id,
        )

    async def _content(self, mode, args, epoch):
        recipe = None
        if mode == "records":
            if not self.records:
                raise ValueError("RECIPE_REQUIRED")
            table_explicit = "table_index" in args
            if not args.get("dataset_ref") and (
                args.get("source") == "dom"
                or (table_explicit and self.records.dom and not self.records.dom["selector"])
                or (
                    not table_explicit
                    and not self.records.pending
                    and (self.records.info or {}).get("source") != "response"
                )
            ):
                recipe = self.records.dom
            if not recipe:
                return self.records.read(args, [])
        window = {
            k: args[k]
            for k in ("cursor", "limit", "snapshot_id", "compact", "ax_diff", "filter")
            if k in args
        }
        window.update(index=args.get("table_index", 0), document_id=self.target_signature())
        internal = bool(args.get("_internal"))
        if self.tabs:
            self._prune_frames()
        if mode in ("article", "dom_interactive", "ax_diff") and self.tabs:
            frames, frames_total, frames_skipped = await self._visible_frames()
        else:
            frames, frames_total, frames_skipped = [self.page.main_frame], 1, 0

        if len(frames) > 1 and mode in ("article", "dom_interactive", "ax_diff"):
            main_nodes = await self._ensure_frame_nodes(frames[0], epoch)
            main_view = dict(window, nodes=main_nodes, raw=True, startRef=self.next_ref)
            async with asyncio.timeout(5.0):
                main_data = await frames[0].evaluate(SNAPSHOT, [INTERACTIVE, mode, recipe, main_view])
            self.guard()
            if self.epoch != epoch:
                raise ValueError("TARGET_CHANGED")
            nxt = main_data.pop("nextRef", None)
            if isinstance(nxt, int) and nxt > self.next_ref:
                self.next_ref = nxt
            if self.tabs:
                entry = self.tabs.active
                entry.title = main_data.get("title", "")
                entry.status = main_data.pop("status", "unknown")
                entry.active = main_data.pop("active", True)
            frames_scanned = 1
            if mode == "article":
                chunks = [main_data["text"]] if main_data.get("text") else []
                for frame in frames[1:]:
                    try:
                        sub = await self._eval_subframe(frame, epoch, mode)
                        frames_scanned += 1
                        if sub.get("text"):
                            chunks.append(sub["text"])
                    except Exception:
                        frames_skipped += 1
                paged = self._paginate_multi("\n".join(chunks), "article", args)
                paged["article"]["title"] = main_data.get("title", "")
                return dict(
                    title=main_data.get("title", ""),
                    dom_rev=main_data.get("dom_rev"),
                    frames_total=frames_total,
                    frames_scanned=frames_scanned,
                    frames_skipped=frames_skipped,
                    **paged,
                )
            # dom_interactive / ax_diff across main + subframes
            self.ref_frames.clear()
            all_items = []
            sensitive = bool(main_data.get("sensitive", False))
            for item in main_data.get("items", []):
                self.ref_frames[item["ref"]] = frames[0]
                all_items.append(item)
            for idx, frame in enumerate(frames[1:], 1):
                try:
                    sub = await self._eval_subframe(frame, epoch, "dom_interactive", start_ref=self.next_ref)
                    frames_scanned += 1
                    sub_nxt = sub.get("nextRef")
                    if isinstance(sub_nxt, int) and sub_nxt > self.next_ref:
                        self.next_ref = sub_nxt
                    if sub.get("sensitive"):
                        sensitive = True
                    for item in sub.get("items", []):
                        item["frame_index"] = idx
                        self.ref_frames[item["ref"]] = frame
                        all_items.append(item)
                except Exception:
                    frames_skipped += 1
            filtered = _filter_items_py(all_items, args.get("filter")) if args.get("filter") else all_items
            if mode == "ax_diff":
                data = dict(
                    title=main_data.get("title", ""),
                    dom_rev=main_data.get("dom_rev"),
                    sensitive=sensitive,
                    controls_total=len(all_items),
                    controls_truncated=False,
                    total=len(all_items),
                    total_known=True,
                    returned=len(all_items),
                    truncated=False,
                    next_cursor=None,
                    frames_total=frames_total,
                    frames_scanned=frames_scanned,
                    frames_skipped=frames_skipped,
                )
            else:
                paged = self._paginate_multi(filtered, "dom_interactive", args)
                data = dict(
                    title=main_data.get("title", ""),
                    dom_rev=main_data.get("dom_rev"),
                    sensitive=sensitive,
                    controls_total=len(all_items),
                    controls_truncated=paged["returned"] < paged["total"],
                    frames_total=frames_total,
                    frames_scanned=frames_scanned,
                    frames_skipped=frames_skipped,
                    **paged,
                )
            if mode == "ax_diff" or args.get("ax_diff"):
                data["ax_diff"] = compute_ax_diff(
                    self._get_baseline(),
                    all_items,
                    sensitive=sensitive,
                    focused_ref=main_data.get("focused_ref"),
                    selected_text="" if sensitive else main_data.get("selected_text", ""),
                )
            if not internal:
                self._set_baseline(all_items)
            return data

        if self.tabs and self.nodes is None:
            await self._ensure_frame_nodes(self.page.main_frame, epoch)
        window["nodes"] = self.nodes
        window["startRef"] = self.next_ref
        async with asyncio.timeout(5.0):
            data = await self.page.evaluate(SNAPSHOT, [INTERACTIVE, mode, recipe, window])
        self.guard()
        if self.epoch != epoch:
            raise ValueError("TARGET_CHANGED")
        nxt = data.pop("nextRef", None)
        if isinstance(nxt, int) and nxt > self.next_ref:
            self.next_ref = nxt
        if data.get("error"):
            raise ValueError(data["error"])
        if mode == "records" and data.get("secret"):
            self.clear_records()
            raise Blocked("SENSITIVE", "Record contains a sensitive input.")
        if data.get("table_error"):
            raise ValueError("TABLE_INDEX")
        if data.get("selector_error"):
            raise ValueError("SELECTOR")
        if self.tabs:
            entry = self.tabs.active
            entry.title = data.get("title", "")
            entry.status = data.pop("status", "unknown")
            entry.active = data.pop("active", True)
        if mode in ("article", "dom_interactive", "ax_diff") and self.tabs:
            data.setdefault("frames_total", frames_total)
            data.setdefault("frames_scanned", 1)
            data.setdefault("frames_skipped", frames_skipped)
        if mode == "table":
            table(data, args)
        elif mode == "records":
            data.update(self.records.read(args, data.pop("dom", [])))
        elif mode in ("dom_interactive", "ax_diff"):
            _full = data.pop("_full_items", None)
            full_items = _full if _full is not None else data.get("items", [])
            if self.tabs:
                self.ref_frames.clear()
                for item in full_items:
                    if isinstance(item, dict) and item.get("ref"):
                        self.ref_frames[item["ref"]] = self.page.main_frame
            if mode == "ax_diff" or args.get("ax_diff"):
                data["ax_diff"] = compute_ax_diff(
                    self._get_baseline(),
                    full_items,
                    sensitive=data["sensitive"],
                    focused_ref=data.pop("focused_ref", None),
                    selected_text=data.pop("selected_text", ""),
                )
            if not internal:
                self._set_baseline(full_items)
            if mode == "ax_diff":
                data.pop("items", None)
        return data

    async def focus_password(self, ref, items):
        self.guard()
        if not any(i["ref"] == ref and i["type"] == "password" and not i.get("disabled") for i in items):
            raise ValueError("TARGET_CHANGED")
        frame = self.ref_frames.get(ref, self.page.main_frame)
        nodes = self.frame_nodes.get(frame, self.nodes)
        async with asyncio.timeout(5.0):
            ok = await frame.evaluate(
                """([state,ref])=>{
                const e=state.current.get(ref);
                if(!e?.isConnected || !e.matches('input[type=password]:enabled') || e.readOnly) return false;
                e.focus();
                return document.activeElement===e;
            }""",
                [nodes, ref],
            )
        self.guard()
        if not ok:
            raise ValueError("TARGET_CHANGED")

    async def password_focus(self, target):
        # During freeze the only page query permitted is an affirmative focus bit.
        if canonical(self.page.url) != self.origin:
            raise ValueError("TARGET_CHANGED")
        async with asyncio.timeout(5.0):
            focused = await self.page.evaluate("""()=>document.hasFocus() &&
                    document.activeElement.matches('input[type=password]')""")
        if not focused:
            raise ValueError("TARGET_CHANGED")
        session = await self.ctx.browser.new_browser_cdp_session()
        try:
            processes = (await session.send("SystemInfo.getProcessInfo"))["processInfo"]
            if not any(p["type"] == "browser" and p["id"] == target["pid"] for p in processes):
                raise ValueError("TARGET_CHANGED")
        finally:
            await session.detach()
        if canonical(self.page.url) != self.origin:
            raise ValueError("TARGET_CHANGED")

    async def wait_ready(self):
        self.guard()
        if self.permit:
            raise ValueError("SESSION_BUSY")
        try:
            await self.page.wait_for_load_state("networkidle")
        except Exception as exc:
            if isinstance(exc, TimeoutError) or type(exc).__name__ == "TimeoutError":
                raise ValueError("WAIT_TIMEOUT") from exc
            raise
        self.guard()
        return await self.snapshot("dom_interactive", {"_internal": True})

    async def node(self, ref):
        frame = self.ref_frames.get(ref, self.page.main_frame)
        nodes = self.frame_nodes.get(frame, self.nodes)
        evaluator = frame if hasattr(frame, "evaluate_handle") else self.page
        async with asyncio.timeout(5.0):
            handle = await evaluator.evaluate_handle("([state, ref])=>state.current.get(ref)", [nodes, ref])
        if not handle.as_element():
            await self.dispose(handle)
            raise BeforeSend("STALE")
        return handle

    async def screenshot(self, ref):
        page = self.page
        if self.tabs and self.tabs.active and self.tabs.active.status == "loading":
            raise ValueError("PAGE_LOADING")
        target = await self.node(ref) if ref else page
        try:
            image = await target.screenshot(type="jpeg", quality=75, timeout=3000)
            image, preview = prepare_web_screenshot(image, max_dim=960, quality=75)
            if len(image) > 650000:
                raise ValueError("BYTE_LIMIT")
            out = dict(jpeg_base64=base64.b64encode(image).decode("ascii"), frame_source="web")
            if preview is not None:
                out["preview"] = preview
            annotate_image_meta(out)
            return out
        except Exception as exc:
            if type(exc).__name__ == "TimeoutError":
                raise TimeoutError from exc
            raise
        finally:
            if ref:
                await self.dispose(target)

    async def navigation_click(self, node, target, permit):
        """Observe the click through readback. Neither URL drift nor a final GET after POST is proof."""
        page, epoch = self.page, self.epoch
        unsafe = False
        document = None

        def requested(req):
            nonlocal unsafe
            if req.method not in ("GET", "HEAD", "OPTIONS"):
                unsafe = True

        def responded(response):
            nonlocal document
            req = response.request
            if req.is_navigation_request() and req.frame == page.main_frame:
                document = response

        page.on("request", requested)
        page.on("response", responded)
        try:
            await node.click()
            permit()
            self.guard()
            signature, data = await self.snapshot("dom_interactive", {"_internal": True})
        finally:
            page.remove_listener("response", responded)
            page.remove_listener("request", requested)

        if (
            unsafe
            or self.page is not page
            or self.epoch == epoch
            or not document
            or not document.ok
            or document.from_service_worker
            or document.request.method != "GET"
            or page.url.split("#")[0] != document.url
        ):
            return signature, data
        # Allow pure GET/HEAD redirect chains (e.g., /register -> 302 -> /account/create).
        req = document.request
        origin_req = req
        hops = 0
        while req is not None:
            if req.method not in ("GET", "HEAD") or hops > 20:
                return signature, data
            origin_req = req
            req = req.redirected_from
            hops += 1

        if target.get("link"):
            matched = (
                _norm_nav_url(origin_req.url) == _norm_nav_url(target["href"])
                or document.url == target["href"].split("#")[0]
            )
        else:
            expected = urlsplit(target["form_action"])
            qfields = target.get("queryFields") or (
                [target["queryField"]] if target.get("queryField") else []
            )
            matched = False
            for cand_url in (origin_req.url, document.url):
                actual = urlsplit(cand_url)
                if actual[:3] == expected[:3] and any(
                    qf in parse_qs(actual.query, keep_blank_values=True) for qf in qfields
                ):
                    matched = True
                    break
        if matched:
            data[NAVIGATION] = True
        return signature, data

    async def activate(self, op, args, node, permit):
        page, epoch = self.page, self.epoch
        point = {k: args[k] for k in ("x", "y", "key") if k in args}
        point["steps"] = [op]
        async with asyncio.timeout(5.0):
            if node:
                actual = await node.evaluate(TARGET, point)
            else:
                actual = await page.evaluate("args=>(" + TARGET + ")(null,args)", point)
        if actual.get("manual"):
            raise BeforeSend("MANUAL_ONLY")
        if actual.get("stale") or self.epoch != epoch:
            raise BeforeSend("STALE")
        if actual.get("invalid") or any(
            args[k] != actual.get(k) for k in ("href", "form_action") if k in args
        ):
            raise BeforeSend("TARGET_CHANGED")
        before_rev = None
        if op == "click_ref" and self.tabs:
            with suppress(Exception):
                async with asyncio.timeout(1.5):
                    before_rev = await page.evaluate(f"()=>{{{DOM_REV_SCRIPT}}}")
            exp_rev = args.get("expected_dom_rev")
            if exp_rev is not None and before_rev is not None and before_rev != exp_rev:
                raise BeforeSend("STALE")
        permit()
        if node and actual.get("popup") is True:
            # Playwright can resolve click() before the context announces the
            # new Page. Subscribe before dispatch; timeout never replays the click.
            child = asyncio.get_running_loop().create_future()

            def opened(popup):
                if not child.done():
                    child.set_result(popup)

            page.on("popup", opened)
            try:
                await node.click()
                with suppress(TimeoutError):
                    await asyncio.wait_for(child, timeout=2)
            finally:
                page.remove_listener("popup", opened)
        elif node:
            if (
                op == "click_ref"
                and args.get("allow_commit")
                and (actual.get("link") or actual.get("queryField") or actual.get("queryFields"))
            ):
                return await self.navigation_click(node, actual, permit)
            await node.click()
            if op == "click_ref" and before_rev is not None and self.page is page and self.epoch == epoch:
                with suppress(Exception):
                    async with asyncio.timeout(0.5):
                        settle = await page.evaluate(
                            f"async beforeRev=>{{{SETTLE_CLICK_SCRIPT}}}", before_rev
                        )
                        if isinstance(settle, dict):
                            return settle
        elif op == "press":
            await page.keyboard.press(args["key"])
        else:
            await page.mouse.click(args["x"], args["y"])

    async def _run_local_step(self, op, args, permit):
        p = self.page
        if op == "scroll" and not args.get("ref"):
            direction = args.get("direction", "down")
            x, y = {"up": (0, -1), "down": (0, 1), "left": (-1, 0), "right": (1, 0)}[direction]
            n = args.get("pixels", 600)
            async with asyncio.timeout(5.0):
                return await p.evaluate(
                    """([left,top])=>{
                    const position = """
                    + SCROLL_POSITION
                    + """;
                    const scroll_before = position();
                    scrollBy({left,top,behavior:'instant'});
                    return {scroll_before, ...position()};
                }""",
                    [n * x, n * y],
                )
        node = await self.node(args["ref"])
        try:
            permit()
            if op == "scroll":
                async with asyncio.timeout(5.0):
                    before = await p.evaluate(SCROLL_POSITION)
                permit()
                await node.scroll_into_view_if_needed()
                async with asyncio.timeout(5.0):
                    after = await p.evaluate(SCROLL_POSITION)
                return {"scroll_before": before, **after}
            if op in ("select_ref", "select_option"):
                async with asyncio.timeout(5.0):
                    is_select = await node.evaluate("e=>e.matches('select:enabled')")
                if not is_select:
                    raise BeforeSend("SELECT_REQUIRED")
                permit()
                await node.select_option(value=args["text"])
                return None
            if op == "fill_ref":
                async with asyncio.timeout(5.0):
                    refusal = await node.evaluate(
                        r"""(e,multi)=>{
                        if(e.isContentEditable || e.matches('textarea')) return '';
                        if(multi) return 'SINGLE_LINE_ONLY';
                        if(!e.matches('input:not([type]),input[type=text],input[type=password],input[type=email],input[type=tel],input[type=search],input[type=url],input[type=number],input[type=date]'))
                            return 'NOT_EDITABLE';
                        return '';
                    }""",
                        "\n" in args["text"],
                    )
                if refusal:
                    raise BeforeSend(refusal)
                permit()
                await node.fill(args["text"].replace("\r\n", "\n"))
                return None
            raise BeforeSend("ACT")
        finally:
            await self.dispose(node)

    async def perform_sequence(self, plan, permit):
        self.guard()
        permit()
        self.business_action = False
        self.clear_records()
        completed, reason = 0, None
        for pos, item in enumerate(plan, 1):
            step = item["op"]
            if step not in ("fill_ref", "select_option", "select_ref", "scroll"):
                reason = "ACT"
                break
            try:
                await self._run_local_step(step, item, permit)
            except (BeforeSend, ValueError) as exc:
                reason = str(exc) or "STALE"
                break
            except Exception as exc:
                reason = type(exc).__name__
                break
            completed = pos
        self.guard()
        try:
            sig, data = await self.snapshot("dom_interactive", {"_internal": True})
        except (TimeoutError, ValueError):
            if self.gate.stopped or self.gate.frozen:
                raise
            sig, data = self.target_signature(), {"reobserve": True}
        data.update(
            completed_prefix=completed, stopped_at=(completed + 1 if reason else None), stop_reason=reason
        )
        return sig, data

    async def perform(self, op, args, permit, *, deadline_ms=None):
        if op == "wait_network_idle":
            if args.get("allow_commit"):
                raise ValueError("READ_ONLY")
            return await self.wait_ready()
        self.guard()
        permit()
        p = self.page
        self.business_action = bool(args.get("allow_commit"))
        self.clear_records()
        movement = None
        settle_info = None
        activation_deferred = None
        if op in ("goto", "new_tab"):
            await check_url(args["url"])
            permit()
            if op == "new_tab":
                self.tabs.register(await self.ctx.new_page())
            permit()
            await self.goto(args["url"], deadline_ms=deadline_ms)
        elif op in ("select_tab", "activate_tab"):
            page = self.tabs.select(args["tab_ref"])
            if op == "activate_tab":
                ws = await self.window_state()
                if ws is not None and not ws.get("foreground"):
                    # LASTINPUTINFO.dwTime is a DWORD even on 64-bit Windows.
                    last_input = workers.last_input()
                    idle_ms = (tick() - last_input) & 0xFFFFFFFF
                    if idle_ms >= 3000:
                        if ws.get("minimized") or not ws.get("on_screen"):
                            await self._restore_window_bounds(ws)
                        await page.bring_to_front()
                        await self.window_state()
                    else:
                        # Strictly respect 3s human-active anti-focus-stealing guard.
                        activation_deferred = "HUMAN_ACTIVE_FOREGROUND"
                else:
                    await page.bring_to_front()
        elif op == "close_tab":
            await self.tabs.close_one(args["tab_ref"])
        elif op in ("back", "forward", "reload"):
            move = {"back": p.go_back, "forward": p.go_forward, "reload": p.reload}[op]
            await move(wait_until="domcontentloaded")
        elif op == "scroll" and not args.get("ref"):
            movement = await self._run_local_step(op, args, permit)
        elif op in ("press", "click_xy"):
            await self.activate(op, args, None, permit)
        elif op in ("scroll", "select_ref", "select_option", "fill_ref"):
            movement = await self._run_local_step(op, args, permit)
        else:
            node = await self.node(args["ref"])
            try:
                permit()
                if op == "click_ref":
                    result = await self.activate(op, args, node, permit)
                    if isinstance(result, tuple):
                        return result
                    if isinstance(result, dict):
                        settle_info = result
                elif op == "upload_files":
                    async with asyncio.timeout(5.0):
                        is_file = await node.evaluate("e=>e.matches('input[type=file]:enabled')")
                    if not is_file:
                        raise BeforeSend("FILE_INPUT_REQUIRED")
                    files = await asyncio.to_thread(local_files, args["files"])
                    permit()
                    await node.set_input_files(files)
                else:
                    raise BeforeSend("ACT")
            finally:
                await self.dispose(node)
        permit()
        self.guard()
        if self.page is not p:
            await self.page.wait_for_load_state("domcontentloaded")
        try:
            signature, data = await self.snapshot("dom_interactive", {"_internal": True})
        except (TimeoutError, ValueError) as exc:
            if self.business_action or self.gate.stopped or self.gate.frozen:
                raise
            if not (isinstance(exc, TimeoutError) or str(exc) in ("TARGET_CHANGED", "STALE", "DOM_TIMEOUT")):
                raise
            signature = self.target_signature()
            data = {"reobserve": True}
        if op == "scroll" and movement is not None:
            data["scroll"] = movement
            self.view_digest = view_hash("dom_interactive", {}, data, signature)
        if settle_info:
            data.update(dom_rev=settle_info.get("dom_rev"), dom_changed=bool(settle_info.get("dom_changed")))
        if activation_deferred:
            data["activation_deferred_reason"] = activation_deferred
        return signature, data

    async def close(self, *, deadline=None):
        self.clear_records()
        handles = list(self.frame_nodes.values())
        if self.nodes is not None and all(h is not self.nodes for h in handles):
            handles.append(self.nodes)
        self.frame_nodes.clear()
        self.ref_frames.clear()
        self.nodes = None
        for h in handles:
            with suppress(Exception):
                await self.dispose(h)
        if self.tabs:
            if self.tabs.closed and not self.tabs.tabs:
                self.page = None
                return True
            ok = await self.tabs.close(deadline=deadline)
            if ok:
                self.page = None
            return ok
        if self.page:
            is_closed = getattr(self.page, "is_closed", None)

            def _closed():
                if callable(is_closed) and not asyncio.iscoroutinefunction(is_closed):
                    with suppress(Exception):
                        res = is_closed()
                        if isinstance(res, bool):
                            return res
                return None

            if _closed() is True:
                return True
            rem = 3.0 if deadline is None else min(3.0, max(0.0, deadline - time.monotonic()))
            if rem <= 0:
                return False
            try:
                async with asyncio.timeout(rem):
                    await self.page.close()
            except Exception:
                return _closed() is True
            return _closed() is not False
        return True
