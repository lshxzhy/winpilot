function winPilotFilterItems(items, filter) {
  if (!filter || typeof filter !== "object") return items;
  const tags = Array.isArray(filter.tags) ? new Set(filter.tags.map(s => String(s).toLowerCase())) : null;
  const roles = Array.isArray(filter.roles) ? new Set(filter.roles.map(s => String(s).toLowerCase())) : null;
  const needle = typeof filter.contains === "string" && filter.contains ? filter.contains.toLowerCase() : "";
  return items.filter(it => {
    if (tags && !tags.has(String(it.tag || it.type || "").toLowerCase())) return false;
    if (roles) {
      const r = String(it.role || "").toLowerCase();
      const t = String(it.type || "").toLowerCase();
      const g = String(it.tag || "").toLowerCase();
      if (!roles.has(r) && !roles.has(t) && !roles.has(g)) return false;
    }
    if (needle) {
      const hay = [it.name, it.placeholder, it.href, it.form_action, it.role, it.type, it.tag]
        .filter(Boolean).join(" ").toLowerCase();
      if (!hay.includes(needle)) return false;
    }
    return true;
  });
}

async function winPilotPage(source, mode, args, snapshots, selectedTable) {
  const article = mode === "article", start = args.cursor || 0;
  const limit = args.limit || (article ? 6000 : args.compact ? 20 : 200);
  const encoder = new TextEncoder();
  // Embedded in Hybrid SNAPSHOT: capture header markup before hashing or slicing.
  let headerRows = 0;
  if (mode === "table") {
    const t = selectedTable === undefined ?
      Array.from(document.querySelectorAll("table")).filter(visible)[args.index || 0] : selectedTable;
    headerRows = t?.tHead?.rows.length || Number(!!t?.rows[0]?.querySelector('th:not([scope="row"]),[role="columnheader"]'));
  }
  const version = JSON.stringify([args.document_id, globalThis.location?.href, mode,
    args.index, args.filter || null, mode === "table" ? [headerRows, source] : source]);
  const last = snapshots.get(mode);
  let snapshot_id;
  if (crypto.subtle) {
    const bytes = await crypto.subtle.digest("SHA-256", encoder.encode(version));
    snapshot_id = Array.from(new Uint8Array(bytes), n => n.toString(16).padStart(2,"0")).join("");
  } else {
    // HTTP pages lack SubtleCrypto. Keep one exact version per kind in the document.
    snapshot_id = last?.version === version ? last.id :
      Array.from(crypto.getRandomValues(new Uint8Array(16)), n => n.toString(16).padStart(2,"0")).join("");
  }
  const expected = args.snapshot_id || (start && last?.id);
  if (expected && expected !== snapshot_id) return {error:"STALE"};
  snapshots.set(mode, {id:snapshot_id, version:crypto.subtle ? null : version});
  let total = 0, returned = 0, payload;
  let budget = article && args.compact && !args.limit ? 3072 : 480000;
  if (article) {
    let text = "", full = false;
    for (const ch of source) {
      if (total++ < start || full) continue;
      const cp = ch.codePointAt(0);
      budget -= cp < 32 ? JSON.stringify(ch).length - 2 : cp === 34 || cp === 92 ? 2 :
        cp < 128 ? 1 : cp < 2048 ? 2 : cp < 65536 ? 3 : 4;
      if (budget < 0 || returned >= limit) full = true;
      else { text += ch; returned++; }
    }
    payload = {article:{text, characters:total}};
  } else {
    total = source.length;
    const items = [];
    for (let i = start; i < total && returned < limit; ++i) {
      budget -= encoder.encode(JSON.stringify(source[i])).length + 1;
      if (budget < 0) break;
      items.push(source[i]);
      returned++;
    }
    if (!returned && start < total) return {error:"SIZE"};
    payload = {items: mode === "table" ? {rows:items, header_rows:headerRows} : items};
  }
  const end = start + returned;
  return {...payload, total, total_known:true, returned, truncated:end < total,
    next_cursor:end < total ? end : null, snapshot_id};
}

function winPilotQueryAll(root, selector) {
  if (!root || typeof root.querySelectorAll !== "function") return [];
  const out = Array.from(root.querySelectorAll(selector));
  if (typeof Element === "undefined") return out;
  const seen = new Set(out);
  const walk = (node, budget) => {
    if (!node || budget.n <= 0) return;
    const kids = node.children || [];
    for (let i = 0; i < kids.length && budget.n > 0; ++i) {
      const el = kids[i];
      budget.n--;
      if (el && el.shadowRoot && typeof el.shadowRoot.querySelectorAll === "function") {
        for (const hit of el.shadowRoot.querySelectorAll(selector)) {
          if (!seen.has(hit)) { seen.add(hit); out.push(hit); }
        }
        walk(el.shadowRoot, budget);
      }
      walk(el, budget);
    }
  };
  const startNode = root === document ? document.documentElement : root;
  if (startNode && startNode instanceof Element && startNode.children?.length) {
    walk(startNode, {n: 12000});
  }
  return out;
}

function winPilotDeepText(root) {
  if (!root) return "";
  const base = root.innerText || "";
  if (typeof Element === "undefined" || !(root instanceof Element) || !root.children?.length) {
    return base;
  }
  const parts = [];
  const trimmed = base.trim();
  if (trimmed) parts.push(trimmed);
  const walk = (node, budget) => {
    if (!node || budget.n <= 0) return;
    const kids = node.children || [];
    for (let i = 0; i < kids.length && budget.n > 0; ++i) {
      const el = kids[i];
      budget.n--;
      if (el && el.shadowRoot) {
        const srParts = [];
        for (const child of el.shadowRoot.children || []) {
          const t = (child.innerText || child.textContent || "").trim();
          if (t) srParts.push(t);
        }
        const chunk = srParts.join("\n").trim();
        if (chunk && !trimmed.includes(chunk)) parts.push(chunk);
        walk(el.shadowRoot, budget);
      }
      walk(el, budget);
    }
  };
  walk(root, {n: 12000});
  return parts.length <= 1 ? base : parts.join("\n");
}

function winPilotLabel(el) {
  const aria = el.getAttribute?.("aria-label")?.trim();
  if (aria) return aria;
  const labelledBy = el.getAttribute?.("aria-labelledby")?.trim();
  if (labelledBy) {
    const root = typeof el.getRootNode === "function" ? el.getRootNode() : (typeof document !== "undefined" ? document : null);
    const parts = labelledBy.split(/\s+/).map(id => {
      const target = root?.getElementById?.(id) || (typeof document !== "undefined" ? document.getElementById?.(id) : null);
      return (target?.innerText || target?.textContent || "").trim();
    }).filter(Boolean);
    if (parts.length) return parts.join(" ");
  }
  const labels = Array.from(el.labels || [], l => l.innerText?.trim()).filter(Boolean).join(" ");
  return labels || el.placeholder?.trim() || el.title?.trim() || el.alt?.trim() ||
    (!el.matches?.("input,textarea,select,[contenteditable]") && el.innerText?.trim()) ||
    (["button","submit"].includes(el.type) && el.value?.trim()) || "";
}

function winPilotRole(el) {
  const r = el.getAttribute?.("role")?.trim();
  if (r) return r;
  if (el.localName === "label" && el.control && ["radio", "checkbox"].includes(el.control.type)) {
    return el.control.type;
  }
  return "";
}

function winPilotChecked(el) {
  const target = (el.localName === "label" && el.control && ["radio", "checkbox"].includes(el.control.type))
    ? el.control : el;
  if (target.localName === "input" && ["radio", "checkbox"].includes(target.type)) {
    return !!target.checked;
  }
  const ac = target.getAttribute?.("aria-checked");
  if (ac === "true") return true;
  if (ac === "false") return false;
  if (ac === "mixed") return "mixed";
  return undefined;
}

function winPilotDomState() {
  let st = globalThis.__winPilotDomRev;
  if (!st) {
    st = globalThis.__winPilotDomRev = {rev: 1, lastMutatedAt: 0};
    if (typeof MutationObserver === "function" && typeof document !== "undefined" && document.documentElement) {
      try {
        const obs = new MutationObserver(() => {
          st.rev++;
          st.lastMutatedAt = Date.now();
        });
        obs.observe(document.documentElement, {childList: true, subtree: true});
        st.obs = obs;
      } catch {}
    }
  }
  return st;
}

async function winPilotSettleAfterClick(beforeRev) {
  const st = winPilotDomState();
  if (typeof setTimeout !== "function") {
    return {dom_rev: st.rev, dom_changed: st.rev !== beforeRev};
  }
  const start = Date.now();
  const hidden = typeof document !== "undefined" && document.visibilityState === "hidden";
  if (hidden || typeof requestAnimationFrame !== "function") {
    await new Promise(resolve => setTimeout(resolve, 40));
  } else {
    // Background or occluded tabs may throttle or stall requestAnimationFrame indefinitely.
    await new Promise(resolve => {
      let done = false;
      const finish = () => { if (!done) { done = true; resolve(); } };
      const timer = setTimeout(finish, 60);
      requestAnimationFrame(() => { clearTimeout(timer); finish(); });
    });
  }
  if (st.rev === beforeRev) {
    return {dom_rev: st.rev, dom_changed: false};
  }
  while (Date.now() - start < 250) {
    const quiet = Date.now() - st.lastMutatedAt;
    if (quiet >= 60) break;
    const wait = Math.min(20, Math.max(1, 60 - quiet), Math.max(1, 250 - (Date.now() - start)));
    await new Promise(resolve => setTimeout(resolve, wait));
  }
  return {dom_rev: st.rev, dom_changed: st.rev !== beforeRev};
}

// Keep semantic controls complete. Cap the style walk and count only pointer roots,
// not descendants inheriting their cursor from a clickable container.
function winPilotControls(selector, visible) {
  const interactiveRoles = '[role="tab"],[role="link"],[role="menuitem"],[role="menuitemradio"],[role="menuitemcheckbox"],[role="option"],[role="radio"],[role="checkbox"],[role="switch"],[role="combobox"],[role="listbox"],[role="slider"],[role="spinbutton"],[role="textbox"]';
  const semantic = selector + ',' + interactiveRoles + ',[onclick],[aria-expanded]';
  const candidatesSelector = semantic + ',[tabindex]';
  const controls = winPilotQueryAll(document, candidatesSelector).filter(el =>
    visible(el) && (el.tabIndex >= 0 || !el.hasAttribute?.("tabindex") || el.matches(semantic)));
  // A negative tabindex can mark a focus container, not a control owning its subtree.
  const controlSet = new Set(controls);
  // Capture visible <label> wrappers for visually hidden native radio/checkbox inputs.
  if (typeof Element !== "undefined" && document.body instanceof Element) {
    for (const lbl of winPilotQueryAll(document, "label")) {
      if (!visible(lbl) || controlSet.has(lbl)) continue;
      const ctrl = lbl.control || lbl.querySelector?.('input[type="radio"],input[type="checkbox"]');
      if (ctrl && ctrl.localName === "input" && (ctrl.type === "radio" || ctrl.type === "checkbox") &&
          !ctrl.disabled && !visible(ctrl)) {
        controls.push(lbl);
        controlSet.add(lbl);
      }
    }
  }
  function insideControl(el) {
    for (let node = el; node; node = node.parentElement) {
      if (controlSet.has(node)) return true;
    }
    return false;
  }
  const candidates = document.body?.getElementsByTagName?.("*") || [];
  const childCheckSelector = candidatesSelector + ",label";
  for (let i = 0, added = 0; i < Math.min(candidates.length, 12000) && added < 300; ++i) {
    const el = candidates[i];
    if (!el.matches("div,span,li,section,label") ||
        getComputedStyle(el).cursor !== "pointer" ||
        getComputedStyle(el.parentElement).cursor === "pointer" || !visible(el) ||
        insideControl(el) || !(el.innerText?.trim() || el.getAttribute("aria-label")) ||
        Array.from(el.querySelectorAll(childCheckSelector)).some(child => controlSet.has(child))) continue;
    controls.push(el);
    controlSet.add(el);
    added++;
  }
  return controls;
}
