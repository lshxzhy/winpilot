# MCP Tools Reference

WinPilot exposes **5 MCP tools** over `stdio` (`winpilot --mcp` or `python -m winpilot --mcp`):

1. `session`
2. `observe`
3. `extract`
4. `act`
5. `stop`

---

## 1. `session`

Manages target sessions, preflight probes, and `op_id` reconciliation.

### Common Operations (`op`)

- `probe`: Inspect available targets and runtime readiness.
- `list_windows`: Discover visible top-level desktop windows and their `hwnd` handles (optional filters such as `title_contains`).
- `open`: Open or bind a target (`target="window"` with required `hwnd`, or `target="web"` with `surface="work"`, `isolation="ephemeral"`, `url="http://127.0.0.1:..."`).
- `status`: Check active session metadata.
- `reconcile`: Inspect the ledger status of an existing `op_id` (pass `op_id` only, no `sid`).
- `close`: Close and clean up a session.

### Example: Open Ephemeral Readback Page

```json
{
  "op": "open",
  "target": "web",
  "surface": "work",
  "isolation": "ephemeral",
  "url": "http://127.0.0.1:18923/records"
}
```

### Example: Reconcile an Ambiguous `op_id`

```json
{
  "op": "reconcile",
  "op_id": "op_8b3f2c1a9d4e"
}
```

---

## 2. `observe`

Captures live state from a bound window or web session and mints fresh precondition tokens (`rev` and `result_ref`).

### Key Parameters

- `sid` (required): Session ID.
- `mode`: `"uia"` (UI Automation tree) or `"frame"` (WGC region capture).
- `uia_view`: `"full"`, `"focus"`, or `"find"`.
- `uia_filter`: Narrow UIA output by `auto_id`, `name_contains`, `roles`, and `limit`.
- `regions`: Capture 1–8 targeted screen regions in a single frame (`[left, top, width, height]` in unscaled `frame_physical` pixels).
- **Output metadata**: Frame observations attach output-only `data.coord_meta` (for exact preview-to-frame / screen / `client_physical` coordinate mapping) and, when cross-process embedded child canvases are present, generation-bound `data.surfaces` tokens (`surface_ref`) that can be passed as `expect` on subsequent window actions.

### Example

```json
{
  "sid": "s_window_01",
  "mode": "uia",
  "uia_view": "find",
  "uia_filter": {
    "roles": ["Edit", "Button", "Text"],
    "limit": 12
  }
}
```

---

## 3. `extract`

Extracts structured content from a web session so agents can verify outcomes cheaply without relying on raw screenshots.

### Key Parameters

- `sid` (required): Session ID.
- `mode`: `"dom_interactive"`, `"table"`, `"article"`, `"records"`, `"ax_diff"`, `"tabs"`, `"downloads"`, `"screenshot"`.
- `compact`: `true` for token-efficient initial reads.
- `filter`: Narrow by `tags`, `roles`, `contains`, or `columns`.

### Example: Verify Persisted Ledger Table

```json
{
  "sid": "s_web_01",
  "mode": "table",
  "compact": true
}
```

---

## 4. `act`

Executes a single guarded action (or a bounded local edit `sequence`) against a session.

### Required Guard Parameters

- `sid`: Session ID.
- `op_id`: Globally unique client idempotency ID (e.g., UUID). Reuse only when retrying the exact same ambiguous operation after reconciling.
- `rev`: Integer revision from the most recent `observe` or `extract`.
- `expect`: Exact `data.result_ref` token from that same `observe` or `extract`.
- `steps`: Single-item array naming the step (e.g., `["uia_set_value"]`, `["uia_invoke"]`, `["click_ref"]`, `["fill_ref"]`, `["sequence"]`).
- `allow_commit`: Defaults to `false`. Used on supported commit actions (such as web `click_ref` or `submit`) to explicitly authorize server-mutating submissions; omitted on desktop UIA control actions like `uia_invoke` / `uia_set_value`.
- `focus_policy` *(window actions)*: Optional focus arbitration policy — `"auto_when_idle"` (default), `"keep_background"` (never steal focus; refuse if not foreground), or `"require_focused"`.
- `key_hold` *(window actions)*: Requires `duration_ms` (`1..5000`) and **either** canonical `key` (resolved against the target window's keyboard layout from the unified Set 1 keymap) **or** raw `scancode` (`1..127`) + `extended` (`true`/`false`).
- `sequence` *(window actions)*: On confirmed ordinary windows, supports expanded local editing hotkeys (`Ctrl+Z/Y/C/V/X`, `Backspace`, `Delete`, `Tab`, `Shift+Tab`, `Escape`, `Up`/`Down`/`PageUp`/`PageDown`) in addition to verified edit keys; on `#32770` file/folder pickers, remains scoped to verified picker edits.
- **Runtime provenance (`meta`)**: Every response includes `meta.service_build`, `meta.contract_version`, and `meta.native_build_id`.

### Example 1: Desktop UIA Fill & Invoke

*(Pass the 64-character hex `uia_ref` returned by `observe(mode="uia")`.)*

```json
{
  "sid": "s_window_01",
  "op_id": "op_9a2c4f81e0b3",
  "rev": 3,
  "expect": "res_72f10a",
  "steps": ["uia_set_value"],
  "uia_ref": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  "text": "Quarterly ledger check"
}
```

```json
{
  "sid": "s_window_01",
  "op_id": "op_8b3f2c1a9d4e",
  "rev": 4,
  "expect": "res_91a7c0",
  "steps": ["uia_invoke"],
  "uia_ref": "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
}
```

### Example 2: Guarded Web Submit (`allow_commit: true`)

```json
{
  "sid": "s_web_01",
  "op_id": "op_4c7e1a2b9f01",
  "rev": 2,
  "expect": "res_54b2d8",
  "steps": ["click_ref"],
  "ref": "@e12",
  "allow_commit": true
}
```

> **Honest Result Contract:** Generic web clicks and external desktop button clicks return `business_result: "unknown"`. Always confirm business persistence with a subsequent `observe` or `extract` readback.

---

## 5. `stop`

Immediately cancels in-flight automation for a session (or globally when `sid` is omitted).

```json
{
  "sid": "s_window_01"
}
```

For physical 0ms cancellation at the OS level, double-press `Esc` on the hardware keyboard at any time.
