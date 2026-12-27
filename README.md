<div align="center">

# WinPilot

**Fast, token-efficient Windows desktop + browser control for AI agents — in just 5 MCP tools.**

Control native Windows apps (Win32 / WinForms / WPF / Electron / Qt) and web pages from one lightweight MCP server. Read filtered UI Automation trees, compact DOM/table JSON, and tight WGC region crops with `region_delta` — instead of burning your context window on megabyte full-screen screenshots every turn.

[![Platform](https://img.shields.io/badge/platform-Windows%20x64-0078D6?style=flat-square&logo=windows)](https://github.com/lshxzhy/winpilot)
[![Python](https://img.shields.io/badge/python-%3E%3D3.12-3776AB?style=flat-square&logo=python&logoColor=white)](https://github.com/lshxzhy/winpilot)
[![MCP](https://img.shields.io/badge/MCP-5%20Tools-10B981?style=flat-square)](docs/mcp-tools.md)
[![Zero VS Build](https://img.shields.io/badge/native%20build-csc.exe%20(Zero%20VS)-F59E0B?style=flat-square)](docs/native-build.md)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue?style=flat-square)](LICENSE)

**English** · [简体中文](README.zh-CN.md) · [MCP Tools](docs/mcp-tools.md) · [Architecture](docs/architecture.md) · [Native Build](docs/native-build.md) · [Security](SECURITY.md)

</div>

---

## Why WinPilot?

Built-in computer-use agents and screenshot-first desktop wrappers typically capture a full 1080p/4K screen on every single action, guess pixel coordinates, and spend 5–10 LLM round-trips filling a simple form. Browser-only MCP servers often load 30–50 tool schemas into every turn and still can't touch native Windows apps.

WinPilot is engineered around **structured-first observation, batched execution, and fast native Windows capture** so your agents finish real desktop + web workflows faster and with dramatically fewer tokens:

- **Way fewer tokens than screenshot-first computer-use loops** — Instead of sending multi-megabyte full-screen PNGs on every step, WinPilot reads filtered UIA controls (`uia_view="find"` + `uia_filter`) and compact web tables / interactive elements (`extract(compact=True)`) as lightweight JSON (typically a few KB).
- **Only 5 orthogonal MCP tools** — `session`, `observe`, `extract`, `act`, and `stop`. Small tool-schema overhead on every turn, zero tool-choice confusion.
- **Native Windows desktop + web in one server** — Drive Win32, WinForms, WPF, Electron, and Qt apps via UI Automation & Windows Graphics Capture (WGC), and switch seamlessly to structured web DOM/table/article extraction in the same workflow.
- **Batch multi-step edits into 1 LLM turn (`sequence`)** — Fill multiple fields, select dropdowns, and scroll in a single `act` call instead of burning a round-trip per keystroke or click.
- **Targeted region crops + instant `region_delta`** — When you actually need pixels (charts, custom canvases, dense dashboards), capture 1–8 tight regions instead of the full monitor. With `verify_after="frame"`, WinPilot returns `region_delta.changed_indices` directly in the action reply — zero extra turns to check what changed.
- **30-second install, zero Visual Studio** — Compiles 3 small C# x64 helpers in ~3 seconds using the `.NET Framework 4.x` `csc.exe` already included in Windows. No multi-GB SDK, no opaque prebuilt `.exe` files.

| Dimension | Screenshot-First Computer-Use (Generic / Built-in CUA) | Browser-Only Multi-Tool MCPs (30+ Tools) | WinPilot v0.2 |
| :--- | :--- | :--- | :--- |
| **Tool Schema Overhead** | Vision/coordinate actions | 30–50 tool schemas loaded every turn | **5 tools** (`session`, `observe`, `extract`, `act`, `stop`) |
| **Typical Observation Payload** | Full-screen PNG on every turn | Full DOM / accessibility dump | **Filtered UIA JSON, compact DOM/table JSON, or 1–8 tight WGC crops** |
| **Desktop + Web Coverage** | Vision-only desktop | Browser only | **Native Windows apps (UIA + WGC) + isolated web browser** |
| **Form Filling / Local Edits** | 1 step = 1 LLM round-trip | 1 step = 1 LLM round-trip | **Batched `sequence` = multiple edits in 1 round-trip** |
| **Post-Action Change Check** | Re-capture and re-read whole screen | Manual follow-up query | **Built-in `verify_after="frame"` + `region_delta.changed_indices`** |
| **Stale UI Recovery** | Blindly clicks shifted coordinates | Generic selector error | **Closed-enum field mismatch** (pinpoints exact stale field in 1 turn) |
| **Setup & Native Build** | Cloud VM or heavy runtime | Browser driver only | **Windows built-in `csc.exe`** (~3s build, zero Visual Studio) |

---

## Core Capabilities in Action

### 1. Filtered UIA Observation (No Full-Screen Screenshots Needed)

Query only the controls relevant to your task (`roles`, `name_contains`, `auto_id`, `limit`) and act directly by control handle:

```json
{
  "sid": "s_win_01",
  "mode": "uia",
  "uia_view": "find",
  "uia_filter": {
    "roles": ["Edit", "Button"],
    "limit": 12
  }
}
```

### 2. Batch Multiple Edits in a Single LLM Turn (`sequence`)

Fill an entire form and scroll in **one tool call** instead of burning 3 separate model turns:

```json
{
  "sid": "s_web_01",
  "op_id": "op_form_01",
  "rev": 3,
  "expect": "res_72f10a",
  "steps": ["sequence"],
  "sequence": [
    {"op": "fill_ref", "ref": "@e3", "text": "Quarterly Report"},
    {"op": "fill_ref", "ref": "@e4", "text": "Finance"},
    {"op": "scroll", "direction": "down", "pixels": 300}
  ]
}
```

### 3. Compact Structured Web Extraction (`extract`)

Pull clean, token-efficient tables, interactive controls, readable articles, or incremental accessibility diffs (`dom_interactive`, `table`, `article`, `records`, `ax_diff`, `tabs`, `downloads`, `screenshot`):

```json
{
  "sid": "s_web_01",
  "mode": "table",
  "compact": true
}
```

### 4. Multi-Region WGC Capture + `region_delta`

For custom-rendered UIs where pixels matter, capture up to 8 targeted rectangles instead of the whole screen:

```json
{
  "sid": "s_win_01",
  "mode": "frame",
  "regions": [[0, 0, 600, 400], [600, 0, 400, 400]]
}
```

When executing an action with `verify_after="frame"`, WinPilot compares region hashes internally with zero extra capture calls and reports exactly which regions changed:

```json
"region_delta": {
  "base_frame_id": 7,
  "changed_indices": [1]
}
```

*(So a ticking clock in region `1` is never mistaken for a page change in region `0`.)*

---

## What's New in v0.2

- **Cross-process embedded child surfaces (`surface_ref`)** — Observe and target embedded child canvases/panes across processes using generation-bound `surface_ref` tokens with unified hit, focus, and guard-phase reporting.
- **Explicit focus arbitration (`focus_policy`)** — Pass `focus_policy` (`"auto_when_idle"`, `"keep_background"`, or `"require_focused"`) on window actions so agents can observe in the background or avoid interrupting active foreground work.
- **Unified Set 1 keymap & named `key_hold`** — Schema validation and native input share one authoritative IBM Set 1 keymap; `key_hold` supports canonical key names (resolved on the target window's keyboard layout) as well as raw `scancode` + `extended`.
- **Ordinary-window vs. `#32770` picker `sequence` separation** — Confirmed ordinary windows unlock expanded editing hotkeys (`Ctrl+Z/Y/C/V/X`, `Backspace`, `Delete`, `Tab`, `Shift+Tab`, `Escape`, arrow/page keys) in a single batched `sequence`, while system file dialogs remain tightly scoped.
- **Exact `frame_physical` coordinates & strict tri-state freshness** — Frame observations attach output-only `coord_meta` for lossless preview-to-frame coordinate mapping, paired with strict tri-state `content_changed` (`true` / `false` / `"unknown"`) diagnostics.
- **Runtime version provenance (`meta`)** — Every reply includes `meta.service_build`, `meta.contract_version`, and `meta.native_build_id` while keeping the complete `tools/list` MCP stdio payload compact (`<= 13.5 KB`).

---

## 30-Second Quick Start

**Requirements:** Windows 10/11 x64, Python 3.12+. No Visual Studio required.

```powershell
git clone https://github.com/lshxzhy/winpilot.git
cd winpilot
python scripts/quickstart.py
# Re-run read-only preflight diagnostics anytime:
.\.venv\Scripts\winpilot-doctor.exe
```

What `quickstart.py` does:
1. Creates a local `.venv` and installs `winpilot` (with browser dependencies).
2. Compiles `WinPilotObserve.exe`, `WinPilotInput.exe`, and `WinPilotWatchdog.exe` via Windows' built-in `.NET Framework 4.x` `csc.exe` and writes `MANIFEST.json`.
3. Runs `winpilot-doctor` to confirm Python, native helpers, and runtime paths are ready.

---

## Connect to Your MCP Client

WinPilot runs as a standard `stdio` MCP server via `winpilot --mcp` (or `python -m winpilot --mcp`).

<details open>
<summary><strong>Codex / Generic Stdio MCP Client</strong></summary>

```json
{
  "mcpServers": {
    "winpilot": {
      "command": "winpilot",
      "args": ["--mcp"]
    }
  }
}
```

</details>

<details>
<summary><strong>Claude Desktop</strong> (<code>%APPDATA%\Claude\claude_desktop_config.json</code>)</summary>

```json
{
  "mcpServers": {
    "winpilot": {
      "command": "winpilot",
      "args": ["--mcp"]
    }
  }
}
```

> Runtime data defaults to `%LOCALAPPDATA%\winpilot-mcp\v1`. To override it in a JSON config, set `"env": { "WINPILOT_DATA_DIR": "<explicit-path>" }` with an expanded absolute path (JSON clients do not expand `%VAR%` syntax).

</details>

<details>
<summary><strong>Cursor</strong> (<code>.cursor/mcp.json</code>)</summary>

```json
{
  "mcpServers": {
    "winpilot": {
      "command": "python",
      "args": ["-m", "winpilot", "--mcp"]
    }
  }
}
```

</details>

---

## 5-Tool MCP Surface

| Tool | What It Does | Highlights |
| :--- | :--- | :--- |
| **`session`** | `probe`, `list_windows`, `open` (`window` / `web`), `status`, `reconcile`, `close` | Discover HWNDs, bind desktop apps, open isolated web pages, reconcile `op_id` state |
| **`observe`** | Capture filtered `uia` trees or multi-region `frame` snapshots | `uia_view="find"` + `uia_filter` for compact reads; 1–8 WGC `regions` |
| **`extract`** | Structured web readback (`dom_interactive`, `table`, `article`, `records`, `ax_diff`, `screenshot`) | `compact: true` and targeted filters keep context small |
| **`act`** | Execute UIA invoke/set_value, DPI-aware mouse/keyboard, web clicks, or batched `sequence` | `verify_after="frame"` returns `region_delta`; `allow_commit: true` for web submits |
| **`stop`** | Cancel in-flight actions immediately | Paired with 0ms local hardware double-`Esc` stop |

**Example guarded web submit & honest `reply()` envelope:**

```json
{
  "sid": "s_web_01",
  "op_id": "op_8b3f2c1a9d4e",
  "rev": 4,
  "expect": "res_91a7c0",
  "steps": ["click_ref"],
  "ref": "@e12",
  "allow_commit": true
}
```

```json
{
  "v": 1,
  "rid": "r_3d8a19c0",
  "sid": "s_web_01",
  "op_id": "op_8b3f2c1a9d4e",
  "status": "done",
  "code": "OK",
  "effect": "dispatched",
  "data": {
    "transport_state": "sent",
    "business_result": "unknown"
  }
}
```

*(For desktop UIA buttons, use `"steps": ["uia_invoke"]` with the 64-hex `uia_ref` returned by `observe(mode="uia")` — no `allow_commit` field.)*

See [docs/mcp-tools.md](docs/mcp-tools.md) for the complete reference.

---

## Architecture

<p align="center">
  <img src="docs/assets/architecture.svg" alt="WinPilot v0.1 Architecture Diagram" width="100%" />
</p>

```mermaid
flowchart LR
    Client["MCP Host\n(Codex / Claude / Cursor / CLI)"] -->|stdio JSON-RPC\n5 tools| Server["WinPilot MCP Server\n& Core Daemon"]
    Server --> Ledger["State Tokens & op_id Ledger"]
    Server -->|Framed IPC| Observe["WinPilotObserve.exe\nFiltered UIA + Cropped WGC"]
    Server -->|Framed IPC| Input["WinPilotInput.exe\nHWND-Bound UIA / Input"]
    Server -->|Shared Memory| Watchdog["WinPilotWatchdog.exe\n0ms Double-Esc & Human Yield"]
    Server -->|Isolated Context| Browser["Ephemeral Work Browser\nCompact DOM / Table Extract"]
```

---

## Try It Locally in 2 Seconds (Zero API Key)

Test the full native WinForms + loopback web workflow locally with **zero LLM API keys** and **zero external network calls**:

<p align="center">
  <img src="docs/assets/demo-scenarios.svg" alt="CardDesk Demo Scenarios" width="100%" />
</p>

```powershell
# Headless self-test: compiles CardDeskDemo.cs with csc.exe and runs all 3 scenarios
python examples/card_desk_demo/run_demo.py --self-test

# Launch the live synthetic WinForms app + loopback backend for interactive MCP testing
python examples/card_desk_demo/run_demo.py --scenario fake-success
```

See [examples/card_desk_demo/README.md](examples/card_desk_demo/README.md) for step-by-step instructions.

---

## Built-In Guardrails (Zero Friction)

WinPilot keeps safety out of your way while protecting real desktop workflows by default:

- **0ms physical emergency stop** — Double-press `Esc` on your keyboard at any time to revoke in-flight automation immediately via shared memory (`WinPilotWatchdog.exe`).
- **Automatic human-yield** — Move your mouse or type, and WinPilot immediately yields instead of fighting you for cursor or focus.
- **Strict HWND binding & precondition tokens (`rev` + `expect`)** — Focus-stealing popups never receive stray keystrokes; stale views report the exact mismatched field for 1-turn recovery.
- **No duplicate submits** — Every mutating action carries a unique `op_id` backed by a local SQLite ledger (`reconcile` before retrying ambiguous timeouts).
- **Clean browser & secret hygiene** — Web sessions run in an isolated ephemeral profile (never touching personal tabs/cookies), password fields are redacted natively, and native helpers are SHA-256 verified against `MANIFEST.json`.

See [SECURITY.md](SECURITY.md) for the full threat model.

---

## Scope & Roadmap

### Included in v0.1
- **Native Windows x64 desktop control**: filtered UIA inspection/actions, targeted multi-region WGC capture, `region_delta`, HWND-bound DPI-aware input, and 0ms Watchdog.
- **Isolated ephemeral work browser**: compact `dom_interactive`, `table`, `article`, `records`, and `ax_diff` extraction plus batched `sequence` edits.
- **Zero-VS native source build** via Windows' built-in `.NET 4.x` `csc.exe`, plus 801 automated tests and a zero-API-key local demo.

### Current Boundaries
- **Windows x64 only** (Python 3.12+); macOS and Linux are not supported.
- **Isolated browser only in v0.1**: does not attach to or mutate your personal/daily browser profile.
- **Honest outcome reporting**: generic UI clicks return `business_result="unknown"` until verified via `observe` / `extract` readback.
- **Naming note**: WinPilot is an independent open-source Windows MCP server and is not affiliated with unrelated projects sharing the name.

### v0.2 Roadmap
- Richer incremental UIA/AX diffing and compact structured change summaries.
- Optional non-focus-stealing status indicators and read-only stop-history diagnostics.
- Additional zero-API-key benchmarks for multi-pane desktop workflows.

---

## Documentation & License

- [MCP Tools Reference](docs/mcp-tools.md)
- [Architecture Overview](docs/architecture.md)
- [Native Build & SHA-256 Verification](docs/native-build.md)
- [Security Model](SECURITY.md)
- [Contributing Guide](CONTRIBUTING.md)

Released under the [MIT License](LICENSE).
