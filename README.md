<div align="center">

# WinPilot

**Did it actually save? Verify the outcome, not the toast.**

A safe, verifiable Windows MCP control plane for AI agents — combining Windows Graphics Capture (WGC) + UI Automation, 0ms local hardware emergency stop, human mouse/keyboard auto-yield, password-field redaction, an `op_id` idempotent ledger, and isolated ephemeral browser readback.

[![Platform](https://img.shields.io/badge/platform-Windows%20x64-0078D6?style=flat-square&logo=windows)](https://github.com/lshxzhy/winpilot)
[![Python](https://img.shields.io/badge/python-%3E%3D3.12-3776AB?style=flat-square&logo=python&logoColor=white)](https://github.com/lshxzhy/winpilot)
[![MCP](https://img.shields.io/badge/MCP-5%20Tools-10B981?style=flat-square)](docs/mcp-tools.md)
[![Zero VS Build](https://img.shields.io/badge/native%20build-csc.exe%20(Zero%20VS)-F59E0B?style=flat-square)](docs/native-build.md)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue?style=flat-square)](LICENSE)

**English** · [简体中文](README.zh-CN.md) · [Architecture](docs/architecture.md) · [MCP Tools](docs/mcp-tools.md) · [Native Build](docs/native-build.md) · [Security](SECURITY.md)

</div>

---

## Why WinPilot?

Most computer-use agents operate on a **"screenshot + blind click"** loop: take a full-screen screenshot, guess coordinates, click, see a green `"Saved!"` toast, and hope for the best. When a toast lies, a network call drops after commit, or a popup steals focus, blind clickers silently lose data, submit duplicates, or type into the wrong window.

WinPilot treats Windows UI control as a **verifiable state machine**, not a macro recorder:

| Capability | Typical Screenshot + Blind Clicker | WinPilot v0.1 |
| :--- | :--- | :--- |
| **Emergency Stop** | Software poll or terminal `Ctrl+C` (lags behind queued input) | **0ms native hardware interlock** (`WinPilotWatchdog.exe`, physical double-`Esc` revokes in-flight lease via shared memory) |
| **Human Takeover** | Fights the user for cursor & focus | **Automatic human-yield** — physical mouse/keyboard input immediately pauses automation |
| **Password Safety** | Raw screenshots & UI dumps can leak secrets | **Password-field redaction** at the native observation layer |
| **Duplicate Protection** | Retrying after a timeout double-submits forms | **`op_id` idempotent ledger** + `reconcile` before retry + explicit `allow_commit` gate |
| **Window Integrity** | Blind coordinates type into focus-stealing popups | **Strict HWND binding** + `rev` & `expect` precondition tokens |
| **Supply Chain / Build** | Ships opaque prebuilt binaries or requires multi-GB Visual Studio | **Zero prebuilt EXEs** — compiles 3 tiny C# helpers via built-in `.NET 4.x csc.exe` + **SHA-256 `MANIFEST.json` verification** before every dispatch |
| **Browser Hygiene** | Attaches to or pollutes your personal browser profile | **Isolated `work` + `ephemeral` browser** by default — never touches personal profiles |

---

## Architecture

<p align="center">
  <img src="docs/assets/architecture.svg" alt="WinPilot v0.1 Architecture Diagram" width="100%" />
</p>

```mermaid
flowchart LR
    Client["MCP Host\n(Claude Desktop / Cursor / CLI)"] -->|stdio JSON-RPC\n5 tools| Server["WinPilot MCP Server\n& Core Daemon"]
    Server --> Ledger["op_id SQLite Ledger\n& State Guard"]
    Server -->|SHA-256 verified\nframed IPC| Observe["WinPilotObserve.exe\nWGC + UIA + Password Redaction"]
    Server -->|SHA-256 verified\nframed IPC| Input["WinPilotInput.exe\nHWND-Bound Input & UIA"]
    Server -->|Shared-Memory Lease| Watchdog["WinPilotWatchdog.exe\n0ms Double-Esc Stop & Human Yield"]
    Server -->|Isolated Profile| Browser["Ephemeral Work Browser\nDOM / Table Readback"]
```

---

## 30-Second Quick Start

**Requirements:** Windows 10/11 x64, Python 3.12+. No Visual Studio or C++ Build Tools needed — WinPilot compiles its 3 native helpers directly from C# source using the `.NET Framework 4.x` `csc.exe` already included in Windows.

```powershell
git clone https://github.com/lshxzhy/winpilot.git
cd winpilot
python scripts/quickstart.py
# Re-run read-only preflight diagnostics anytime:
.\.venv\Scripts\winpilot-doctor.exe
```

What `quickstart.py` does:
1. Installs `winpilot` in your Python 3.12+ environment.
2. Compiles `WinPilotObserve.exe`, `WinPilotInput.exe`, and `WinPilotWatchdog.exe` via `%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe` and writes their SHA-256 digests to `MANIFEST.json`.
3. Runs `winpilot-doctor` (strictly read-only preflight diagnostics) to verify binary hashes, environment readiness, and data directory isolation (`WINPILOT_DATA_DIR`, default `%LOCALAPPDATA%\winpilot-mcp\v1`).

---

## Connect to Your MCP Client

WinPilot exposes a standard `stdio` MCP server via `winpilot --mcp` (or `python -m winpilot --mcp`).

<details open>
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

> Runtime state defaults to `%LOCALAPPDATA%\winpilot-mcp\v1`. To override it in a JSON config, set `"env": { "WINPILOT_DATA_DIR": "<explicit-path>" }` with an expanded absolute path (JSON clients do not expand `%VAR%` syntax).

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

<details>
<summary><strong>Generic Stdio MCP Client / CLI Agent</strong></summary>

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

---

## 5-Tool MCP Surface

WinPilot deliberately keeps its MCP surface small so models spend tokens on verification rather than tool-choice ambiguity:

| Tool | Purpose | Key Guardrails |
| :--- | :--- | :--- |
| **`session`** | `probe`, `open` (`window` / `web`), `status`, `reconcile`, `close` | Isolated `work` + `ephemeral` web mode; `reconcile` inspects an existing `op_id` before any retry |
| **`observe`** | Capture window state via `uia` tree or `frame` (WGC regions) | Password fields redacted; returns `rev` + `result_ref` precondition tokens |
| **`extract`** | Structured readback (`dom_interactive`, `table`, `article`, `records`, `ax_diff`, `screenshot`) | Compact/filtered reads to save tokens; verifiable DOM/table inspection |
| **`act`** | Execute a single guarded step or bounded local edit `sequence` | Requires `op_id`, latest `rev`, and `expect` token; server-mutating submits require `allow_commit: true` |
| **`stop`** | Cancel in-flight automation immediately | Complements hardware double-`Esc` 0ms local stop |

**Example `act` call (guarded web commit with `allow_commit: true`):**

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

*(For desktop UIA buttons, use `"steps": ["uia_invoke"]` with the 64-hex `uia_ref` returned by `observe(mode="uia")` — no `allow_commit` field.)*

**Example response (honest `reply()` envelope):**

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

See [docs/mcp-tools.md](docs/mcp-tools.md) for full parameter references and workflows.

---

## Zero-API-Key Verification Demo

Don't take our word for it — reproduce all three failure modes locally in 2 seconds with **zero LLM API keys** and **zero external network calls**:

<p align="center">
  <img src="docs/assets/demo-scenarios.svg" alt="CardDesk Demo Verification Scenarios" width="100%" />
</p>

```powershell
# Headless self-test: compiles CardDeskDemo.cs with csc.exe and verifies all 3 scenarios
python examples/card_desk_demo/run_demo.py --self-test

# Or launch the live synthetic WinForms app + loopback backend for interactive MCP runs
python examples/card_desk_demo/run_demo.py --scenario fake-success
```

See [examples/card_desk_demo/README.md](examples/card_desk_demo/README.md) for step-by-step instructions.

---

## Honest Scope & Roadmap

We believe developer trust comes from stating exact boundaries upfront:

### Included in v0.1
- **Windows x64 desktop automation** via WGC frame capture, UI Automation, HWND-bound input, and 0ms hardware Watchdog.
- **Per-region post-action change detection (`region_delta`)** on multi-region captures and **closed-enum stale-view diagnostics** (pinpointing the first mismatched view field without echoing secrets).
- **Isolated ephemeral work browser** (`surface="work"`, `isolation="ephemeral"`) for clean-room web interaction and loopback/table readback.
- **Idempotent `op_id` ledger**, `allow_commit` guard, password-field redaction, and SHA-256 verified native builds.

### Explicit Non-Goals & Current Limits in v0.1
- **No generic web business reconciliation:** Clicking an arbitrary button on a third-party website cannot prove backend persistence by itself — WinPilot honestly reports `business_result="unknown"` until you verify via readback.
- **No personal/daily browser takeover:** v0.1 does not attach to or mutate your everyday browser profile.
- **Windows x64 only:** macOS and Linux are not supported.
- **Naming note:** WinPilot is an independent open-source Windows MCP control plane; it is not affiliated with other unrelated projects that may share the name.

### v0.2 Roadmap
- Richer incremental UIA/AX diffing and compact structured change summaries.
- Optional non-focus-stealing status indicators and read-only stop-history diagnostics.
- Additional zero-API-key verification benchmarks for complex multi-pane desktop apps.

---

## Documentation & License

- [Architecture Overview](docs/architecture.md)
- [MCP Tools Reference](docs/mcp-tools.md)
- [Native Build & SHA-256 Verification](docs/native-build.md)
- [Security Model & Vulnerability Reporting](SECURITY.md)
- [Contributing Guide](CONTRIBUTING.md)

Released under the [MIT License](LICENSE).
