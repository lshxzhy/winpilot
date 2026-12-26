# WinPilot Architecture

WinPilot separates **policy, idempotency, and MCP protocol handling** (Python 3.12+) from **low-level Windows desktop observation, input dispatch, and hardware emergency stop** (three tiny C# x64 helpers compiled locally via `.NET Framework 4.x` `csc.exe`).

![WinPilot v0.1 Architecture](assets/architecture.svg)

## Process & Trust Boundaries

| Component | Runtime | Responsibility |
| :--- | :--- | :--- |
| **MCP Server (`winpilot --mcp`)** | Python 3.12+ (`stdio`) | Exposes the 5 MCP tools (`session`, `observe`, `extract`, `act`, `stop`) and enforces JSON schema validation. |
| **Core Daemon & Ledger** | Python 3.12+ | Manages session lifecycle, `rev`/`expect` state tokens, `op_id` SQLite ledger, `reconcile` checks, and `WINPILOT_DATA_DIR` isolation. |
| **Native Bridge** | Python 3.12+ | Verifies `MANIFEST.json` SHA-256 digests before every native worker dispatch and speaks length-prefixed JSON frames over stdin/stdout pipes. |
| **`WinPilotObserve.exe`** | C# / .NET 4.x x64 | Windows Graphics Capture (WGC) region frames + UI Automation tree snapshots with password-field redaction. |
| **`WinPilotInput.exe`** | C# / .NET 4.x x64 | HWND-bound keyboard/mouse input and UIA `Invoke` / `SetValue` actions with strict foreground/target validation. |
| **`WinPilotWatchdog.exe`** | C# / .NET 4.x x64 | Physical double-`Esc` 0ms emergency stop and human mouse/keyboard auto-yield via shared-memory lease generation (`MemoryMappedFile`). |
| **Ephemeral Work Browser** | Isolated profile (`work` + `ephemeral`) | Clean temporary browser context for structured DOM/table extraction and loopback/web readback without touching personal profiles. |

## Verification-First Execution Flow

```mermaid
sequenceDiagram
    participant Host as MCP Host
    participant Core as WinPilot Core & Ledger
    participant Obs as WinPilotObserve.exe
    participant Inp as WinPilotInput.exe
    participant Wd as WinPilotWatchdog.exe

    Host->>Core: session(op="list_windows") -> session(op="open", target="window", hwnd=...)
    Core-->>Host: sid + bound HWND
    Host->>Core: observe(sid, mode="uia")
    Core->>Obs: SHA-256 verified framed request
    Obs-->>Core: UIA tree (passwords redacted, 64-hex uia_ref)
    Core-->>Host: rev=4, result_ref="res_91a7c0"
    Host->>Core: act(sid, op_id, rev=4, expect="res_91a7c0", steps=["uia_invoke"], uia_ref=...)
    Core->>Wd: Check lease generation (0ms interlock)
    Core->>Inp: Dispatch HWND-bound UIA invoke
    Inp-->>Core: Dispatched
    Core-->>Host: status="done", code="OK", effect="dispatched"
    Host->>Core: observe / extract readback
    Core-->>Host: Verified persisted state
```

## Key Design Invariants

1. **Precondition Tokens (`rev` + `expect`):** An action cannot run against stale UI state. If the window changed since the last observation, WinPilot rejects the action instead of blindly clicking.
2. **Idempotent `op_id` Ledger:** Every mutating `act` requires a unique `op_id`. If a timeout or disconnect occurs after dispatch, the agent calls `session(op="reconcile", op_id=...)` and reads back state rather than blindly retrying with a new `op_id`.
3. **Honest Business Outcome Reporting:** On generic web clicks or external UI buttons, WinPilot reports `business_result="unknown"` because a UI click alone cannot prove backend persistence.
4. **Isolated State Root:** All runtime state is stored under `WINPILOT_DATA_DIR` (default `%LOCALAPPDATA%\winpilot-mcp\v1`).
