# Security Policy

WinPilot operates directly on the Windows desktop and therefore treats **local safety, fail-closed integrity, and honest state reporting** as first-class engineering requirements.

## Security Model & Built-In Safeguards

1. **0ms Local Hardware Emergency Stop (`WinPilotWatchdog.exe`)**
   - Monitors physical keyboard input (`VK_ESCAPE`, explicitly ignoring `LLKHF_INJECTED` synthetic events).
   - Double-pressing physical `Esc` atomically increments a shared-memory generation counter (`MemoryMappedFile`), revoking any in-flight automation lease immediately without waiting for Python or LLM round-trips.
2. **Human Mouse/Keyboard Auto-Yield**
   - Physical user input takes priority over automation. When human input is detected during an active lease, automation yields instead of fighting the user for cursor or focus control.
3. **Password-Field Redaction**
   - Sensitive password controls are masked during UIA/frame observation so credentials are not inadvertently captured into model context.
4. **Strict HWND & State Preconditions (`rev` + `expect`)**
   - Every `act` call must reference the latest `rev` and `expect` (`result_ref`) token returned by `observe` or `extract`.
   - Window actions verify the bound `HWND` before dispatching input so focus-stealing popups cannot hijack keystrokes.
   - Server-mutating actions require explicit `allow_commit: true` and a globally unique client `op_id`.
5. **Ephemeral Browser Isolation**
   - v0.1 browser sessions run in isolated `work` + `ephemeral` profiles by default and never read or modify your personal browser profiles, saved passwords, or cookies.
6. **Zero Prebuilt Binaries & SHA-256 Verification**
   - The repository ships **no precompiled `.exe` files**.
   - All three native helpers (`WinPilotObserve.exe`, `WinPilotInput.exe`, `WinPilotWatchdog.exe`) are compiled locally from readable C# source using the Windows-bundled `.NET Framework 4.x` `csc.exe`.
   - Every native dispatch verifies all three executables against `MANIFEST.json` SHA-256 digests and rejects symlinks or hash mismatches (`HASH_MISMATCH`).
7. **Isolated Runtime Data Directory**
   - All runtime state (ledger, logs, temp artifacts) is confined to `WINPILOT_DATA_DIR` (default `%LOCALAPPDATA%\winpilot-mcp\v1`).

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `0.1.x` (Windows x64) | Yes |

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, report vulnerabilities privately via **GitHub Security Advisories**:
- Visit `https://github.com/lshxzhy/winpilot/security/advisories/new`

Please include:
- A clear description of the vulnerability and its impact.
- Minimal reproduction steps (preferably using synthetic targets such as `examples/card_desk_demo/`).
- Your Windows version, Python version, and the relevant `winpilot-doctor` output (redacting any local paths or environment details).

We aim to acknowledge reports within 72 hours and provide a remediation plan or fix as quickly as possible.
