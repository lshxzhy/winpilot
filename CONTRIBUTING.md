# Contributing to WinPilot

Thank you for your interest in contributing to WinPilot! We welcome bug reports, documentation improvements, synthetic test scenarios, and well-scoped pull requests.

## Development Environment

- **OS:** Windows 10 or Windows 11 (x64)
- **Python:** 3.12 or newer
- **C# Compiler:** Built-in `.NET Framework 4.x` x64 `csc.exe` (`%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe`) — Visual Studio is **not** required.

### Setup

```powershell
git clone https://github.com/lshxzhy/winpilot.git
cd winpilot
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
```

### Building Native Helpers

Compile `WinPilotObserve.exe`, `WinPilotInput.exe`, and `WinPilotWatchdog.exe` and regenerate `MANIFEST.json`:

```powershell
powershell -ExecutionPolicy Bypass -File scripts/build_native.ps1
```

> **Never commit compiled `.exe` files or machine-specific artifacts.** All native binaries must be built from source on the user's or CI runner's machine.

### Running Checks & Tests

```powershell
# 1. Read-only environment & SHA-256 preflight
winpilot-doctor

# 2. Python unit tests
pytest

# 3. Zero-API-Key synthetic demo self-test (compiles CardDeskDemo.cs & checks all 3 scenarios)
python examples/card_desk_demo/run_demo.py --self-test
```

## Pull Request Guidelines

1. **Keep the 5-tool MCP surface disciplined:** Avoid adding overlapping MCP tools when an existing tool parameter or mode suffices.
2. **Preserve safety invariants:**
   - Never weaken `Watchdog.cs` hardware stop or human-yield behavior.
   - Never bypass `MANIFEST.json` SHA-256 verification.
   - Never fabricate `business_result` on generic web clicks (keep honest `"unknown"` reporting unless explicitly verified).
3. **Use synthetic fixtures for tests and demos:** Never include personal desktop screenshots, real account data, or local absolute paths in tests, docs, or assets.
4. **Ensure CI is green:** All PRs run on `windows-latest` via `.github/workflows/ci.yml` (native build, SHA-256 tamper rejection, `pip check`, `pytest`, and CardDesk `--self-test`).

## Reporting Bugs & Feature Requests

- Open an issue on [GitHub Issues](https://github.com/lshxzhy/winpilot/issues) with reproduction steps and your Windows/Python versions.
- For security issues, see [SECURITY.md](SECURITY.md).
