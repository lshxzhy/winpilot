# Native Build & SHA-256 Verification

WinPilot ships **zero precompiled `.exe` files** in the repository. Instead, all three native Windows x64 helpers are compiled locally from readable C# source using the `.NET Framework 4.x` compiler (`csc.exe`) that ships with Windows 10 and Windows 11.

## Why `csc.exe`?

- **Zero Visual Studio install:** No multi-gigabyte C++ Build Tools or SDK downloads required.
- **Full auditability:** Every line of native code (`Observe.cs`, `Input.cs`, `Watchdog.cs`, `Common.cs`, `Guard.cs`, `Hot.cs`, `Confirm.cs`, `Vault.cs`) is plain C# in the repository.
- **Fast local rebuilds:** All three x64 executables compile in ~2 seconds.

## Native Helpers Built

| Executable | Purpose |
| :--- | :--- |
| `WinPilotObserve.exe` | Windows Graphics Capture (WGC) region frames + UI Automation inspection + password-field masking |
| `WinPilotInput.exe` | HWND-bound keyboard/mouse input and UIA `Invoke` / `SetValue` |
| `WinPilotWatchdog.exe` | Physical double-`Esc` 0ms emergency stop + human mouse/keyboard auto-yield |

## How to Build

Run the build script from the repository root:

```powershell
powershell -ExecutionPolicy Bypass -File scripts/build_native.ps1
```

Or run the one-command bootstrapper (installs package, builds native helpers, and runs diagnostics):

```powershell
python scripts/quickstart.py
```

The build script invokes:
- `%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe`
- Flags: `/nologo /target:exe /platform:x64 /optimize+ /codepage:65001 /warnaserror+`
- System WinRT metadata references from `%WINDIR%\System32\WinMetadata` and WPF UIAutomation assemblies from `.NET Framework 4.x`.

## `MANIFEST.json` & SHA-256 Tamper Rejection

After compiling all three binaries, `build_native.ps1` computes each file's lowercase SHA-256 digest and writes `MANIFEST.json`:

```json
{
  "version": "2.0.0",
  "protocol": 2,
  "platform": "windows-x64",
  "sha256": {
    "WinPilotObserve.exe": "<64-char hex digest>",
    "WinPilotInput.exe": "<64-char hex digest>",
    "WinPilotWatchdog.exe": "<64-char hex digest>"
  }
}
```

Before every native worker dispatch, `winpilot.native.bridge.verify()`:
1. Rejects duplicate JSON keys and verifies `protocol == 2` and `version == "2.0.0"`.
2. Rejects any symlinked executable.
3. Recomputes SHA-256 for all three `.exe` files and raises `ValueError("HASH_MISMATCH ...")` if any single byte was modified.

You can verify your build at any time with the read-only preflight CLI:

```powershell
winpilot-doctor
```
