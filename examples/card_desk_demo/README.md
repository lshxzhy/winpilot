# CardDesk Synthetic Verification Demo (Zero API Key)

A self-contained Windows Forms + Python loopback demo that reproduces three real-world desktop automation failure modes without any LLM API key, third-party accounts, or external network access.

## Why This Demo Exists

Most desktop automation demos only show a happy-path click. In real workflows, three failures cause silent data loss or duplicate submissions:

1. **`fake-success`** — Clicking **Save Ticket** returns HTTP `200` and shows a green **`Saved!`** banner in the UI, while the backend intentionally drops the write. Reading back `http://127.0.0.1:<port>/records` proves `0` records were persisted.
2. **`disconnect-after-save`** — The backend commits `1` record, then drops the TCP connection before returning a response. Re-checking `/records` and retrying with the same `op_id` confirms `1` record exists with zero duplicates.
3. **`wrong-window`** — A synthetic focus-stealing window (`Distractor Scratchpad`) appears before submission. Strict HWND/title binding blocks the write instead of typing into the wrong window.

## Requirements

- Windows x64 (uses the built-in `.NET Framework 4.x` `csc.exe` compiler — no Visual Studio required)
- Python 3.12+ (standard library only)

## Quick Start

### 1. Headless Self-Test (CI-Safe, ~2 seconds)

Compiles `CardDeskDemo.cs` to a temporary directory, starts the loopback server on a random port, and asserts all three scenarios:

```powershell
python examples/card_desk_demo/run_demo.py --self-test
```

### 2. Interactive Run with WinPilot MCP

Launch the synthetic WinForms app and loopback backend:

```powershell
python examples/card_desk_demo/run_demo.py --scenario fake-success
# or: --scenario disconnect-after-save
# or: --scenario wrong-window
```

Then from your MCP client connected to `winpilot`:

1. `session(op="list_windows", title_contains="CardDesk Demo")` to obtain the exact window `hwnd`, then `session(op="open", target="window", hwnd=<hwnd>)` to bind `CardDesk Demo`.
2. `observe(sid=..., mode="uia")` to inspect `TitleBox`, `OwnerBox`, `OpIdBox`, and `SaveButton` and read their 64-hex `uia_ref` handles.
3. `act(sid=..., op_id="...", rev=..., expect=..., steps=["uia_invoke"], uia_ref="<64-hex-ref>")` to click Save (omit `allow_commit`, which applies to web commit steps such as `click_ref`).
4. `session(op="open", target="web", surface="work", isolation="ephemeral", url="http://127.0.0.1:<port>/records")` and `extract(sid=..., mode="table")` to verify the actual persisted ledger.

> **Note:** The demo binary is named `CardDeskDemo.exe` (never `WinPilot*.exe`) so WinPilot treats it as a normal external target window.
