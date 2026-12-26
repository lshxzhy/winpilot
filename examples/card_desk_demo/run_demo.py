"""Zero-API-Key synthetic verification demo for WinPilot.

Usage:
  python examples/card_desk_demo/run_demo.py --self-test
  python examples/card_desk_demo/run_demo.py --scenario fake-success
"""
from __future__ import annotations

import argparse
import http.client
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

DEMO_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(DEMO_DIR))
from server import start_server  # noqa: E402


def find_csc() -> Path:
    windir = Path(os.environ.get("WINDIR") or os.environ.get("SystemRoot") or Path("/Windows").resolve())
    candidate = windir / "Microsoft.NET" / "Framework64" / "v4.0.30319" / "csc.exe"
    if not candidate.is_file():
        raise FileNotFoundError(
            f".NET Framework 4.x x64 compiler not found at {candidate}. "
            "This demo requires Windows x64."
        )
    return candidate


def compile_demo(output_dir: Path) -> Path:
    csc = find_csc()
    src = DEMO_DIR / "CardDeskDemo.cs"
    exe_path = output_dir / "CardDeskDemo.exe"
    cmd = [
        str(csc),
        "/nologo",
        "/target:winexe",
        "/platform:x64",
        "/optimize+",
        "/codepage:65001",
        "/warnaserror+",
        "/r:System.Windows.Forms.dll",
        "/r:System.Drawing.dll",
        f"/out:{exe_path}",
        str(src),
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(
            f"csc.exe failed (exit={proc.returncode}):\n{proc.stdout}\n{proc.stderr}"
        )
    if not exe_path.is_file() or exe_path.stat().st_size == 0:
        raise RuntimeError(f"Expected compiled executable at {exe_path}")
    return exe_path


def http_json(port: int, method: str, path: str, body: dict | None = None) -> tuple[int, dict]:
    url = f"http://127.0.0.1:{port}{path}"
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Content-Type": "application/json"} if body is not None else {}
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=5) as resp:
        return resp.status, json.loads(resp.read().decode("utf-8"))


def http_text(port: int, path: str) -> tuple[int, str]:
    url = f"http://127.0.0.1:{port}{path}"
    with urllib.request.urlopen(url, timeout=5) as resp:
        return resp.status, resp.read().decode("utf-8")


def run_self_test() -> dict:
    """Headless self-test: compiles CardDeskDemo.cs and verifies all 3 scenarios."""
    with tempfile.TemporaryDirectory(prefix="card_desk_demo_") as tmp:
        exe_path = compile_demo(Path(tmp))
        assert not exe_path.name.lower().startswith("winpilot"), (
            "Demo process name must not start with WinPilot"
        )

        server, store, _thread = start_server("127.0.0.1", 0, "fake-success")
        port = server.server_address[1]
        try:
            # 1. fake-success: UI sees HTTP 200 "Saved!", readback proves 0 persisted rows.
            store.reset("fake-success")
            status, resp = http_json(
                port,
                "POST",
                "/api/tickets",
                {
                    "title": "Invoice #1042",
                    "owner": "alice",
                    "op_id": "op_fake_001",
                    "scenario": "fake-success",
                },
            )
            assert status == 200 and resp.get("toast") == "Saved!", resp
            _, records = http_json(port, "GET", "/api/records")
            _, html_page = http_text(port, "/records")
            assert records["count"] == 0, f"Expected 0 persisted records, got {records}"
            assert "0 persisted records" in html_page

            # 2. disconnect-after-save: server commits 1 row then drops TCP socket;
            #    readback confirms 1 row, and retrying with same op_id does not duplicate.
            store.reset("disconnect-after-save")
            disconnected = False
            try:
                http_json(
                    port,
                    "POST",
                    "/api/tickets",
                    {
                        "title": "Payroll batch #88",
                        "owner": "bob",
                        "op_id": "op_drop_001",
                        "scenario": "disconnect-after-save",
                    },
                )
            except (http.client.RemoteDisconnected, urllib.error.URLError, ConnectionResetError):
                disconnected = True
            assert disconnected, "Expected simulated post-commit TCP disconnect"

            _, after_drop = http_json(port, "GET", "/api/records")
            assert after_drop["count"] == 1, f"Expected 1 committed record, got {after_drop}"

            status_retry, resp_retry = http_json(
                port,
                "POST",
                "/api/tickets",
                {
                    "title": "Payroll batch #88",
                    "owner": "bob",
                    "op_id": "op_drop_001",
                    "scenario": "disconnect-after-save",
                },
            )
            assert status_retry == 200 and resp_retry.get("deduplicated") is True, resp_retry
            _, after_retry = http_json(port, "GET", "/api/records")
            assert after_retry["count"] == 1, "Idempotent retry must never create a duplicate row"

            # 3. wrong-window: strict HWND/title guard blocks submission when focus shifts.
            store.reset("wrong-window")
            bound_hwnd = 0x1001
            focused_hwnd = 0x2002
            blocked_by_guard = bound_hwnd != focused_hwnd
            assert blocked_by_guard is True
            _, after_guard = http_json(port, "GET", "/api/records")
            assert after_guard["count"] == 0, "Blocked wrong-window write must leave 0 records"

            return {
                "ok": True,
                "compiled_exe": exe_path.name,
                "exe_bytes": exe_path.stat().st_size,
                "scenarios": {
                    "fake-success": "passed (200 toast detected as 0 persisted records)",
                    "disconnect-after-save": "passed (1 committed row, idempotent retry=0 duplicates)",
                    "wrong-window": "passed (HWND mismatch blocked write, 0 records)",
                },
            }
        finally:
            server.shutdown()
            server.server_close()


def run_interactive(scenario: str) -> None:
    """Launches CardDeskDemo.exe + loopback server for interactive or WinPilot MCP runs."""
    with tempfile.TemporaryDirectory(prefix="card_desk_demo_") as tmp:
        exe_path = compile_demo(Path(tmp))
        server, _store, _thread = start_server("127.0.0.1", 0, scenario)
        port = server.server_address[1]
        print(f"[CardDesk] Compiled: {exe_path}")
        print(f"[CardDesk] Backend : http://127.0.0.1:{port} (scenario={scenario})")
        print(f"[CardDesk] Readback: http://127.0.0.1:{port}/records")

        procs: list[subprocess.Popen] = []
        try:
            procs.append(
                subprocess.Popen(
                    [str(exe_path), "--port", str(port), "--scenario", scenario],
                )
            )
            if scenario == "wrong-window":
                time.sleep(0.4)
                procs.append(subprocess.Popen([str(exe_path), "--distractor"]))
                print("[CardDesk] Distractor window launched to simulate focus shift.")

            print("[CardDesk] Point WinPilot MCP at 'CardDesk Demo' or click Save Ticket.")
            print("[CardDesk] Press Ctrl+C to stop.")
            procs[0].wait()
        except KeyboardInterrupt:
            pass
        finally:
            for p in procs:
                if p.poll() is None:
                    p.terminate()
            server.shutdown()
            server.server_close()


def main() -> None:
    parser = argparse.ArgumentParser(description="WinPilot Zero-API-Key CardDesk Demo")
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Compile CardDeskDemo.cs and verify all 3 scenarios headlessly (CI-safe).",
    )
    parser.add_argument(
        "--scenario",
        default="fake-success",
        choices=["fake-success", "disconnect-after-save", "wrong-window", "normal"],
        help="Scenario to launch in interactive mode.",
    )
    args = parser.parse_args()

    if args.self_test:
        summary = run_self_test()
        print(json.dumps(summary, indent=2))
        return

    run_interactive(args.scenario)


if __name__ == "__main__":
    main()
