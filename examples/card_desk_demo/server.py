"""Loopback verification backend for the WinPilot CardDesk synthetic demo.

Standard-library only. Exposes three deterministic fault/safety scenarios:
- fake-success: returns HTTP 200 {"ok": true, "toast": "Saved!"} while silently dropping the write.
- disconnect-after-save: commits the record once, then drops the TCP connection before replying;
  retrying with the same op_id returns 200 {"ok": true, "deduplicated": true} without duplicating.
- wrong-window / normal: idempotent commit by op_id.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import html
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import threading
from typing import Any


class DemoStore:
    def __init__(self, default_scenario: str = "fake-success") -> None:
        self.default_scenario = default_scenario
        self._lock = threading.Lock()
        self._records: list[dict[str, Any]] = []
        self._by_op_id: dict[str, dict[str, Any]] = {}
        self._dropped_once: set[str] = set()

    def reset(self, default_scenario: str | None = None) -> None:
        with self._lock:
            if default_scenario is not None:
                self.default_scenario = default_scenario
            self._records.clear()
            self._by_op_id.clear()
            self._dropped_once.clear()

    def list_records(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._records)

    def handle_submit(self, payload: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        scenario = str(payload.get("scenario") or self.default_scenario)
        op_id = str(payload.get("op_id") or "").strip()
        title = str(payload.get("title") or "").strip()
        owner = str(payload.get("owner") or "").strip()

        if not op_id:
            return "bad_request", {"ok": False, "error": "missing op_id"}

        with self._lock:
            if scenario == "fake-success":
                # Deliberately return a green 200 response without persisting anything.
                return "ok", {
                    "ok": True,
                    "toast": "Saved!",
                    "persisted": False,
                    "scenario": scenario,
                    "record_count": len(self._records),
                }

            existing = self._by_op_id.get(op_id)
            if existing is not None:
                return "ok", {
                    "ok": True,
                    "toast": "Saved!",
                    "deduplicated": True,
                    "record": existing,
                    "record_count": len(self._records),
                }

            record = {
                "id": len(self._records) + 1,
                "op_id": op_id,
                "title": title,
                "owner": owner,
                "scenario": scenario,
                "created_at": datetime.now(timezone.utc).isoformat(),
            }
            self._records.append(record)
            self._by_op_id[op_id] = record

            if scenario == "disconnect-after-save" and op_id not in self._dropped_once:
                self._dropped_once.add(op_id)
                return "drop_connection", {"record": record}

            return "ok", {
                "ok": True,
                "toast": "Saved!",
                "deduplicated": False,
                "record": record,
                "record_count": len(self._records),
            }


def make_handler(store: DemoStore) -> type[BaseHTTPRequestHandler]:
    class CardDeskHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A003
            return

        def _send_json(self, code: int, body: dict[str, Any]) -> None:
            raw = json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(raw)

        def _send_html(self, code: int, content: str) -> None:
            raw = content.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/health":
                self._send_json(200, {"ok": True, "scenario": store.default_scenario})
                return

            if self.path == "/api/records":
                records = store.list_records()
                self._send_json(200, {"ok": True, "count": len(records), "records": records})
                return

            if self.path == "/records":
                records = store.list_records()
                rows = []
                for rec in records:
                    rows.append(
                        "<tr>"
                        f"<td>{rec['id']}</td>"
                        f"<td><code>{html.escape(rec['op_id'])}</code></td>"
                        f"<td>{html.escape(rec['title'])}</td>"
                        f"<td>{html.escape(rec['owner'])}</td>"
                        f"<td>{html.escape(rec['scenario'])}</td>"
                        "</tr>"
                    )
                table_body = (
                    "".join(rows)
                    if rows
                    else '<tr><td colspan="5" class="empty">0 persisted records</td></tr>'
                )
                page = f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>CardDesk Verification Ledger</title>
  <style>
    body {{ font-family: system-ui, sans-serif; margin: 32px; background: #0f172a; color: #e2e8f0; }}
    h1 {{ font-size: 20px; margin-bottom: 8px; }}
    .meta {{ color: #94a3b8; margin-bottom: 20px; }}
    table {{ border-collapse: collapse; width: 100%; background: #1e293b; border-radius: 8px; overflow: hidden; }}
    th, td {{ text-align: left; padding: 10px 14px; border-bottom: 1px solid #334155; }}
    th {{ background: #020617; color: #38bdf8; font-size: 13px; text-transform: uppercase; }}
    .empty {{ text-align: center; color: #f59e0b; font-weight: 600; }}
  </style>
</head>
<body>
  <h1>CardDesk Verification Ledger</h1>
  <p class="meta">Persisted records: <strong id="record-count">{len(records)}</strong></p>
  <table id="records-table">
    <thead>
      <tr><th>ID</th><th>op_id</th><th>Title</th><th>Owner</th><th>Scenario</th></tr>
    </thead>
    <tbody>{table_body}</tbody>
  </table>
</body>
</html>"""
                self._send_html(200, page)
                return

            self._send_json(404, {"ok": False, "error": "not_found"})

        def do_POST(self) -> None:  # noqa: N802
            if self.path != "/api/tickets":
                self._send_json(404, {"ok": False, "error": "not_found"})
                return

            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length) if length > 0 else b"{}"
            try:
                payload = json.loads(raw.decode("utf-8"))
            except ValueError:
                self._send_json(400, {"ok": False, "error": "invalid_json"})
                return

            action, result = store.handle_submit(payload)
            if action == "drop_connection":
                # Record is already committed; abruptly close socket to simulate post-commit disconnect.
                self.close_connection = True
                try:
                    self.connection.shutdown(2)
                except OSError:
                    pass
                self.connection.close()
                return
            if action == "bad_request":
                self._send_json(400, result)
                return
            self._send_json(200, result)

    return CardDeskHandler


def start_server(
    host: str = "127.0.0.1",
    port: int = 0,
    default_scenario: str = "fake-success",
) -> tuple[ThreadingHTTPServer, DemoStore, threading.Thread]:
    store = DemoStore(default_scenario=default_scenario)
    server = ThreadingHTTPServer((host, port), make_handler(store))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, store, thread


def main() -> None:
    parser = argparse.ArgumentParser(description="CardDesk loopback verification server")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=18923)
    parser.add_argument(
        "--scenario",
        default="fake-success",
        choices=["fake-success", "disconnect-after-save", "wrong-window", "normal"],
    )
    args = parser.parse_args()

    server, _store, _thread = start_server(args.host, args.port, args.scenario)
    actual_port = server.server_address[1]
    print(f"CardDesk server listening on http://{args.host}:{actual_port} (scenario={args.scenario})")
    print(f"Readback page: http://{args.host}:{actual_port}/records")
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
