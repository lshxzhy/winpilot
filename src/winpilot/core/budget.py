"""Local estimates, not provider billing. Never store prompts, URLs or image data."""

import base64
from datetime import datetime
import json
import math
import os
from pathlib import Path
import re
import sqlite3
import struct
import time

from winpilot.contract.content import image_dimensions, split_content
from winpilot.contract.schema import decode


def text_tokens(value):
    text = json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    # Mixed JSON and CJK: ASCII ~4 chars/token, non-ASCII ~3 UTF-8 bytes/token.
    ascii_count = len(text) if text.isascii() else len(text.encode("ascii", "ignore"))
    return math.ceil(ascii_count / 4 + (len(text.encode()) - ascii_count) / 3)


def image_cost(image, preview=None):
    size = len(image) * 3 // 4 - (len(image) - len(image.rstrip("=")))
    if not preview:
        try:
            header = base64.b64decode(image[:32])
        except ValueError:
            header = b""
        if len(header) >= 24 and header.startswith(b"\x89PNG\r\n\x1a\n"):
            preview = struct.unpack_from(">II", header, 16)
        elif header.startswith(b"\xff\xd8"):
            # SOF0/SOF2 can sit after EXIF/APP/DQT segments; parse head first, fall back to full bytes.
            chunk_len = min(len(image), 87384)
            chunk_len -= chunk_len % 4
            try:
                preview = image_dimensions(base64.b64decode(image[:chunk_len])) if chunk_len >= 4 else None
                if preview is None and chunk_len < len(image):
                    preview = image_dimensions(base64.b64decode(image))
            except ValueError:
                preview = None
    if preview:
        width, height = preview
        if 0 < width <= 65535 and 0 < height <= 65535:
            return size, 85 + 170 * math.ceil(width / 512) * math.ceil(height / 512)
    return size, 85 + 170 * max(1, math.ceil(size / 262144))


def input_cost(result):
    """Measure the same text and image blocks that MCP delivers."""
    obj, frames = split_content(result)
    size = vision = 0
    for image, _, preview in frames:
        image_bytes, tokens = image_cost(image, preview)
        size += image_bytes
        vision += tokens
    return text_tokens(obj) + vision, size, len(frames)


class TokenBudgetGuard:
    _BASE_COLUMNS = (
        "ts_ms",
        "sid",
        "op",
        "mode",
        "image_bytes",
        "est_input_tokens",
        "est_output_tokens",
        "region_sha256",
        "saved_by_diff",
    )
    _LEGACY_BUSY_TIMEOUT_MS = 250
    _LEGACY_RETRIES = 3
    _LEGACY_RETRY_DELAY_S = 0.05

    def __init__(self, db, config, halt=None, *, legacy_db=None, allow_disk=True):
        self.config = config  # Legacy callers may still supply a halt callback.
        if not allow_disk:
            self.path = None
            self.db = sqlite3.connect(":memory:", isolation_level=None)
            self.db.execute("PRAGMA temp_store=MEMORY")
            self.db.row_factory = sqlite3.Row
            self._owns_db = True
            legacy_db = None
        elif isinstance(db, (str, os.PathLike)):
            self.path = Path(db)
            self.path.parent.mkdir(exist_ok=True, parents=True)
            self.db = sqlite3.connect(self.path, timeout=1, isolation_level=None)
            self.db.row_factory = sqlite3.Row
            self._owns_db = True
        else:
            self.path = None
            self.db = db
            self._owns_db = False
        try:
            if self._owns_db:
                self.db.executescript("""
                    PRAGMA journal_mode=WAL;
                    PRAGMA synchronous=NORMAL;
                    PRAGMA busy_timeout=1000;
                """)
            self.db.executescript("""
                CREATE TABLE IF NOT EXISTS token_ledger(
                  ts_ms INTEGER NOT NULL, sid TEXT, op TEXT, mode TEXT, image_bytes INTEGER,
                  est_input_tokens INTEGER, est_output_tokens INTEGER, region_sha256 TEXT,
                  saved_by_diff INTEGER, image_calls INTEGER);
                CREATE INDEX IF NOT EXISTS tokens_by_time ON token_ledger(ts_ms);
                CREATE INDEX IF NOT EXISTS tokens_by_session ON token_ledger(sid);
            """)
            # Older rows counted at most one image per call. Keep their historical totals.
            if not any(col[1] == "image_calls" for col in self.db.execute("PRAGMA table_info(token_ledger)")):
                self.db.execute("ALTER TABLE token_ledger ADD COLUMN image_calls INTEGER")
            self.db.execute("PRAGMA temp_store=MEMORY")
            self.db.execute(
                "CREATE TEMP TABLE IF NOT EXISTS volatile_meter AS SELECT * FROM token_ledger WHERE 0"
            )
            if self._owns_db and legacy_db is not None:
                self._migrate_legacy(legacy_db)
            self.limit = self.day = None
            self.used = 0
            self.tripped = self.meter_failed = self.config_error = False
            self._checkpoint_interval_s = 300.0
            self._last_checkpoint = time.monotonic()
            self.refresh()
        except BaseException:
            self.close()
            raise

    @staticmethod
    def _is_retryable_sqlite_error(exc):
        code = getattr(exc, "sqlite_errorcode", None)
        if isinstance(code, int) and (code & 0xFF) in (5, 6):
            return True
        msg = str(exc).lower()
        return "locked" in msg or "busy" in msg

    @staticmethod
    def _assert_legacy_file_nonempty(path):
        if not path.is_file():
            raise sqlite3.OperationalError(f"legacy db is not a file: {path}")
        if path.stat().st_size == 0:
            raise sqlite3.DatabaseError(f"legacy db is empty (0 bytes): {path}")

    def _read_legacy_rows(self, legacy_db):
        owns_legacy = isinstance(legacy_db, (str, os.PathLike))
        if owns_legacy:
            legacy_path = Path(legacy_db)
            if not legacy_path.exists():
                return []
            self._assert_legacy_file_nonempty(legacy_path)
            uri = legacy_path.resolve().as_uri() + "?mode=ro"
            conn = sqlite3.connect(
                uri, uri=True, timeout=self._LEGACY_BUSY_TIMEOUT_MS / 1000, isolation_level=None
            )
        else:
            conn = legacy_db
            if isinstance(conn, sqlite3.Connection):
                for _seq, name, filename in conn.execute("PRAGMA database_list").fetchall():
                    if name == "main" and filename:
                        main_path = Path(filename)
                        if main_path.exists():
                            self._assert_legacy_file_nonempty(main_path)
                        break

        prev_timeout = None
        restore_timeout = False
        try:
            if isinstance(conn, sqlite3.Connection):
                row = conn.execute("PRAGMA busy_timeout").fetchone()
                prev_timeout = int(row[0]) if row else 0
                if prev_timeout < self._LEGACY_BUSY_TIMEOUT_MS:
                    conn.execute(f"PRAGMA busy_timeout={self._LEGACY_BUSY_TIMEOUT_MS}")
                    restore_timeout = not owns_legacy

            attempts = max(1, self._LEGACY_RETRIES)
            for attempt in range(attempts):
                started_tx = False
                try:
                    if isinstance(conn, sqlite3.Connection) and not conn.in_transaction:
                        conn.execute("BEGIN DEFERRED")
                        started_tx = True
                    check = [tuple(r) for r in conn.execute("PRAGMA integrity_check")]
                    if check != [("ok",)]:
                        detail = "; ".join(str(r[0]) for r in check[:5]) or "empty"
                        raise sqlite3.DatabaseError(f"legacy db integrity check failed: {detail}")
                    exists = conn.execute(
                        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='token_ledger'"
                    ).fetchone()
                    if not exists:
                        return []
                    cols = {col[1] for col in conn.execute("PRAGMA table_info(token_ledger)")}
                    if not (set(self._BASE_COLUMNS) <= cols):
                        raise sqlite3.DatabaseError("legacy token_ledger missing required columns")
                    select_cols = ", ".join(self._BASE_COLUMNS)
                    select_cols += ", image_calls" if "image_calls" in cols else ", NULL"
                    return [tuple(r) for r in conn.execute(f"SELECT {select_cols} FROM token_ledger")]
                except sqlite3.OperationalError as exc:
                    if attempt + 1 < attempts and self._is_retryable_sqlite_error(exc):
                        time.sleep(self._LEGACY_RETRY_DELAY_S)
                        continue
                    raise
                finally:
                    if started_tx and conn.in_transaction:
                        try:
                            conn.execute("ROLLBACK")
                        except sqlite3.Error:
                            pass
        finally:
            if restore_timeout and prev_timeout is not None:
                try:
                    conn.execute(f"PRAGMA busy_timeout={prev_timeout}")
                except sqlite3.Error:
                    pass
            if owns_legacy:
                conn.close()

    def _migrate_legacy(self, legacy_db):
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS token_ledger_meta(key TEXT PRIMARY KEY, value TEXT NOT NULL)"
        )
        if self.db.execute("SELECT 1 FROM token_ledger_meta WHERE key='migrated_legacy'").fetchone():
            return
        rows = self._read_legacy_rows(legacy_db)
        self.db.execute("BEGIN IMMEDIATE")
        try:
            if not self.db.execute("SELECT 1 FROM token_ledger_meta WHERE key='migrated_legacy'").fetchone():
                if rows:
                    self.db.executemany("INSERT INTO token_ledger VALUES(?,?,?,?,?,?,?,?,?,?)", rows)
                self.db.execute("INSERT OR REPLACE INTO token_ledger_meta VALUES('migrated_legacy', '1')")
        except BaseException:
            if self.db.in_transaction:
                self.db.rollback()
            raise
        else:
            self.db.commit()

    def maybe_checkpoint(self, *, force=False):
        if not self._owns_db or self.path is None or self.db is None:
            return False
        now = time.monotonic()
        if not force and now - self._last_checkpoint < self._checkpoint_interval_s:
            return False
        try:
            self.db.execute("PRAGMA wal_checkpoint(PASSIVE)")
        except sqlite3.Error:
            return False
        self._last_checkpoint = now
        return True

    def close(self):
        if self._owns_db and self.db is not None:
            self.db.close()
            self.db = None

    def refresh(self):
        # Read only at startup and on config changes. A missing config is monitor-only.
        try:
            stat = self.config.stat()
            stamp = stat.st_mtime_ns, stat.st_size
            if getattr(self, "stamp", None) != stamp:
                limit = decode(self.config.read_bytes()).get("hard_limit_tokens", 0)
                if type(limit) is not int or limit < 0:
                    raise ValueError("LIMIT")
                self.limit, self.stamp = limit or None, stamp
                self.config_error = False
        except FileNotFoundError:
            self.limit = self.stamp = None
            self.config_error = False
        except (OSError, ValueError, RecursionError):
            # Retain the last valid limit; a parse failure is not a token limit.
            self.config_error = True
            self.stamp = None
        midnight = int(datetime.now().replace(hour=0, minute=0, second=0, microsecond=0).timestamp()) * 1000
        if self.day != midnight:
            self.day = midnight
            self.meter_failed = False
            self.used = self.totals("ts_ms >= ?", midnight)["est_tokens"]
        self.check()

    def check(self):
        self.tripped = self.limit is not None and self.used >= self.limit

    def totals(self, where, arg):
        row = self.db.execute(
            """
            SELECT count(*), coalesce(sum(coalesce(image_calls, image_bytes > 0)),0),
                   coalesce(sum(est_input_tokens + est_output_tokens),0),
                   coalesce(sum(saved_by_diff),0)
              FROM (SELECT * FROM token_ledger UNION ALL SELECT * FROM volatile_meter) WHERE """
            + where,
            (arg,),
        ).fetchone()
        return dict(zip(("calls", "image_calls", "est_tokens", "saved_by_diff"), row))

    def summary(self, sid=""):
        day = self.totals("ts_ms >= ?", self.day)
        minute = self.totals("ts_ms > ?", time.time_ns() // 1000000 - 60000)
        return (self.totals("sid = ?", sid) if sid else day) | dict(
            last_60s=minute,
            today=day,
            hard_limit_tokens=self.limit,
            exceeded=self.tripped,
            config_error=self.config_error,
            meter_failed=self.meter_failed,
        )

    def record(self, method, args, result, saved=0, *, volatile=False):
        inp, size, calls = input_cost(result)
        data = result["data"]
        observation = data.get("observation")
        capture = observation if isinstance(observation, dict) else data
        region = capture.get("region_sha256")
        if not isinstance(region, str) or not re.fullmatch("[0-9a-fA-F]{64}", region):
            region = None
        out = text_tokens(dict(method=method, params=args))
        self.used += inp + out
        op = args.get("op") or (args.get("steps") or [method])[0]
        mode = args.get("mode", data.get("mode", ""))
        try:
            table = "volatile_meter" if volatile else "token_ledger"
            self.db.execute(
                f"INSERT INTO {table} VALUES(?,?,?,?,?,?,?,?,?,?)",
                (time.time_ns() // 1000000, result["sid"], op, mode, size, inp, out, region, saved, calls),
            )
        except sqlite3.Error:
            # A busy meter must never turn an already dispatched action into a safe retry.
            self.meter_failed = True
        else:
            self.meter_failed = False
            if not volatile:
                self.maybe_checkpoint()
        self.check()
