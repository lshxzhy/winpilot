"""Lightweight append-only acknowledgement for unreconciled WinPilot pending mutations.

Usage:
    winpilot ack-pending --all-stale --note "checked manually"
    winpilot ack-pending --op-id ref_<60hex> --note "checked manually"

Invariants:
- Never DELETE any row from winpilot-mcp.checkpoints.db (row count strictly preserved).
- Never replay or re-dispatch any mutation.
- Appends `receipt = 'acknowledged:<utc_iso>:<note>'` inside a single SQLite transaction.
"""

import argparse
from contextlib import closing
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import re
import sqlite3
import sys
import time


from winpilot.core.endpoints import HOME
from winpilot.core.ledger import legacy_channel, ref


def _digest_str(value):
    blob = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return sha256(blob).hexdigest()


def _clean_note(note):
    text = re.sub(r"[\r\n\t]+", " ", str(note or "")).strip()
    if not text:
        text = "acknowledged"
    return text[:240]


def default_checkpoints_path(home=None):
    if home is not None:
        base = Path(home)
    else:
        base = HOME
    return (
        (base / "winpilot-mcp.checkpoints.db")
        if base.name.lower() == "state"
        else (base / "state" / "winpilot-mcp.checkpoints.db")
    )


def _row_item(op, snapshot, stage, channel):
    source = legacy_channel(snapshot, stage)
    resolved = channel if channel is not None else source
    if resolved not in ("lab", "web", "desktop"):
        resolved = "legacy_unknown"
    prefix = stage.rsplit(":", 1)[0] if source != "legacy_unknown" else "unknown"
    handle = ref(op) if re.fullmatch(r"[0-9a-f]{64}", op) else "redacted"
    return {"channel": resolved, "stage_prefix": prefix, "op_ref": handle}


def list_pending(db_path):
    path = Path(db_path)
    if not path.is_file() or path.stat().st_size == 0:
        return {
            "present": path.is_file(),
            "db": str(path),
            "total_rows": 0,
            "confirmed_rows": 0,
            "pending_count": 0,
            "items": [],
        }
    uri = path.resolve().as_uri() + "?mode=ro&immutable=1"
    with closing(sqlite3.connect(uri, uri=True, timeout=2.0)) as conn:
        conn.execute("PRAGMA temp_store=MEMORY")
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "pending_mutations" not in tables:
            return {
                "present": True,
                "db": str(path),
                "total_rows": 0,
                "confirmed_rows": 0,
                "pending_count": 0,
                "items": [],
            }
        join = (
            "LEFT JOIN mutation_result USING(op)"
            if "mutation_result" in tables
            else "LEFT JOIN (SELECT NULL op, NULL channel, NULL business) USING(op)"
        )
        total, confirmed, pending = conn.execute(f"""
            SELECT count(*),
                   count(nullif(receipt, '')),
                   count(*) FILTER (WHERE receipt IS NULL OR receipt = '')
            FROM pending_mutations {join}
        """).fetchone()
        items = [
            _row_item(op, snapshot, stage, channel)
            for op, snapshot, stage, channel in conn.execute(f"""
                SELECT op, snapshot, stage, channel FROM pending_mutations {join}
                WHERE receipt IS NULL OR receipt = ''
            """)
        ]
    return {
        "present": True,
        "db": str(path),
        "total_rows": int(total),
        "confirmed_rows": int(confirmed),
        "pending_count": int(pending),
        "items": items,
    }


def _normalize_op_ids(op_id=None, op_ids=None):
    items = []
    if op_id is not None:
        if not isinstance(op_id, str) or not op_id.strip():
            raise ValueError("op_id must be a non-empty string.")
        items.append(op_id.strip())
    if op_ids is not None:
        if isinstance(op_ids, (str, bytes)) or not isinstance(op_ids, (list, tuple, set)):
            raise ValueError("op_ids must be a list, tuple, or set of strings.")
        if len(op_ids) == 0:
            raise ValueError("op_ids must not be empty.")
        for item in op_ids:
            if not isinstance(item, str) or not item.strip():
                raise ValueError("Each item in op_ids must be a non-empty string.")
            items.append(item.strip())
    seen = set()
    unique = []
    for item in items:
        if item not in seen:
            seen.add(item)
            unique.append(item)
    return unique


def _resolve_single_op(conn, tables, key):
    # 1) Exact stored op hash match
    row = conn.execute(
        "SELECT op FROM pending_mutations WHERE op=? AND (receipt IS NULL OR receipt = '')",
        (key,),
    ).fetchone()
    if row:
        return row[0]

    # 2) Opaque ref_<60hex> handle (exposed by doctor / Ledger.pending)
    if key.startswith("ref_") and len(key) > 4:
        prefix = key[4:]
        rows = conn.execute(
            "SELECT op FROM pending_mutations WHERE substr(op, 1, ?)=? AND (receipt IS NULL OR receipt = '')",
            (len(prefix), prefix),
        ).fetchall()
        if len(rows) == 1:
            return rows[0][0]
        if len(rows) > 1:
            raise ValueError(f"Ambiguous op_id prefix: {key}")

    # 3) Raw caller op_id -> sha256 digest (and optional alias lookup)
    hashed = _digest_str(key)
    if "operation_aliases" in tables:
        row = conn.execute(
            """
            SELECT op FROM pending_mutations
            WHERE op=COALESCE((SELECT original FROM operation_aliases WHERE alias=?), ?)
              AND (receipt IS NULL OR receipt = '')
        """,
            (hashed, hashed),
        ).fetchone()
    else:
        row = conn.execute(
            "SELECT op FROM pending_mutations WHERE op=? AND (receipt IS NULL OR receipt = '')",
            (hashed,),
        ).fetchone()
    return row[0] if row else None


def _resolve_target_ops(
    conn, tables, *, op_id=None, op_ids=None, all_stale=False, min_age_sec=5.0, now_ts=None
):
    if all_stale:
        cutoff_check = min_age_sec > 0 and "mutation_meta" in tables
        if cutoff_check:
            now_epoch = time.time() if now_ts is None else float(now_ts)
            rows = conn.execute("""
                SELECT p.op, m.reserved_at
                FROM pending_mutations p
                LEFT JOIN mutation_meta m ON m.op = p.op
                WHERE p.receipt IS NULL OR p.receipt = ''
            """).fetchall()
            targets = []
            skipped = []
            for op, reserved_at in rows:
                if reserved_at is not None and (now_epoch - float(reserved_at)) < min_age_sec:
                    skipped.append(ref(op) if re.fullmatch(r"[0-9a-f]{64}", op) else "redacted")
                else:
                    targets.append(op)
            return targets, skipped
        return [
            r[0]
            for r in conn.execute(
                "SELECT op FROM pending_mutations WHERE receipt IS NULL OR receipt = ''"
            ).fetchall()
        ], []

    keys = _normalize_op_ids(op_id=op_id, op_ids=op_ids)
    if not keys:
        raise ValueError("Choose operations or --all-stale, not both.")
    targets = []
    seen = set()
    for key in keys:
        resolved = _resolve_single_op(conn, tables, key)
        if resolved and resolved not in seen:
            seen.add(resolved)
            targets.append(resolved)
    return targets, []


def acknowledge_pending(
    db_path, *, op_id=None, op_ids=None, all_stale=False, min_age_sec=5.0, note="acknowledged", now=None
):
    """Append `receipt='acknowledged:<utc_iso>:<note>'` to pending mutations in a single transaction.

    Never deletes rows and never replays operations.
    """
    if not isinstance(all_stale, bool):
        raise ValueError("all_stale must be a boolean.")
    if not isinstance(min_age_sec, (int, float)) or isinstance(min_age_sec, bool) or min_age_sec < 0:
        raise ValueError("min_age_sec must be a non-negative number.")
    keys = _normalize_op_ids(op_id=op_id, op_ids=op_ids)
    if bool(keys) == bool(all_stale):
        raise ValueError("Specify operation IDs or all_stale=True.")
    path = Path(db_path)
    utc_dt = now or datetime.now(timezone.utc)
    if utc_dt.tzinfo is None:
        utc_dt = utc_dt.replace(tzinfo=timezone.utc)
    utc_iso = utc_dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    now_ts = utc_dt.timestamp() if now is not None else time.time()
    clean_note = _clean_note(note)
    receipt_value = f"acknowledged:{utc_iso}:{clean_note}"

    if not path.is_file():
        return {
            "ok": True,
            "db": str(path),
            "present": False,
            "receipt": receipt_value,
            "acknowledged": [],
            "acknowledged_count": 0,
            "skipped_recent": [],
            "skipped_recent_count": 0,
            "total_rows_before": 0,
            "total_rows_after": 0,
            "pending_before": 0,
            "pending_after": 0,
            "deleted_rows": 0,
            "replayed": False,
        }
    if path.stat().st_size == 0:
        raise sqlite3.DatabaseError(f"Empty ledger: {path}")

    with closing(sqlite3.connect(path, timeout=1.5, isolation_level=None)) as conn:
        conn.execute("PRAGMA busy_timeout=1500")
        conn.execute("PRAGMA temp_store=MEMORY")
        conn.execute("BEGIN IMMEDIATE")
        try:
            tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if "pending_mutations" not in tables:
                conn.rollback()
                return {
                    "ok": True,
                    "db": str(path),
                    "present": True,
                    "receipt": receipt_value,
                    "acknowledged": [],
                    "acknowledged_count": 0,
                    "skipped_recent": [],
                    "skipped_recent_count": 0,
                    "total_rows_before": 0,
                    "total_rows_after": 0,
                    "pending_before": 0,
                    "pending_after": 0,
                    "deleted_rows": 0,
                    "replayed": False,
                }
            total_before = int(conn.execute("SELECT count(*) FROM pending_mutations").fetchone()[0])
            pending_before = int(
                conn.execute(
                    "SELECT count(*) FROM pending_mutations WHERE receipt IS NULL OR receipt = ''"
                ).fetchone()[0]
            )
            targets, skipped_recent = _resolve_target_ops(
                conn,
                tables,
                op_ids=keys if keys else None,
                all_stale=all_stale,
                min_age_sec=float(min_age_sec),
                now_ts=now_ts,
            )
            acknowledged_refs = []
            for op in targets:
                cur = conn.execute(
                    "UPDATE pending_mutations SET receipt=? WHERE op=? AND (receipt IS NULL OR receipt = '')",
                    (receipt_value, op),
                )
                if cur.rowcount == 1:
                    acknowledged_refs.append(ref(op) if re.fullmatch(r"[0-9a-f]{64}", op) else "redacted")
            total_after = int(conn.execute("SELECT count(*) FROM pending_mutations").fetchone()[0])
            pending_after = int(
                conn.execute(
                    "SELECT count(*) FROM pending_mutations WHERE receipt IS NULL OR receipt = ''"
                ).fetchone()[0]
            )
            if total_after != total_before:
                raise RuntimeError("Invariant violated: row count changed during acknowledgement")
            conn.commit()
        except BaseException:
            if conn.in_transaction:
                conn.rollback()
            raise

    return {
        "ok": True,
        "db": str(path),
        "present": True,
        "receipt": receipt_value,
        "acknowledged": acknowledged_refs,
        "acknowledged_count": len(acknowledged_refs),
        "skipped_recent": skipped_recent,
        "skipped_recent_count": len(skipped_recent),
        "total_rows_before": total_before,
        "total_rows_after": total_after,
        "pending_before": pending_before,
        "pending_after": pending_after,
        "deleted_rows": 0,
        "replayed": False,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="winpilot ack-pending",
        description="Acknowledge manually verified operations without replaying them.",
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--op-id", action="append", dest="op_ids", help="Operation ID or ref_<60hex>.")
    mode.add_argument(
        "--all-stale", action="store_true", help="Acknowledge all stale entries after manual review."
    )
    mode.add_argument(
        "--list", action="store_true", dest="list_only", help="List pending operations without changing them."
    )
    parser.add_argument("--min-age-sec", type=float, default=5.0, help="Minimum age in seconds (default: 5).")
    parser.add_argument("--note", default="manual-ack", help="Audit note.")
    parser.add_argument("--home", type=Path, default=None, help="Data directory.")
    parser.add_argument("--db", type=Path, default=None, help="Explicit ledger path.")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Print JSON.")
    args = parser.parse_args(argv)

    db_path = args.db if args.db is not None else default_checkpoints_path(args.home)
    if args.list_only:
        result = list_pending(db_path)
    else:
        result = acknowledge_pending(
            db_path,
            op_ids=args.op_ids,
            all_stale=args.all_stale,
            min_age_sec=args.min_age_sec,
            note=args.note,
        )

    if args.as_json:
        payload = json.dumps(result, ensure_ascii=False, indent=2)
        if hasattr(sys.stdout, "buffer") and not sys.stdout.isatty():
            sys.stdout.buffer.write((payload + "\n").encode("utf-8"))
        else:
            print(payload)
        return

    if args.list_only:
        print(
            f"winpilot-mcp.checkpoints.db: {result['db']} (total={result['total_rows']}, pending={result['pending_count']})"
        )
        for item in result["items"]:
            print(f"  - {item['channel']} {item['stage_prefix']} {item['op_ref']}")
        return

    print(
        f"Acknowledged {result['acknowledged_count']}; "
        f"rows {result['total_rows_before']}->{result['total_rows_after']} "
        f"pending {result['pending_before']}->{result['pending_after']} "
        f"receipt={result['receipt']} "
    )


if __name__ == "__main__":
    main()
