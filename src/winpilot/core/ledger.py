"""Reserve in a transaction *before* any write. Crash recovery requires no replay."""

from datetime import datetime, timezone
import json
import re
import sqlite3
import time

from winpilot.core.reconciler import Readback
from winpilot.web.verify import digest


# Frozen main vocabulary. Do not inherit new actions from the live schema.
_LEGACY_V2 = {
    "web": {"goto", "click_ref", "fill_ref", "select_ref", "press", "click_xy"},
    "desktop": {"mouse", "hotkey", "key_hold", "type_text"},
}


def legacy_channel(snapshot, stage):
    if not isinstance(snapshot, str) or not isinstance(stage, str):
        return "legacy_unknown"
    if snapshot == "v1":
        if stage in ("draft", "submit"):
            return "lab"
        if re.fullmatch(r"type_text:[0-9a-f]{64}", stage):
            return "desktop"
        match = re.fullmatch(r"v2:([a-z_]+):[0-9a-f]{64}", stage)
        if match:
            for channel, actions in _LEGACY_V2.items():
                if match[1] in actions:
                    return channel
    return "legacy_unknown"


_PENDING = "(receipt IS NULL OR receipt='')"


class MutationBlocked(ValueError):
    """Carry the exact veto out of the transaction, without exposing scope keys."""

    def __init__(self, row):
        super().__init__("ERR_UNRECONCILED_MUTATION")
        self.op = row["op"]
        self.pending = not row["receipt"]
        self.reason = (
            "business_conflict"
            if row["business"] == "conflict"
            else "empty_receipt"
            if row["receipt"] == ""
            else "missing_receipt"
        )

    def details(self):
        original = ref(self.op)
        return dict(
            block_reason=self.reason, blocking_op=original, pending_op=original if self.pending else None
        )


class Ledger:
    def __init__(self, path, *, allow_disk=True):
        if not allow_disk:
            path = ":memory:"
        self.db = sqlite3.connect(path, timeout=1, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        self.db.executescript("""
            PRAGMA synchronous=FULL;
            PRAGMA temp_store=MEMORY;
            CREATE TABLE IF NOT EXISTS mutation_scope(
                key TEXT NOT NULL, op TEXT NOT NULL, PRIMARY KEY(key, op));
            CREATE TABLE IF NOT EXISTS mutation_result(
                op TEXT PRIMARY KEY, channel TEXT NOT NULL, business TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS pending_mutations(
                op TEXT PRIMARY KEY, book TEXT NOT NULL, stage TEXT NOT NULL,
                snapshot TEXT NOT NULL, content TEXT NOT NULL, rev INTEGER NOT NULL,
                receipt TEXT, UNIQUE(book, stage));
            CREATE UNIQUE INDEX IF NOT EXISTS only_one_uncertain
              ON pending_mutations(book) WHERE receipt IS NULL;
            CREATE TRIGGER IF NOT EXISTS cancel_scope AFTER DELETE ON pending_mutations
            BEGIN
                DELETE FROM mutation_scope WHERE op=old.op;
                DELETE FROM mutation_result WHERE op=old.op;
            END;
            CREATE TABLE IF NOT EXISTS operation_aliases(
                alias TEXT PRIMARY KEY, original TEXT NOT NULL REFERENCES pending_mutations(op));
            CREATE TABLE IF NOT EXISTS mutation_owner(
                op TEXT PRIMARY KEY, owner TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS sequence_steps(
                parent TEXT NOT NULL, position INTEGER NOT NULL, child TEXT UNIQUE NOT NULL,
                content TEXT NOT NULL, receipt TEXT, PRIMARY KEY(parent, position));
            CREATE TABLE IF NOT EXISTS sequence_outcome(
                parent TEXT PRIMARY KEY, outcome TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS mutation_meta(
                op TEXT PRIMARY KEY, reserved_at REAL NOT NULL);
        """)

        # Immutable view for the urgent pipe. Never share the sqlite connection across threads.
        self.snapshot = tuple(self.pending())

    def get(self, op):
        row = self.db.execute(
            """
            SELECT * FROM pending_mutations
            WHERE op=COALESCE((SELECT original FROM operation_aliases WHERE alias=?), ?)
        """,
            (op, op),
        ).fetchone()
        return dict(row) if row else None

    def owner(self, row):
        # Aliases always resolve to the original reservation.
        record = self.db.execute("SELECT owner FROM mutation_owner WHERE op=?", (row["op"],)).fetchone()
        return record[0] if record else None

    def replay(self, op, book, stage, content, rev, *, owner=None):
        old = self.get(op)
        if old and owner is not None and self.owner(old) != owner:
            raise ValueError("OP_CONFLICT")
        if old and (book, stage, content, rev) != tuple(old[k] for k in ("book", "stage", "content", "rev")):
            raise ValueError("OP_CONFLICT")
        return old

    def blocker(self, book=None, keys=()):
        # A settled business conflict vetoes its book/scope, not the whole VM.
        keys = [digest(k) for k in keys if k]
        scope = "book=?"
        if keys:
            slots = ",".join("?" for _ in keys)
            scope += f" OR op IN (SELECT op FROM mutation_scope WHERE key IN ({slots}))"
        where = f"({scope}) AND ({_PENDING} OR business='conflict')"
        params = [book, *keys]
        row = self.db.execute(
            f"""
            SELECT op, receipt, business FROM pending_mutations LEFT JOIN mutation_result USING(op)
             WHERE {where} ORDER BY op LIMIT 1
        """,
            params,
        ).fetchone()
        return MutationBlocked(row) if row else None

    def state(self, row):
        info = self.db.execute(
            "SELECT channel,business FROM mutation_result WHERE op=?", (row["op"],)
        ).fetchone()
        if info:
            return tuple(info)
        snapshot = row["snapshot"] if "snapshot" in row.keys() else None
        return legacy_channel(snapshot, row["stage"]), "unknown"

    def pending_for(self, *keys):
        block = self.blocker(keys=keys)
        return block.op if block and block.pending else None

    def reserve(
        self,
        op,
        book,
        stage,
        content,
        rev,
        *,
        business_key=None,
        idempotency_key=None,
        scopes=(),
        channel=None,
        owner=None,
    ):
        db = self.db
        db.execute("BEGIN IMMEDIATE")
        try:
            old = self.replay(op, book, stage, content, rev, owner=owner)
            if old:
                return old
            keys = {k for k in (business_key, idempotency_key, *scopes) if k}
            block = self.blocker(book, keys)
            if block:
                raise block
            previous = db.execute(
                "SELECT * FROM pending_mutations WHERE book=? AND stage=?", (book, stage)
            ).fetchone()
            if previous:
                if owner is not None and self.owner(previous) != owner:
                    raise ValueError("OP_CONFLICT")
                if previous["content"] != content:
                    raise ValueError("ALREADY_WRITTEN")
                db.execute("INSERT INTO operation_aliases VALUES(?,?)", (op, previous["op"]))
                return dict(previous)
            if (
                stage == "submit"
                and not db.execute(
                    "SELECT 1 FROM pending_mutations WHERE book=? AND stage='draft' "
                    "AND content=? AND receipt IS NOT NULL AND receipt!=''",
                    (book, content),
                ).fetchone()
            ):
                raise ValueError("DRAFT_REQUIRED")
            snapshot = "v1"
            db.execute(
                "INSERT INTO pending_mutations VALUES(?,?,?,?,?,?,NULL)",
                (op, book, stage, snapshot, content, rev),
            )
            if owner is not None:
                db.execute("INSERT INTO mutation_owner VALUES(?,?)", (op, owner))
            db.execute("INSERT OR REPLACE INTO mutation_meta(op, reserved_at) VALUES(?,?)", (op, time.time()))
            db.executemany("INSERT INTO mutation_scope VALUES(?,?)", [(digest(k), op) for k in keys])
            channel = channel or ("lab" if stage in ("draft", "submit") else "desktop")
            db.execute("INSERT INTO mutation_result VALUES(?,?,?)", (op, channel, "unknown"))
            return None
        except BaseException:
            db.rollback()
            raise
        finally:
            if db.in_transaction:
                db.commit()
                self.snapshot = tuple(self.pending())

    def record_local(
        self, op, book, stage, content, rev, proof, *, channel="web", owner=None, sequence_outcome=None
    ):
        """Record a completed local edit atomically without creating a receipt=NULL lock."""
        if not proof:
            raise ValueError("RECEIPT_CONFLICT")
        db = self.db
        db.execute("BEGIN IMMEDIATE")
        try:
            old = self.replay(op, book, stage, content, rev, owner=owner)
            if old:
                return old
            previous = db.execute(
                "SELECT * FROM pending_mutations WHERE book=? AND stage=?", (book, stage)
            ).fetchone()
            if previous:
                if owner is not None and self.owner(previous) != owner:
                    raise ValueError("OP_CONFLICT")
                if previous["content"] != content:
                    raise ValueError("ALREADY_WRITTEN")
                db.execute("INSERT INTO operation_aliases VALUES(?,?)", (op, previous["op"]))
                return dict(previous)
            db.execute(
                "INSERT INTO pending_mutations VALUES(?,?,?,?,?,?,?)",
                (op, book, stage, "v1", content, rev, proof),
            )
            if owner is not None:
                db.execute("INSERT INTO mutation_owner VALUES(?,?)", (op, owner))
            db.execute("INSERT OR REPLACE INTO mutation_meta(op, reserved_at) VALUES(?,?)", (op, time.time()))
            db.execute("INSERT INTO mutation_result VALUES(?,?,?)", (op, channel, "none"))
            if sequence_outcome is not None:
                db.execute(
                    "INSERT OR REPLACE INTO sequence_outcome VALUES(?,?)", (op, json.dumps(sequence_outcome))
                )
            return self.get(op)
        except BaseException:
            db.rollback()
            raise
        finally:
            if db.in_transaction:
                db.commit()
                self.snapshot = tuple(self.pending())

    def start_step(self, parent, position, command):
        # The parent keeps the single pending lock through all children, even on a crash.
        child = digest(["sequence", parent, position])
        self.db.execute(
            "INSERT INTO sequence_steps VALUES(?,?,?,?,NULL)", (parent, position, child, digest(command))
        )
        return child

    def finish_step(self, child, receipt):
        if (
            self.db.execute(
                "UPDATE sequence_steps SET receipt=? WHERE child=? AND receipt IS NULL", (receipt, child)
            ).rowcount
            != 1
        ):
            raise ValueError("RECEIPT_CONFLICT")

    def finish_sequence(self, parent, outcome, uncertain):
        # Never store the plan, input values, UIA text or native exception strings.
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            self.db.execute("INSERT INTO sequence_outcome VALUES(?,?)", (parent, json.dumps(outcome)))
            if not uncertain:
                proof = digest([parent, outcome])
                if not outcome["completed_prefix"]:
                    proof = "cancelled_not_sent:" + proof
                if (
                    self.db.execute(
                        "UPDATE pending_mutations SET receipt=? WHERE op=? AND receipt IS NULL",
                        (proof, parent),
                    ).rowcount
                    != 1
                ):
                    raise ValueError("RECEIPT_CONFLICT")
        self.snapshot = tuple(self.pending())

    def sequence_outcome(self, parent):
        row = self.db.execute("SELECT outcome FROM sequence_outcome WHERE parent=?", (parent,)).fetchone()
        if row:
            return json.loads(row[0])
        count = self.db.execute(
            "SELECT count(*) FROM sequence_steps WHERE parent=? AND receipt LIKE 'ok:%'", (parent,)
        ).fetchone()[0]
        return dict(completed_prefix=count, stopped_at=count + 1, stop_reason="UNVERIFIED", reobserve=True)

    def cancel_unstarted(self, op, reason="before_send", *, now=None):
        # Only for the caller's fresh reservation, on explicit worker
        # refusal before dispatch. Never DELETE rows and never release
        # an old or uncertain send.
        utc_dt = now or datetime.now(timezone.utc)
        if utc_dt.tzinfo is None:
            utc_dt = utc_dt.replace(tzinfo=timezone.utc)
        utc_iso = utc_dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        clean_reason = (
            re.sub(r"[^A-Za-z0-9_.-]+", "_", str(reason or "before_send")).strip("_") or "before_send"
        )
        receipt_value = f"cancelled_not_sent:{clean_reason}:{utc_iso}"
        self.db.execute(
            "UPDATE pending_mutations SET receipt=? WHERE op=? AND (receipt IS NULL OR receipt='')",
            (receipt_value, op),
        )
        self.snapshot = tuple(self.pending())

    def record_business(self, op, business):
        # Never turn a dispatch ACK into business success. Recheck the
        # binding under the write lock, after the asynchronous provider call.
        if business == "conflict":
            # Compatibility with the old local veto API. Can only tighten an
            # existing reservation, never insert legacy metadata or clear a lock.
            self.db.execute(
                """
                UPDATE mutation_result SET business='conflict'
                WHERE op=? AND business='unknown' AND EXISTS (
                    SELECT 1 FROM pending_mutations WHERE op=? AND receipt IS NOT NULL AND receipt!='')
            """,
                (op, op),
            )
            return
        if not isinstance(business, Readback):
            return
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            row = self.get(op)
            if not row or not row["receipt"]:
                return
            if str(row["receipt"]).startswith(("acknowledged:", "cancelled_not_sent:")):
                return
            channel, status = self.state(row)
            if (
                channel == "legacy_unknown"
                or status != "unknown"
                or not business.matches(row, channel)
                or business.business not in ("confirmed", "conflict")
                or not business.proof
                or business.proof == row["receipt"]
            ):
                return
            self.db.execute(
                """
                INSERT INTO mutation_result(op, channel, business) VALUES(?,?,?)
                ON CONFLICT(op) DO UPDATE SET business=excluded.business
                WHERE mutation_result.business='unknown'
            """,
                (row["op"], channel, business.business),
            )

    def confirm(self, op, proof, *, business=None):
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            row = self.get(op)
            if not row or not proof:
                raise ValueError("RECEIPT_CONFLICT")
            if row["receipt"]:
                if row["receipt"] != proof:
                    raise ValueError("RECEIPT_CONFLICT")
                return
            channel, status = self.state(row)
            if channel == "legacy_unknown":
                raise ValueError("RECEIPT_CONFLICT")
            if isinstance(business, Readback):
                if business.proof != proof or not business.matches(row, channel):
                    raise ValueError("RECEIPT_CONFLICT")
                business = business.business
            elif (
                status == "conflict"
                or business in ("confirmed", "conflict")
                or not self.db.execute("SELECT 1 FROM mutation_result WHERE op=?", (row["op"],)).fetchone()
            ):
                raise ValueError("RECEIPT_CONFLICT")
            elif business is None:
                # Only fresh lab/native readbacks carry their own proof.
                business = "unknown" if row["stage"].startswith("v2:") else "confirmed"
            if business not in ("confirmed", "unknown", "conflict"):
                raise ValueError("RECEIPT_CONFLICT")
            if proof.startswith("navigation:"):
                if channel != "web" or not row["stage"].startswith("v2:click_ref:") or business != "unknown":
                    raise ValueError("RECEIPT_CONFLICT")
                business = "none"
            self.db.execute(
                "INSERT OR REPLACE INTO mutation_result VALUES(?,?,?)", (row["op"], channel, business)
            )
            if business != "conflict":
                self.db.execute("UPDATE pending_mutations SET receipt=? WHERE op=?", (proof, row["op"]))
        self.snapshot = tuple(self.pending())

    def pending(self):
        return [ref(r[0]) for r in self.db.execute(f"SELECT op FROM pending_mutations WHERE {_PENDING}")]

    def pending_count(self):
        return self.db.execute(f"SELECT count(*) FROM pending_mutations WHERE {_PENDING}").fetchone()[0]

    def close(self):
        self.db.close()


def ref(op):
    return "ref_" + op[:60]


def lookup(ledger, op_id):
    if not op_id.startswith("ref_"):
        return ledger.get(digest(op_id))
    # Stop replies expose opaque lookup references, not caller-provided identifiers.
    rows = ledger.db.execute(
        "SELECT * FROM pending_mutations WHERE substr(op,1,60)=?", (op_id[4:],)
    ).fetchall()
    if len(rows) == 1:
        return dict(rows[0])
