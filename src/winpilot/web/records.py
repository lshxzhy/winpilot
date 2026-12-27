"""One read-only projection per tab. Never retain a raw payload, URL or headers."""

import asyncio
import base64
from hashlib import sha256
import json
import math
import os
from pathlib import Path
import re
from tempfile import TemporaryDirectory
from time import monotonic
from urllib.parse import parse_qsl, urlsplit

from winpilot.contract.schema import LIMIT, reject, uid, unique
from winpilot.web.static import MAX_BYTES
from winpilot.web.verify import digest

IDLE = 600
PRIVATE = re.compile(
    r"password|passwd|pwd|token|secret|cookie|authorization|^auth$|credential|csrf|xsrf|"
    r"api[_-]?key|session|otp|cvv|card.?number|密码|口令|令牌|验证码|银行卡",
    re.I,
)
VALUE = re.compile(
    r"\b(?:bearer|basic)\s+\S+|eyJ[\w-]+\.[\w-]+\.[\w-]+|"
    r"(?:password|token|cookie|secret|csrf|authorization)\s*[:=]",
    re.I,
)


def encode(obj):
    return json.dumps(obj, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode()


def view_hash(mode, args, data, target):
    """Hash the delivered view, not the surrounding tabs or the action generation."""
    scope = {
        k: args[k]
        for k in (
            "ref",
            "source",
            "table_index",
            "dataset_ref",
            "fields",
            "cursor",
            "limit",
            "compact",
            "ax_diff",
            "filter",
        )
        if k in args
    }
    if mode == "screenshot":
        data = dict(data)
        target = data
        if "observation" in data:
            target = data["observation"] = dict(data["observation"])
        target["jpeg_sha256"] = sha256(base64.b64decode(target.pop("jpeg_base64"))).hexdigest()
    return digest([mode, target, scope, data])


def page(rows, args, default, *, total=None, offset=0):
    """Never cut a value or split a row to fit the pipe."""
    start = end = args.get("cursor", 0)
    budget = LIMIT // 2
    cut = {}
    if total is None:
        total = len(rows)
    if start and total:
        cut["before"] = min(start, total)
    for row in rows[start - offset : start - offset + args.get("limit", default)]:
        budget -= len(encode(row)) + 1
        if budget < 0:
            cut["bytes"] = {"row": end}
            break
        end += 1
    if end < total:
        cut["after"] = end
    return rows[start - offset : end - offset], dict(
        returned=end - start, truncated=bool(cut), cut=cut, next_cursor=end if start < end < total else None
    )


def _filter_table_rows(rows, flt, header_rows=1):
    if not rows or not isinstance(flt, dict):
        return rows
    cols = flt.get("columns")
    needle = (flt.get("contains") or "").casefold()
    out = rows
    if cols:
        wanted = [c.casefold() for c in cols]
        width = max(map(len, out))
        hdr_rows = out[:header_rows] if header_rows else []
        keep = []
        for idx in range(width):
            texts = [("" if r[idx] is None else str(r[idx]).casefold()) for r in hdr_rows if idx < len(r)]
            if str(idx) in wanted or any(w == t or w in t for t in texts for w in wanted):
                keep.append(idx)
        out = [[row[i] if i < len(row) else None for i in keep] for row in out] if keep else []
    if needle and out:
        header = out[0]
        body = [
            row
            for row in out[header_rows:]
            if any(cell is not None and needle in str(cell).casefold() for cell in row)
        ]
        if len(out) == 1:
            out = (
                [header]
                if any(cell is not None and needle in str(cell).casefold() for cell in header)
                else []
            )
        else:
            out = out[:header_rows] + body if body else []
    return out


def table(data, args):
    tables = data.pop("tables")
    index = args.get("table_index", 0)
    virtual = data.get("virtual_grid_detected", False)
    counts = data["table_counts"]
    if counts and index >= len(counts):
        raise ValueError("TABLE_INDEX")
    flt = args.get("filter")
    raw_rows = tables[0] if tables else []
    default_hdr = 1 if raw_rows else 0
    header_rows = counts[index].get("header_rows", default_hdr) if counts else default_hdr
    if isinstance(raw_rows, dict):
        header_rows, raw_rows = raw_rows["header_rows"], raw_rows["rows"]
    if flt:
        filtered = _filter_table_rows(raw_rows, flt, header_rows)
        total = len(filtered)
        chunk, meta = page(filtered, args, 80, total=total, offset=0)
    else:
        total = counts[index]["rows"] if counts else None
        chunk, meta = page(raw_rows, args, 80, total=total, offset=args.get("cursor", 0))
    start = args.get("cursor", 0)
    end = start + len(chunk)
    remaining = max(0, total - max(end, header_rows)) if total is not None else None
    meta.update(
        header_rows=header_rows,
        returned_rows=max(0, end - max(start, header_rows)),
        remaining_rows=remaining,
        has_more=end < total if total is not None else None,
    )
    if len(counts) > 1:
        meta["cut"]["tables"] = [i for i in range(len(counts)) if i != index]
        meta["truncated"] = True
    gaps = ["virtual_grid"] if virtual else (["no_table"] if not tables else [])
    hidden = [
        [args.get("cursor", 0) + i, j]
        for i, row in enumerate(chunk)
        for j, cell in enumerate(row)
        if cell is None
    ]
    if hidden:
        meta["cut"]["hidden_cells"] = hidden
        meta["truncated"] = True
        gaps.append("hidden_cells")
    if "bytes" in meta["cut"] and not chunk:
        gaps.append("row_exceeds_frame")
    data.update(
        meta,
        source="dom",
        scope="dom",
        tables=[chunk] if tables else [],
        table_index=index,
        table_count=len(counts),
        total=total,
        total_known=total is not None,
        rows_seen=total if counts else data.get("mounted_rows", 0),
        complete=not gaps,
        gaps=gaps,
        virtual_grid_detected=virtual,
        data_digest=digest([data.get("content"), counts, index, tables]),
    )
    if len(encode({k: v for k, v in data.items() if k not in ("content", "items")})) > LIMIT - 8192:
        raise ValueError("BYTE_LIMIT")


def scalar(value):
    return type(value) in (int, str, bool) or type(value) is float and math.isfinite(value)


def project(rows, fields, pk, source, proof, account):
    """Conservative single-snapshot verifier. No inferred totals or page joins."""
    gaps, seen, types, clean = set(), set(), {}, []
    remaining = MAX_BYTES
    for item in rows:
        if not isinstance(item, dict):
            gaps.add("row_type")
            continue
        if source == "response":
            if "account" in item and digest(item["account"]) != account:
                raise ValueError("ACCOUNT_CHANGED")
            if "snapshot" in item and item["snapshot"] != proof.get("snapshot"):
                gaps.add("snapshot_changed")
        row = {}
        for key in fields:
            value = item.get(key)
            if PRIVATE.search(key) or isinstance(value, str) and VALUE.search(value):
                gaps.add("redacted")
                value = None
            elif not scalar(value):
                gaps.add("missing_or_invalid_field")
                value = None
            elif types.setdefault(key, type(value)) is not type(value):
                gaps.add("field_type_changed")
            row[key] = value
        key = row[pk]
        if type(key) not in (int, str) or isinstance(key, str) and not key.strip():
            gaps.add("invalid_pk")
        elif key in seen:
            gaps.add("duplicate_pk")
        else:
            seen.add(key)
        remaining -= len(encode(row)) + 1
        if remaining < 0:
            raise ValueError("BYTE_LIMIT")
        clean.append(row)
    total = proof.get("total")
    if type(total) is not int or total < 0:
        total = None
        gaps.add("unknown_total")
    elif len(clean) != total:
        gaps.add("count_mismatch")
    if source == "dom":
        gaps.add("dom_only")
    else:
        if not account:
            gaps.add("unknown_account")
        if type(proof.get("snapshot")) not in (int, str) or proof["snapshot"] == "":
            gaps.add("unknown_snapshot")
        if not (
            proof.get("has_more") is False
            or "next_cursor" in proof
            and proof["next_cursor"] is None
            or proof.get("last_page") is True
        ):
            gaps.add("unknown_end")
        if (
            proof.get("has_more", False) is not False
            or proof.get("next_cursor") is not None
            or proof.get("last_page", True) is not True
            or proof.get("next") is not None
            or proof.get("page", 1) != 1
            or proof.get("offset", 0) != 0
            or proof.get("pages", 1) != 1
            or proof.get("total_pages", 1) != 1
            or proof.get("next_page") is not None
            or proof.get("gaps")
            or proof.get("snapshot_consistent", True) is not True
            or proof.get("complete", True) is not True
            or proof.get("truncated")
        ):
            gaps.add("missing_page")
    return clean, dict(
        source=source,
        count=len(clean),
        unique=len(seen),
        total=total,
        complete=not gaps,
        gaps=sorted(gaps),
        data_digest=digest(clean),
    )


class Records:
    """Owned by Hybrid (one peer/sid). A new matching request revokes old refs immediately."""

    def __init__(self, args):
        recipe = args.get("recipe", {})
        self.fields = args.get("fields", recipe.get("fields", []))
        self.pk = args.get("pk", recipe.get("pk"))
        self.source = args.get("source", recipe.get("source", "auto"))
        self.path = recipe.get("path") if self.source != "dom" else None
        self.filters = digest(sorted(recipe.get("filters", {}).items()))
        self.account = digest(recipe["account"]) if "account" in recipe else None
        self.key = recipe.get("rows_key", "rows")
        self.disk = recipe.get("allow_disk", True)
        self.dom = None
        if self.source != "response":
            self.dom = dict(
                selector=recipe.get("selector"),
                columns={k: recipe.get("columns", {}).get(k) for k in self.fields},
            )
        self.serial = 0
        self.directory = self.timer = self.deadline = None
        self.clear()

    def clear(self, error=None):
        self.serial += 1
        self.error = error
        self.pending = self.rows = self.info = self.ref = self.deadline = None
        if self.timer:
            self.timer.cancel()
            self.timer = None
        if self.directory:
            self.directory.cleanup()
            self.directory = None

    def touch(self):
        if self.timer:
            self.timer.cancel()
        self.deadline = monotonic() + IDLE
        self.timer = asyncio.get_running_loop().call_later(IDLE, self.clear)

    def begin(self, url):
        if not self.path:
            return None
        parts = urlsplit(url)
        if parts.path != self.path:
            return None
        self.clear("QUERY_CHANGED")
        if digest(sorted(parse_qsl(parts.query, keep_blank_values=True))) != self.filters:
            return None
        self.error = "RESPONSE_PENDING"
        return self.serial

    def receive(self, ticket, body, status, mime, no_store):
        if ticket != self.serial or self.error != "RESPONSE_PENDING":
            return
        self.error = None
        if status in (401, 403):
            self.error = "AUTHORIZATION"
            return
        if no_store:
            self.error = "NO_STORE"
            return
        if status != 200 or mime != "application/json" or len(body) > MAX_BYTES:
            return
        try:
            obj = json.loads(body.decode("utf-8"), object_pairs_hook=unique, parse_constant=reject)
            proof = obj if isinstance(obj, dict) else {}
            rows = proof.get(self.key) if isinstance(obj, dict) else obj
            if not isinstance(rows, list):
                return
            account = proof.get("account")
            identity = digest(account) if type(account) in (str, int) and account != "" else None
            if self.account and self.account != identity:
                self.error = "ACCOUNT_CHANGED"
                return
            self.account = identity
            self.pending = project(rows, self.fields, self.pk, "response", proof, identity)
            self.touch()
        except (ValueError, RecursionError, OverflowError) as exc:
            self.error = str(exc) if str(exc) in ("BYTE_LIMIT", "ACCOUNT_CHANGED") else "INVALID_RESPONSE"

    def publish(self, rows, info):
        raw = b"".join(encode(row) + b"\n" for row in rows)
        if len(raw) > MAX_BYTES:
            self.clear("BYTE_LIMIT")
            raise ValueError("BYTE_LIMIT")
        if self.disk and (len(rows) > 50 or len(raw) > 16384):
            # TemporaryDirectory creates a private 0700 directory (Windows Python 3.13).
            manifest = dict(
                fields=self.fields,
                rows=len(rows),
                format="jsonl",
                bytes=len(raw),
                sha256=sha256(raw).hexdigest(),
                snapshot=info["data_digest"],
            )
            try:
                self.directory = TemporaryDirectory(prefix="winpilot-mcp.ds-")
                root = Path(self.directory.name)
                for name, content in (("rows.jsonl", raw), ("manifest.json", encode(manifest))):
                    part = root / "writing"
                    with part.open("xb") as file:
                        file.write(content)
                        file.flush()
                        os.fsync(file.fileno())
                    if part.read_bytes() != content:
                        raise OSError
                    part.replace(root / name)
                info["manifest"] = manifest
            except OSError:
                self.clear("DATASET_IO")
                raise ValueError("DATASET_IO") from None
        else:
            self.rows = rows
        self.info = info
        self.ref = "ds_" + uid()
        self.touch()

    def read(self, args, dom):
        if self.deadline is not None and monotonic() >= self.deadline:
            self.clear()
        ref = args.get("dataset_ref")
        if args.get("snapshot_id") and args["snapshot_id"] != ref:
            raise ValueError("STALE")
        if ref and ref != self.ref:
            raise ValueError("STALE_DATASET")
        source = args.get("source", self.source)
        table_explicit = "table_index" in args
        effective_source = "dom" if (source == "auto" and table_explicit) else source
        dom_ref = ref and self.info["source"] == "dom" and source == "auto"
        if self.error and not (self.error == "QUERY_CHANGED" and (effective_source == "dom" or dom_ref)):
            raise ValueError(self.error)
        if table_explicit and (
            source == "response"
            or not self.dom
            or self.dom["selector"]
            or ref
            and (self.info.get("source") != "dom" or args["table_index"] != self.info.get("table_index"))
        ):
            raise ValueError("TABLE_INDEX")
        fields = args.get("fields", self.fields)
        if (
            self.source not in ("auto", effective_source)
            or not set(fields) <= set(self.fields)
            or self.pk not in fields
        ):
            raise ValueError("RECIPE")
        if not ref:
            if self.pending and effective_source != "dom":
                pair, self.pending = self.pending, None
                self.publish(*pair)
            elif not self.info or self.info["source"] == "dom" or effective_source == "dom":
                if effective_source == "response":
                    raise ValueError("NO_RESPONSE")
                rows, info = project(dom, self.fields, self.pk, "dom", {}, None)
                if not self.dom["selector"]:
                    info["table_index"] = args.get("table_index", 0)
                if not self.info or any(
                    self.info.get(k) != info.get(k) for k in ("source", "data_digest", "table_index")
                ):
                    # A DOM projection does not validate a mismatched response query.
                    self.clear(self.error)
                    self.publish(rows, info)
        if effective_source not in ("auto", self.info["source"]):
            raise ValueError("SOURCE")
        rows = self.rows
        if self.directory:
            try:
                raw = (Path(self.directory.name) / "rows.jsonl").read_bytes()
                if sha256(raw).hexdigest() != self.info["manifest"]["sha256"]:
                    raise OSError
                rows = [json.loads(line) for line in raw.splitlines()]
            except OSError:
                self.clear("DATASET_IO")
                raise ValueError("DATASET_IO") from None
        self.touch()
        flt = args.get("filter") if isinstance(args.get("filter"), dict) else None
        out_fields = fields
        if flt and flt.get("columns"):
            wanted = {c.casefold() for c in flt["columns"]}
            narrowed = [k for k in fields if k.casefold() in wanted]
            if narrowed:
                out_fields = narrowed
        selected = rows if out_fields == self.fields else [{k: row[k] for k in out_fields} for row in rows]
        if flt and flt.get("contains"):
            needle = flt["contains"].casefold()
            selected = [
                row
                for row in selected
                if any(v is not None and needle in str(v).casefold() for v in row.values())
            ]
        chunk, meta = page(selected, args, 50)
        if not chunk and "bytes" in meta["cut"]:
            raise ValueError("ROW_EXCEEDS_FRAME")
        return dict(
            self.info,
            **meta,
            fields=out_fields,
            records=chunk,
            dataset_ref=self.ref,
            snapshot_id=self.ref,
            total_known=self.info["total"] is not None,
        )
