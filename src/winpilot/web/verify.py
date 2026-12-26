"""fixture contract. Truth is independent of totals, order and serialization."""

from hashlib import sha256
import json


def digest(obj):
    return sha256(
        json.dumps(obj, separators=(",", ":"), sort_keys=True, allow_nan=False).encode()
    ).hexdigest()


def truth():
    return [{"id": i, "amount": i, "unit": "cents", "label": f"Sample{i:04d}"} for i in range(1, 1001)]


class Gap(ValueError):
    def __init__(self, *errors):
        self.report = {"snapshot_consistent": False, "gaps": list(errors)}
        super().__init__("INCOMPLETE")


def check_rows(rows, expected):
    if not isinstance(rows, list):
        raise Gap("rows")
    seen, errors = {}, []
    for r in rows:
        if not isinstance(r, dict) or type(r.get("id")) is not int:
            raise Gap("id")
        k = r["id"]
        if k in seen:
            errors.append(f"duplicate:{k}" if seen[k] == r else f"conflict:{k}")
        seen[k] = r
    for ref in expected:
        k = ref["id"]
        if k not in seen:
            errors.append(f"missing:{k}")
        elif seen[k].keys() != ref.keys():
            errors.append(f"columns:{k}")
        else:
            for field, value in ref.items():
                got = seen[k][field]
                if type(got) is not type(value) or got != value:
                    errors.append(f"{field}:{k}")
    if errors or len(rows) != len(expected):
        raise Gap(*(errors[:12] or ["count"]))
    return [seen[r["id"]] for r in expected]


def verify(pages):
    if len(pages) != 5:
        raise Gap("pages")
    rows, ref = [], truth()
    for i, p in enumerate(pages, 1):
        header = dict(page=i, count=1000, pages=5, account="fixture", snapshot="v1", sort="id")
        if (
            set(p) != {*header, "rows"}
            or not isinstance(p["rows"], list)
            or any(type(p[k]) is not type(v) or p[k] != v for k, v in header.items())
        ):
            raise Gap(f"snapshot_or_page:{i}")
        rows.extend(check_rows(p["rows"], ref[(i - 1) * 200 : i * 200]))
    return check_rows(rows, ref)


def evidence(records, intent):
    if not isinstance(records, list) or len(records) != 1:
        raise Gap("not_exactly_one")
    record = records[0]
    if not isinstance(record, dict) or set(record) != {"book", "stage", "op", "rows", "snapshot"}:
        raise Gap("receipt")
    for key in ("book", "stage", "op", "snapshot"):
        if record[key] != intent[key]:
            raise Gap("wrong_" + key)
    rows = check_rows(record["rows"], truth())
    if digest(rows) != intent["content"]:
        raise Gap("content")
    return digest(record)
