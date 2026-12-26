import json
from unittest.mock import patch

import pytest

from winpilot.cli import __main__ as cli
from winpilot.contract.schema import FRESHNESS, enrich_reply, envelope, uid
from winpilot.core.service import Service, Session, StaleView
from ._view_harness import SyntheticViews

KEYS = (*FRESHNESS, "expect", "rev")
MARKER = "synthetic-hidden-value"


@pytest.mark.parametrize("mask", range(1, 256))
def test_first_mismatch(mask):
    args = {key: MARKER if mask & (1 << i) else 1 for i, key in enumerate(KEYS)}
    session = Session("window", "test", result=1, freshness=dict.fromkeys(FRESHNESS, 1))
    with pytest.raises(StaleView) as err:
        Service.check_view(session, dict(rev=args.pop("rev")), args)
    assert err.value.field == KEYS[(mask & -mask).bit_length() - 1]
    assert str(err.value) == "STALE_OR_UNVERIFIED"


def test_restore():
    session = Session("window", "test", restore_ref="saved")
    args = dict(expect="saved")
    Service.check_view(session, dict(rev=1), args, restore=True)
    for session.result, field in [("", None), ("current", "expect")]:
        with pytest.raises(StaleView) as err:
            Service.check_view(session, dict(rev=1), args)
        assert err.value.field == field
    session.restore_ref = ""
    Service.check_view(session, dict(rev=1), dict(expect="current"), restore=True)


@pytest.mark.parametrize("field", [None, MARKER, [MARKER], *KEYS])
def test_closed_hints(field):
    old = dict(
        status="cancelled",
        code="STALE_OR_UNVERIFIED",
        reason=MARKER,
        data=dict(stale_reason="target", field=field, hint=MARKER),
    )
    out = enrich_reply("act", dict(expect=MARKER), old)
    assert MARKER not in json.dumps(out)
    assert out["data"]["field"] == (field if field in KEYS else None)
    assert out["data"]["hint"] in out["reason"]
    if field in KEYS:
        assert field in out["reason"]


class EntryTests(SyntheticViews):
    async def test_entry_points(self):
        view = (await self.rpc("observe", mode="frame"))["data"]
        args = dict(
            sid=self.sid,
            steps=["mouse"],
            action="click",
            op_id=uid(),
            rev=view["rev"],
            expect=MARKER,
            x=20,
            y=18,
            coord_space="client_physical",
        )
        raw = await self.svc.handle(envelope("act", args))
        with patch.object(cli, "call", return_value=raw):
            result = cli.invoke("act", args)
            meta = json.loads(cli.mcp_content(cli.invoke("act", args))[0].text)
        assert raw == result == meta
        assert result["data"]["field"] == "expect"
        assert MARKER not in json.dumps(result)
        assert result["effect"] == "none" and not self.fixture.sends

    async def test_wait_version(self):
        self.svc.sessions["web"] = Session("web", "test", result="current")
        result = await self.svc.handle(
            envelope(
                "act",
                dict(sid="web", steps=["wait_network_idle"], rev=2, expect="current", op_id=uid()),
            )
        )
        assert result["data"]["field"] == "rev", result
        assert not self.fixture.sends
