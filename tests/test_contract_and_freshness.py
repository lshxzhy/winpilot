from types import SimpleNamespace

import pytest

from winpilot.contract.schema import PROTOCOL, envelope
from winpilot.core import freshness


@pytest.mark.parametrize("age", [29999, 30000, 30001])
def test_capture_age(age, monkeypatch):
    assert PROTOCOL["freshness"]["max_age_ms"] == 30000
    monkeypatch.setattr(freshness, "tick", lambda: age)
    session = SimpleNamespace(freshness={"captured_t0_ms": 0})
    if age > 30000:
        with pytest.raises(ValueError, match="FRAME_EXPIRED"):
            freshness.check_age(session)
    else:
        freshness.check_age(session)


def test_protocol():
    assert PROTOCOL["version"] == "1.0.0"
    assert envelope("session", {"op": "probe"})["params"] == {"op": "probe"}
