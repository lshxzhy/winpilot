import pytest

from winpilot.cli.ack_pending import default_checkpoints_path
from winpilot.core.endpoints import HOME
from winpilot.core.ledger import Ledger, MutationBlocked
from winpilot.core.pipe import BASE, STOP


def test_namespace():
    assert "winpilot-mcp.control.v1." in BASE and "winpilot-mcp.stop.v1." in STOP
    assert default_checkpoints_path() == HOME / "state" / "winpilot-mcp.checkpoints.db"


def test_no_replay_after_restart(tmp_path):
    db = tmp_path / "ledger.db"
    ledger = Ledger(db)
    ledger.reserve("first", "target", "edit", "value", 1)
    ledger.close()
    ledger = Ledger(db)
    try:
        with pytest.raises(MutationBlocked):
            ledger.reserve("second", "target", "edit", "value", 1)
    finally:
        ledger.close()
