import pytest

from winpilot.contract.schema import ContractError, envelope
from winpilot.web.hybrid import PAGER


def test_defaults():
    args = envelope("session", dict(op="open", target="web", url="https://example.org"))["params"]
    assert (args["surface"], args["isolation"], args["visible"]) == ("work", "ephemeral", True)
    assert "winPilotFilterItems" in PAGER


@pytest.mark.parametrize(
    "bad", [dict(surface="other"), dict(isolation="persistent"), dict(visible=False), dict(url=None)]
)
def test_reject(bad):
    with pytest.raises(ContractError) as error:
        envelope("session", dict(op="open", target="web", url="https://example.org") | bad)
    assert "Unsupported browser settings" in error.value.to_dict()["hint"]


def test_service_rejects_invalid_settings_before_open():
    import asyncio

    from winpilot.core.service import Service

    with pytest.raises(ContractError):
        asyncio.run(
            Service.session(None, {}, dict(op="open", target="web", url="https://example.org", visible=False))
        )


def test_url_required():
    with pytest.raises(ContractError):
        envelope("session", dict(op="open", target="web"))


def test_browser_rejects_persistence():
    import asyncio

    from winpilot.web.browser import Browser

    with pytest.raises(ValueError, match="ephemeral"):
        asyncio.run(Browser().acquire("msedge", persistent=True))


def test_invalid_scheme():
    with pytest.raises(ContractError):
        envelope("session", dict(op="open", target="web", url="file:///example"))
