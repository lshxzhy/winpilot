"""Synthetic observations only: no desktop, browser or native process."""
from unittest import IsolatedAsyncioTestCase
from unittest.mock import AsyncMock, Mock, patch

from PIL import Image

from winpilot.contract.schema import BeforeSend
from winpilot.core import workers
from winpilot.web.hybrid import Hybrid
from winpilot.web.static import Blocked


def test_frame_diagnostic_omits_uia_text():
    target = dict(hwnd=1, pid=2, start_ticks=3)

    def observe(*args):
        Image.new("RGB", (1, 1)).save(args[args.index("--frame-out") + 1], format="JPEG")
        return dict(target, ok=True, width=1, height=1, capture_scale=1, uia=[dict(name="sample")])

    with patch.object(workers, "worker", side_effect=observe):
        frame = workers.inspect_diagnostic(target, {"mode": "frame"})
    assert "jpeg_base64" in frame and "uia" not in frame


class FormPrivacy(IsolatedAsyncioTestCase):
    def setUp(self):
        gate = Mock(stopped=False, frozen=False)
        self.web = Hybrid(None, "https://example.org", gate)
        self.web.page = Mock(url="about:blank", evaluate=AsyncMock())
        self.web.page.is_closed.return_value = False

    async def test_sensitive_records_clear_cached_rows(self):
        self.web.records = Mock(dom={"columns": {"field": "span"}})
        self.web.page.evaluate.return_value = {"secret": True}
        with self.assertRaisesRegex(Blocked, "SENSITIVE"):
            await self.web._snapshot("records", {"source": "dom"})
        self.web.records.clear.assert_called_once()

    async def test_sensitive_enter_stops_before_dispatch(self):
        self.web.page.evaluate.return_value = {"manual": True}
        permit = Mock()
        with self.assertRaisesRegex(BeforeSend, "MANUAL_ONLY"):
            await self.web.activate("press", {"key": "Enter"}, None, permit)
        permit.assert_not_called()
