"""Trusted local boundary, not an extra MCP tool. No invocation of native code here."""

from typing import Protocol

from winpilot.contract.schema import PROTOCOL, frame

ABI = PROTOCOL["native"]


class NativeBridgeV1(Protocol):
    """Implementer: winpilot.native.bridge. Keep target opaque; never take target contents from CLI."""

    def bind(self, hwnd: int) -> dict: ...
    def observe(
        self,
        target: dict,
        mode: str = "uia",
        *,
        max_depth: int = 4,
        region: list[int] | None = None,
        since: int = 0,
    ) -> dict: ...
    def type_text(self, target: dict, text: str, *, timeout_ms: int | None = None) -> dict: ...
    def stop(self) -> dict: ...


def private_frame(body):
    """Reference encoding for compatibility tests, never a public forwarding path."""
    if body.get("v") != ABI["protocol"] or type(body["v"]) is not int:
        raise ValueError("VERSION")
    data = frame(body)
    low, high = ABI["request_bytes"]
    if not low <= len(data) - 4 <= high:
        raise ValueError("NATIVE_SIZE")
    return data


class NativeBridgeV7(NativeBridgeV1, Protocol):
    """Optional capabilities. Never translate unsupported commands into mouse input."""

    def activate_window(self, target: dict, *, permit, deadline_ms: int) -> dict: ...
    def uia_invoke(self, target: dict, uia_ref: str, *, permit, deadline_ms: int) -> dict: ...
    def uia_set_value(self, target: dict, uia_ref: str, text: str, *, permit, deadline_ms: int) -> dict: ...
    def uia_page(
        self,
        target: dict,
        *,
        uia_cursor=None,
        uia_diff=False,
        focused_element=False,
        selected_text=False,
        document_text=False,
        owned_popups=False,
    ) -> dict: ...
    def on_physical_double_esc(self, captured_t0_ms: int) -> None: ...
