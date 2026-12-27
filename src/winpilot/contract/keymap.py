"""Window keyboard vocabulary. No I/O, current-layout lookup or input dispatch.

The Set 1 codes are *reference* positions on a US keyboard, not a substitute
for checking the target layout at dispatch. Keep the canonical name in the
intent. See https://learn.microsoft.com/windows/win32/inputdev/about-keyboard-input
"""
from dataclasses import dataclass, replace
from enum import Enum
from types import MappingProxyType


class ScanPrefix(str, Enum):
    NONE = "none"
    E0 = "E0"
    E1 = "E1"


@dataclass(frozen=True, slots=True)
class Key:
    name: str
    vk: int
    scancode: int
    prefix: ScanPrefix = ScanPrefix.NONE
    aliases: tuple[str, ...] = ()
    # Current VirtualKey spelling: "" uses name; None has no exact VK-only path.
    native: str | None = ""

    @property
    def legacy_scan(self) -> tuple[int, bool] | None:
        """The old hold ABI can encode just one make byte, optionally prefixed E0."""
        if self.prefix == ScanPrefix.E1 or not 1 <= self.scancode <= 0x7F:
            return None
        return self.scancode, self.prefix == ScanPrefix.E0

    @property
    def native_name(self) -> str | None:
        return self.name if self.native == "" else self.native


def _keys():
    e0 = ScanPrefix.E0
    for first, row in ((0x10, "QWERTYUIOP"), (0x1E, "ASDFGHJKL"), (0x2C, "ZXCVBNM")):
        for scan, letter in enumerate(row, first):
            yield Key(letter, ord(letter), scan)
    for scan, digit in enumerate("1234567890", 0x02):
        yield Key("D" + digit, ord(digit), scan, aliases=(digit,))
    for n, scan in enumerate((*range(0x3B, 0x45), 0x57, 0x58, *range(0x64, 0x6F), 0x76), 1):
        yield Key(f"F{n}", 0x6F + n, scan)

    # Unsided modifiers retain the existing left default, not a generic VK.
    for left, aliases in (
        (Key("LShift", 0xA0, 0x2A, aliases=("LeftShift",), native="LShiftKey"), ()),
        (Key("LCtrl", 0xA2, 0x1D, aliases=("LControl", "LeftCtrl", "LeftControl"), native="LControlKey"),
         ("Control",)),
        (Key("LAlt", 0xA4, 0x38, aliases=("LeftAlt",), native="LMenu"), ()),
        (Key("LWin", 0x5B, 0x5B, e0), ()),
    ):
        yield left
        yield replace(left, name=left.name[1:], aliases=aliases, native="")
    yield Key("RShift", 0xA1, 0x36, aliases=("RightShift",), native="RShiftKey")
    yield Key("RCtrl", 0xA3, 0x1D, e0, ("RControl", "RightCtrl", "RightControl"), "RControlKey")
    yield Key("RAlt", 0xA5, 0x38, e0, ("RightAlt",), "RMenu")
    yield Key("RWin", 0x5C, 0x5C, e0)
    yield Key("Apps", 0x5D, 0x5D, e0)
    yield Key("Escape", 0x1B, 0x01, aliases=("Esc",))
    yield Key("Backspace", 0x08, 0x0E, native="Back")
    yield Key("Tab", 0x09, 0x0F)
    yield Key("Enter", 0x0D, 0x1C, aliases=("Return", "MainEnter"))
    yield Key("Space", 0x20, 0x39, aliases=("Spacebar",))
    yield Key("CapsLock", 0x14, 0x3A, aliases=("Capital",))
    yield Key("ScrollLock", 0x91, 0x46, native="Scroll")
    yield Key("PrintScreen", 0x2C, 0x37, e0, ("Snapshot",))
    # E1 1D 45 is a multi-byte make, not E0 1D (RCtrl) or 45 (NumLock).
    yield Key("Pause", 0x13, 0x1D45, ScanPrefix.E1, ("PauseBreak",), native=None)
    yield Key("Insert", 0x2D, 0x52, e0, ("Ins",))
    yield Key("Delete", 0x2E, 0x53, e0, ("Del",))
    yield Key("Home", 0x24, 0x47, e0)
    yield Key("End", 0x23, 0x4F, e0)
    yield Key("PageUp", 0x21, 0x49, e0, ("PgUp", "Prior"))
    yield Key("PageDown", 0x22, 0x51, e0, ("PgDn", "Next"))
    for vk, (name, scan) in enumerate(zip(("Left", "Up", "Right", "Down"), (0x4B, 0x48, 0x4D, 0x50)), 0x25):
        yield Key(name, vk, scan, e0, ("Arrow" + name,))

    yield Key("NumLock", 0x90, 0x45)
    yield Key("NumPadEnter", 0x0D, 0x1C, e0, ("KPEnter", "NumEnter", "KeypadEnter"), native=None)
    for n, scan in enumerate((0x52, 0x4F, 0x50, 0x51, 0x4B, 0x4C, 0x4D, 0x47, 0x48, 0x49)):
        yield Key(f"NumPad{n}", 0x60 + n, scan)
    yield Key("Multiply", 0x6A, 0x37)
    yield Key("Add", 0x6B, 0x4E)
    yield Key("Subtract", 0x6D, 0x4A)
    yield Key("Decimal", 0x6E, 0x53)
    yield Key("Divide", 0x6F, 0x35, e0)


def _index():
    keys, names = {}, {}
    for key in _keys():
        keys[key.name] = key
        for spelling in (key.name, key.native_name, *key.aliases):
            if spelling and names.setdefault(spelling.upper(), key.name) != key.name:
                raise ValueError(f"Conflicting key alias: {spelling}")
    return MappingProxyType(keys), MappingProxyType(names)


KEYMAP, _NAMES = _index()


def canonical_key_name(name: str) -> str:
    """Only declared ASCII names; no numeric VK parsing or Unicode case folding."""
    if isinstance(name, str) and name.isascii():
        canonical = _NAMES.get(name.upper())
        if canonical:
            return canonical
    raise ValueError("KEY_NAME")


def canonical_hotkey(keys) -> tuple[str, ...]:
    """Preserve press order. The current native ledger identifies keys by VK."""
    if not isinstance(keys, (list, tuple)) or not 1 <= len(keys) <= 8:
        raise ValueError("KEYS")
    names = tuple(canonical_key_name(key) for key in keys)
    if len({KEYMAP[name].vk for name in names}) != len(names):
        raise ValueError("DUPLICATE_KEY")
    return names


def native_key_conflicts(bindings) -> tuple[str, ...]:
    """Compare a read-only VirtualKey/Dispatch snapshot {spelling: (vk, extended)}."""
    return tuple(key.name for key in KEYMAP.values() if key.native_name is not None
                 and (key.prefix == ScanPrefix.E1
                      or bindings.get(key.native_name) != (key.vk, key.prefix == ScanPrefix.E0)))
