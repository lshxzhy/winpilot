import shutil

import pytest

from winpilot.native import bridge


@pytest.mark.parametrize("part", ["Input", "Observe", "Watchdog"])
def test_tamper(part, tmp_path, monkeypatch):
    assert len(bridge.verify()["sha256"]) == 3
    root = tmp_path / "bin"
    shutil.copytree(bridge.HERE, root)
    monkeypatch.setattr(bridge, "HERE", root)
    exe = root / f"WinPilot{part}.exe"
    data = bytearray(exe.read_bytes())
    data[-1] ^= 1
    exe.write_bytes(data)
    monkeypatch.setattr(bridge.subprocess, "Popen", lambda *a, **kw: pytest.fail("Worker started"))
    with pytest.raises(ValueError, match="HASH_MISMATCH"):
        bridge._worker(part)
