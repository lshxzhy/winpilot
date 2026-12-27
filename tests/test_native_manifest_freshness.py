"""Exercise the shipped worker verifier, never modify the installed files."""
import json
from pathlib import Path
import shutil
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from winpilot.native import bridge
from winpilot.core.service import Service


class NativeFreshness(unittest.TestCase):
    def setUp(self):
        self.original = bridge.SOURCE_DIR
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.manifest = bridge.verify()
        for name in (*self.manifest["sha256"], "MANIFEST.json"):
            shutil.copyfile(bridge.HERE / name, self.root / name)
        self.enterContext(patch.object(bridge, "HERE", self.root))
        self.src = self.root / "src"
        self.src.mkdir()
        self.enterContext(patch.object(bridge, "SOURCE_DIR", self.src))

    def test_shipped_sources_and_workers(self):
        self.assertEqual(set(self.manifest["sha256"]),
                         {f"WinPilot{x}.exe" for x in ("Input", "Watchdog", "Observe")})
        self.assertEqual(set(self.manifest["sources"]), {p.name for p in self.original.glob("*.cs")})
        self.assertEqual(len(self.manifest["sources"]), 8)

    def test_source_edit_requires_rebuild(self):
        for name in self.manifest["sources"]:
            text = (self.original / name).read_text("utf-8-sig")
            (self.src / name).write_text(text, "utf-8-sig", newline="\r\n")
        bridge.verify()
        for name in self.manifest["sources"]:
            with self.subTest(source=name):
                path = self.src / name
                raw = path.read_bytes()
                path.write_bytes(raw + b"\n// stale build\n")
                with self.assertRaisesRegex(ValueError, "SOURCE_HASH_MISMATCH " + name):
                    bridge.verify()
                path.write_bytes(raw)

    def test_partial_tree_or_missing_hashes(self):
        shutil.copyfile(self.original / "Common.cs", self.src / "Common.cs")
        with self.assertRaisesRegex(ValueError, "SOURCE_SET_MISMATCH"):
            bridge.verify()
        self.manifest.pop("sources")
        (self.root / "MANIFEST.json").write_text(json.dumps(self.manifest), "utf-8")
        with self.assertRaisesRegex(ValueError, "SOURCE_SET_MISMATCH"):
            bridge.verify()

    def test_binary_only_still_checks_exe(self):
        bridge.verify()
        self.manifest.pop("sources")
        (self.root / "MANIFEST.json").write_text(json.dumps(self.manifest), "utf-8")
        bridge.verify()
        (self.root / "WinPilotObserve.exe").write_bytes(b"stale")
        with self.assertRaisesRegex(ValueError, "HASH_MISMATCH WinPilotObserve"):
            bridge.verify()


class NativeProbe(unittest.IsolatedAsyncioTestCase):
    async def test_source_only_edit_invalidates_probe_cache(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        service = Service(root / "state")
        self.addAsyncCleanup(service.close)
        service.native.v2 = True
        self.enterContext(patch.object(bridge, "SOURCE_DIR", root))
        verify = self.enterContext(patch.object(service.native, "verify", return_value=True))
        source = root / "Common.cs"
        source.write_text("v1", "utf-8")
        self.assertTrue(service._verify_native_cached())
        self.assertTrue(service._verify_native_cached())
        verify.assert_called_once()
        source.write_text("edited", "utf-8")
        self.assertTrue(service._verify_native_cached())
        self.assertEqual(verify.call_count, 2)
