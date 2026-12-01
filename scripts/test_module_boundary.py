"""Relay executables use the owning application module."""

from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]


class ApplicationModuleBoundaryTest(unittest.TestCase):
    def test_commands_build_from_root_without_source_preparation(self):
        self.assertTrue((ROOT / "cmd/relay/main.go").is_file())
        self.assertFalse((ROOT / "cmd/web").exists())
        self.assertFalse((ROOT / "pkg/admin/ui").exists())
        self.assertFalse((ROOT / "pkg/adminclient").exists())
        self.assertFalse((ROOT / "web/templates").exists())
        self.assertFalse((ROOT / "runtime/go.mod").exists())
        self.assertFalse((ROOT / "runtime/vendor").exists())
        self.assertFalse((ROOT / "scripts/prepare-runtime-source.py").exists())


if __name__ == "__main__":
    unittest.main()
