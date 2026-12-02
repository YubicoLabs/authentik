"""Verify that the handoff contains both runners and their local dependencies."""
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent


class StandalonePackage(unittest.TestCase):
    def test_both_runners_have_only_packaged_dependencies(self):
        with tempfile.TemporaryDirectory() as temp:
            package = ROOT
            if (ROOT / "export.py").exists():
                package = Path(temp) / "handoff"
                subprocess.run([sys.executable, str(ROOT / "export.py"), str(package)],
                               check=True, capture_output=True)
            manifest = json.loads((package / "MANIFEST.json").read_text())
            for name in ("physical.mjs", "browser.mjs", "fixture.py", "test_physical.mjs"):
                self.assertIn(name, manifest["files"])
            for name, expected in manifest["files"].items():
                path = package / name
                self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), expected, name)
                if path.suffix != ".mjs":
                    continue
                for target in re.findall(r'(?:from\s+|import\()["\'](\.[^"\']+)["\']', path.read_text()):
                    resolved = (path.parent / target).resolve()
                    self.assertTrue(resolved.is_relative_to(package.resolve()), target)
                    self.assertTrue(resolved.is_file(), target)
            self.assertFalse((package / ".state").exists() and (ROOT / "export.py").exists())


if __name__ == "__main__":
    unittest.main()
