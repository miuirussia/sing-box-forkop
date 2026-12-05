#!/usr/bin/env python3
"""Check the compatibility minimum actually shipped in the release manifest."""
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]


class ManifestCompatibility(unittest.TestCase):
    def test_desync_editor_requires_forkop_r16(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            for suffix in ("ipk", "apk"):
                (output / f"core.{suffix}").write_bytes(b"test package")
            subprocess.run(["bash", str(ROOT / "release/forkop/manifest.sh"),
                            directory, "v1.14.4-r29"], check=True)
            manifest = json.loads((output / "release.json").read_text())
            self.assertEqual(manifest["version"], "1.14.4-r29")
            self.assertEqual(manifest["requires"], {"forkop": "2.1.2-r16"})
            self.assertIn("release.json", (output / "SHA256SUMS").read_text())


if __name__ == "__main__":
    unittest.main()
