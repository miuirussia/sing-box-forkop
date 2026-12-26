#!/usr/bin/env python3
"""Check the compatibility minimum actually shipped in the release manifest."""
import io
import json
import os
import re
import shutil
import tarfile
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


class ManifestCompatibility(unittest.TestCase):
    def test_prerelease_reinstallation_requires_forkop_r28(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            for suffix in ("ipk", "apk"):
                (output / f"core.{suffix}").write_bytes(b"test package")
            subprocess.run(["bash", str(ROOT / "release/forkop/manifest.sh"),
                            directory, "v1.15.0-beta.4-r1"], check=True)
            manifest = json.loads((output / "release.json").read_text())
            self.assertEqual(manifest["version"], "1.15.0-beta.4-r1")
            self.assertEqual(manifest["requires"], {"forkop": "2.1.2-r28"})
            self.assertIn("release.json", (output / "SHA256SUMS").read_text())


class PrereleaseVersions(unittest.TestCase):
    def test_reject_foreign_versions_before_build_or_package(self):
        for version in ("1.15.0-beta.4-r7+warpscout", "1.15.0", "1.15.0-r7+", "1.15.0-r7+1+2"):
            with self.subTest(version=version), tempfile.TemporaryDirectory() as directory:
                binary = Path(directory) / "sing-box"
                binary.write_text("#!/bin/sh\nexit 0\n")
                commands = (
                    ["bash", str(ROOT / "build.sh"), "--binary-only", "--version", version,
                     "--output", directory, "arm64"],
                    ["bash", str(ROOT / "release/forkop/package.sh"), "--binary", str(binary),
                     "--version", version, "--arch", "aarch64_cortex-a53", "--variant", "base",
                     "--format", "ipk", "--output", directory],
                )
                for command in commands:
                    result = subprocess.run(command, capture_output=True, text=True)
                    self.assertEqual(result.returncode, 2, result.stderr)
                    self.assertIn("numeric build suffix", result.stderr)
                self.assertEqual(list(Path(directory).iterdir()), [binary])

    def test_beta_release_manifest(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            for suffix in ("ipk", "apk"):
                (output / f"core.{suffix}").write_bytes(b"test package")
            subprocess.run(["bash", str(ROOT / "release/forkop/manifest.sh"),
                            directory, "v1.15.0-beta.4-r1"], check=True)
            manifest = json.loads((output / "release.json").read_text())
            self.assertEqual(manifest["version"], "1.15.0-beta.4-r1")
            self.assertEqual(manifest["tag"], "v1.15.0-beta.4-r1")

    def test_native_package_versions(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            binary = output / "sing-box"
            binary.write_text("#!/bin/sh\nexit 0\n")
            scanner = output / "warpscout"
            scanner.write_text("#!/bin/sh\nexit 0\n")
            version = "1.15.0-beta.4-r0+12"
            command = ["bash", str(ROOT / "release/forkop/package.sh"),
                       "--binary", str(binary), "--arch", "aarch64_cortex-a53",
                       "--warpscout", str(scanner),
                       "--version", version, "--variant", "base", "--output", directory]
            subprocess.run(command + ["--format", "ipk"], check=True,
                           env={**os.environ, "SOURCE_DATE_EPOCH": "1700000000"})
            package = next(output.glob("*.ipk"))
            with tarfile.open(package) as outer:
                control_data = outer.extractfile("./control.tar.gz").read()
                data = outer.extractfile("./data.tar.gz").read()
            with tarfile.open(fileobj=io.BytesIO(control_data)) as control:
                metadata = control.extractfile("./control").read().decode()
                self.assertIn("Version: 1.15.0~beta.4-r0\n", metadata)
            with tarfile.open(fileobj=io.BytesIO(data)) as archive:
                recorded = archive.extractfile("./usr/share/sing-box-forkop/version").read().decode()
                self.assertEqual(recorded, version + "\n")
                self.assertEqual(archive.extractfile(
                    "./usr/libexec/sing-box-forkop/warpscout").read(), scanner.read_bytes())
                for source, target in (("LICENSE", "LICENSE"),
                                       ("engine/vendor/LICENCE", "LICENCE.monocypher")):
                    self.assertEqual(archive.extractfile(
                        f"./usr/share/licenses/sing-box/warpscout/{target}").read(),
                        (ROOT / "common/warpscout" / source).read_bytes())
                for notice in ("LICENSE", "LICENSE.payloadGen"):
                    with self.subTest(notice=notice):
                        shipped = archive.extractfile(
                            f"./usr/share/licenses/sing-box/warpsignature/{notice}").read()
                        self.assertEqual(shipped, (ROOT / "common/warpsignature" / notice).read_bytes())
            if shutil.which("apk"):
                subprocess.run(command + ["--format", "apk"], check=True,
                               env={**os.environ, "SOURCE_DATE_EPOCH": "1700000000"})
                package = next(output.glob("*.apk"))
                result = subprocess.run(["apk", "adbdump", str(package)],
                                        check=True, capture_output=True, text=True)
                self.assertIn("1.15.0_beta4-r0", result.stdout)

    def test_git_version_tracks_beta_and_stable_tags(self):
        script = (ROOT / "build.sh").read_text()
        function = re.search(r"(?ms)^version_from_git\(\) \{.*?^\}", script).group()
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory)

            def git(*args):
                return subprocess.run(["git", "-C", directory, *args], check=True,
                                      capture_output=True, text=True).stdout.strip()

            def commit():
                git("-c", "user.name=Test", "-c", "user.email=test@example.invalid",
                    "commit", "--allow-empty", "-m", "version test")

            def version():
                return subprocess.run(["bash", "-c", function + '\nversion_from_git'],
                                      check=True, capture_output=True, text=True,
                                      env={**os.environ, "PROJECT": str(project)}).stdout.strip()

            git("init", "-q")
            commit()
            git("tag", "v1.14.10")
            git("tag", "v1.14.10-r1")
            commit()
            git("tag", "v1.15.0-beta.4")
            commit()
            self.assertEqual(version(), "1.15.0-beta.4-r0+1")
            git("tag", "v1.15.0-beta.4-r1")
            self.assertEqual(version(), "1.15.0-beta.4-r1")
            commit()
            self.assertEqual(version(), "1.15.0-beta.4-r1+1")
            commit()
            git("tag", "v1.15.0")
            commit()
            self.assertEqual(version(), "1.15.0-r0+1")


if __name__ == "__main__":
    unittest.main()
