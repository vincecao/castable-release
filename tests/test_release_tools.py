from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts" / "release"))

from release_contract import (  # noqa: E402
    CHECKSUMS_NAME,
    channel_matches,
    canonical_artifact_name,
    load_manifest,
    validate_manifest,
)


def run_script(name: str, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "release" / name), *args],
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )


class ReleaseContractTests(unittest.TestCase):
    def test_semver_channel_rules(self):
        self.assertTrue(channel_matches("0.0.1", "stable"))
        self.assertTrue(channel_matches("0.0.1-alpha.1", "alpha"))
        self.assertTrue(channel_matches("0.0.1-beta.2", "beta"))
        self.assertTrue(channel_matches("0.0.1-rc.1", "rc"))
        self.assertFalse(channel_matches("0.0.1-alpha.1", "stable"))
        self.assertFalse(channel_matches("0.0.1", "rc"))
        self.assertFalse(channel_matches("01.0.0", "stable"))

    def test_canonical_names(self):
        self.assertEqual(
            canonical_artifact_name("0.0.1", "windows", "x64", "exe"),
            "Castable-0.0.1-windows-x64.exe",
        )
        self.assertEqual(
            canonical_artifact_name("0.0.1-rc.1", "linux", "x86_64", "appimage"),
            "Castable-0.0.1-rc.1-linux-x86_64.AppImage",
        )

    def make_dry_run(self, directory: Path) -> None:
        result = run_script("make_dry_run.py", "--output-dir", str(directory))
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_dry_run_validates_and_requires_signature_for_publication(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            self.make_dry_run(directory)
            manifest = load_manifest(directory / "release-manifest.json")
            self.assertEqual(validate_manifest(manifest, directory), [])
            signed_errors = validate_manifest(manifest, directory, require_signed=True)
            self.assertTrue(any("platform signature" in error for error in signed_errors))

    def test_unexpected_or_sensitive_file_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            self.make_dry_run(directory)
            (directory / "upload.jks").write_text("secret", encoding="utf-8")
            manifest = load_manifest(directory / "release-manifest.json")
            errors = validate_manifest(manifest, directory)
            self.assertTrue(any("forbidden" in error for error in errors), errors)

    def test_checksum_generation_and_validation(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            self.make_dry_run(directory)
            notes = run_script("generate_release_notes.py", "--manifest", str(directory / "release-manifest.json"))
            self.assertEqual(notes.returncode, 0, notes.stderr)
            checksums = run_script(
                "generate_checksums.py",
                "--manifest", str(directory / "release-manifest.json"),
                "--artifact-dir", str(directory),
            )
            self.assertEqual(checksums.returncode, 0, checksums.stderr)
            result = run_script(
                "validate_release.py",
                "--manifest", str(directory / "release-manifest.json"),
                "--artifact-dir", str(directory),
                "--require-checksums-file",
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("windows-x64.exe", (directory / CHECKSUMS_NAME).read_text(encoding="utf-8"))

    def test_hash_mismatch_fails_closed(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            self.make_dry_run(directory)
            artifact = directory / "Castable-0.0.1-alpha.1-windows-x64.exe"
            artifact.write_bytes(artifact.read_bytes() + b"tampered")
            manifest = load_manifest(directory / "release-manifest.json")
            errors = validate_manifest(manifest, directory)
            self.assertTrue(any("SHA-256 mismatch" in error for error in errors), errors)

    def test_smoke_and_upload_dry_run(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            self.make_dry_run(directory)
            smoke = run_script(
                "smoke_test.py",
                "--manifest", str(directory / "release-manifest.json"),
                "--artifact-dir", str(directory),
                "--runner-platform", "linux",
            )
            self.assertEqual(smoke.returncode, 0, smoke.stderr)
            upload = run_script(
                "upload_candidate.py",
                "--tag", "v0.0.1-alpha.1",
                "--manifest", str(directory / "release-manifest.json"),
                "--artifact-dir", str(directory),
                "--dry-run",
            )
            self.assertEqual(upload.returncode, 0, upload.stderr)
            self.assertIn("upload allowlist", upload.stdout)


if __name__ == "__main__":
    unittest.main()
