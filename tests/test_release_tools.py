from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts" / "release"))

from release_contract import (  # noqa: E402
    CHECKSUMS_NAME,
    channel_matches,
    canonical_artifact_name,
    load_manifest,
    parse_semver,
    validate_manifest,
)
from smoke_test import OLE_COMPOUND_MAGIC, inspect_artifact, inspect_zip  # noqa: E402
from build_manifest import parse_spec  # noqa: E402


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

    def test_unknown_properties_are_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            self.make_dry_run(directory)
            manifest = load_manifest(directory / "release-manifest.json")
            manifest["unexpectedTopLevel"] = True
            manifest["source"] = {"repository": "example/private"}
            manifest["artifacts"][0]["unexpectedArtifact"] = True
            manifest["artifacts"][0]["signature"]["unexpectedSignature"] = True
            errors = validate_manifest(manifest, directory)
            self.assertTrue(any("manifest: unknown property 'unexpectedTopLevel'" in error for error in errors), errors)
            self.assertTrue(any("manifest: unknown property 'source'" in error for error in errors), errors)
            self.assertTrue(any("artifacts[0]: unknown property 'unexpectedArtifact'" in error for error in errors), errors)
            self.assertTrue(any("artifacts[0].signature: unknown property 'unexpectedSignature'" in error for error in errors), errors)

    def test_expected_tag_is_enforced(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            self.make_dry_run(directory)
            manifest = load_manifest(directory / "release-manifest.json")
            errors = validate_manifest(manifest, directory, expected_tag="v9.9.9")
            self.assertTrue(any("downloaded release tag" in error for error in errors), errors)

    def test_checksum_validation_covers_metadata_and_rejects_extra_entries(self):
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

            notes_path = directory / "RELEASE_NOTES.md"
            notes_path.write_text(notes_path.read_text(encoding="utf-8") + "tampered\n", encoding="utf-8")
            checksum_path = directory / CHECKSUMS_NAME
            checksum_path.write_text(
                checksum_path.read_text(encoding="utf-8")
                + "0" * 64 + "  unexpected.bin\n",
                encoding="utf-8",
            )
            manifest = load_manifest(directory / "release-manifest.json")
            errors = validate_manifest(manifest, directory, require_checksums_file=True)
            self.assertTrue(any("RELEASE_NOTES.md: SHA256SUMS digest is incorrect" in error for error in errors), errors)
            self.assertTrue(any("unexpected.bin: SHA256SUMS entry is outside the release allowlist" in error for error in errors), errors)

    def test_gpg_signed_artifact_requires_detached_signature_evidence(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            self.make_dry_run(directory)
            manifest = load_manifest(directory / "release-manifest.json")
            manifest["artifacts"][0]["signature"] = {"status": "signed", "method": "gpg"}
            errors = validate_manifest(manifest, directory, require_signed=True)
            self.assertTrue(any("signature.file evidence" in error for error in errors), errors)

    def test_zip_inspection_requires_platform_application_content(self):
        with tempfile.TemporaryDirectory() as temporary:
            archive_path = Path(temporary) / "archive.zip"
            with zipfile.ZipFile(archive_path, "w") as archive:
                archive.writestr("README.txt", "not an application")
            self.assertIsNotNone(inspect_zip(archive_path, {"platform": "android", "kind": "apk"}))
            self.assertIsNotNone(inspect_zip(archive_path, {"platform": "macos", "kind": "installer"}))
            self.assertIsNotNone(inspect_zip(archive_path, {"platform": "windows", "kind": "installer"}))
            self.assertIsNotNone(inspect_zip(archive_path, {"platform": "linux", "kind": "package"}))

            apk_path = Path(temporary) / "app.apk"
            with zipfile.ZipFile(apk_path, "w") as archive:
                archive.writestr("AndroidManifest.xml", b"binary manifest")
                archive.writestr("classes.dex", b"dex")
            self.assertIsNone(inspect_zip(apk_path, {"platform": "android", "kind": "apk"}))

    def test_msi_uses_ole_magic_instead_of_pe_magic(self):
        with tempfile.TemporaryDirectory() as temporary:
            msi = Path(temporary) / "Castable-0.0.1-windows-x64.msi"
            msi.write_bytes(OLE_COMPOUND_MAGIC + b"msi")
            self.assertIsNone(inspect_artifact(msi, {"platform": "windows", "kind": "installer"}))
            msi.write_bytes(b"MZ" + b"not an msi")
            self.assertIsNotNone(inspect_artifact(msi, {"platform": "windows", "kind": "installer"}))

    def test_semver_allows_alphanumeric_prerelease_starting_with_zero(self):
        self.assertIsNotNone(parse_semver("1.0.0-0a"))
        self.assertIsNotNone(parse_semver("1.0.0-0.alpha"))
        self.assertIsNone(parse_semver("1.0.0-00"))
        self.assertIsNone(parse_semver("1.0.0-01"))

    def test_artifact_spec_accepts_colons_in_windows_paths(self):
        spec = parse_spec(r"C:\dist\Castable.exe:windows:x64:installer")
        self.assertEqual(spec["path"], r"C:\dist\Castable.exe")
        self.assertEqual(spec["platform"], "windows")
        self.assertEqual(spec["status"], "unsigned")
        signed = parse_spec(r"C:\dist\Castable.exe:windows:x64:installer:signed:authenticode")
        self.assertEqual(signed["method"], "authenticode")

    def test_smoke_fails_when_platform_artifacts_are_all_suppressed(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            self.make_dry_run(directory)
            manifest_path = directory / "release-manifest.json"
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            for artifact in manifest["artifacts"]:
                if artifact["platform"] == "linux":
                    artifact["smoke"] = "none"
            manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
            smoke = run_script(
                "smoke_test.py",
                "--manifest", str(manifest_path),
                "--artifact-dir", str(directory),
                "--runner-platform", "linux",
            )
            self.assertNotEqual(smoke.returncode, 0)
            self.assertIn("no artifacts were checked", smoke.stderr)


if __name__ == "__main__":
    unittest.main()
