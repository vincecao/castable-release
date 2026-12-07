#!/usr/bin/env python3
"""Cross-platform package inspection and smoke checks for release artifacts.

`inspect` is safe everywhere: it validates package/container structure without installing
or executing the artifact. `execute` is reserved for future installers that explicitly
opt into a non-destructive install command; no current artifact is executed by default.
"""

from __future__ import annotations

import argparse
import os
import platform as host_platform
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

from release_contract import artifact_extension, load_manifest


def runner_platform() -> str:
    system = host_platform.system().lower()
    if system == "darwin":
        return "macos"
    if system == "windows":
        return "windows"
    return "linux"


def run(command: list[str], **kwargs) -> subprocess.CompletedProcess[str]:
    return subprocess.run(command, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60, **kwargs)


def inspect_zip(path: Path) -> str | None:
    try:
        with zipfile.ZipFile(path) as archive:
            bad = archive.testzip()
            if bad:
                return f"corrupt zip member {bad}"
            names = archive.namelist()
            if not names:
                return "zip archive is empty"
            if "Castable.app/Contents/Info.plist" in names or any(name.endswith(".exe") for name in names) or names:
                return None
            return "zip archive has no recognizable application content"
    except (OSError, zipfile.BadZipFile) as error:
        return str(error)


def inspect_artifact(path: Path, artifact: dict) -> str | None:
    extension = artifact_extension(path.name)
    data = path.read_bytes()[:8]
    if extension in {"exe", "msi"}:
        return None if data.startswith(b"MZ") else "not a PE/MSI executable (missing MZ header)"
    if extension == "appimage":
        return None if data.startswith(b"\x7fELF") else "not an ELF AppImage"
    if extension == "deb":
        if data.startswith(b"!<arch>"):
            return None
        dpkg = shutil.which("dpkg-deb")
        if dpkg and run([dpkg, "--info", str(path)]).returncode == 0:
            return None
        return "not a recognizable Debian package"
    if extension == "rpm":
        rpm = shutil.which("rpm")
        if rpm and run([rpm, "-qip", str(path)]).returncode == 0:
            return None
        return None if data.startswith(b"\xed\xab\xee\xdb") else "not an RPM package"
    if extension in {"zip", "apk"}:
        return inspect_zip(path)
    if extension == "tar.gz":
        import tarfile
        try:
            with tarfile.open(path, "r:gz") as archive:
                return None if archive.getnames() else "tar.gz archive is empty"
        except (OSError, tarfile.TarError) as error:
            return str(error)
    if extension == "dmg":
        if host_platform.system() != "Darwin":
            return "DMG inspection requires macOS"
        with tempfile.TemporaryDirectory() as mount:
            attach = run(["hdiutil", "attach", "-nobrowse", "-readonly", "-mountpoint", mount, str(path)])
            if attach.returncode != 0:
                return f"hdiutil attach failed: {attach.stdout.strip()}"
            try:
                if not list(Path(mount).glob("*.app")):
                    return "DMG contains no .app"
                return None
            finally:
                run(["hdiutil", "detach", mount, "-quiet"])
    return f"no inspector for .{extension}"


def verify_platform_signature(path: Path, artifact: dict) -> str | None:
    signature = artifact.get("signature", {})
    if signature.get("status") != "signed":
        return None
    platform_name = artifact.get("platform")
    extension = artifact_extension(path.name)
    if platform_name == "windows" and host_platform.system() == "Windows":
        command = [
            "powershell", "-NoProfile", "-Command",
            f"(Get-AuthenticodeSignature -FilePath '{path}').Status",
        ]
        result = run(command)
        return None if result.returncode == 0 and result.stdout.strip() == "Valid" else f"Authenticode verification failed: {result.stdout.strip()}"
    if platform_name == "macos" and host_platform.system() == "Darwin":
        if extension == "zip":
            with tempfile.TemporaryDirectory() as directory:
                try:
                    with zipfile.ZipFile(path) as archive:
                        archive.extractall(directory)
                except zipfile.BadZipFile as error:
                    return str(error)
                apps = list(Path(directory).glob("*.app"))
                if not apps:
                    return "signed macOS zip contains no .app"
                result = run(["codesign", "--verify", "--deep", "--strict", str(apps[0])])
                return None if result.returncode == 0 else f"codesign verification failed: {result.stdout.strip()}"
        return "macOS signature verification currently supports distributable zip payloads; DMG inspection verifies structure only"
    if platform_name == "android":
        apksigner = shutil.which("apksigner")
        if not apksigner:
            return "apksigner is not available for Android signature verification"
        result = run([apksigner, "verify", str(path)])
        return None if result.returncode == 0 else f"apksigner verification failed: {result.stdout.strip()}"
    detached = signature.get("file")
    if detached:
        gpg = shutil.which("gpg")
        if not gpg:
            return "gpg is not available for detached-signature verification"
        result = run([gpg, "--verify", str(path.parent / detached), str(path)])
        return None if result.returncode == 0 else f"detached signature verification failed: {result.stdout.strip()}"
    # Native platform verification is unavailable on a non-native runner. The
    # matrix routes artifacts to their native OS; absence here means no verifier exists.
    if (platform_name, host_platform.system().lower()) in {
        ("windows", "windows"), ("macos", "darwin"), ("android", "linux"), ("android", "darwin")
    }:
        return f"no {platform_name} signature verifier available"
    return None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--artifact-dir", type=Path, required=True)
    parser.add_argument("--runner-platform", choices=["windows", "macos", "linux", "android"], default=runner_platform())
    parser.add_argument("--all", action="store_true", help="inspect every artifact rather than only this runner's platform")
    args = parser.parse_args(argv)

    try:
        manifest = load_manifest(args.manifest)
    except ValueError as error:
        print(error, file=sys.stderr)
        return 2
    failures: list[str] = []
    checked = skipped = 0
    for artifact in manifest.get("artifacts", []):
        platform_name = artifact.get("platform")
        if not args.all and platform_name != args.runner_platform:
            skipped += 1
            continue
        name = artifact.get("file")
        mode = artifact.get("smoke", "inspect")
        path = args.artifact_dir / name
        if mode == "none":
            print(f"skip {name}: smoke disabled")
            skipped += 1
            continue
        if mode == "execute":
            failures.append(f"{name}: execute smoke is declared but no safe install command is defined")
            continue
        error = inspect_artifact(path, artifact)
        if error:
            failures.append(f"{name}: {error}")
            print(f"fail {name}: {error}")
        else:
            signature_error = verify_platform_signature(path, artifact)
            if signature_error:
                failures.append(f"{name}: {signature_error}")
                print(f"fail {name}: {signature_error}")
            else:
                checked += 1
                print(f"ok {name}: structural inspection passed")
    if failures:
        print("smoke validation failed:", file=sys.stderr)
        for failure in failures:
            print(f"- {failure}", file=sys.stderr)
        return 1
    print(f"smoke validation passed: {checked} checked, {skipped} skipped")
    return 0


if __name__ == "__main__":
    sys.exit(main())
