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
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

from release_contract import ALLOWED_SIGNATURE_METHODS, PRIMARY_KINDS_REQUIRING_SIGNATURE, artifact_extension, load_manifest

OLE_COMPOUND_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"


def runner_platform() -> str:
    system = host_platform.system().lower()
    if system == "darwin":
        return "macos"
    if system == "windows":
        return "windows"
    return "linux"


def run(command: list[str], **kwargs) -> subprocess.CompletedProcess[str]:
    return subprocess.run(command, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60, **kwargs)


def inspect_zip(path: Path, artifact: dict) -> str | None:
    try:
        with zipfile.ZipFile(path) as archive:
            bad = archive.testzip()
            if bad:
                return f"corrupt zip member {bad}"
            names = archive.namelist()
            if not names:
                return "zip archive is empty"
            if artifact.get("kind") == "source-archive":
                return None

            platform_name = artifact.get("platform")
            if platform_name == "android":
                has_manifest = "AndroidManifest.xml" in names
                has_dex = any(re.fullmatch(r"classes\d*\.dex", name) for name in names)
                if has_manifest and has_dex:
                    return None
                return "APK has no AndroidManifest.xml and classes.dex application content"
            if platform_name == "macos":
                has_info = any(re.fullmatch(r"[^/]+\.app/Contents/Info\.plist", name) for name in names)
                has_executable = any(re.fullmatch(r"[^/]+\.app/Contents/MacOS/[^/]+", name) for name in names)
                if has_info and has_executable:
                    return None
                return "macOS zip archive has no .app bundle with Info.plist and executable content"
            if platform_name == "windows":
                if any(name.lower().endswith((".exe", ".msi")) for name in names):
                    return None
                return "windows zip archive has no .exe or .msi application content"
            if platform_name == "linux":
                if any(name.rsplit("/", 1)[-1] in {"Castable", "castable"} or name.endswith(".AppImage") for name in names):
                    return None
                return "linux zip archive has no Castable executable or AppImage content"
            return f"zip archive has no recognizable application content for platform {platform_name!r}"
    except (OSError, zipfile.BadZipFile) as error:
        return str(error)


def with_dmg_apps(path: Path, check) -> str | None:
    with tempfile.TemporaryDirectory() as mount:
        attach = run(["hdiutil", "attach", "-nobrowse", "-readonly", "-mountpoint", mount, str(path)])
        if attach.returncode != 0:
            return f"hdiutil attach failed: {attach.stdout.strip()}"
        try:
            apps = list(Path(mount).glob("*.app"))
            if not apps:
                return "DMG contains no .app"
            return check(apps)
        finally:
            run(["hdiutil", "detach", mount, "-quiet"])


def inspect_dmg(path: Path) -> str | None:
    return with_dmg_apps(path, lambda _apps: None)


def inspect_artifact(path: Path, artifact: dict) -> str | None:
    extension = artifact_extension(path.name)
    try:
        with path.open("rb") as stream:
            data = stream.read(8)
    except OSError as error:
        return str(error)
    if extension == "exe":
        return None if data.startswith(b"MZ") else "not a PE executable (missing MZ header)"
    if extension == "msi":
        return None if data.startswith(OLE_COMPOUND_MAGIC) else "not an MSI package (missing OLE compound header)"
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
        return inspect_zip(path, artifact)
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
        return inspect_dmg(path)
    return f"no inspector for .{extension}"


def normalize_fingerprint(value: str) -> str:
    return re.sub(r"[^0-9A-Fa-f]", "", value or "").lower()


def verify_mac_app(app: Path, method: str) -> str | None:
    result = run(["codesign", "--verify", "--deep", "--strict", str(app)])
    if result.returncode != 0:
        return f"codesign verification failed: {result.stdout.strip()}"
    if method == "codesign-notarized":
        assessment = run(["spctl", "--assess", "--type", "execute", "-vv", str(app)])
        if assessment.returncode != 0:
            return f"notarization assessment failed: {assessment.stdout.strip()}"
    return None


def verify_macos_zip(path: Path, method: str) -> str | None:
    with tempfile.TemporaryDirectory() as directory:
        try:
            with zipfile.ZipFile(path) as archive:
                archive.extractall(directory)
        except zipfile.BadZipFile as error:
            return str(error)
        apps = list(Path(directory).glob("*.app"))
        if not apps:
            return "signed macOS zip contains no .app"
        return verify_mac_app(apps[0], method)


def verify_macos_dmg(path: Path, method: str) -> str | None:
    return with_dmg_apps(path, lambda apps: verify_mac_app(apps[0], method))


def find_apksigner() -> str | None:
    executable = shutil.which("apksigner")
    if executable:
        return executable
    android_home = os.environ.get("ANDROID_HOME") or os.environ.get("ANDROID_SDK_ROOT")
    if not android_home:
        return None
    candidates = sorted(Path(android_home).glob("build-tools/*/apksigner"), reverse=True)
    return str(candidates[0]) if candidates else None


def verify_android_signature(path: Path, method: str, expected_sha256: str) -> str | None:
    if method != "apksigner":
        return f"unsupported Android signature method {method!r}"
    expected = normalize_fingerprint(expected_sha256)
    if not expected:
        return "Android signature verification requires ANDROID_RELEASE_CERT_SHA256"
    apksigner = find_apksigner()
    if not apksigner:
        return "apksigner is not available for Android signature verification"
    result = run([apksigner, "verify", "--print-certs", str(path)])
    if result.returncode != 0:
        return f"apksigner verification failed: {result.stdout.strip()}"
    digests = [match.lower() for match in re.findall(r"Signer #\d+ certificate SHA-256 digest:\s*([0-9A-Fa-f]{64})", result.stdout)]
    if not digests:
        return "apksigner did not report a signer certificate SHA-256 digest"
    if expected not in digests:
        return f"APK signer certificate digest {digests[0]} does not match the pinned release certificate"
    return None


def verify_detached_signature(path: Path, detached: str | None, expected_fingerprint: str, public_key: str) -> str | None:
    if not detached:
        return "gpg-signed artifact is missing detached signature evidence"
    expected = normalize_fingerprint(expected_fingerprint)
    if not expected:
        return "GPG signature verification requires RELEASE_GPG_KEY_FINGERPRINT"
    if not public_key.strip():
        return "GPG signature verification requires RELEASE_GPG_PUBLIC_KEY"
    gpg = shutil.which("gpg")
    if not gpg:
        return "gpg is not available for detached-signature verification"
    with tempfile.TemporaryDirectory() as gnupg_home:
        home = Path(gnupg_home)
        key_file = home / "release-public-key.asc"
        key_file.write_text(public_key, encoding="utf-8")
        imported = run([gpg, "--batch", "--homedir", str(home), "--import", str(key_file)])
        if imported.returncode != 0:
            return f"release public key import failed: {imported.stdout.strip()}"
        result = run([gpg, "--batch", "--homedir", str(home), "--status-fd", "1", "--verify", str(path.parent / detached), str(path)])
    if result.returncode != 0:
        return f"detached signature verification failed: {result.stdout.strip()}"
    match = re.search(r"\[GNUPG:\] VALIDSIG ([0-9A-Fa-f]+)", result.stdout)
    if not match:
        return "gpg did not report a valid-signer fingerprint"
    actual = normalize_fingerprint(match.group(1))
    if actual != expected:
        return "detached signature fingerprint does not match the pinned release key"
    return None


def verify_platform_signature(
    path: Path,
    artifact: dict,
    *,
    android_cert_sha256: str = "",
    gpg_key_fingerprint: str = "",
    gpg_public_key: str = "",
) -> str | None:
    signature = artifact.get("signature", {})
    if signature.get("status") != "signed":
        return None
    platform_name = artifact.get("platform")
    method = signature.get("method")
    extension = artifact_extension(path.name)
    if method not in ALLOWED_SIGNATURE_METHODS.get(platform_name, set()):
        return f"unsupported {platform_name} signature method {method!r}"

    if method == "gpg":
        return verify_detached_signature(path, signature.get("file"), gpg_key_fingerprint, gpg_public_key)
    if platform_name == "windows" and host_platform.system() == "Windows":
        command = [
            "powershell", "-NoProfile", "-Command",
            f"(Get-AuthenticodeSignature -FilePath '{path}').Status",
        ]
        result = run(command)
        return None if result.returncode == 0 and result.stdout.strip() == "Valid" else f"Authenticode verification failed: {result.stdout.strip()}"
    if platform_name == "macos" and host_platform.system() == "Darwin":
        if method != "codesign-notarized":
            return f"unsupported macOS signature method {method!r}"
        if extension == "zip":
            return verify_macos_zip(path, method)
        if extension == "dmg":
            return verify_macos_dmg(path, method)
        return f"macOS signature verification does not support .{extension} payloads"
    if platform_name == "android":
        return verify_android_signature(path, method, android_cert_sha256)

    # Native platform verification is unavailable on a non-native runner. The
    # matrix routes artifacts to their native OS; absence here means no verifier exists.
    if (platform_name, host_platform.system().lower()) in {
        ("windows", "windows"), ("macos", "darwin"), ("android", "linux"), ("android", "darwin")
    }:
        return f"no {platform_name} signature verifier available"
    return f"no {platform_name} signature verifier available"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--artifact-dir", type=Path, required=True)
    parser.add_argument("--runner-platform", choices=["windows", "macos", "linux", "android"], default=runner_platform())
    parser.add_argument("--all", action="store_true", help="inspect every artifact rather than only this runner's platform")
    parser.add_argument("--android-cert-sha256", default=os.environ.get("ANDROID_RELEASE_CERT_SHA256", ""))
    parser.add_argument("--gpg-key-fingerprint", default=os.environ.get("RELEASE_GPG_KEY_FINGERPRINT", ""))
    parser.add_argument("--gpg-public-key", default=os.environ.get("RELEASE_GPG_PUBLIC_KEY", ""))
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
            if artifact.get("kind") in PRIMARY_KINDS_REQUIRING_SIGNATURE:
                failures.append(f"{name}: publishable binary artifacts require smoke inspection")
                print(f"fail {name}: publishable binary artifacts require smoke inspection")
            else:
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
            signature_error = verify_platform_signature(
                path,
                artifact,
                android_cert_sha256=args.android_cert_sha256,
                gpg_key_fingerprint=args.gpg_key_fingerprint,
                gpg_public_key=args.gpg_public_key,
            )
            if signature_error:
                failures.append(f"{name}: {signature_error}")
                print(f"fail {name}: {signature_error}")
            else:
                checked += 1
                print(f"ok {name}: structural inspection passed")
    platform_artifacts = [
        artifact for artifact in manifest.get("artifacts", [])
        if args.all or artifact.get("platform") == args.runner_platform
    ]
    if platform_artifacts and checked == 0:
        failures.append(f"no artifacts were checked for {args.runner_platform}; smoke: none cannot suppress every inspection")
    if failures:
        print("smoke validation failed:", file=sys.stderr)
        for failure in failures:
            print(f"- {failure}", file=sys.stderr)
        return 1
    print(f"smoke validation passed: {checked} checked, {skipped} skipped")
    return 0


if __name__ == "__main__":
    sys.exit(main())
