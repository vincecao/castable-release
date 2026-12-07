"""Shared Castable release-contract validation.

The contract is deliberately small and dependency-free: release validation must run the
same way on GitHub's Ubuntu, macOS and Windows images without bootstrapping packages.
"""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SCHEMA_VERSION = 1
APP_ID = "castable-receiver"
PRODUCT_NAME = "Castable"
MANIFEST_NAME = "release-manifest.json"
CHECKSUMS_NAME = "SHA256SUMS"
NOTES_NAME = "RELEASE_NOTES.md"

SEMVER_RE = re.compile(
    r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
    r"(?:-((?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*)(?:\.(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*))*))?"
    r"(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$"
)
COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
REPOSITORY_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")

CHANNELS = {"stable", "alpha", "beta", "rc", "test"}
PLATFORMS = {"windows", "macos", "linux", "android"}
KINDS = {"installer", "package", "binary", "apk", "source-archive"}
SIGNATURE_STATUSES = {"signed", "unsigned", "not-required"}
SIGNATURE_METHODS = {
    "authenticode",
    "codesign-notarized",
    "gpg",
    "apksigner",
    "jarsigner",
    "none",
}
ALLOWED_SIGNATURE_METHODS = {
    "windows": {"authenticode"},
    "macos": {"codesign-notarized"},
    "linux": {"gpg"},
    "android": {"apksigner"},
}
SMOKE_MODES = {"inspect", "execute", "none"}

TOP_LEVEL_PROPERTIES = {
    "schemaVersion",
    "app",
    "version",
    "tag",
    "channel",
    "title",
    "createdAt",
    "source",
    "artifacts",
}
SOURCE_PROPERTIES = {"repository", "commit", "workflowRunId", "workflowRunUrl", "workflow", "job"}
ARTIFACT_PROPERTIES = {
    "file",
    "platform",
    "arch",
    "kind",
    "sha256",
    "size",
    "public",
    "signature",
    "sbom",
    "notices",
    "correspondingSource",
    "smoke",
}
SIGNATURE_PROPERTIES = {"status", "method", "file"}

ARCHES_BY_PLATFORM = {
    "windows": {"x64", "arm64"},
    "macos": {"universal", "arm64", "x86_64"},
    "linux": {"x86_64", "arm64"},
    "android": {"arm64", "armv7", "x86_64", "universal"},
}

EXTENSIONS_BY_PLATFORM = {
    "windows": {"exe", "msi", "zip"},
    "macos": {"dmg", "zip"},
    "linux": {"appimage", "deb", "rpm", "tar.gz", "zip"},
    "android": {"apk"},
}

PRIMARY_KINDS_REQUIRING_SIGNATURE = {"installer", "package", "binary", "apk"}
KINDS_REQUIRING_SBOM = {"installer", "package", "binary", "apk"}

FORBIDDEN_SUFFIXES = (
    ".map",
    ".pdb",
    ".dwarf",
    ".dsym",
    ".log",
    ".jks",
    ".keystore",
    ".p12",
    ".pfx",
    ".key",
    ".pem",
    ".mobileprovision",
)
FORBIDDEN_NAME_PARTS = (
    "sourcemap",
    "debug-symbols",
    "signing-key",
    "upload-key",
)


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def parse_semver(version: str) -> tuple[int, int, int, str | None, str | None] | None:
    match = SEMVER_RE.match(version)
    if not match:
        return None
    major, minor, patch, prerelease, build = match.groups()
    return int(major), int(minor), int(patch), prerelease, build


def channel_matches(version: str, channel: str) -> bool:
    parsed = parse_semver(version)
    if parsed is None or channel not in CHANNELS:
        return False
    prerelease = parsed[3]
    if channel == "test":
        return True
    if channel == "stable":
        return prerelease is None
    return prerelease is not None and prerelease.split(".", 1)[0] == channel


def artifact_extension(name: str) -> str:
    lower = name.lower()
    if lower.endswith(".tar.gz"):
        return "tar.gz"
    if "." not in name:
        return ""
    return name.rsplit(".", 1)[1].lower()


def display_extension(extension: str) -> str:
    return "AppImage" if extension.lower() == "appimage" else extension.lower()


def canonical_artifact_name(version: str, platform: str, arch: str, extension: str) -> str:
    return f"{PRODUCT_NAME}-{version}-{platform}-{arch}.{display_extension(extension)}"


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_manifest(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise ValueError(f"cannot read {path}: {error}") from error
    if not isinstance(value, dict):
        raise ValueError(f"{path} must contain a JSON object")
    return value


def _is_non_empty_string(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _valid_iso8601(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    try:
        datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return False
    return True


def _as_path(value: Any) -> Path | None:
    if not _is_non_empty_string(value):
        return None
    path = Path(value)
    if path.is_absolute() or ".." in path.parts:
        return None
    return path


def forbidden_name(name: str) -> bool:
    lower = name.lower()
    return lower.endswith(FORBIDDEN_SUFFIXES) or any(part in lower for part in FORBIDDEN_NAME_PARTS)


def supplementary_files(manifest: dict[str, Any]) -> set[str]:
    files: set[str] = set()
    for artifact in manifest.get("artifacts", []):
        if not isinstance(artifact, dict):
            continue
        for key in ("sbom", "notices", "correspondingSource"):
            value = artifact.get(key)
            if isinstance(value, str) and value:
                files.add(value)
        signature = artifact.get("signature")
        if isinstance(signature, dict) and isinstance(signature.get("file"), str):
            files.add(signature["file"])
    return files


def expected_upload_files(manifest: dict[str, Any]) -> set[str]:
    files = {MANIFEST_NAME, CHECKSUMS_NAME, NOTES_NAME}
    for artifact in manifest.get("artifacts", []):
        if isinstance(artifact, dict) and isinstance(artifact.get("file"), str):
            files.add(artifact["file"])
    files.update(supplementary_files(manifest))
    return files


def parse_checksums(path: Path) -> dict[str, str]:
    entries: dict[str, str] = {}
    for line_number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        match = re.match(r"^([0-9a-f]{64})  (.+)$", line)
        if not match:
            raise ValueError(f"{path}:{line_number}: not a sha256sum line")
        digest, name = match.groups()
        entries[name] = digest
    return entries


def validate_sbom(path: Path) -> list[str]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        return [f"{path.name}: invalid SBOM JSON: {error}"]
    errors = []
    if value.get("bomFormat") != "CycloneDX":
        errors.append(f"{path.name}: bomFormat is not CycloneDX")
    if not isinstance(value.get("specVersion"), str):
        errors.append(f"{path.name}: missing CycloneDX specVersion")
    if "components" not in value or not isinstance(value["components"], list):
        errors.append(f"{path.name}: missing components array")
    return errors


def _reject_unknown_properties(value: dict[str, Any], allowed: set[str], where: str, errors: list[str]) -> None:
    for key in sorted(set(value) - allowed):
        errors.append(f"{where}: unknown property {key!r}")


def validate_manifest(
    manifest: dict[str, Any],
    artifact_dir: Path,
    *,
    require_signed: bool = False,
    allow_android: bool = False,
    require_checksums_file: bool = False,
    expected_tag: str | None = None,
) -> list[str]:
    """Return every contract violation found in *manifest* and *artifact_dir*.

    The validator is intentionally strict about the complete upload directory. A file
    that is not part of the explicit allowlist is an error even when every listed
    artifact is valid.
    """

    errors: list[str] = []
    _reject_unknown_properties(manifest, TOP_LEVEL_PROPERTIES, "manifest", errors)
    if manifest.get("schemaVersion") != SCHEMA_VERSION:
        errors.append(f"schemaVersion must be {SCHEMA_VERSION}")
    if manifest.get("app") != APP_ID:
        errors.append(f"app must be {APP_ID!r}")

    version = manifest.get("version")
    if not _is_non_empty_string(version) or parse_semver(version) is None:
        errors.append(f"version {version!r} is not valid semantic versioning")
        version = ""
    channel = manifest.get("channel")
    if channel not in CHANNELS:
        errors.append(f"channel must be one of {sorted(CHANNELS)}")
    elif version and not channel_matches(version, channel):
        errors.append(f"version {version} does not belong to the {channel} channel")
    if require_signed and channel == "test":
        errors.append("the test channel cannot be published")

    tag = manifest.get("tag")
    if version and tag != f"v{version}":
        errors.append(f"tag must be v{version}")
    if expected_tag is not None and tag != expected_tag:
        errors.append(f"tag must match the downloaded release tag {expected_tag!r}")
    if not _is_non_empty_string(manifest.get("title")):
        errors.append("title is required")
    if not _valid_iso8601(manifest.get("createdAt")):
        errors.append("createdAt must be an ISO-8601 timestamp")

    source = manifest.get("source")
    if not isinstance(source, dict):
        errors.append("source object is required")
        source = {}
    else:
        _reject_unknown_properties(source, SOURCE_PROPERTIES, "source", errors)
    repository = source.get("repository")
    if not _is_non_empty_string(repository) or not REPOSITORY_RE.match(repository):
        errors.append("source.repository must be an owner/repository name")
    commit = source.get("commit")
    if not _is_non_empty_string(commit) or not COMMIT_RE.match(commit):
        errors.append("source.commit must be a full lowercase commit SHA")
    run_id = source.get("workflowRunId")
    if not (isinstance(run_id, int) or (_is_non_empty_string(run_id) and run_id.isdigit())):
        errors.append("source.workflowRunId must be numeric")
    run_url = source.get("workflowRunUrl")
    if not _is_non_empty_string(run_url) or not run_url.startswith("https://github.com/"):
        errors.append("source.workflowRunUrl must be a GitHub HTTPS URL")
    elif (
        _is_non_empty_string(repository)
        and REPOSITORY_RE.match(repository)
        and (isinstance(run_id, int) or (_is_non_empty_string(run_id) and run_id.isdigit()))
    ):
        expected_run_url = f"https://github.com/{repository}/actions/runs/{run_id}"
        if run_url != expected_run_url:
            errors.append(f"source.workflowRunUrl must be {expected_run_url}")
    if not _is_non_empty_string(source.get("workflow")):
        errors.append("source.workflow is required")

    artifacts = manifest.get("artifacts")
    if not isinstance(artifacts, list) or not artifacts:
        errors.append("artifacts must be a non-empty array")
        artifacts = []

    seen: set[str] = set()
    allowed_upload_files = {MANIFEST_NAME, CHECKSUMS_NAME, NOTES_NAME}
    for index, artifact in enumerate(artifacts):
        where = f"artifacts[{index}]"
        if not isinstance(artifact, dict):
            errors.append(f"{where} must be an object")
            continue
        _reject_unknown_properties(artifact, ARTIFACT_PROPERTIES, where, errors)
        name = artifact.get("file")
        platform = artifact.get("platform")
        arch = artifact.get("arch")
        kind = artifact.get("kind")
        if platform not in PLATFORMS:
            errors.append(f"{where}.platform is not supported: {platform!r}")
            continue
        if platform == "android" and not allow_android:
            errors.append(f"{where}: Android artifacts require explicit approval for public distribution")
        if arch not in ARCHES_BY_PLATFORM.get(platform, set()):
            errors.append(f"{where}.arch {arch!r} is not valid for {platform}")
        if kind not in KINDS:
            errors.append(f"{where}.kind is not supported: {kind!r}")
        if artifact.get("public") is not True:
            errors.append(f"{where}.public must be true; private artifacts do not belong in this manifest")
        if not _is_non_empty_string(name):
            errors.append(f"{where}.file is required")
            continue
        if Path(name).name != name:
            errors.append(f"{where}.file must be a top-level file name, not a path")
        if forbidden_name(name):
            errors.append(f"{name}: forbidden file type or sensitive artifact name")
        if name in seen:
            errors.append(f"{name}: duplicate artifact name")
        seen.add(name)
        allowed_upload_files.add(name)

        extension = artifact_extension(name)
        if extension not in EXTENSIONS_BY_PLATFORM.get(platform, set()):
            errors.append(f"{name}: extension .{extension} is not valid for {platform}")
        if version and platform in PLATFORMS and isinstance(arch, str):
            expected = canonical_artifact_name(version, platform, arch, extension)
            if name != expected:
                errors.append(f"{name}: expected canonical name {expected}")

        path = artifact_dir / name
        if not path.is_file():
            errors.append(f"{name}: file is missing")
        else:
            size = path.stat().st_size
            if size == 0:
                errors.append(f"{name}: file is empty")
            if artifact.get("size") != size:
                errors.append(f"{name}: size is {size}, manifest says {artifact.get('size')!r}")
            digest = artifact.get("sha256")
            if not _is_non_empty_string(digest) or not SHA256_RE.match(digest):
                errors.append(f"{name}: sha256 must be lowercase hex")
            elif sha256_file(path) != digest:
                errors.append(f"{name}: SHA-256 mismatch")

        signature = artifact.get("signature")
        if not isinstance(signature, dict):
            errors.append(f"{where}.signature object is required")
            signature = {}
        else:
            _reject_unknown_properties(signature, SIGNATURE_PROPERTIES, f"{where}.signature", errors)
        status = signature.get("status")
        method = signature.get("method")
        if status not in SIGNATURE_STATUSES:
            errors.append(f"{name}: signature.status must be one of {sorted(SIGNATURE_STATUSES)}")
        if method not in SIGNATURE_METHODS:
            errors.append(f"{name}: signature.method must be one of {sorted(SIGNATURE_METHODS)}")
        if status == "signed" and method not in ALLOWED_SIGNATURE_METHODS.get(platform, set()):
            errors.append(f"{name}: signature.method {method!r} is not valid for {platform}")
        elif status != "signed" and method != "none":
            errors.append(f"{name}: signature.method must be 'none' unless status is signed")
        signature_file = signature.get("file")
        if signature_file is not None:
            relative = _as_path(signature_file)
            if relative is None or len(relative.parts) != 1:
                errors.append(f"{name}: signature.file must be a top-level file name")
            else:
                if relative.name not in {f"{name}.sig", f"{name}.asc"}:
                    errors.append(f"{name}: signature.file must be {name}.sig or {name}.asc")
                allowed_upload_files.add(str(relative))
                if not (artifact_dir / relative).is_file():
                    errors.append(f"{name}: signature file {relative} is missing")
        if status == "signed" and method == "none":
            errors.append(f"{name}: signed artifacts need a concrete signature method")
        if status == "signed" and method == "gpg" and signature_file is None:
            errors.append(f"{name}: gpg-signed artifacts need signature.file evidence")
        if (
            require_signed
            and kind in PRIMARY_KINDS_REQUIRING_SIGNATURE
            and status != "signed"
        ):
            errors.append(f"{name}: publication requires a platform signature")

        expected_sbom = f"{name}.cdx.json"
        sbom_value = artifact.get("sbom")
        sbom_relative = _as_path(sbom_value) if sbom_value is not None else None
        if sbom_value is None and kind in KINDS_REQUIRING_SBOM:
            errors.append(f"{name}: sbom is required")
        elif sbom_value is not None:
            if sbom_relative is None or len(sbom_relative.parts) != 1 or str(sbom_relative) != expected_sbom:
                errors.append(f"{name}: sbom must be {expected_sbom}")
            else:
                allowed_upload_files.add(str(sbom_relative))
                sbom_path = artifact_dir / sbom_relative
                if not sbom_path.is_file():
                    errors.append(f"{name}: SBOM {sbom_relative} is missing")
                else:
                    errors.extend(validate_sbom(sbom_path))

        notices_relative = _as_path(artifact.get("notices"))
        expected_notices = f"Castable-{version}-third-party-notices.txt" if version else None
        if notices_relative is None or len(notices_relative.parts) != 1 or (expected_notices and str(notices_relative) != expected_notices):
            errors.append(f"{name}: notices must be {expected_notices or 'a top-level file'}")
        else:
            allowed_upload_files.add(str(notices_relative))
            notices_path = artifact_dir / notices_relative
            if not notices_path.is_file():
                errors.append(f"{name}: notices file {notices_relative} is missing")
            elif notices_path.stat().st_size == 0:
                errors.append(f"{name}: notices file {notices_relative} is empty")

        corresponding = artifact.get("correspondingSource")
        if corresponding is not None:
            corresponding_relative = _as_path(corresponding)
            expected_sources = {f"{name}.source.tar.gz", f"{name}.source.zip"}
            if corresponding_relative is None or len(corresponding_relative.parts) != 1 or str(corresponding_relative) not in expected_sources:
                errors.append(f"{name}: correspondingSource must be {name}.source.tar.gz or {name}.source.zip")
            else:
                allowed_upload_files.add(str(corresponding_relative))
                if not (artifact_dir / corresponding_relative).is_file():
                    errors.append(f"{name}: corresponding source {corresponding_relative} is missing")

        smoke_mode = artifact.get("smoke")
        if smoke_mode not in SMOKE_MODES:
            errors.append(f"{name}: smoke must be one of {sorted(SMOKE_MODES)}")
        elif smoke_mode == "none" and kind in PRIMARY_KINDS_REQUIRING_SIGNATURE:
            errors.append(f"{name}: publishable binary artifacts require smoke inspection")

    # The upload directory is an allowlist, not a staging area for arbitrary files.
    for path in sorted(artifact_dir.rglob("*")):
        if path.is_dir():
            continue
        relative = path.relative_to(artifact_dir).as_posix()
        if forbidden_name(relative):
            errors.append(f"{relative}: forbidden file type or sensitive artifact name")
        if relative not in allowed_upload_files and relative not in supplementary_files(manifest):
            errors.append(f"{relative}: file is not in the explicit release allowlist")

    checksums_path = artifact_dir / CHECKSUMS_NAME
    if checksums_path.is_file():
        try:
            checksums = parse_checksums(checksums_path)
        except (OSError, ValueError) as error:
            errors.append(str(error))
        else:
            expected_names = expected_upload_files(manifest) - {CHECKSUMS_NAME}
            actual_names = set(checksums)
            for name in sorted(expected_names - actual_names):
                errors.append(f"{name}: SHA256SUMS entry is missing")
            for name in sorted(actual_names - expected_names):
                errors.append(f"{name}: SHA256SUMS entry is outside the release allowlist")
            for name in sorted(expected_names & actual_names):
                path = artifact_dir / name
                if not path.is_file():
                    errors.append(f"{name}: file in SHA256SUMS is missing")
                elif sha256_file(path) != checksums[name]:
                    errors.append(f"{name}: SHA256SUMS digest is incorrect")
    elif require_checksums_file:
        errors.append(f"{CHECKSUMS_NAME} is missing")

    return errors


def validate_or_raise(
    manifest_path: Path,
    artifact_dir: Path,
    *,
    require_signed: bool = False,
    allow_android: bool = False,
    require_checksums_file: bool = False,
) -> dict[str, Any]:
    manifest = load_manifest(manifest_path)
    errors = validate_manifest(
        manifest,
        artifact_dir,
        require_signed=require_signed,
        allow_android=allow_android,
        require_checksums_file=require_checksums_file,
    )
    if errors:
        joined = "\n".join(f"- {error}" for error in errors)
        raise ValueError(f"release contract validation failed:\n{joined}")
    return manifest
