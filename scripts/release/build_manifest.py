#!/usr/bin/env python3
"""Build a signed-off release manifest from explicitly listed artifact files.

Artifact specification syntax, repeatable:

    PATH:PLATFORM:ARCH:KIND[:SIGNATURE_STATUS[:SIGNATURE_METHOD]]

Example:

    dist/in/Castable_0.0.1_x64-setup.exe:windows:x64:installer:unsigned:none

The input files may use producer-native names. This script copies exactly the listed
files into the output directory under the canonical public release names, copies their
adjacent CycloneDX SBOMs (`<artifact>.cdx.json`) when present, computes size and
SHA-256, and writes `release-manifest.json`.
"""

from __future__ import annotations

import argparse
import re
import shutil
import sys
from pathlib import Path

from release_contract import (
    APP_ID,
    MANIFEST_NAME,
    SIGNATURE_METHODS,
    SIGNATURE_STATUSES,
    SMOKE_MODES,
    artifact_extension,
    canonical_artifact_name,
    sha256_file,
    utc_now,
    validate_or_raise,
)


def parse_spec(spec: str) -> dict[str, str]:
    platforms = "|".join(sorted({"windows", "macos", "linux", "android"}))
    kinds = "|".join(sorted({"installer", "package", "binary", "apk", "source-archive"}))
    statuses = "|".join(sorted(SIGNATURE_STATUSES))
    methods = "|".join(sorted(SIGNATURE_METHODS))
    match = re.fullmatch(
        rf"(?P<path>.+):(?P<platform>{platforms}):(?P<arch>[^:]+):(?P<kind>{kinds})"
        rf"(?::(?P<status>{statuses})(?::(?P<method>{methods}))?)?",
        spec,
    )
    if not match:
        raise ValueError(f"invalid artifact spec {spec!r}; expected PATH:PLATFORM:ARCH:KIND[:SIGNATURE_STATUS[:SIGNATURE_METHOD]]")
    parts = match.groupdict()
    return {
        "path": parts["path"],
        "platform": parts["platform"],
        "arch": parts["arch"],
        "kind": parts["kind"],
        "status": parts.get("status") or "unsigned",
        "method": parts.get("method") or "none",
    }


def copy_companion(source: Path, destination: Path) -> str | None:
    if not source.is_file():
        return None
    shutil.copy2(source, destination)
    return destination.name


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", required=True)
    parser.add_argument("--channel", required=True, choices=["stable", "alpha", "beta", "rc", "test"])
    parser.add_argument("--title")
    parser.add_argument("--source-repository", required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--workflow-run-id", required=True)
    parser.add_argument("--workflow-run-url", required=True)
    parser.add_argument("--workflow", required=True)
    parser.add_argument("--job")
    parser.add_argument("--artifact", action="append", required=True, help="PATH:PLATFORM:ARCH:KIND[:STATUS[:METHOD]]")
    parser.add_argument("--notices", type=Path, required=True, help="third-party notices file shared by the artifacts")
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--created-at", help="fixed timestamp for reproducible tests")
    parser.add_argument("--smoke", default="inspect", choices=sorted(SMOKE_MODES))
    parser.add_argument("--allow-android", action="store_true")
    args = parser.parse_args(argv)

    try:
        specs = [parse_spec(spec) for spec in args.artifact]
    except ValueError as error:
        print(error, file=sys.stderr)
        return 2

    args.output_dir.mkdir(parents=True, exist_ok=True)
    notices_name = f"Castable-{args.version}-third-party-notices.txt"
    if not args.notices.is_file():
        print(f"notices file is missing: {args.notices}", file=sys.stderr)
        return 2
    shutil.copy2(args.notices, args.output_dir / notices_name)

    artifacts = []
    try:
        for spec in specs:
            source = Path(spec["path"])
            if not source.is_file():
                raise ValueError(f"artifact is missing: {source}")
            extension = artifact_extension(source.name)
            if not extension:
                raise ValueError(f"artifact has no extension: {source}")
            name = canonical_artifact_name(args.version, spec["platform"], spec["arch"], extension)
            destination = args.output_dir / name
            if destination.exists():
                raise ValueError(f"output artifact already exists: {destination}")
            shutil.copy2(source, destination)

            companion = Path(f"{source}.cdx.json")
            sbom = copy_companion(companion, args.output_dir / f"{name}.cdx.json") if companion.is_file() else None
            signature_file = None
            for suffix in (".sig", ".asc"):
                signature_source = Path(f"{source}{suffix}")
                if signature_source.is_file():
                    signature_file = copy_companion(signature_source, args.output_dir / f"{name}{suffix}")
                    break

            artifacts.append({
                "file": name,
                "platform": spec["platform"],
                "arch": spec["arch"],
                "kind": spec["kind"],
                "sha256": sha256_file(destination),
                "size": destination.stat().st_size,
                "public": True,
                "signature": {
                    "status": spec["status"],
                    "method": spec["method"],
                    **({"file": signature_file} if signature_file else {}),
                },
                **({"sbom": sbom} if sbom else {}),
                "notices": notices_name,
                "smoke": args.smoke,
            })
    except ValueError as error:
        print(error, file=sys.stderr)
        return 2

    manifest = {
        "schemaVersion": 1,
        "app": APP_ID,
        "version": args.version,
        "tag": f"v{args.version}",
        "channel": args.channel,
        "title": args.title or f"Castable {args.version}",
        "createdAt": args.created_at or utc_now(),
        "source": {
            "repository": args.source_repository,
            "commit": args.commit,
            "workflowRunId": args.workflow_run_id,
            "workflowRunUrl": args.workflow_run_url,
            "workflow": args.workflow,
            **({"job": args.job} if args.job else {}),
        },
        "artifacts": artifacts,
    }

    import json

    manifest_path = args.output_dir / MANIFEST_NAME
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=False) + "\n", encoding="utf-8")
    try:
        validate_or_raise(manifest_path, args.output_dir, allow_android=args.allow_android)
    except ValueError as error:
        print(error, file=sys.stderr)
        return 1
    print(manifest_path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
