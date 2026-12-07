#!/usr/bin/env python3
"""Validate a Castable release artifact directory against its manifest."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from release_contract import load_manifest, validate_manifest


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--artifact-dir", type=Path, required=True)
    parser.add_argument("--require-signed", action="store_true", help="fail unsigned publishable artifacts")
    parser.add_argument("--allow-android", action="store_true", help="permit explicitly approved Android APK artifacts")
    parser.add_argument("--require-checksums-file", action="store_true", help="require SHA256SUMS to exist and match")
    parser.add_argument("--expected-tag", help="release tag that the downloaded manifest must declare")
    args = parser.parse_args(argv)

    try:
        manifest = load_manifest(args.manifest)
    except ValueError as error:
        print(error, file=sys.stderr)
        return 2
    errors = validate_manifest(
        manifest,
        args.artifact_dir,
        require_signed=args.require_signed,
        allow_android=args.allow_android,
        require_checksums_file=args.require_checksums_file,
        expected_tag=args.expected_tag,
    )
    if errors:
        print("release contract validation failed:", file=sys.stderr)
        for error in errors:
            print(f"- {error}", file=sys.stderr)
        return 1
    count = len(manifest.get("artifacts", []))
    print(f"release manifest valid: {manifest.get('tag')} ({count} artifact{'s' if count != 1 else ''})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
