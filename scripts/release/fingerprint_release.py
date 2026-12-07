#!/usr/bin/env python3
"""Fingerprint the exact validated release asset set for approval-time comparison."""

from __future__ import annotations

import argparse
import hashlib
import sys
from pathlib import Path

from release_contract import MANIFEST_NAME, sha256_file


def release_fingerprints(artifact_dir: Path) -> tuple[str, str]:
    manifest = artifact_dir / MANIFEST_NAME
    if not manifest.is_file():
        raise ValueError(f"{MANIFEST_NAME} is missing")
    lines = []
    for path in sorted((item for item in artifact_dir.iterdir() if item.is_file()), key=lambda item: item.name):
        lines.append(f"{path.name} {sha256_file(path)}")
    inventory = hashlib.sha256(("\n".join(lines) + "\n").encode("utf-8")).hexdigest()
    return sha256_file(manifest), inventory


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifact-dir", type=Path, required=True)
    parser.add_argument("--expect-manifest-sha256")
    parser.add_argument("--expect-inventory-sha256")
    args = parser.parse_args(argv)

    try:
        manifest_digest, inventory_digest = release_fingerprints(args.artifact_dir)
    except (OSError, ValueError) as error:
        print(error, file=sys.stderr)
        return 1
    if args.expect_manifest_sha256 and args.expect_manifest_sha256 != manifest_digest:
        print("release manifest changed after validation", file=sys.stderr)
        return 1
    if args.expect_inventory_sha256 and args.expect_inventory_sha256 != inventory_digest:
        print("release asset inventory changed after validation", file=sys.stderr)
        return 1
    print(f"manifest-sha256={manifest_digest}")
    print(f"inventory-sha256={inventory_digest}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
