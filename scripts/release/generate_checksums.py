#!/usr/bin/env python3
"""Generate SHA256SUMS for the explicit files in a release manifest."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from release_contract import CHECKSUMS_NAME, MANIFEST_NAME, NOTES_NAME, load_manifest, sha256_file, supplementary_files


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--artifact-dir", type=Path, required=True)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)

    try:
        manifest = load_manifest(args.manifest)
    except ValueError as error:
        print(error, file=sys.stderr)
        return 2

    names = {artifact["file"] for artifact in manifest.get("artifacts", []) if isinstance(artifact, dict) and "file" in artifact}
    names.update(supplementary_files(manifest))
    for extra in (MANIFEST_NAME, NOTES_NAME):
        if (args.artifact_dir / extra).is_file():
            names.add(extra)
    lines = []
    missing = []
    for name in sorted(names):
        path = args.artifact_dir / name
        if not path.is_file():
            missing.append(name)
        else:
            lines.append(f"{sha256_file(path)}  {name}")
    if missing:
        for name in missing:
            print(f"missing file for checksum: {name}", file=sys.stderr)
        return 1
    output = args.output or args.artifact_dir / CHECKSUMS_NAME
    output.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(output)
    return 0


if __name__ == "__main__":
    sys.exit(main())
