#!/usr/bin/env python3
"""Generate deterministic release notes from a validated release manifest."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from release_contract import NOTES_NAME, load_manifest


def render_notes(manifest: dict) -> str:
    version = manifest["version"]
    lines = [
        f"# Castable {version}",
        "",
        f"Channel: `{manifest['channel']}`  ",
        f"Release tag: `{manifest['tag']}`",
        "",
        "## Downloads",
        "",
        "| File | Platform | Architecture | Size | SHA-256 |",
        "| --- | --- | --- | ---: | --- |",
    ]
    for artifact in manifest["artifacts"]:
        lines.append(
            "| `{file}` | {platform} | {arch} | {size} | `{sha256}` |".format(
                file=artifact["file"],
                platform=artifact["platform"],
                arch=artifact["arch"],
                size=artifact["size"],
                sha256=artifact["sha256"],
            )
        )
    lines += [
        "",
        "## Integrity and provenance",
        "",
        f"* Source repository: `{manifest['source']['repository']}`",
        f"* Source commit: `{manifest['source']['commit']}`",
        f"* Build workflow: {manifest['source']['workflow']} ({manifest['source']['workflowRunUrl']})",
        "* Verify SHA-256 checksums before installation. `SHA256SUMS` covers the primary artifacts and required metadata.",
        "* CycloneDX SBOMs and third-party notices are attached next to the artifacts.",
    ]
    if manifest["channel"] != "stable":
        lines.insert(4, "> [!IMPORTANT]\n> This is a prerelease channel build. Install it only when testing this release channel.\n")
    return "\n".join(lines).rstrip() + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    try:
        notes = render_notes(load_manifest(args.manifest))
    except (KeyError, ValueError) as error:
        print(f"cannot generate release notes: {error}", file=sys.stderr)
        return 1
    output = args.output or args.manifest.with_name(NOTES_NAME)
    output.write_text(notes, encoding="utf-8")
    print(output)
    return 0


if __name__ == "__main__":
    sys.exit(main())
