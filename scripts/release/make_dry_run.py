#!/usr/bin/env python3
"""Create synthetic but structurally inspectable release artifacts for a dry run."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path


def sbom() -> str:
    return json.dumps({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {"component": {"type": "application", "name": "castable-receiver-dry-run"}},
        "components": [],
    }, indent=2) + "\n"


def write_inputs(directory: Path, version: str) -> tuple[list[str], Path]:
    windows = directory / "producer-windows.exe"
    windows.write_bytes(b"MZ" + b"\0" * 126 + b"dry-run windows installer\n")

    macos = directory / "producer-macos.zip"
    with zipfile.ZipFile(macos, "w") as archive:
        archive.writestr("Castable.app/Contents/Info.plist", b"dry-run macos app bundle\n")
        archive.writestr("Castable.app/Contents/MacOS/Castable", b"\xcf\xfa\xed\xfe dry run\n")

    linux = directory / "producer-linux.AppImage"
    linux.write_bytes(b"\x7fELF" + b"\0" * 124 + b"dry-run linux appimage\n")

    specs = []
    for path, platform_name, arch, kind in [
        (windows, "windows", "x64", "installer"),
        (macos, "macos", "universal", "installer"),
        (linux, "linux", "x86_64", "package"),
    ]:
        Path(f"{path}.cdx.json").write_text(sbom(), encoding="utf-8")
        specs.append(f"{path}:{platform_name}:{arch}:{kind}:unsigned:none")

    notices = directory / "THIRD_PARTY_NOTICES.txt"
    notices.write_text(
        "Castable dry-run third-party notices\n\n"
        "This synthetic file exercises notice validation. Real releases use the notices generated from locked dependencies.\n",
        encoding="utf-8",
    )
    return specs, notices


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--version", default="0.0.1-alpha.1")
    parser.add_argument("--channel", default="alpha", choices=["stable", "alpha", "beta", "rc", "test"])
    parser.add_argument("--commit", default="0" * 40)
    args = parser.parse_args(argv)

    script = Path(__file__).with_name("build_manifest.py")
    with tempfile.TemporaryDirectory(prefix="castable-dry-run-input-") as temporary:
        specs, notices = write_inputs(Path(temporary), args.version)
        command = [
            sys.executable,
            str(script),
            "--version", args.version,
            "--channel", args.channel,
            "--title", f"Castable {args.version} dry run",
            "--source-repository", "vincecao/castable-universal",
            "--commit", args.commit,
            "--workflow-run-id", "0",
            "--workflow-run-url", "https://github.com/vincecao/castable-universal/actions/runs/0",
            "--workflow", "release dry run",
            "--job", "synthetic artifacts",
            "--notices", str(notices),
            "--output-dir", str(args.output_dir),
            "--created-at", "2026-12-07T00:00:00Z",
        ]
        for spec in specs:
            command += ["--artifact", spec]
        result = subprocess.run(command, text=True)
        if result.returncode != 0:
            return result.returncode
    print(f"dry-run release artifacts written to {args.output_dir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
