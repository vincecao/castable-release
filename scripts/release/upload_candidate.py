#!/usr/bin/env python3
"""Validate and upload an approved candidate to a draft GitHub Release.

The script never downloads anything from the private source repository. It only uploads
files already present in the explicitly validated artifact directory. Authentication is
supplied by the caller as GH_TOKEN; use a short-lived GitHub App installation token when
available, or a fine-grained PAT scoped to contents:write on the release repository.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

from release_contract import CHECKSUMS_NAME, MANIFEST_NAME, NOTES_NAME, expected_upload_files, validate_or_raise

SCRIPT_DIR = Path(__file__).resolve().parent


def run(command: list[str], *, check: bool = True, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(command, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env)
    if check and result.returncode != 0:
        raise RuntimeError(f"command failed ({' '.join(command[:3])} ...):\n{result.stdout}")
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", default="vincecao/castable-release")
    parser.add_argument("--tag", required=True)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--artifact-dir", type=Path, required=True)
    parser.add_argument("--require-signed", action="store_true")
    parser.add_argument("--allow-android", action="store_true")
    parser.add_argument("--replace-existing", action="store_true", help="replace existing draft assets; never use for immutable public assets")
    parser.add_argument("--dispatch", action="store_true", help="send the castable-release-candidate repository dispatch after upload")
    parser.add_argument("--dry-run", action="store_true", help="validate and print every action without contacting GitHub")
    args = parser.parse_args(argv)

    try:
        manifest = validate_or_raise(
            args.manifest,
            args.artifact_dir,
            require_signed=args.require_signed,
            allow_android=args.allow_android,
        )
        if manifest.get("tag") != args.tag:
            raise ValueError(f"manifest tag {manifest.get('tag')!r} does not match --tag {args.tag!r}")
    except ValueError as error:
        print(error, file=sys.stderr)
        return 1

    python = sys.executable
    notes = args.artifact_dir / NOTES_NAME
    checksums = args.artifact_dir / CHECKSUMS_NAME
    commands = [
        [python, str(SCRIPT_DIR / "generate_release_notes.py"), "--manifest", str(args.manifest), "--output", str(notes)],
        [python, str(SCRIPT_DIR / "generate_checksums.py"), "--manifest", str(args.manifest), "--artifact-dir", str(args.artifact_dir), "--output", str(checksums)],
    ]
    for command in commands:
        result = subprocess.run(command, text=True)
        if result.returncode != 0:
            return result.returncode

    try:
        validate_or_raise(
            args.manifest,
            args.artifact_dir,
            require_signed=args.require_signed,
            allow_android=args.allow_android,
            require_checksums_file=True,
        )
    except ValueError as error:
        print(error, file=sys.stderr)
        return 1

    files = sorted(expected_upload_files(manifest))
    missing = [name for name in files if not (args.artifact_dir / name).is_file()]
    if missing:
        print("missing upload files: " + ", ".join(missing), file=sys.stderr)
        return 1

    print(f"validated {len(manifest['artifacts'])} artifact(s) for {args.tag}")
    print("upload allowlist:")
    for name in files:
        print(f"- {name}")

    if args.dry_run:
        print(f"dry run: would create/update draft release {args.tag} in {args.repo}, upload {len(files)} file(s), dispatch={args.dispatch}")
        return 0

    if not os.environ.get("GH_TOKEN"):
        print("GH_TOKEN is required; use a token scoped to the public release repository only", file=sys.stderr)
        return 2

    try:
        view = run(["gh", "release", "view", args.tag, "--repo", args.repo, "--json", "isDraft,tagName"], check=False)
        exists = view.returncode == 0
        if exists:
            release = json.loads(view.stdout)
            if not release.get("isDraft"):
                raise RuntimeError(f"{args.tag} is already published; candidates may only update a draft")
            existing_assets = {asset.get("name") for asset in release.get("assets", [])}
            duplicates = sorted(existing_assets.intersection(files))
            if duplicates and not args.replace_existing:
                raise RuntimeError(
                    "draft release already contains asset(s) " + ", ".join(duplicates) +
                    "; pass --replace-existing after confirming the partial upload should be replaced"
                )
        else:
            create = [
                "gh", "release", "create", args.tag,
                "--repo", args.repo,
                "--draft",
                "--title", manifest["title"],
                "--notes-file", str(notes),
            ]
            if manifest["channel"] != "stable":
                create.append("--prerelease")
            run(create)
            exists = True

        upload = ["gh", "release", "upload", args.tag, "--repo", args.repo]
        if args.replace_existing:
            upload.append("--clobber")
        upload.extend(str(args.artifact_dir / name) for name in files)
        run(upload)
        run([
            "gh", "release", "edit", args.tag,
            "--repo", args.repo,
            "--title", manifest["title"],
            "--notes-file", str(notes),
            "--draft=true",
            "--prerelease=" + ("true" if manifest["channel"] != "stable" else "false"),
        ])

        if args.dispatch:
            run([
                "gh", "api", f"repos/{args.repo}/dispatches",
                "-f", "event_type=castable-release-candidate",
                "-F", f"client_payload[tag]={args.tag}",
                "-F", f"client_payload[channel]={manifest['channel']}",
                "-F", f"client_payload[allowAndroid]={str(args.allow_android).lower()}",
            ])
    except (RuntimeError, json.JSONDecodeError) as error:
        print(error, file=sys.stderr)
        return 1

    print(f"candidate {args.tag} uploaded to draft release in {args.repo}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
