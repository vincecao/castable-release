#!/usr/bin/env bash
# Full synthetic release dry run, side-effect free.
#
# Builds synthetic artifacts, validates the manifest, generates release notes
# and checksums, re-validates with checksums required, smoke-tests the
# artifacts for one platform, and dry-runs the candidate upload. Creates no
# tag, draft release, or public release.
#
# Run from the repository root. Used by .github/workflows/ci.yml
# (contract-tests) and .github/workflows/release-dry-run.yml so the sequence
# lives in exactly one place.
#
# Usage:
#   scripts/release/dry_run.sh [--output-dir DIR] [--version VERSION]
#                              [--channel CHANNEL] [--platform PLATFORM]
#                              [--tag TAG]
set -euo pipefail

output_dir=""
version="0.0.1-alpha.1"
channel="alpha"
platform="linux"
tag=""

while [ $# -gt 0 ]; do
  case "$1" in
    --output-dir) output_dir="$2"; shift 2 ;;
    --version) version="$2"; shift 2 ;;
    --channel) channel="$2"; shift 2 ;;
    --platform) platform="$2"; shift 2 ;;
    --tag) tag="$2"; shift 2 ;;
    *) echo "dry_run.sh: unknown argument: $1" >&2; exit 2 ;;
  esac
done

if [ -z "$output_dir" ]; then
  echo "dry_run.sh: --output-dir is required" >&2
  exit 2
fi
if [ -z "$tag" ]; then
  tag="v$version"
fi

PY=python3
command -v python3 >/dev/null 2>&1 || PY=python

out="$output_dir"
"$PY" scripts/release/make_dry_run.py --output-dir "$out" --version "$version" --channel "$channel"
"$PY" scripts/release/validate_release.py --manifest "$out/release-manifest.json" --artifact-dir "$out"
"$PY" scripts/release/generate_release_notes.py --manifest "$out/release-manifest.json"
"$PY" scripts/release/generate_checksums.py --manifest "$out/release-manifest.json" --artifact-dir "$out"
"$PY" scripts/release/validate_release.py --manifest "$out/release-manifest.json" --artifact-dir "$out" --require-checksums-file
"$PY" scripts/release/smoke_test.py --manifest "$out/release-manifest.json" --artifact-dir "$out" --runner-platform "$platform"
"$PY" scripts/release/upload_candidate.py --tag "$tag" --manifest "$out/release-manifest.json" --artifact-dir "$out" --dry-run
