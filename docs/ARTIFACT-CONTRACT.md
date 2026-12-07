# Artifact contract

`release-manifest.json` is the only contract between the private build repository and this public downloads repository. The schema is in `schemas/release-manifest.schema.json`; the executable rules are in `scripts/release/release_contract.py` and are the authority when they are stricter than the schema.

## Required properties

Every candidate declares:

- semantic `version` and matching tag `v<version>`;
- channel `stable`, `alpha`, `beta`, `rc` or `test` (`test` can never publish);
- full private source commit SHA, workflow name, run id and run URL;
- a non-empty explicit artifact list;
- per-artifact platform, architecture, kind, exact byte size, lowercase SHA-256, signature state, CycloneDX SBOM, notices file and smoke mode.

Stable versions have no prerelease component. Alpha, beta and rc channels require the matching prerelease prefix, for example `0.0.1-rc.1` in `rc`.

## Names

Primary artifacts use exactly:

```text
Castable-<version>-<platform>-<arch>.<extension>
```

Examples:

- `Castable-0.0.1-windows-x64.exe`
- `Castable-0.0.1-macos-universal.dmg`
- `Castable-0.0.1-linux-x86_64.AppImage`
- `Castable-0.0.1-android-arm64.apk` (only after explicit Android direct-distribution approval)

Companion files are top-level canonical names derived from the artifact: `<artifact>.cdx.json` for the CycloneDX SBOM, `<artifact>.sig` or `<artifact>.asc` for detached signature evidence, and `<artifact>.source.tar.gz` or `<artifact>.source.zip` for a corresponding-source archive. The shared notices file is exactly `Castable-<version>-third-party-notices.txt`. Every upload also carries `release-manifest.json`, `SHA256SUMS` and `RELEASE_NOTES.md`.

## Allowlist and forbidden content

Validation scans the complete upload directory. Any file not in the manifest-derived allowlist fails validation. The following never belong in the public repository: private source archives except required LGPL corresponding-source archives, source maps, debug symbols, keystores, private keys, provisioning profiles, credentials, logs or sensitive build output.

Android App Bundles (`.aab`) are never public artifacts. Google Play closed-test and production bundles stay private. Only an explicitly approved signed APK can be public, and publication requires the `allow-android` workflow input.

## Signatures

A manifest records `signed`, `unsigned` or `not-required` plus the verification method. Draft candidates may be uploaded unsigned so validation can be tested, but publication uses `--require-signed` and fails closed for installers, packages, binaries and APKs. Platform verification is pinned to the release identity and method: Windows uses `authenticode`, macOS uses `codesign-notarized`, Linux uses detached `gpg`, and Android uses `apksigner`; other combinations fail validation. Android validation compares the APK signer certificate SHA-256 with `ANDROID_RELEASE_CERT_SHA256`, and detached GPG validation imports `RELEASE_GPG_PUBLIC_KEY` into an isolated keyring and compares the signer fingerprint with `RELEASE_GPG_KEY_FINGERPRINT`. macOS `codesign-notarized` artifacts must pass both code-signature and notarization assessment. Build provenance attestations supplement but never replace platform signing or notarization.

## Integrity, SBOM and notices

The producer computes artifact SHA-256 before handoff. This repository recomputes it, checks exact size, verifies `SHA256SUMS` as an exact signed inventory of every primary and required metadata file, requires a CycloneDX SBOM for primary binary artifacts, requires non-empty canonical third-party notices, keeps LGPL corresponding-source archives under canonical artifact-derived names, and requires `smoke: inspect` for every publishable binary artifact rather than allowing signature verification to be skipped.

## Provenance

The public manifest intentionally contains only provenance metadata: source repository name, commit SHA, workflow name/run id/run URL and optional job. It does not contain source code, secrets, signing material or sensitive logs.
