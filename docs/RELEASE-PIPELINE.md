# Release pipeline

This repository is the public distribution boundary. It validates and publishes approved binaries; it does not build the private application and never receives private-repository credentials.

## Stages

1. **Build and verify in `castable-universal`.** Private source compilation, source-dependent tests and signing stay in trusted private/self-hosted environments.
2. **Reuse the verified artifact.** A manual handoff downloads artifacts from a selected completed private workflow run; it does not rebuild them.
3. **Package the handoff.** The producer copies only explicitly listed files, normalizes names, computes SHA-256, attaches SBOMs/notices and writes `release-manifest.json` using this repository's public tooling.
4. **Draft upload.** `upload_candidate.py` validates the allowlist and uploads to a draft release here. Authentication should be a GitHub App installation token scoped to `contents:write` on `vincecao/castable-release` only. A fine-grained PAT scoped to this repository is the fallback. The token never has private-repository access.
5. **Candidate validation.** A repository dispatch runs `validate-release.yml` on free public GitHub runners. It re-downloads the draft assets, validates the contract and runs native structural/signature smoke checks on Linux, macOS and Windows.
6. **Manual publication approval.** `publish-release.yml` reruns validation with signatures required, then uses the protected `public-release` environment to publish the draft. Test-channel manifests and unsigned publishable artifacts fail closed.

## Dry run

Actions → **Release dry run** creates synthetic structurally inspectable artifacts inside the runner, validates manifest/channel/version rules, checksums, release notes, SBOMs, notices, smoke inspection and the upload allowlist. It creates no tag, draft release or public release. The same commands run in pull-request CI, so the infrastructure is tested before it is used.

Local equivalent:

```sh
out=$(mktemp -d)
python3 scripts/release/make_dry_run.py --output-dir "$out"
python3 scripts/release/generate_release_notes.py --manifest "$out/release-manifest.json"
python3 scripts/release/generate_checksums.py --manifest "$out/release-manifest.json" --artifact-dir "$out"
python3 scripts/release/validate_release.py --manifest "$out/release-manifest.json" --artifact-dir "$out" --require-checksums-file
python3 scripts/release/smoke_test.py --manifest "$out/release-manifest.json" --artifact-dir "$out"
python3 scripts/release/upload_candidate.py --tag v0.0.1-alpha.1 --manifest "$out/release-manifest.json" --artifact-dir "$out" --dry-run
```

## Channels

- `stable`: exact semver such as `0.0.1`; normal release.
- `alpha`, `beta`, `rc`: matching semver prerelease such as `0.0.1-rc.1`; GitHub prerelease.
- `test`: infrastructure validation only; publication is rejected.

## Platform checks

- Windows: PE/MSI structure and Authenticode verification when signed on Windows.
- macOS: zip app-bundle structure/codesign plus notarization assessment where applicable, and DMG mount/signature inspection on macOS.
- Linux: AppImage ELF, Debian/RPM/archive structure and detached-signature verification that imports the repository-pinned `RELEASE_GPG_PUBLIC_KEY` and checks the signer against `RELEASE_GPG_KEY_FINGERPRINT`.
- Android: APK zip structure and `apksigner` verification against the repository-pinned `ANDROID_RELEASE_CERT_SHA256`; public Android is opt-in only.

## Future integrations

The manifest already carries the normalized names, checksums, versions, channels and artifact metadata needed for Homebrew, Winget, Linux package repositories and application updater metadata. Those publishers should consume the validated manifest rather than reparsing release assets. They are intentionally not enabled here.

## Required repository setting before real publication

Create a `public-release` environment with required reviewer approval. Publication is a manual two-step control: the owner dispatches `publish-release.yml`, then GitHub requires the environment approval. Do not bypass this with a broad personal token in the public repository.
