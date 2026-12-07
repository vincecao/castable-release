# CI/CD migration and cost-optimization matrix

Audit date: 2026-12-07. Sources audited: `vincecao/castable-universal` at `0a9760c`, `vincecao/castable-core` at `8933b9a`, and the initial `castable-release` repository.

## Account and runner facts

- GitHub-hosted Actions in the private `castable-universal` repository are currently unusable because of the account payment/spending-limit state. Recent hosted jobs fail before a runner is assigned.
- The billing usage API could not be read with the current token because it lacks the `user` OAuth scope. No billing or payment setting was changed.
- `castable-universal` has one online trusted self-hosted runner: `castable-mac` (`self-hosted`, `macOS`, `ARM64`, `castable`). No trusted Windows or Linux runner is registered.
- The self-hosted Mac currently inherits a stale user-level Git credential extra header. That made `actions/checkout` fail in recent `macos`/`ios` jobs even though the runner itself is online. Runner jobs need credential isolation or the owner needs to remove/repair that local Git setting.
- All three repositories currently allow all actions and do not require SHA pinning at the repository-setting level. Workflows themselves already pin third-party actions to commit SHAs in the audited branches. Repository settings were not changed.
- Public repositories can use GitHub-hosted runners without consuming the private-account minutes budget. Using the public release repository to validate public release artifacts and public release tooling is legitimate. Using it to compile or test private source would be billing evasion and is explicitly out of scope.

## Migration principles

1. Private source compilation, source-dependent tests and signing remain in `castable-universal` on trusted environments.
2. Public CI in `castable-release` validates only distributable artifacts, metadata and public release tooling; it never checks out or proxies private source.
3. Pull-request checks are separated from expensive release packaging. Packaging runs are manual or narrowly filtered.
4. Verified artifacts are reused for publication rather than rebuilt.
5. Forked pull requests never reach the self-hosted runner or credentials.
6. Build, verification, signing, handoff, candidate validation and publication are separate stages.
7. Publication fails closed on missing credentials, invalid versions, unexpected files, invalid checksums, invalid provenance, missing notices/SBOMs or missing required signatures.

## `castable-universal` workflow inventory

| Workflow/job | Current environment | Proposed environment | Private source? | Secrets/signing? | CI cost impact | Security implications | Priority |
|---|---|---|---|---|---|---|---|
| `ci.yml` / `web` | GitHub Ubuntu | GitHub Ubuntu when billing is restored; trusted Linux runner later. Keep on every non-docs PR. | Yes | No | Medium; broad but much cheaper than native packaging. | Read-only token; safe for private CI. Add dependency/build cache reuse. | P1 |
| `ci.yml` / `site` | GitHub Ubuntu | Same as `web`; add narrower path filtering for site/content/deploy inputs. | Yes | No | Low-medium; currently runs even when unrelated native files change. | Read-only. | P1 |
| `ci.yml` / `android-signing-windows` | GitHub Windows | Manual or only when Android signing scripts/workflows change; trusted Windows runner later. | Yes | No; dry-run only. | Low per run but mostly redundant on unrelated PRs. | No production key; verifies launcher behavior only. | P1 |
| `ci.yml` / `desktop` | GitHub Ubuntu | GitHub Ubuntu when billing is restored; trusted Linux runner later. Run only for Rust/desktop/build-input changes. | Yes | No | High because of Rust, system dependencies and embedded-player tests. | Read-only; cache poisoning risk is normal private-CI risk, not public-release risk. | P0 |
| `ci.yml` / `macos` | Self-hosted Mac | Keep on self-hosted Mac; isolate checkout credentials and narrow triggers. | Yes | No | No GitHub minutes; uses owner hardware. | Trusted runner. Must keep fork exclusion and prevent stale user Git configuration from affecting checkout. | P0 |
| `ci.yml` / `android` | GitHub Ubuntu | Path-filtered; reduced PR matrix where safe, full ABI matrix on main/release. Trusted Linux or macOS runner later. | Yes | No | Very high: multi-ABI Rust/Gradle debug plus release APKs. | Read-only; disposable test key only. | P0 |
| `ci.yml` / `ios` | Self-hosted Mac | Keep on self-hosted Mac; isolate checkout credentials and narrow triggers. | Yes | No; unsigned IPA. | No GitHub minutes; owner hardware. | Trusted runner; unsigned artifact stays private CI evidence. | P0 |
| `mobile-e2e.yml` / `android-mac` | Self-hosted Mac | Keep. Already path-filtered. | Yes | No | No GitHub minutes; long owner-hardware run. | Trusted runner; emulator state must remain isolated and cleaned up. | P0 done |
| `mobile-e2e.yml` / `ios-mac` | Self-hosted Mac | Keep. Already path-filtered and serialized after Android because there is one runner. | Yes | No | No GitHub minutes; long owner-hardware run. | Same as above. | P0 done |
| `mobile-e2e.yml` / `apk-x86_64` + `android` fallback | GitHub Ubuntu + Android emulator | Keep only as `MAC_RUNNER` escape hatch or manual fallback; do not make it the normal path. | Yes | No | Very high when enabled: x86_64 build plus emulator. | No secrets; emulator workflow runs repository code. | P2 |
| `desktop-release.yml` / macOS universal | Self-hosted Mac | Keep manual; use for verified release artifacts. No PR-triggered packaging. | Yes | Not yet; Developer ID/notarization pending. | No GitHub minutes; long owner-hardware build. | Unsigned/unnotarized artifacts must not publish as stable. | P0 |
| `desktop-release.yml` / macOS embedded comparison | Self-hosted Mac | Manual/internal only; not a default public artifact because it carries the LGPL libmpv bundle and matching source obligations. | Yes | Not yet. | No GitHub minutes; very long owner-hardware build. | Must keep LGPL notices/source archive; separate internal/comparison artifact from public codec-free artifact. | P2 |
| `desktop-release.yml` / Windows x64 | GitHub Windows | Manual-only until trusted Windows runner exists; reuse artifact for handoff. | Yes | Not yet; Authenticode pending. | High Windows-minute cost on every packaging-input PR today. | Unsigned installers must not publish as stable. | P0 |
| `desktop-release.yml` / Linux x64 | GitHub Ubuntu 22.04 | Manual-only until trusted Linux runner exists; reuse artifact for handoff. | Yes | No signing route yet. | High Linux-minute cost on every packaging-input PR today. | Packages need checksums/notices; publication unsigned only if policy explicitly permits Linux. | P0 |
| `desktop-release.yml` / `attest` | GitHub Ubuntu | Keep optional and manual. | No new source; artifact metadata. | OIDC attestation identity. | Low. | Attestation is provenance, not a substitute for platform signatures. | P2 |
| `android-release.yml` / Play `bundle` | GitHub Ubuntu | Manual; move first closed-test build to trusted Mac or trusted Linux when validated. Do not require Windows/Linux runners first. | Yes | Yes: Android upload key. | High, but manual and P0. | Signing secrets must be confined to the signing job/host; fail before long build if missing. Never publish AAB publicly by default. | P0 |
| `android-release.yml` / `attest` | GitHub Ubuntu | Optional manual second stage. | No new source; artifact metadata. | OIDC attestation identity. | Low. | Attestation may remain disabled where private-plan support is unavailable; signing verification is still required. | P2 |
| `android-direct-release.yml` / signed APK | GitHub Ubuntu, protected environment | Manual-only; trusted runner when available. Public direct APK is opt-in only. | Yes | Yes: direct-distribution key. | High, but manual. | Protected environment must remain main-only. APK publication requires explicit approval and Play Billing behavior unchanged. | P1 |
| `windows-sandbox-review.yml` / bundle | GitHub Windows | Manual or very narrow billing/packaging changes; not every packaging-input PR. | Yes | No provider secrets; public sandbox origin/key variables. | Medium-high Windows cost. | Build-only fallback must never upload an installer. Endpoint/key validation stays fail-closed. | P1 |

## `castable-core` workflow inventory

`castable-core` is public open source, so GitHub-hosted CI is legitimate free public-project CI and does not consume private-repository minutes.

| Workflow/job | Current environment | Proposed environment | Private source? | Secrets/signing? | CI cost impact | Security implications | Priority |
|---|---|---|---|---|---|---|---|
| `ci.yml` / Rust matrix | Public GitHub Ubuntu/macOS/Windows | Keep. | No | No | Free public CI. | Pinned actions; broad platform coverage is appropriate for OSS. | No migration |
| `ci.yml` / mobile checks | Public GitHub Ubuntu | Keep. | No | No | Free public CI. | Cross-compile checks only. | No migration |
| `ci.yml` / TypeScript/model | Public GitHub Ubuntu | Keep. | No | No | Free public CI. | External TLC jar already has a pinned SHA-256. | No migration |
| `release.yml` / build matrix | Public GitHub matrix | Keep. | No | No | Free public CI. | Binaries are for the OSS CLI, independent of application versioning. | No migration |
| `release.yml` / publish | Public GitHub Ubuntu | Keep; preserve independent core version history. | No | `GITHUB_TOKEN`, OIDC attestation. | Free public CI. | Release tag/version consistency already checked; attestations are provenance only. | No migration |
| `bump.yml` | Public GitHub Ubuntu | Keep. | No | `GITHUB_TOKEN` write. | Free public CI. | Uses atomic tag+main push; do not reuse for application versioning. | No migration |

## `castable-release` target inventory

These are new public-infrastructure jobs. They are legitimate public CI because they test and operate the public distribution repository itself.

| Workflow/job | Environment | Private source? | Secrets/signing? | CI cost impact | Security implications | Priority |
|---|---|---|---|---|---|---|
| Release infrastructure CI | Public GitHub Ubuntu/macOS/Windows matrix | No | No | Free public CI. | Tests validator, checksums, manifest, notes, SBOM/notices and fail-closed behavior with synthetic fixtures. | P0 |
| Dry-run release validation | Public GitHub matrix | No | No | Free public CI. | Exercises the complete contract without creating `v0.0.1` or publishing a release. | P0 |
| Candidate validation | Public GitHub matrix | No | `GITHUB_TOKEN` read in the public repo only. | Free public CI. | Validates draft release artifacts, checksums, provenance, signatures and platform package structure before publication. | P0 |
| Publication | Public GitHub Ubuntu | No | `GITHUB_TOKEN` write in the public repo only, protected by manual approval/environment. | Free public CI. | Separates validation from publication; refuses unsigned/unapproved artifacts. | P0 |
| Future Homebrew/Winget/Linux package/updater metadata generation | Public GitHub runners | No | Future repository-specific credentials only where required. | Free public CI for metadata validation; publisher credentials outside this design. | Generated metadata is validated locally before any future publisher integration. | P2 |

## Immediate migration decisions

- **Do not move private source CI into `castable-release`.** That would violate the trust boundary and misuse public CI.
- **Remove PR-triggered desktop packaging.** Desktop packaging becomes manual/release-oriented; regular PR proof remains in targeted CI jobs.
- **Path-filter expensive native jobs.** Android, desktop, macOS, iOS and Windows signing checks skip unrelated changes before installing dependencies.
- **Use the trusted Mac where it is platform-correct or platform-neutral.** macOS/iOS/mobile e2e already belong there. Android release builds can be validated there because Android Gradle/Rust cross-compilation is host-neutral and the Mac already has the Android mobile-e2e toolchain. Linux/Windows artifacts still need their native OS for correct packaging.
- **Do not wait for Windows/Linux self-hosted runners for ME-78.** The first AAB does not require them.
- **Keep `castable-core` as-is for compute placement.** It is already legitimate free public CI and independently versioned.

## External blockers not solved by repository code

1. Owner must configure `ANDROID_UPLOAD_KEYSTORE_BASE64`, `ANDROID_UPLOAD_KEYSTORE_PASSWORD` and `ANDROID_UPLOAD_KEY_ALIAS` before a real upload key signed AAB can exist.
2. Owner must remove or repair the stale user-level Git credential extra header on the self-hosted Mac, or merge workflow credential isolation that neutralizes it for runner checkouts.
3. GitHub-hosted private CI remains blocked until the account owner resolves billing/spending limit. This does not block the trusted-mac Android path, but it does block hosted Ubuntu/Windows verification.
4. Windows and Linux trusted runners do not exist yet. Their native release builds remain manual, metered and narrowly triggered until provisioned.
5. Apple build/upload history cannot be fully verified without App Store Connect access. The audited project has no evidence of a prior App Store upload; Apple build number starts at `1` unless the owner finds contrary store history.
