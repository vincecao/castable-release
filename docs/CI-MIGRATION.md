# CI/CD migration and cost-optimization matrix

This public copy is intentionally limited to the release-repository boundary and the
public CI design. Account billing state, private runner topology, runner-local credential
details and repository security settings are operational details and belong only in the
private source repository's internal audit.

## Migration principles

1. Private source compilation, source-dependent tests and signing remain in the private
   source repository's trusted environments.
2. Public CI in this repository validates only distributable artifacts, metadata and
   public release tooling; it never checks out or proxies private source.
3. Pull-request checks are separated from expensive release packaging. Packaging runs
   are manual or narrowly filtered.
4. Verified artifacts are reused for publication rather than rebuilt.
5. Forked pull requests never reach trusted runners or credentials.
6. Build, verification, signing, handoff, candidate validation and publication are
   separate stages.
7. Publication fails closed on missing credentials, invalid versions, unexpected files,
   invalid checksums, invalid provenance, missing notices/SBOMs or missing required
   signatures.

## Public release infrastructure

| Workflow/job | Environment | Private source? | Secrets/signing? | CI cost impact | Security implications | Priority |
|---|---|---|---|---|---|---|
| Release infrastructure CI | Public GitHub Ubuntu/macOS/Windows matrix | No | No | Free public CI. | Tests validator, checksums, manifest, notes, SBOM/notices and fail-closed behavior with synthetic fixtures. | P0 |
| Dry-run release validation | Public GitHub matrix | No | No | Free public CI. | Exercises the complete contract without creating a tag, draft release or public release. | P0 |
| Candidate validation | Public GitHub matrix | No | `GITHUB_TOKEN` read in this public repository only. | Free public CI. | Validates draft release artifacts, checksums, provenance, signatures and platform package structure before publication. | P0 |
| Publication | Public GitHub Ubuntu | No | `GITHUB_TOKEN` write in this public repository only, protected by manual approval/environment. | Free public CI. | Separates validation from publication, revalidates after approval and refuses unsigned/unapproved artifacts. | P0 |
| Future package/updater metadata generation | Public GitHub runners | No | Future repository-specific credentials only where required. | Free public CI for metadata validation; publisher credentials outside this design. | Generated metadata is validated locally before any future publisher integration. | P2 |

## Private-source responsibilities

The private source repository owns source compilation, unit and integration tests,
packaging, signing, notarization, mobile-store bundles and any trusted-runner or
billing decisions. Those details are not required to consume or validate public release
artifacts and are deliberately omitted here.
