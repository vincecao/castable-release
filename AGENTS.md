# Notes for coding agents

- This public repository contains release infrastructure, metadata and binaries only. Never add private application source, signing keys, credentials, source maps, debug symbols or sensitive build logs.
- The executable release contract is `scripts/release/release_contract.py`; keep `schemas/release-manifest.schema.json` and `docs/ARTIFACT-CONTRACT.md` consistent with it in the same commit.
- Before committing: `python3 -m py_compile scripts/release/*.py && python3 -m unittest discover -s tests -v` and a local dry run from `docs/RELEASE-PIPELINE.md`.
- Pin third-party GitHub Actions to full commit SHAs with the version in a comment.
- Do not publish or create an official release. `release-dry-run.yml` must remain side-effect free.
