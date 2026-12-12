# v0.1.0 release checklist

## Implemented and verified in this environment

- [x] Rust 2024 workspace builds on Rust 1.88.0.
- [x] Default and `--no-default-features` CLI builds.
- [x] Full workspace tests with all features.
- [x] No-AI CLI tests.
- [x] `cargo fmt --all --check`.
- [x] `cargo clippy --workspace --all-targets --all-features -- -D warnings`.
- [x] Native JSON report validates against `schemas/scan-report.schema.json`.
- [x] SARIF validates against the official SARIF 2.1.0 schema.
- [x] CBOM validates against the official CycloneDX 1.6 schema.
- [x] Labeled fixture accuracy test executed; result documented.
- [x] Release benchmark executed; hardware and command documented.
- [x] HTML report generated, opened in headless Chromium and captured locally; offline/no-CDN properties tested.
- [x] Security regression tests for symlink refusal, malformed certificate handling, private-key non-reporting, HTML escaping, config validation and AI output validation.
- [x] Dockerfile, composite GitHub Action, CI/security/release workflow scaffolding, issue templates and `deny.toml` added.
- [x] Docker image builds and runs as non-root against the fixture corpus.
- [x] `cargo install --path crates/qg-cli --locked` installs a working binary.
- [x] README, architecture, ADRs, threat model, provider documentation, limitations, dependency review and draft notes added.
- [x] GitHub Actions CI and Security workflows pass on Linux, macOS and Windows with Rust 1.88.0.

## Pending before publication

- [x] Create the private `yablokolabs/quantumguard` GitHub repository; public visibility still requires an owner decision.
- [ ] Verify repository, package, PyPI/crates.io/Homebrew/winget/container names and trademark status.
- [ ] Publish the workspace crates to crates.io with a valid registry token; the first publish attempt was rejected with HTTP 403 authentication failure.
- [ ] Run clean installation on Linux, macOS and Windows.
- [ ] Build and test ARM64 Linux and macOS artifacts.
- [ ] Execute live provider integration tests with owner-approved credentials for each claimed adapter. Do not claim live support until this passes.
- [x] Run `cargo-deny` and `cargo-audit` in CI and resolve advisories/warnings.
- [ ] Independently review the threat model and security-sensitive parsers.
- [ ] Verify HTML report in a non-Chromium browser and with hostile fixture strings.
- [ ] Decide whether to publish container images and who may publish them.
- [ ] Obtain owner approval for any tag, release, package upload or public announcement.
- [ ] Add provenance/signing if publishing binaries.
- [ ] Verify no secrets, absolute local paths or generated credentials are committed.

## Release artifacts expected

- `quantumguard` Linux x86-64/ARM64, macOS x86-64/ARM64, Windows x86-64 binaries.
- Source archive.
- Container image (optional, owner-approved).
- JSON, SARIF, CBOM and HTML example reports.
- Published accuracy and benchmark results with methodology and caveats.

This snapshot is not release-ready by the project's own acceptance criteria because the pending items above include platform, live-provider and external-review work.
