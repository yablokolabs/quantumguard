# Changelog

All notable changes to QuantumGuard are documented here. The format follows Keep a Changelog and the project intends to use semantic versioning.

## [Unreleased]

### Added

- Rust 2024 Cargo workspace with independent core, discovery, parser, scanner, policy, report, AI and CLI crates.
- Deterministic, read-only repository discovery with gitignore filtering, include/exclude globs, file-size/time/count limits, symlink refusal and root-escape protection.
- Python, JavaScript, TypeScript/TSX and Go cryptographic detection through native tree-sitter grammars.
- X.509 certificate, public-key, SSH public-key, TLS/SSH configuration and dependency-manifest scanning.
- Versioned TOML policy database with purpose-aware migration candidates, classical/quantum separation, confidence and priority.
- Versioned native JSON scan schema, SARIF 2.1.0, CycloneDX CBOM 1.6 and standalone offline HTML reports.
- Optional native AI adapters for OpenAI-compatible endpoints, Anthropic Messages and Gemini generateContent, with BYOK environment credentials, redaction, structured-response validation, retries, timeouts and no automatic fallback.
- CLI contract for scan, advise, providers list, rules list, config init and doctor; deterministic exit codes.
- Security regression tests for private-key handling, malformed certificates, HTML injection, symlink escapes, config precedence and secret redaction.
- Labeled fixture corpus and measured accuracy test; release benchmark and threat-model documentation.
- CI, dependency policy, Dockerfile, composite GitHub Action for SARIF scanning and release workflow scaffolding.
- README architecture diagrams with editable HTML sources, plus SVG and PNG exports.
- Crates.io package metadata and per-crate READMEs for the workspace.

### Known gaps

- No container image, signed binary or tagged release yet; the workspace crates are published on crates.io.
- Java, C, C++, Rust and additional languages are not implemented.
- AI provider adapters are covered by mocked tests; live vendor calls have not been executed in this environment.
- Clean-machine installation on macOS and Windows and ARM64 release artifacts have not been verified here.
- No hosted dashboard, accounts, database, payment flow, autonomous patches or pull-request automation; these are intentionally out of scope for v0.1.

## [0.1.0] - 2026-12-12

Initial engineering snapshot. See the Unreleased section for the v0.1.0 feature set and known gaps.
