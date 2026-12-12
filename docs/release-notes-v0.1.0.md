# QuantumGuard v0.1.0 — draft release notes

**Discover cryptographic assets. Understand quantum risk. Plan your migration.**

QuantumGuard v0.1.0 is the first engineering snapshot of a local-first, deterministic post-quantum cryptography inventory tool from Yabloko Labs. It is intended for developers, AppSec teams and security engineers who need a reproducible starting point for cryptographic migration.

## Highlights

- Native Rust CLI with no Python, Node.js, database or cloud backend.
- Python, JavaScript, TypeScript/TSX and Go scanning using tree-sitter.
- X.509/SSH public-key, TLS/SSH configuration and dependency-manifest discovery.
- Versioned policy with separate quantum, classical, confidence and migration-priority assessments.
- JSON, SARIF 2.1.0, CycloneDX CBOM 1.6 and offline HTML reports.
- Optional BYOK AI advice through native OpenAI-compatible, Anthropic and Gemini adapters; disabled by default.
- Privacy-minimal build with no AI networking code.

## Verification

- Workspace tests and no-AI CLI tests pass on Linux.
- SARIF and CBOM examples validate against their official schemas.
- Curated labeled fixture corpus measured 55/55 true positives (1.000 precision/recall) with the documented caveats.
- Release scan benchmark and hardware details are published.

## Limitations

This is not a complete, certified or "quantum-proof" scanner. Tree-sitter analysis is syntactic; dynamic behavior can be missed. Provider adapters have mocked tests but no live vendor verification in this environment. macOS, Windows and ARM64 installation are unverified. See [known limitations](limitations.md).

## Upgrade notes

This is the initial snapshot; there are no migrations from earlier releases.

## License

Apache-2.0.

_This draft is not an announcement or a claim that release artifacts have been published. Owner approval is required before tagging or distributing._
