# Architecture

QuantumGuard is a native Rust workspace that turns a directory tree into a deterministic, versioned cryptographic inventory. It has no database, backend service, account system or mandatory network dependency.

## Data flow

```text
CLI arguments ─┐
environment ───┼─> config resolution/validation
quantumguard.toml ┘             │
                                ▼
                     filesystem discovery
                     (ignore, limits, symlink checks)
                                │
                                ▼
                     parallel file scanning
                     (tree-sitter / certificates / configs / manifests)
                                │
                                ▼
                     deterministic policy evaluation
                     (embedded versioned TOML rules)
                                │
                                ▼
                     inventory, summary and readiness
                                │
                 ┌──────────────┼──────────────┐
                 ▼              ▼              ▼
              JSON           SARIF/CBOM        HTML/terminal
                                │
                                ▼
                     optional AI advice (explicit opt-in)
                     normalized findings only; never overwrites scan
```

## Crates

| Crate | Responsibility |
| ----- | -------------- |
| `qg-core` | Validated models, stable finder fingerprints, config precedence/validation, redaction, time/path utilities. |
| `qg-discovery` | Ignore-aware traversal, hard exclusions, include/exclude globs, limits, symlink/root-escape checks, skipped-file accounting. |
| `qg-parser` | Language detection and tree-sitter grammars for Python, JavaScript, TypeScript/TSX and Go. |
| `qg-scanner` | Language analyzers, certificate/public-key parsing, TLS/SSH configuration parsing, dependency manifests, normalization and deduplication. |
| `qg-policy` | Embedded versioned declarative policy, purpose-aware migration candidates, priority, inventory and readiness. |
| `qg-report` | Terminal, native JSON, SARIF 2.1.0, CycloneDX CBOM 1.6 and offline HTML rendering. |
| `qg-ai` | Provider trait, native OpenAI-compatible/Anthropic/Gemini adapters, request normalization, structured advice validation and redaction. |
| `qg-cli` | Clap CLI, exit codes, orchestration, `advise`, provider/rule listing, config initialization and doctor. |

## Determinism

- Discovery sorts repository-relative paths before scanning.
- Rayon parallelism is bounded and result order is restored by sorting.
- Scanner output is sorted and deduplicated by stable detection fields.
- Finding IDs are SHA-256-derived over rule ID, path, line, algorithm, purpose and asset type. Timestamps and durations are not part of an ID.
- Policy evaluation is a pure function over a finding and the embedded rules.
- Reports sort findings and inventory deterministically. Timestamps, wall-clock duration and host/worker details are report metadata, never fingerprint inputs.
- Two scans of unchanged input produce the same finding IDs and order. Generated-at timestamps differ by design.

## Scanner design

Each language scanner receives a tree-sitter tree and the source text. It resolves common imports and aliases, then recognizes cryptographic APIs and algorithm literals. Evidence is normalized to one bounded line and passed through secret redaction. Detected values include algorithm, family, purpose, optional key size/curve/parameter set, library/API, confidence and notes.

Certificates are parsed with `x509-parser`; private-key blocks are detected and discarded. Configuration scanners understand a bounded set of TLS/SSH directives rather than treating every configuration string as an algorithm. Dependency scanners report library identifiers and explicitly do not infer that a library is used.

Dynamic or unresolved arguments are reported as `Unknown` with low confidence rather than guessed.

## Policy and reporting

The policy DB is compiled into the binary from `crates/qg-policy/policy/algorithms.toml`. It is a declarative, versioned database; changing classification requires changing rules and tests. Migration candidates are keyed by cryptographic purpose so that ML-KEM is not offered as a signature replacement.

SARIF results map migration priority to SARIF levels and use deterministic `partialFingerprints`. CBOM components use CycloneDX cryptographic-asset types and `cryptoProperties`. Both are validated against downloaded official schemas in `schemas/external/`. HTML rendering uses MiniJinja autoescaping, inline CSS/JS, and no remote assets.

## Optional AI boundary

`qg-ai` is an optional dependency behind the `ai` Cargo feature. The CLI compiles a stub `advise` path when the feature is disabled. At runtime, AI is disabled unless `[ai] enabled = true` and the `advise` command is invoked.

The advisor:

- Accepts a validated scan report.
- Builds one normalized request with finding IDs, algorithm/purpose/classification metadata and sanitized evidence, capped at 200 findings.
- Never includes full source files or secrets.
- Calls exactly one configured provider; there is no fallback provider and no network access during a scan.
- Parses strict JSON, rejects unknown finding IDs, duplicate IDs, malformed values and private-key material.
- Stores AI output separately in `quantumguard.advice/v1`; deterministic scan findings are immutable.

See [AI providers](ai-providers.md) for adapters and limitations.

## Distribution and feature flags

Default build includes the optional AI adapters but leaves AI disabled at runtime. A privacy-minimal binary can exclude all AI networking code:

```bash
cargo build --release --features ai
cargo build --release --no-default-features
```

Both builds expose the same deterministic scanner. No Python, Node.js, database or cloud runtime is required.

## Decisions

- [ADR 0001: Rust workspace](adr/0001-rust-workspace.md)
- [ADR 0002: deterministic, purpose-aware policy](adr/0002-deterministic-policy.md)
- [ADR 0003: optional AI boundary](adr/0003-ai-boundary.md)
- [ADR 0004: report formats and offline HTML](adr/0004-reporting.md)
