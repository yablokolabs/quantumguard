# Dependency and license review

This is an engineering review of direct dependencies and observed license expressions in the Cargo lockfile, not legal advice. It does not replace a legal review or a completed security audit.

## Direct dependencies

| Crate | Use | License observed |
| --- | --- | --- |
| `clap` | CLI parsing | MIT OR Apache-2.0 |
| `ignore` (`=0.4.30`) | gitignore-aware traversal | Unlicense OR MIT |
| `globset` | Include/exclude patterns | Unlicense OR MIT |
| `rayon` | Bounded parallel file analysis | MIT OR Apache-2.0 |
| `tree-sitter` + grammars | Syntax parsing for Python, JS, TS, Go | MIT |
| `regex` | Bounded lexical fallbacks | MIT OR Apache-2.0 |
| `serde`, `serde_json`, `toml` | Data serialization and policy/config parsing | MIT OR Apache-2.0 |
| `x509-parser` | Certificate/public-key parsing | MIT OR Apache-2.0 |
| `sha2` | Stable finding fingerprints | MIT OR Apache-2.0 |
| `thiserror` | Error types | MIT OR Apache-2.0 |
| `minijinja` | Autoescaped HTML rendering | Apache-2.0 |
| `reqwest` + `rustls` | Optional AI HTTP transport | MIT OR Apache-2.0; rustls Apache-2.0 OR ISC OR MIT |
| `tokio` | Optional AI async runtime | MIT |
| `async-trait` | Provider trait | MIT OR Apache-2.0 |
| `base64` | Certificate/SSH fixture parsing | MIT OR Apache-2.0 |
| `assert_cmd`, `predicates`, `tempfile` | Development/testing only | MIT OR Apache-2.0 |

`ignore` is pinned to `=0.4.30` to keep a tested traversal version while the workspace moves to Rust 1.88 MSRV. Revisit the pin together with the `ignore` release notes.

`tokio` is only needed by the optional AI feature. A `--no-default-features` build removes the AI dependency and its networking stack.

## Observed license expressions

`cargo metadata` on this lockfile was checked on 2026-12-12. The dominant expressions are MIT, Apache-2.0, MIT OR Apache-2.0, Unicode-3.0, Unlicense OR MIT and Apache-2.0 WITH LLVM-exception. No GPL- or AGPL-only dependency was selected.

Notable transitive expressions:

- `ring`: Apache-2.0 AND ISC.
- `rustls`: Apache-2.0 OR ISC OR MIT.
- `webpki-roots`: CDLA-Permissive-2.0 (data license for the root certificate store).
- `r-efi`: MIT OR Apache-2.0 OR LGPL-2.1-or-later; the permissive alternatives are selected.
- `ryu`: Apache-2.0 OR BSL-1.0.

The project license is Apache-2.0. Redistribution of dependencies must retain their notices and comply with the selected alternatives.

## Security posture

- The lockfile is committed and release builds use `--locked`.
- Rust 1.88 is pinned in `rust-toolchain.toml`.
- `deny.toml` defines license, advisory, source, duplicate-version and wildcard policies for `cargo-deny`.
- CI includes formatting, clippy, tests, no-AI build checks, report-schema validation and dependency audit/deny jobs.
- No independent audit, SBOM attestation or reproducible-build verification has been produced in this snapshot.

## Availability checks not completed

Package registry, container registry, Homebrew, winget and trademark/name availability checks are **not verified**. Do not publish a package or claim a registry name until the owner has checked availability and approved distribution.
