# Contributing to QuantumGuard

Thanks for helping improve cryptographic discovery. This project prioritizes correctness, reproducible evidence and privacy over feature count.

## Development setup

- Rust 1.88.0 or newer. `rust-toolchain.toml` pins the supported toolchain.
- No database, Python runtime or model SDK is required for development.
- Optional report validation uses Python 3 and the `jsonschema` package.

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
cargo test -p qg-cli --no-default-features
python3 scripts/validate_reports.py
```

## What makes a good change

- **Determinism first.** Findings must be ordered and fingerprinted reproducibly. Do not base stable IDs on timestamps, durations, worker scheduling or runtime metadata.
- **Evidence and location are required.** A finding without a repository-relative path and a defensible evidence excerpt is not acceptable.
- **Preserve purpose.** A signature migration must not recommend a KEM, and key transport must not be treated as a signature.
- **Separate quantum and classical risk.** Do not label every quantum-vulnerable algorithm as a present-day critical vulnerability.
- **Prefer precision.** A missed dynamic call is preferable to a confident false positive. Use `Unknown` and lower confidence when static evidence is insufficient.
- **Do not execute scanned code.** Never import, run, build or install anything from a scan target.
- **No new network path.** A normal scan must remain offline. AI changes must stay behind the `ai` feature and explicit runtime opt-in.
- **No unsupported marketing claims.** Do not describe the scanner as quantum-proof, complete, certified or zero-false-positive.

## Adding detection rules

1. Add or extend a fixture under `fixtures/` that represents the API or asset.
2. Add a negative/benign fixture where a similar identifier could cause a false positive.
3. Implement the narrowest detection that supports a source location and sanitized evidence.
4. Add a unit test for the scanner and a policy test if classification or migration changes.
5. Update `crates/qg-scanner/tests/labels.json` for the labeled corpus. Labels must be based on the fixture's intended behavior, not on whatever the implementation happened to output.
6. Run the accuracy test and report actual precision/recall changes.

Policy rules live in `crates/qg-policy/policy/algorithms.toml`. Every rule needs an algorithm, family, quantum assessment, classical explanation, summary and standards references where applicable. Migration candidates must preserve the cryptographic purpose.

## AI and provider changes

- Keep provider-specific types inside `crates/qg-ai`.
- Never log, serialize or return API keys.
- Do not send repository source, private keys or credentials by default.
- Reject model recommendations referencing unknown finding IDs.
- Add mocked adapter tests. Live provider tests must be explicitly opt-in and must never run with repository secrets in CI.
- Do not add an automatic provider fallback.

## Commit and review

Keep commits small and coherent. Explain the security reasoning and the verification performed. Do not include generated credentials, private keys, tokens or absolute local paths in fixtures.

By contributing, you agree that your contribution is licensed under Apache-2.0.

## Reporting security issues

Do not open a public issue. Follow [SECURITY.md](SECURITY.md).
