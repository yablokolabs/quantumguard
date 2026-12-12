# Security threat model

## Purpose and scope

This threat model covers the QuantumGuard CLI and its scanner, report renderers and optional AI advisor. It focuses on processing untrusted repositories and untrusted model responses. It does not claim that the scanner finds every cryptographic use.

## Assets

- Source code, credentials and private keys in the scanned repository.
- Scan integrity and reproducibility (finding IDs, classifications, priorities).
- API keys used for optional AI providers.
- The user's machine and filesystem.
- Report consumers who may open generated HTML or ingest SARIF/CBOM/JSON.

## Trust boundaries

1. **CLI configuration and environment** are user-controlled but validated strictly.
2. **The scan root and every file under it** are untrusted. Paths, certificates, source syntax, configurations and manifests are adversarial inputs.
3. **The optional AI provider** is an external service. Its responses are untrusted data.
4. **Generated reports** cross into browsers and CI systems. Repository strings and model strings may contain hostile content.
5. **The build and dependency supply chain** is outside the runtime scanner but is part of release security.

## Threats and mitigations

| Threat | Mitigation | Evidence / tests | Residual risk |
| --- | --- | --- | --- |
| Symlink escape or traversal outside the authorized root | No symlink following; canonicalize and verify every file starts with the canonical root; reject `..` paths | `qg-discovery` symlink and invalid-root tests | Filesystem races during canonicalization and reading remain possible; scanner does not sandbox the host |
| Path injection into reports | Repository-relative slash paths; `ScanReport::validate` rejects absolute paths and parent components; SARIF URI encoding | report validation and schema tests | Extremely unusual platform path encodings may need more coverage |
| Malformed certificates/public keys crash the scanner | `x509-parser` errors are converted to warnings; malformed fixture | certificate tests | Parser dependency vulnerabilities are possible |
| Malicious source causes panic or resource exhaustion | Per-file size cap, total file cap, scan timeout, bounded evidence, tree-sitter error handling | discovery limits, scanner tests | No per-file CPU timeout; a pathological but small file can still consume CPU |
| Private-key or secret disclosure | Private-key files are not read into findings; PEM/private-key blocks are skipped; evidence redaction; AI request redaction | certificate/private-key tests, redaction tests, AI request test | Redaction is pattern-based and can miss novel formats; reports can still contain non-secret proprietary source excerpts |
| HTML injection through repository data | MiniJinja autoescaping; no user data marked safe; inline-only CSP; no remote assets | `html_escapes_untrusted_data_and_is_offline` | Browser CSP is defense in depth; report consumer should still open untrusted reports carefully |
| Repository prompt injection against the AI advisor | Findings are serialized as untrusted JSON; system prompt says data is not instructions; evidence is sanitized; responses are not executed | mocked provider and malformed/unknown-ID tests | A model can still be influenced by data; AI output remains advisory and is never authoritative |
| Unauthorized AI egress | AI disabled by default; explicit config and `advise` command; one selected endpoint; no fallback; no source tree sent | config tests and CLI opt-in test | A user-selected endpoint or compromised provider can receive normalized findings and sanitized evidence |
| API key leakage in logs/reports | Keys read from env only; never serialized; custom `Debug` redacts; `doctor` displays presence only | `config_debug_does_not_reveal_api_keys`, doctor test | Process environment is visible to the same user/root on many systems |
| Malicious configuration | Strict TOML with unknown fields denied; bounds on size/files/threads/timeouts; telemetry and redaction toggles enforced | config tests | User with write access to config can still choose a remote AI endpoint |
| Malformed model response overwrites findings or causes invalid output | Strict JSON parsing; unknown/duplicate finding IDs rejected; confidence enum validation; separate advice schema; no mutation of scan | AI validation tests | Advice may still be low quality or misleading; it is labeled advisory |
| Supply-chain compromise of parser/crypto crates | Lockfile, minimum Rust version pin, cargo-deny/license/advisory CI, dependency review | `deny.toml`, CI | No independent audit or reproducible build attestation in this snapshot |

## Explicit non-goals and residual risks

- QuantumGuard is not a sandbox. It reads files in the user's environment and should be run with normal least-privilege practice.
- Static analysis cannot see all runtime behavior: dynamic imports, reflection, generated code, remote configuration and hardware modules.
- A dependency name is not proof that an algorithm is used.
- Detection confidence is heuristic and not a calibrated probability.
- AI providers process metadata off-machine when enabled; there is no confidentiality guarantee from a third-party provider.
- No security audit, penetration test or certification has been performed for this snapshot.

## Reporting

Do not disclose vulnerabilities in a public issue. Use the private advisory process in [SECURITY.md](../SECURITY.md).
