# Known limitations

QuantumGuard v0.1 is a useful deterministic inventory tool, not a complete cryptographic analyzer or certification product.

## Detection

- Tree-sitter provides syntax trees, not complete semantic resolution, type inference or interprocedural data flow.
- Imports and aliases are resolved heuristically. Dynamic imports, reflection, metaprogramming, generated code and runtime configuration can be missed.
- Java, C, C++, Rust, Kotlin, Swift, PHP, Ruby and other languages are not supported in v0.1.
- Regex/string-only fallbacks have lower confidence; a low-confidence finding may still be wrong.
- Certificates are parsed for public-key/signature algorithms, but chain validation, revocation, name constraints, key usage policy and private-key validity are not evaluated.
- TLS/SSH configuration coverage is a bounded directive set. Unknown formats are not parsed.
- Dependency presence is evidence of possible cryptographic capability, not proof that an algorithm is used.
- Symmetric algorithms and hashes often require context (data lifetime, protocol, key size, usage) that static scanning cannot establish.

## Reporting and risk

- Readiness is a transparent inventory metric, not a probability of surviving an attack or a certification.
- Migration priority is a deterministic triage signal, not a prediction of exploitation.
- A finding marked quantum-vulnerable is not automatically a present-day critical vulnerability.
- SARIF level mapping collapses nuanced quantum/classical assessments into severity levels; result properties retain the detail.
- CBOM components describe detected assets, not a validated inventory of every cryptographic operation.
- HTML reports are standalone and offline, but they contain repository metadata and sanitized evidence. Treat them as sensitive.

## AI

- AI is optional and disabled by default. It depends on user-selected providers whose availability, quality and data handling are outside this project's control.
- No provider is live-tested in this environment; adapters are tested with mocks.
- Only normalized findings and sanitized evidence are sent. Full source-code transmission is not implemented.
- Model output can be wrong, incomplete or influenced by prompt injection. It is never authoritative and never replaces findings.
- There is no automatic fallback provider, multi-agent execution, shell access or filesystem write access.

## Privacy and security boundaries

- The scanner is not a sandbox. Run it with least privilege on untrusted repositories.
- Redaction is pattern-based and can miss novel secret formats or non-secret proprietary excerpts.
- A malicious repository can still consume CPU within the configured limits; very small pathological inputs may not hit a separate per-file CPU timeout.
- API keys are read from the environment; process environments may be visible to sufficiently privileged local users.
- No independent security audit, penetration test, reproducible build attestation or certification has been performed.

## Platform and distribution

- Linux x86-64 was exercised in this environment. macOS, Windows, ARM64, clean-machine installation, Homebrew, winget and package-manager publication have not been verified.
- Release artifacts and container images are prepared as workflow scaffolding, not published here.
- No hosted dashboard, accounts, database, payments, Kubernetes deployment, autonomous patches or automatic pull requests are part of v0.1.

## Provider and standards claims

- Provider support is documented from implemented adapters and mocked tests, not from live vendor verification.
- Standards references identify relevant NIST/CycloneDX material; scanner output is not a compliance attestation.
- The project does not claim to be the first post-quantum or CBOM scanner and does not claim complete cryptographic coverage.
