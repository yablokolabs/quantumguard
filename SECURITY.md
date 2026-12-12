# Security policy

## Supported versions

Security fixes are applied to the latest v0.1 release line. Pre-release snapshots and unreleased branches may change without notice.

## Reporting a vulnerability

Please do not open a public issue for a suspected vulnerability. Use the repository's private **GitHub Security Advisory** reporting flow:

<https://github.com/yablokolabs/quantumguard/security/advisories/new>

Include:

- A concise description and affected version/commit.
- Reproduction steps or a minimal fixture.
- The security impact, especially whether a malicious repository, report or AI response can cause code execution, data exfiltration, path escape or secret disclosure.
- Whether you intend to publish, and any disclosure constraints.

Do not include live credentials or private keys. Replace them with inert test values. Maintainers will coordinate validation and disclosure as capacity allows; no response-time SLA is offered.

## Scope

In scope:

- The `quantumguard` CLI, scanner crates, report renderers, policy engine and optional AI adapters.
- Repository-controlled inputs: source files, certificates, configurations, manifests, symlinks and malformed data.
- Report injection and secret leakage in JSON, SARIF, CBOM and HTML.
- Provider-boundary issues: unauthorized egress, prompt injection, invalid structured output, credential leakage.
- Supply-chain and build issues in the distributed artifacts.

Out of scope:

- The correctness of a third-party model provider's service.
- Missing detection coverage or false negatives in a heuristic scanner, unless they are caused by a security defect such as a path escape or an unbounded resource use.
- The security of a repository being scanned.
- Claims that a particular algorithm is "quantum-proof" or that scanner output constitutes certification.

## Security properties

QuantumGuard is designed to:

- Scan read-only and never execute repository code, import repository modules, invoke build systems or install dependencies.
- Operate without network access during normal scanning.
- Never follow symlinks and never traverse outside the authorized scan root.
- Never include private-key material in findings, logs or reports.
- No telemetry. Configuration that enables telemetry is rejected.
- Render standalone HTML with escaping and no remote CSS/JavaScript dependencies.
- Require explicit opt-in for AI, send normalized/sanitized findings only, validate structured output, and never overwrite deterministic findings.

These properties have limits. See [docs/security-threat-model.md](docs/security-threat-model.md) and [docs/limitations.md](docs/limitations.md).

## AI data egress

Running `quantumguard advise` when `[ai] enabled = true` sends normalized findings and sanitized evidence to the selected endpoint. The selected endpoint may be a third party. Do not enable AI for repositories whose metadata may not leave your environment. Use a local Ollama or vLLM endpoint for local analysis. The project does not automatically fall back to another provider.

## Dependency and release security

The repository includes a `deny.toml` policy and CI workflows for formatting, linting, tests, report-schema validation and dependency auditing. Release artifacts are not published or signed in this snapshot. Do not treat an unreviewed local build as an official release.
