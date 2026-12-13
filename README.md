# QuantumGuard

**Discover cryptographic assets. Understand quantum risk. Plan your migration.**

QuantumGuard is an open-source, local-first, model-agnostic post-quantum cryptography discovery and migration toolkit from Yabloko Labs. It scans repositories for cryptographic algorithms, certificates, configurations and dependencies, evaluates them against a versioned policy, and produces JSON, SARIF, CycloneDX CBOM and standalone HTML reports.

Scanning is deterministic, read-only, and does not execute repository code. It needs no account, API key, database, hosted backend or network connection. Optional AI advice is Bring Your Own Key, disabled by default, and never replaces scanner findings.

> **Status:** v0.1.0. The Rust workspace, CLI, scanners, policy engine, reports and optional AI provider layer are implemented and tested on Linux. The workspace crates are published on crates.io and the v0.1.0 GitHub release includes unsigned platform archives; signed artifacts and live AI-provider tests are not yet completed. See [known limitations](docs/limitations.md).

![QuantumGuard HTML report](docs/report-screenshot.png)

## Why QuantumGuard

Most migration programs start with an inventory problem: where is public-key cryptography used, for what purpose, and what needs attention first? QuantumGuard makes that inventory reproducible:

- **Local-first:** source stays on the machine performing the scan.
- **Deterministic:** findings are sorted, fingerprinted and classified by a versioned policy, not by a model.
- **Purpose-aware:** RSA signing and RSA key transport do not receive the same migration advice.
- **Honest about risk:** quantum vulnerability, present-day parameter weakness, detection confidence and migration priority are separate fields.
- **Composable:** native CLI, machine-readable formats and a GitHub Action.
- **Optional AI:** no provider is hardcoded; no source tree is sent; provider failure cannot invalidate the scan.

## Architecture

The scan path is local and deterministic. Optional AI advice is a separate, opt-in boundary that cannot modify scan findings.

![QuantumGuard scan pipeline](docs/architecture-scan.png)

*Read-only discovery and analysis feed a versioned policy engine; every report format is derived from the same findings.*

![QuantumGuard AI advice trust boundary](docs/architecture-ai.png)

*Advice sends normalized findings to one explicitly selected provider and writes a separate artifact. Provider failure does not alter the scan.*

The pipeline is implemented as a Rust workspace. `qg-cli` owns orchestration and exit codes; `qg-core` provides shared models, configuration and redaction. See [docs/architecture.md](docs/architecture.md) for crate responsibilities and the data flow.

## Quickstart

### Build from a checkout

Rust 1.88.0 or newer is required. The workspace is pinned by `rust-toolchain.toml`.

```bash
git clone https://github.com/yablokolabs/quantumguard.git
cd quantumguard
cargo build --release --locked
./target/release/quantumguard scan .
```

To install the binary from [crates.io](https://crates.io/crates/qg-cli):

```bash
cargo install qg-cli --locked
```

The same command works from the checkout as `cargo install --path crates/qg-cli --locked`.

### First scan

```bash
quantumguard scan . --format terminal
```

A real scan of the bundled fixture corpus looks like this (paths and counts are from `fixtures/`):

```text
QuantumGuard 0.1.0 — cryptographic inventory
Target:       fixtures
Policy:       2026.12.1
Files:        21 scanned / 21 discovered (0 skipped)
Bytes:        5804
Duration:     6 ms
Coverage:     PARTIAL — some files could not be fully analyzed

SUMMARY
  Assets:                 65
  Quantum-vulnerable:     31
  Standardized PQC:       0
  Hybrid:                 0
  Requires review:        26
  Classically weak:       0
  Unknown/unresolved:     8
  Migration candidates:   46
  Readiness:              0/100 (early)
  Readiness basis:        31 classified asymmetric assets: 31 vulnerable, 0 standardized PQC, 0 hybrid; 0 ambiguous public-key assets excluded.
```

The fixture corpus deliberately contains malformed and private-key files, so coverage is correctly marked partial. A clean repository does not always produce a partial result.

### Generate reports

```bash
quantumguard scan . --format json  -o scan.json
quantumguard scan . --format sarif -o results.sarif
quantumguard scan . --format cbom  -o cbom.json
quantumguard scan . --format html  -o report.html
```

The HTML report has no CDN dependency and works offline. JSON and HTML output go to stdout when `-o` is omitted. Diagnostics always go to stderr.

### Fail a CI job on migration priority

```bash
quantumguard scan . --fail-on high
```

Exit codes:

| Code | Meaning |
| ---- | ------- |
| `0` | Scan completed and no configured policy threshold was exceeded. |
| `1` | A finding met or exceeded `--fail-on` / `policy.fail_on`. |
| `2` | Invalid configuration, invalid input, or operational failure. |

A partial scan is explicitly marked in every report. Findings are still produced, but the report's `stats.complete` is `false` and skipped-file/warning details are included.

## GitHub Action

The repository root is a composite Action, **QuantumGuard PQC Inventory**. It builds the CLI from the pinned action version, scans the repository, optionally fails the job on a migration threshold, and exposes the report path as an output.

```yaml
name: QuantumGuard
on: [push, pull_request]

permissions:
  contents: read
  security-events: write

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - id: quantumguard
        uses: yablokolabs/quantumguard@v0.1.0
        with:
          path: .
          format: sarif
          output: quantumguard.sarif
          fail-on: high
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: quantumguard.sarif
```

The action requires `cargo` on the runner. GitHub-hosted runners include Rust; self-hosted runners need Rust 1.88 or newer. Set `fail-on` to `none` when the scan should report without failing the job.

## Commands

```text
quantumguard scan PATH [--format terminal|json|sarif|cbom|html] [-o PATH]
quantumguard scan PATH --fail-on none|low|medium|high|critical
quantumguard advise scan.json --provider PROVIDER --model MODEL [-o advice.json]
quantumguard providers list [--format table|json]
quantumguard rules list [--format table|json]
quantumguard config init [-o PATH] [--force]
quantumguard doctor
quantumguard --version
```

Configuration precedence is CLI flags, then environment variables, then `quantumguard.toml`, then built-in defaults. `quantumguard config init` writes a documented template. `quantumguard doctor` never displays API key values.

## What it scans

Initial v0.1 language support:

| Language | Parser |
| -------- | ------ |
| Python | Native Python AST via tree-sitter grammar; cryptographic import and API analysis |
| JavaScript | tree-sitter |
| TypeScript / TSX | tree-sitter |
| Go | tree-sitter |

Additional assets:

- PEM and DER X.509 certificates, public keys and SSH public keys.
- TLS and SSH configuration directives in nginx, OpenSSL-style, YAML and sshd configuration.
- Selected dependency manifests and lockfiles (`requirements.txt`, `package.json`, `go.mod`, `Cargo.toml`, and related files).
- Known cryptographic libraries in manifests are reported as **possible capability**, not proof of algorithm use.

Private-key files and private-key material are never reported. The scanner does not read them into findings, logs or reports.

The policy database is embedded from [`crates/qg-policy/policy/algorithms.toml`](crates/qg-policy/policy/algorithms.toml) and includes RSA, DSA, ECDSA, ECDH, Ed25519, X25519, finite-field DH, AES, SHA-1/SHA-2/SHA-3, MD5, HMAC, PBKDF2, HKDF, TLS, ML-KEM, ML-DSA, SLH-DSA and hybrid X25519+ML-KEM identifiers. The policy version is stored in every report.

## Risk model

QuantumGuard deliberately separates:

- **Quantum vulnerability:** public-key cryptography that a sufficiently capable future quantum computer could break.
- **Classical weakness:** present-day problems such as undersized RSA keys.
- **Migration priority:** a deterministic prioritization signal, not a probability of compromise.
- **Detection confidence:** how strongly the source supports the finding.

A high migration priority does **not** mean the algorithm is broken today. RSA-2048 is quantum-vulnerable in the future-risk sense; an RSA-1024 key is also a present-day parameter concern. Reports keep these statements distinct.

Readiness is an inventory metric with a published formula:

```text
score = round(100 * (PQC + 0.5 * hybrid) / (vulnerable + PQC + hybrid))
```

It uses classified asymmetric findings only, excludes unknown/review-only assets, and requires at least three classified asymmetric assets. It is not a certification, a probability of surviving an attack, or a guarantee of post-quantum security. When evidence is insufficient, the report says `Insufficient data`.

## Optional AI advice

AI is disabled by default at runtime and can be excluded at compile time:

```bash
# Full build, including optional native provider adapters.
cargo build --release --features ai

# Privacy-minimal build with no AI networking code.
cargo build --release --no-default-features
```

There is no LiteLLM, LangChain, vector database or vendor SDK. The provider boundary is a small Rust trait with native adapters for OpenAI-compatible APIs, Anthropic Messages and Gemini generateContent. Ollama, vLLM, DeepSeek and OpenRouter are supported through the OpenAI-compatible adapter or their compatible endpoints.

```toml
# quantumguard.toml
[ai]
enabled = true
provider = "ollama"
model = "your-local-model"
base_url = "http://127.0.0.1:11434/v1"
timeout_seconds = 60
max_output_tokens = 4096
max_retries = 1
```

```bash
quantumguard advise scan.json --provider ollama --model your-local-model -o advice.json
```

Cloud providers use environment variables, never configuration files or logs:

| Provider | Default credential variable |
| -------- | --------------------------- |
| OpenAI | `OPENAI_API_KEY` |
| Anthropic | `ANTHROPIC_API_KEY` |
| Gemini | `GEMINI_API_KEY` |
| DeepSeek | `DEEPSEEK_API_KEY` |
| OpenRouter | `OPENROUTER_API_KEY` |
| vLLM | `VLLM_API_KEY` (optional) |
| Ollama | none by default |

By default the model receives normalized findings and sanitized evidence only: algorithm, purpose, asset type, location, policy assessment, migration candidates, standards and redacted evidence. It never receives complete repositories, source trees, private keys, passwords or credentials. Full source-code sharing is not implemented in v0.1.

Model output is treated as untrusted data. It is parsed as strict structured JSON, recommendations must reference existing finding IDs, duplicate or invalid recommendations are rejected, and private-key material in a response is rejected. Provider failure does not alter or invalidate the deterministic scan. There is no automatic provider fallback.

Provider adapters are covered by request/response and validation tests with mocked providers. **No live provider call is made in CI, and this snapshot has not been live-tested against each vendor API.** See [AI providers](docs/ai-providers.md).

## Security and privacy

- No telemetry or analytics. The configuration validator rejects `privacy.telemetry = true`.
- No network operations during a normal scan. Only `quantumguard advise` may contact the explicitly selected provider endpoint.
- No code execution, package installation, build-system invocation or repository imports.
- Symlinks are not followed; discovery rejects paths resolving outside the scan root and marks self-referential confirmation symlinks as skipped.
- Reads are capped by file size and total scan time; malformed inputs are warnings, not crashes.
- Evidence is redacted and bounded. Private keys are never read into findings.
- HTML reports escape untrusted data and have no external CSS/JavaScript dependencies.
- API keys are read from environment variables and are not written to reports, logs, `doctor` output or debug representations.

See [SECURITY.md](SECURITY.md) and the full [threat model](docs/security-threat-model.md).

## Accuracy and performance

The published fixture corpus is deliberately small and curated. Current measurements are:

| Measurement | Result |
| ----------- | ------ |
| Labeled corpus | 18 files, 55 expected algorithm labels |
| Precision on labeled corpus | 1.000 (55 true positives, 0 false positives) |
| Recall on labeled corpus | 1.000 (55 true positives, 0 false negatives) |
| Fixture release scan | 21 files, 5.8 KB, 7 ms internal, 0.01 s wall, ~12 MB peak RSS |
| Synthetic 2,000-file scan | 2,000 files, 1.35 MB, 18,000 findings, 0.39–0.52 s wall, ~100 MB peak RSS |
| Release binary | 13 MB, stripped, x86-64 Linux |

These numbers measure this fixture set and one container; they do **not** establish accuracy or performance on arbitrary repositories. The synthetic corpus repeats one source file and is a scaling check, not a representative benchmark. Details, methodology and caveats: [accuracy](docs/accuracy.md) and [benchmark](docs/benchmark.md).

## Known limitations

- Tree-sitter provides syntax, not full semantic resolution or interprocedural data flow. Aliases and imports are handled heuristically; dynamic dispatch and generated code can be missed.
- Java, C, C++, Rust and other languages are not supported in v0.1.
- Certificate-chain policy, revocation and private-key validity are not evaluated.
- Dependency library presence cannot prove algorithm use.
- Static scanning cannot see runtime configuration, hardware key stores, secrets managers or encrypted blobs.
- Detection confidence is a heuristic, not a calibrated probability.
- AI advice is advisory, provider-dependent, and has not been live-tested against every provider API in this snapshot.
- Readiness scores are inventory metrics and must not be presented as certification or proof of security.
- Linux x86-64 was exercised in this environment. macOS, Windows, ARM64 and clean-machine installation have not been executed here.

Full list: [docs/limitations.md](docs/limitations.md).

## Development

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
cargo test -p qg-cli --no-default-features
python3 scripts/validate_reports.py
```

The workspace layout and data flow are described in [docs/architecture.md](docs/architecture.md). Contribution guidance is in [CONTRIBUTING.md](CONTRIBUTING.md).

## Roadmap

- v0.2: baseline comparisons, suppression management, broader CI policy gates and configuration coverage.
- v0.3: human-approved migration patches with sandboxed verification; no autonomous execution in v0.1.
- Later: additional languages, organization inventory and historical reporting.

See [CHANGELOG.md](CHANGELOG.md) and [docs/release-notes-v0.1.0.md](docs/release-notes-v0.1.0.md).

## License

Apache-2.0. See [LICENSE](LICENSE).

QuantumGuard is an independent open-source project maintained by Yabloko Labs. It is not affiliated with or endorsed by NIST, the CycloneDX project, or any model provider.
