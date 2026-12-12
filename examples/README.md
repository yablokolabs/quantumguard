# Example reports

These files were generated from the bundled `fixtures/` corpus with the current v0.1.0 CLI. They demonstrate the report contract; they are not claims about a real production repository.

| File | Description |
| --- | --- |
| `scan.json` | Versioned native JSON scan report. |
| `results.sarif` | SARIF 2.1.0 report for compatible security tooling. |
| `cbom.json` | CycloneDX 1.6 cryptographic bill of materials. |
| `report.html` | Standalone offline HTML report. Open it directly in a browser. |
| `advice.example.json` | Schema example only. No AI provider was called. |

The fixture scan is intentionally marked partial because `fixtures/security/` includes a malformed certificate and private-key material used for negative tests.

Regenerate JSON, SARIF, CBOM and HTML examples from the repository root with:

```bash
cargo run -p qg-cli -- scan fixtures --format json  -o examples/scan.json
cargo run -p qg-cli -- scan fixtures --format sarif -o examples/results.sarif
cargo run -p qg-cli -- scan fixtures --format cbom  -o examples/cbom.json
cargo run -p qg-cli -- scan fixtures --format html  -o examples/report.html
```

Validate the examples:

```bash
python3 scripts/validate_reports.py
```
