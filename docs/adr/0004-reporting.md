# ADR 0004: Versioned reports and offline HTML

- Status: accepted
- Date: 2026-12-12

## Context

Security teams need machine-consumable output for CI and a report that works without a hosted service, CDN or account. A report may contain untrusted repository strings.

## Decision

Provide a versioned native JSON report, SARIF 2.1.0, CycloneDX CBOM 1.6 and standalone HTML. Validate SARIF/CBOM against official schemas. HTML is rendered with autoescaping and inline assets, with a restrictive CSP and no remote dependencies. Machine-readable output goes to stdout; diagnostics go to stderr.

SARIF levels derive from migration priority, while the full quantum/classical assessment remains in result properties. CBOM components use cryptographic-asset types and preserve parameters where known.

## Consequences

- Reports are consumable by existing security tooling.
- Offline HTML avoids a hosted dashboard and remote asset risk.
- SARIF severity is a prioritization mapping, not a claim that every quantum-vulnerable asset is a present-day error.
- Schema versions must be updated deliberately when the output contract changes.
