# ADR 0002: Deterministic, purpose-aware policy

- Status: accepted
- Date: 2026-12-12

## Context

A scanner that conflates future quantum vulnerability with present-day insecurity produces misleading remediation priorities. A model must not define the canonical inventory.

## Decision

Evaluate findings with a versioned, embedded TOML policy database. Classification, migration candidates and priority are pure deterministic functions. Migration candidates are keyed by cryptographic purpose (signing, key agreement, key transport, encryption, hashing, MAC, KDF). Readiness has an explicit published formula and returns insufficient data when evidence is thin.

Stable fingerprints use only stable detection fields. AI advice is stored separately and cannot mutate findings.

## Consequences

- Policy changes require rule and test review.
- Reports can be reproduced and compared across runs.
- Coverage is limited to the curated rule set; unknown algorithms remain unknown rather than guessed.
- Classification is contextual and conservative, so some real-world risk still requires human review.
