# ADR 0001: Native Rust workspace

- Status: accepted
- Date: 2026-12-12

## Context

QuantumGuard is a parser-heavy static analysis and security tool with an optional AI layer, not an AI application. It must distribute as a native executable, process potentially malicious files safely, parallelize repository analysis and avoid mandatory runtimes.

## Decision

Use Rust Edition 2024 with a Cargo workspace and independent crates for core models, discovery, parsing, scanning, policy, reporting, AI and CLI. Serialize through Serde, traverse with `ignore`, parse with tree-sitter, parallelize with Rayon and render HTML with MiniJinja.

Pin the toolchain to Rust 1.85.0 for the initial release. Keep all scan execution local and synchronous from the CLI's perspective; use Tokio only inside the optional AI provider boundary.

## Consequences

- Single-binary distribution without Python, Node.js or a database.
- Memory safety and strong data-race guarantees for concurrent scanning.
- Slower initial iteration and compile times than a Python prototype.
- Tree-sitter is syntactic; semantic and data-flow analysis must be added incrementally.
- Rust 1.85 is the MSRV for the release line; dependency updates must respect it.
