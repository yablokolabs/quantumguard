# Accuracy on the labeled fixture corpus

## Corpus

The labeled MVP corpus contains 18 files across:

- Python (positive and benign)
- JavaScript (positive and benign)
- TypeScript
- Go (positive and benign)
- X.509 and SSH public-key assets
- nginx, YAML TLS and sshd configuration
- Python, npm, Go and Cargo manifests

Security regression fixtures under `fixtures/security/` are deliberately excluded: a malformed certificate, an injected HTML string and dummy private-key material test failure handling, not algorithm-detection accuracy.

Labels live in [`crates/qg-scanner/tests/labels.json`](../crates/qg-scanner/tests/labels.json). The expected algorithm set for each file is based on the fixture's intended cryptographic content. The test compares the set of unique algorithms detected per file with the expected set. Repeated detections of the same algorithm in one file count once for this metric.

## Reproduction

```bash
cargo test -p qg-scanner --test accuracy -- --nocapture
```

Measured on 2026-12-12 with Rust 1.88.0:

```text
labeled fixture accuracy: precision=1.000 (55 TP, 0 FP), recall=1.000 (55 TP, 0 FN), files=18
```

## Interpretation

- **Precision 1.000:** every algorithm label counted as a true positive; no unexpected algorithm was detected in a labeled file.
- **Recall 1.000:** all 55 expected algorithm labels were detected.
- The corpus is small, curated and authored alongside the fixtures. It is not an independent held-out benchmark and the result must not be generalized to arbitrary repositories.
- The metric is set-based per file. It does not measure duplicate findings, line accuracy, confidence calibration, missed dynamic dispatch, interprocedural data flow or false negatives in files without labels.
- Dependency findings are library-presence evidence, not proof of algorithm use; they are labeled as such.
- The metric target for the MVP was at least 90% precision and 85% recall. This corpus exceeds that target, but real-world precision and recall are unknown.

## Future evaluation

A credible generalization claim requires an independently labeled, diverse corpus with Java/C/C++/Rust, generated clients, configuration formats and adversarial negative samples. Such a corpus is not part of v0.1.
