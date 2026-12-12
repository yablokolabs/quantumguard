## Summary

Describe the security or user problem and the smallest change that addresses it.

## Verification

- [ ] `cargo fmt --all --check`
- [ ] `cargo clippy --workspace --all-targets --all-features -- -D warnings`
- [ ] `cargo test --workspace --all-features`
- [ ] `cargo test -p qg-cli --no-default-features`
- [ ] `python3 scripts/validate_reports.py` (if reports, examples or schemas changed)
- [ ] A focused fixture/test is included for detection changes
- [ ] No secrets, private keys, credentials or absolute local paths are included

## Risk and limitations

Explain false-positive risk, detection confidence, migration-purpose correctness and any checks that could not be run. Do not claim certification, complete coverage or "quantum-proof" security.
