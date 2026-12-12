# Benchmark

These are measured results from this development environment, not guarantees.

## Environment

- AMD EPYC 7713, 6 vCPUs, 1 thread per core, 2.0 GHz base
- 15 GiB RAM visible to the container
- Linux x86-64 container
- Rust 1.88.0, release profile (`lto = "thin"`, `codegen-units = 1`, stripped)
- Binary: 13 MB stripped ELF, dynamically linked glibc

Build and run:

```bash
cargo build --release -p qg-cli --locked
/usr/bin/time -f 'elapsed=%e maxrss_kb=%M' \
  ./target/release/quantumguard scan fixtures --format json -o /tmp/scan.json
```

## Results

| Corpus | Files | Scanned bytes | Findings | Internal duration | Wall time | Peak RSS |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Bundled fixtures | 21 | 5,804 | 65 | 7 ms | 0.01 s | ~12 MB |
| Synthetic repeated Python corpus | 2,000 | 1,352,000 | 18,000 | 246 ms | 0.39–0.52 s | ~100 MB |

The fixture scan is marked partial because the corpus intentionally includes malformed and private-key files. The synthetic corpus was generated outside the repository by copying `fixtures/python/app.py` 2,000 times; it measures scaling and finding-volume memory, not representative repository diversity.

## Interpretation

- Startup and small-repository scans are dominated by process startup.
- The synthetic result shows roughly linear wall-time scaling on this workload and substantial memory growth with 18,000 findings (report structures dominate).
- No comparison with other scanners was performed, and no speedup claim is made.
- Resource limits and concurrency behavior on macOS, Windows, ARM64, very large files or highly heterogeneous repositories were not measured here.

Report actual measurements with hardware and command details if you publish benchmarks. Do not present these numbers as universal.
