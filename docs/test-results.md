# Test results

This file lists what was run for TMCP-PQ and what the runs showed.
Every number comes from a gate log or from a data file in the repository.

## Final gate (2026-12-10, commit 7e55678)

All steps ended with exit code 0.

| Step | Command | Result |
|------|---------|--------|
| Format | `cargo fmt --all --check` | pass |
| Lint | `cargo clippy --locked --all-targets -- -D warnings` | pass |
| Tests | `cargo test --locked --workspace --no-fail-fast` | 1701 passed, 0 failed |
| Advisories | `cargo audit` | no vulnerability; one allowed warning (RUSTSEC-2026-0173, unmaintained `proc-macro-error2`); RUSTSEC-2026-0620 is ignored with its reason in `.cargo/audit.toml` |
| Size data | `cargo run -p tmcp-eval --bin sizes` | regenerates `paper/data/handshake_bytes.csv` and `records.csv` byte for byte |
| Attack data | `cargo run -p tmcp-eval --bin attacks_pq` | regenerates `paper/data/attacks_pq.csv` (18 rows) byte for byte |
| Proofs | `bash proofs/gate.sh` | log `proofs/logs/proofs-gate.log` (ProVerif 2.05): 15 model files, every query true (117 queries in 14 models without the `smoke.pv` tool check); all six mutant checkers exit 0 (58 distinct mutants falsified; 5 further mutants are vacuous and documented in their headers) |
| Paper | `bash scripts/build_paper.sh` | both builds, 17 pages |

## Benchmarks (2026-12-10)

The timing data come from one run on an idle machine: AMD Ryzen 7 5800HS, 15.4 GB RAM, Windows 11, rustc 1.95.0, criterion defaults.
See `paper/data/msg_overhead_pq.README.md`, `paper/data/pq_cost.README.md` and the full log `paper/data/logs/bench-final.log`.

## Known limits of the evidence

- The ProVerif models are symbolic (Dolev-Yao); they do not give computational security bounds.
- EIP-1271 verification cost is not measured.
- The Code Mode evaluation uses a scripted Rust harness, not a JavaScript sandbox or a model.
- The scripts contain the tool paths of the author's machine (`scripts/env-paper.sh`, `proofs/run.sh`); set them for your machine.
