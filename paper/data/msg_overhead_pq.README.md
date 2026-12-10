# msg_overhead_pq.csv

Per-message and handshake cost of the TMCP-PQ paper: classical versus hybrid-KEM sessions (E2) and
handshakes classical / hybrid KEM / hybrid KEM + composite keys (E1). It is separate from
`msg_overhead.csv`, which is paper 1's data and is never written by these tools.

Commands, from the repository root, in this order:

```
cargo bench -p tmcp-eval --bench msg_overhead
cargo bench -p tmcp-eval --bench pq_cost
cargo run -p tmcp-eval --bin bench2csv
```

`bench2csv` reads `$CARGO_TARGET_DIR/criterion` (default `target/criterion`) and needs both
benches (it also writes `pq_cost.csv`). Columns: `bench,tier,size,median_ns,ci_low_ns,ci_high_ns`
(median and its 95 % confidence interval, from criterion's `new/estimates.json`; `size` is `-` for
handshakes). It refuses a median or bound that is not finite or not above 0.

Final numbers need an idle machine (no other load, same machine as paper 1). A run with `--quick`
only proves that the benches work. The committed copy of this file must come from the final idle
run; it is not committed yet.

## Final run (committed copy)
- Date: 2026-12-10, 10:54-11:03 IST; commit e5f0221e94a792da6b1f51bbce2ffcbbed2d847c.
- Machine: AMD Ryzen 7 5800HS with Radeon Graphics, 15.4 GB RAM, Windows 11 Home; rustc 1.95.0; criterion defaults (100 samples); idle machine, normal priority, no other build running.
- Full log: paper/data/logs/bench-final.log.
