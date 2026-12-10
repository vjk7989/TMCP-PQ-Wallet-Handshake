# pq_cost.csv

Verify, sign and KEM time of the post-quantum primitives and the wallet step-up checks (E4).
Benches (criterion group `pq_cost`, `crates/tmcp-eval/benches/pq_cost.rs`): `stepup_eip712`,
`stepup_sol-ocm1`, `stepup_sol-raw`, `delegation_eip191`, `composite_verify`, `ed25519_verify`,
`composite_sign`, `kem_encaps`, `kem_decaps`. EIP-1271 is not measured (ADR-017).

Commands, from the repository root, in this order:

```
cargo bench -p tmcp-eval --bench pq_cost
cargo bench -p tmcp-eval --bench msg_overhead
cargo run -p tmcp-eval --bin bench2csv
```

`bench2csv` reads `$CARGO_TARGET_DIR/criterion` (default `target/criterion`) and needs both
benches (it also writes `msg_overhead_pq.csv`). Columns: `bench,median_ns,ci_low_ns,ci_high_ns`
(median and its 95 % confidence interval). It refuses a median or bound that is not finite or not
above 0. `kem_decaps` includes deriving the ML-KEM key pair from the seed, as the API does.

Final numbers need an idle machine (no other load, same machine as paper 1). A run with `--quick`
only proves that the benches work. The committed copy of this file must come from the final idle
run; it is not committed yet.

## Final run (committed copy)
- Date: 2026-12-10, 10:54-11:03 IST; commit e5f0221e94a792da6b1f51bbce2ffcbbed2d847c.
- Machine: AMD Ryzen 7 5800HS with Radeon Graphics, 15.4 GB RAM, Windows 11 Home; rustc 1.95.0; criterion defaults (100 samples); idle machine, normal priority, no other build running.
- Full log: paper/data/logs/bench-final.log.
