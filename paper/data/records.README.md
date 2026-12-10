# records.csv

Produced by `cargo run -p tmcp-eval --bin sizes` (run from the repository root), source
`crates/tmcp-eval/src/bin/sizes.rs`. Deterministic: fixed seeds, no timing. Columns: `record`,
`alg` (`ed25519`, `mldsa65-ed25519`), `n` and `quorum` (ledger rows only, else `-`), `bytes`.

- `capability_cert`, `identity_cert` (an agent certificate), `tool_record`, `delegation_token`:
  length of the canonical JSON (`canon`) of the signed record, `sig` included. All keys of a row
  (subject, issuer or registry, signer) have the row's algorithm; `pk` and `sig` are hex.
- `vote_signature`: bytes of one ledger vote signature, measured on a real signature.
- `block_votes_signature_bytes`: quorum x measured signature bytes, where quorum = 2f + 1 for
  N = 3f + 1 (`ValidatorSet::quorum`).
- `block_votes_json_bytes`: length of the JSON `votes` list of a block with the quorum of votes
  (`[index,"hex signature"]` each), built with signatures of the measured size.

The ledger is NOT implemented with composite signatures: the composite rows are measured sizes
of composite signatures (over the canonical header) placed in the vote list, not a protocol run.
