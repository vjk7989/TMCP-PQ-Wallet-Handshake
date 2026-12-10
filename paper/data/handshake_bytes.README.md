# handshake_bytes.csv

Produced by `cargo run -p tmcp-eval --bin sizes` (run from the repository root), source
`crates/tmcp-eval/src/bin/sizes.rs`. Deterministic: fixed seeds, no timing. Columns: `tier`
(`lite`, `full`), `config`, `message`, `bytes`.

Configs: `classical` (X25519, Ed25519 keys); `hybrid_kem` (X25519 + ML-KEM-768, Ed25519 keys);
`hybrid_kem_composite` (hybrid KEM, and ML-DSA-65 + Ed25519 composite keys for the server, the
agent, the user, the CA and the registry).

Each size is `serde_json::to_vec` of the wire type (`Hello`, `ServerHello`, `FullHello`,
`FullServerHello`, `Finish`) of a handshake that the program completes (both sides verify). LITE
has no finish message, so it has no `finish` row. The server hello carries one tool record. The
FULL hello carries the agent certificate, the user certificate and one delegation token.

JSON writes every key, signature, `ek` and `ct` as hex, so each byte of FIPS 203/204 data is two
bytes on the wire. Expected deltas (checked by the unit tests of `sizes.rs`, exactly, member
names included):

- hybrid KEM: hello + 2 x 1184 (ek) + the `kem` and `ek_c` member names; server hello + 2 x 1088
  (ct) + the `kem` and `ct` member names; finish unchanged.
- composite keys: each public key + 2 x 1952, each signature + 2 x 3309 (3373 - 64), each
  certificate + the `alg` member.
