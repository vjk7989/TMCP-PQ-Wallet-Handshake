# attacks_pq.csv

Attacks A12..A19 of spec-pq §8 (A13 is run twice, as A13 and A13p), each run against a v1 configuration and the TMCP-PQ
configuration. Produced by `cargo run -p tmcp-eval --bin attacks_pq` (from the repository root),
source `crates/tmcp-eval/src/scenarios_pq.rs`. Deterministic: seeded keys and RNGs, no timing.
`crates/tmcp-eval/tests/spec_pq_table.rs` checks that the file equals a fresh run and that its
ids, scenario and mechanism texts and outcomes equal the spec-pq §8 table.

Columns: `id`, `scenario`, `mechanism` (the §8 texts), `config` (`v1`, `pq`), `outcome`, `evidence`.
Outcomes: `block` (the exact expected error occurred), `pass` (the attack got through), `flag`
(accepted with a warning or question), `n/a` (the defence does not exist in that configuration;
evidence `-`). Any other error makes the run panic instead of counting as a defence. Every
`block` has a control with the same message construction that is accepted.

What each row runs (all against the real handshake, session, host and server code):

- A12: the attacker is given the ephemeral X25519 secret of a recorded LITE handshake (an
  oracle for "X25519 broken later"), recomputes the transcript hash from the wire and the
  client-to-server key with the real HKDF derivations, MACs a forged `tools/call` and sends it
  to the server session. v1: the key is right and the forgery opens. Hybrid: the ML-KEM secret
  is missing (the attacker guesses zeros) and the session returns `BadMac`. The `pq` row is a
  sanity check that the derived key depends on `ss_mlkem`: with the ML-KEM secret too (both
  broken, spec-pq §9 sanity case) the same construction opens. It is not an attack on the
  hybrid KEM itself (no argument about the KEM's security is made here).
- A13 and A13p: against a client pinned to `x25519-mlkem768`: the offer stripped in transit
  gives `BadSignature` (the offer is in `T`); a classical reply after the hybrid session (agent
  reconfigured to offer x25519) through the v1 `connect` gives `KemDowngrade`. A13 covers
  strict and prompt (no question asked): `block`. A13p covers permissive: the stripped offer is
  blocked, the classical reply is accepted with a `Warning::KemDowngrade` (never silent), so the
  row is `flag`. v1: a v1 client has no KEM pin to downgrade (`n/a`).
- A14: a wallet step-up (EIP-712) for one call is replayed on another session, another tool,
  other arguments, after its expiry (`exp = now`) and a second time on a fresh message:
  `BadStepUp`, `BadStepUp`, `BadStepUp`, `StepUpExpired`, `StepUpReplay`. The server is a real
  `FullServer` behind a PDP that asks `wallet_stepup`; the handler ran once (the control).
- A15: a step-up signed for the account on chain 1 on a session whose wallet is the same
  address on chain 10; a `sol-raw` signature presented as `sol-ocm1` and the reverse; a
  step-up approved by the owner key of EIP-1271 smart account X presented to a session whose
  wallet is account Y (ADR-018). The mock verifier is owner-checked: for any address it accepts
  any digest whose recovered signer is the shared owner key. The step-up names account X in the
  signed body, so the digest the server rebuilds for Y differs: `BadStepUp`. All four are
  `BadStepUp`. A unit test computes the digest before ADR-018 (`TmcpStepUp` without `account`),
  which is the same for X and Y, and shows the mock then accepts the signature for Y.
- A16: Code Mode run, A's result labelled `secret`, then a call on B. The v1 host PDP refuses
  the call (`HostError::Blocked`); B's handler never runs and the wallet is never asked. The
  `v1` row makes the two calls directly through the v1 host, the `pq` row through
  `codemode::run`; both block, so Code Mode does not weaken v1.
- A17: a rug-pulled definition. `v1`: a Code Mode that builds its API from the server's
  `tools/list` as sent (no CM2) offers the changed description (`pass`). `pq`: `stub_tools`
  offers none of the listed definitions (`RecordMismatch`) and offers the signed one (control).
- A18: the attacker holds the server's Ed25519 secret key and answers the client hello as a man
  in the middle, signing `sig_s` over the real transcript. v1 (`ed25519` cert): accepted. PQ
  (`mldsa65-ed25519` cert): an Ed25519 signature and a composite signature with the server's
  Ed25519 half and an ML-DSA half of the attacker's own key both give `BadSignature`; the honest
  composite signature is accepted (control).
- A19: the user's wallet signs the delegation step-up (`eip191`) for one handshake; the server
  requires it. A compromised agent keeps the token and the step-up and, in a later handshake
  with a fresh ephemeral key but the same `nc`, sends both again. The server rebuilds the same
  message and accepts (`pass`): the step-up approves the token for its lifetime and `nc` is
  agent-chosen, so it gives no freshness. With another `nc` the signature fails (`BadStepUp`).
  v1 has no delegation step-up (`n/a`).

Limits: A12 uses the LITE handshake (the FULL one derives its keys the same way). A14 and A15
mount the replay at the server PEP with sealed messages; the wallet UI and chain state are not
modelled.
