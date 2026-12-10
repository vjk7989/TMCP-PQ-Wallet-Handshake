# TMCP-PQ architecture decisions (append-only)

## ADR-001 Separate paper and repo (2026-12-06)
Context: the user asked for post-quantum crypto and wallet signing on top of TMCP v1. Paper 1 is finished and under review (ICBC 2027).
Decision: a second paper and a new repo `research/tmcp-pq`. `research/tmcp` stays read-only; the prototype starts from a copy of its crates at commit 8e7f399 (phase D0).
Consequences: paper 1 is not changed. Paper 2 must cite paper 1 per the venue's anonymity rules.

## ADR-002 Scope agreed with the user (2026-12-06)
Decision: arXiv first, then a venue. Hybrid signatures for handshake signatures and certificates only; other signed types measured only. Wallet step-up chain-agnostic (eip155 with EIP-712 and EIP-1271; solana). Code Mode profile included.
Consequences: see docs/plan.md §1-§2 for goals and non-goals.

## ADR-003 Handshake-only post-quantum (proposed, 2026-12-06)
Context: per-message MACs are HMAC-SHA256 with 256-bit keys; a quantum attacker gets at most a square-root speedup on them.
Decision: PQ only in the handshake (hybrid X25519 + ML-KEM-768) and optionally in handshake signatures. No PQ per-message cost.
Consequences: TMCP has no payload encryption, so the KEM protects MAC keys (integrity), not content. The paper states this (plan §3 T1, Q5).
Status update (2026-12-10): accepted. ADR-005 already moved it to accepted; the paper states the HMAC-SHA256 key-size argument (generic bound about 2^128) in the limitations section.

## ADR-004 Reuse wallet standards; define only the call step-up (proposed, 2026-12-06)
Decision: CAIP-2/CAIP-10 ids; delegation step-up as a CAIP-122 message; one new `tmcp1/stepup` body for a single tool call, with per-namespace signing profiles (EIP-712 / EIP-1271 for eip155, off-chain message v1 for solana).
Consequences: only the call body and the profile table are new. Wallet signatures are classical, not PQ.

## ADR-005 User answers to plan §11 (2026-12-06)
Decision: (Q5) integrity framing for the hybrid KEM, no payload encryption; (Q2) delegation step-up via CAIP-122, call step-up via one `tmcp1/stepup` body with eip155 and solana profiles; (Q3) Code Mode shown with a Rust replay harness, no JavaScript runtime; (Q4) arXiv first, ACNS 2027 cycle 2 (21 Jan 2027) as a stretch goal if prototype and proofs are green by about 10 Jan 2027.
Consequences: ADR-003 and ADR-004 move from proposed to accepted. No download is needed for Code Mode.

## ADR-006 Hybrid KEM combiner: HKDF over ss_mlkem ‖ ss_x25519 with transcript binding (2026-12-06)
Context: R1 found RFC 10024 (X25519MLKEM768, Standards Track, Aug 2026), RFC 9954 (concatenation, Jul 2026) and SP 800-227 §4.6.2 (56C two-step combiner approved when one part is an approved KEM). X-Wing is an individual draft; its Rust crate targets draft -06 and is unaudited.
Decision: ikm = ss_mlkem ‖ ss_x25519 into the v1 HKDF; info carries h = H(T), and T covers kem, ek_c (in hello) and ct. Not X-Wing.
Consequences: one more HKDF input only; the transcript binding answers the PQXDH re-encapsulation and ML-KEM misbinding issues; the client keeps dk as its seed.

## ADR-007 Hybrid signatures follow the cert key (2026-12-06)
Context: the scope (ADR-002) puts hybrid signatures on certificates and handshake signatures. Tool records and the delegation are signed by the same cert keys; RFC 10073 composites must not sign with one part alone.
Decision: a cert member `alg` (ed25519 | mldsa65-ed25519, RFC 10073 construction); every signature made with that cert's key uses its alg. Validator, logger and translog keys stay Ed25519 and are measured only.
Consequences: tool records and delegations grow by 3309 B when the composite is used; ledger stays unchanged in code.

## ADR-008 Crates (2026-12-06, confirm in D0)
Decision: libcrux-ml-kem and libcrux-ml-dsa (hax/F* verified parts; pin a version with the 2026 RustSec fixes for ml-dsa); RustCrypto ml-kem/ml-dsa only as dev-dependencies for cross-checks; k256 + alloy-sol-types for eip155; revm as a dev-dependency for EIP-1271 tests with hand-written bytecode; keep the v1 dalek 2.x crates. Not used: x-wing, cacaos (archived), aws-lc-rs (C toolchain).
Consequences: no download over 100 MB; MSRV follows libcrux (1.95 per its README) and revm (1.91); the workspace Rust 1.95/1.96 fits.

## ADR-009 Solana step-up accepts two encodings (2026-12-06)
Context: the off-chain message v1 (sRFC 38) is the safe encoding, but no wallet is documented to ship `solana:signOffchainMessage` yet; the CAIP-122 solana profile signs raw bytes.
Decision: `sol-ocm1` (preferred) and `sol-raw` (raw signMessage with a fixed `TMCP step-up v1` prefix). The step-up names the encoding.
Consequences: the paper must argue that `sol-raw` bytes cannot be a valid transaction or another app's message (A15); revisit when wallets ship v1.

## ADR-010 Delegation step-up by server flag, not by PDP (2026-12-06)
Decision: `require_deleg_stepup` server flag; the PDP obligation `wallet_stepup` is for calls only.
Consequences: no PDP change for handshakes (v1 PDP sees only tools/call).

## ADR-011 RUSTSEC-2026-0620 (curve25519-dalek AVX-512) does not apply (2026-12-06)
Context: cargo audit reports RUSTSEC-2026-0620 for curve25519-dalek 4.1.3 (inherited from TMCP v1). The advisory says 4.0.0-4.1.3 use the faulty AVX-512 backend only when compiled with nightly; the workaround is "compile on stable".
Decision: keep the v1 dalek 2.x crates; ignore the advisory in audit.toml with this reason. The workspace builds on stable 1.95.
Consequences: paper 1 (research/tmcp) has the same dependency and the same non-applicability; tell the user. Revisit if a nightly build or dalek 3.x is adopted.

## ADR-012 Pre-wired TMCP-PQ modules and constants (2026-12-06)
Decision: the orchestrator adds the dependencies (libcrux-ml-kem/ml-dsa =0.0.12, k256 0.14, sha3 0.12, bs58 0.5), the module slots kem.rs, composite.rs, wallet.rs, the new core errors and the constants TAG_STEPUP, INFO_PQ_C2S, INFO_PQ_S2C before developers start, so parallel sub-tasks touch disjoint files. RustCrypto ml-kem/ml-dsa are not added: NIST ACVP and RFC 10073 vectors give the cross-check (supersedes that part of ADR-008).
Status update (2026-12-10): accepted. The modules kem.rs, composite.rs and wallet.rs and the constants exist in the workspace.

## ADR-013 LITE client identity under an X25519 break is the pair (epk_c, ek_c) (2026-12-06)
Context: P4 (proofs/lite_pq_dhleak.pv) showed that the v1 LITE query `ServerAccept(..,e) ∧ HonestEpk(e) ⇒ ClientSend` is false when X25519 is broken: the attacker reuses an honest epk_c with its own ek_c, knows both secrets and forges the client MAC. No honest client takes part in that session (its hello and T differ); epk_c alone just stops naming a client.
Decision: in the PQ models the marker is the pair (epk_c, ek_c); the query is true under the DH leak and under the KEM leak. The literal v1 form is kept as mutants/lite_pq_dhleak_epk_only.pv (false).
Consequences: the paper states this as a finding about anonymous-client LITE under a classical break. No code change: T already covers both shares.

## ADR-014 No new taint mechanism for Code Mode (2026-12-06)
Context: the plan proposed "run-level taint" for Code Mode (labels accumulated per run of generated code). Reading the v1 host (crates/tmcp-proto/src/full/client.rs, `FullHost.results`) shows that the host already accumulates the labels of every result it reads, for its whole lifetime, and attaches them to every later call. That is coarser than run-level taint and stays sound when generated code chains calls the host cannot see.
Decision: drop run-level taint and its precision experiment (E6). The Code Mode profile is CM1 placement at the bindings, CM2 stubs only from verified records, CM4 step-up bound to the exact generated call, plus the statement that v1 labels hold unchanged.
Consequences: spec-pq §6, plan §5.4/§7 and the outline (C5, Fig. 6) are updated. A16 tests the v1 rule in a Code Mode run. The paper must not present taint as a TMCP-PQ contribution.

## ADR-015 Agent and user certs must not share a key component (2026-12-06)
Context: the D3b-proto test writer showed that a composite agent cert whose Ed25519 (or ML-DSA) part equals the user cert's key passes every cert check, and a valid delegation then completes the FULL handshake. RFC 10073 §3.1/§5.3 forbid reusing component keys; here it also hides a self-delegation from the `to == from` id check.
Decision: full_respond refuses such a pair with `SelfDelegation`, after the cert checks and before the delegation signature. `VerifyingKey::shares_component` becomes public for this.
Consequences: spec-pq §4 states the rule. The registry/issuer reuse check (D3b-core F1) and this check together cover every cert pair the server compares.

## ADR-016 Delegation step-up: rebuild the CAIP-122 message, do not parse it (2026-12-06)
Context: spec-pq §5.2 first said the server parses the CAIP-122 text and compares fields. Every field except issued-at is fixed by the handshake and the token.
Decision: the wire carries `{type, issued_at, sig}`; both sides build the ERC-4361 / CAIP-122 Solana text deterministically and the server verifies the signature over its rebuilt bytes. No text parser.
Consequences: no parser attack surface; a wallet that reformats the message (other line breaks, a different address case) makes the signature fail closed. ERC-4361 requires the EIP-55 address form, so the builder implements EIP-55.

## ADR-017 No in-process EVM for EIP-1271 timing (2026-12-06)
Context: plan §7 E4 proposed timing EIP-1271 through revm with hand-written bytecode. In a deployment the cost of EIP-1271 is one `eth_call` to an RPC endpoint (network round trip plus chain state), which an in-process EVM does not represent; revm is also a large build on a nearly full disk.
Decision: no revm. The EIP-1271 path is tested with a mock ContractVerifier (D7a, D8); the paper reports its cost as one eth_call to a trusted RPC endpoint and does not measure it. Supersedes the revm part of ADR-008.
Consequences: E4 measures EIP-712 + recover, EIP-191 + recover, Solana ocm1 and raw Ed25519 verification only.

## ADR-018 The EIP-712 step-up type binds the account (2026-12-06)
Context: the D8 test writer found that `TmcpStepUp` (EIP-712) does not contain the account. For an EOA this is harmless (the server recovers the signer and compares it with the cert wallet). For EIP-1271 the contract checks only `isValidSignature(hash, sig)`: two smart accounts with the same owner key would accept the same step-up (cross-account replay, the problem ERC-7739 addresses).
Decision: add `string account` (the canonical CAIP-10 account id) as the first member of `TmcpStepUp`. The Solana encodings already carry the account in the canonical body. Done as sub-task F18 after D7b merges (wallet.rs).
Consequences: spec-pq §5.4 type string changes; the type-hash and layout tests change; A15 gains a cross-account case.

## ADR-019 serde_json 1.0.157 and serde 1.0.230 (2026-12-10)
Context: cargo audit (2026-12-10) reports RUSTSEC-2026-0649, -0650, -0659 for serde_json 1.0.154 (RawValue validation skip, stack overflow on untrusted input, non-UTF-8 error text), patched in >= 1.0.157, and serde 1.0.229 is yanked. TMCP parses untrusted JSON on every message, so -0650 applies in principle.
Decision: `cargo update -p serde_json --precise 1.0.157` and `cargo update -p serde` (1.0.230), done on the d7b branch before its merge.
Consequences: paper 1 (research/tmcp) pins the same serde_json 1.0.154 and needs the same bump; tell the user. No API change; the full gate re-runs.

## ADR-020 Review round 1 and final audit: resolutions (2026-12-10)
Context: review round 1 (cryptographer, PQ specialist, AI researcher; `docs/review-round1.md`) and a final devil's-advocate audit by a fresh-context agent (`docs/audit-final.md`) found text and framing errors in a result that the audit otherwise verified (counts, numbers, mutants, limits).
Decision: accept every finding. Round 1 split the headline into the hybrid configuration (passive attacker) and the full PQ configuration (composite keys on every certificate, joint-leak models), added models and checks (RP), code and test changes (RC), and a rewrite of the paper (RW). The final audit adds sub-task FX: cite TMCP v1 by DOI and build a named and an anonymous paper from one source; count 117 queries in 14 models (95 new, 22 v1) and call `smoke.pv` a tool check; state the nonce check-and-insert as one `&mut self` method, not a mutex; list the trusted base (host, wallet, CA or registry key, EIP-1271 RPC endpoint, Code Mode sandbox isolation); argue transcript binding against MAL-BIND and the leak timing; argue the composite-to-Ed25519 downgrade through key identifiers and state the migration risk; no internal ADR numbers in the paper; short abstract sentences and STE-checked acknowledgment; abstract-only caveats; Cremers et al. is a CCS 2024 paper; IR 8547 quote in the ledger; title says "Protection".
Consequences: the paper no longer claims a mutex; the paper never cites an ADR number; the public release builds `main-named.tex` with the artifact link and the anonymous build says the artifact is available on request. Not done in FX: a gate re-run on the final tree with the ProVerif version in the log (heavy job, left to the orchestrator); the repository link returned HTTP 404 on 2026-12-10, so it is not yet public. Venue format (LNCS) is out of scope for the public release.
