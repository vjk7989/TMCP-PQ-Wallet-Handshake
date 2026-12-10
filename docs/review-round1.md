# Review round 1 (2026-12-10): findings and dispositions

Reports: G:/pavii-ade/.cache/reports/tmcp-pq-review-{pq,ai}.md; the cryptographer returned its report in its message (it may not write report files); its findings C1, M1-M11 and minors 1-12 are dispositioned below under the same numbers.

## Decision on the headline (crypto C1, PQ C1, crypto M1)
The paper separates two configurations and claims only what each gives:
- **hybrid KEM, Ed25519 certs**: protects session keys against an attacker that is passive during the handshake and breaks X25519 before the session's not_after; gives nothing against a quantum attacker that recovers long-term Ed25519 keys offline (it can forge sig_s/sig_c and sit in the middle).
- **full PQ configuration** = hybrid KEM + `mldsa65-ed25519` on every cert key from the trust anchor down: the new joint-leak models (X25519 secrets AND all Ed25519 keys leaked) must prove the v1 queries; a mutant with Ed25519-only certs under the joint leak must show the attack.
T3 is renamed "offline recovery of long-term Ed25519 keys". Evidence keys (audit, ledger votes, STH, Revoke) stay Ed25519 by design and are open to retroactive forgery by a future quantum attacker: stated. The "old transcripts as evidence" argument is dropped (MACs give no non-repudiation). The TLS layer underneath is named (attacker position: TLS-terminating gateway, local/stdio transport, or classical TLS).

## Sub-task RP (proofs; files under proofs/ only)
1. lite_pq_sig_dhleak.pv: composite server cert + composite issuer, leak all X25519 secrets AND both Ed25519 keys; all queries true. Mutant: ML-DSA half unchecked → false. Mutant: Ed25519-only certs under the joint leak → server authentication / key secrecy false (the MITM).
2. full_pq_sig_dhleak.pv: FULL with composite server, agent, user certs, composite sig_c and delegation; joint leak; v1 FULL queries + KEM agreement true. Mutant: agent Ed25519-only → false.
3. lite_pq_sig_mlleak.pv (other direction): leak the ML-DSA keys, Ed25519 intact → all true.
4. stepup.pv: replicate the call receiver inside a session and model the nonce cache (table + check); mutant stepup_no_nonce_check → false.
5. Run all models + all checkers on the final commit and commit the log under proofs/logs/ (crypto M11).

## Sub-task RC (code, tests, data)
1. stub_tools keeps only definitions that `check_tool` accepts WITHOUT a warning (AI M3/M4: Permissive kept a changed definition silently); test first.
2. Step-up `text()` shows the full 32-hex server id (crypto M6: 8-hex prefix grindable at about 2^32). Spec + tests.
3. A15 cross-account EIP-1271 with a realistic mock (accept for any address any digest signed by the shared owner key); a test variant that computes the pre-ADR-018 digest (no account) shows the replay passes (crypto M3).
4. A13 split: strict/prompt = block; permissive = flag (PQ M10, AI M11). spec-pq §8 table updated.
5. New row A19: delegation step-up replayed by a compromised agent in a later handshake with the same token → pass by design (it approves the token for its lifetime, like the v1 token itself; nc gives no freshness) (crypto M2). spec §5.2 states it.
6. ACVP vectors: ML-KEM encapsulation KAT (encapDecap, function encapsulation) and ML-DSA-65 sigVer cases from the downloaded ACVP files (PQ M6).
7. spec-pq §5.3 check order aligned with the code (crypto minor 7).
8. attacks_pq.README: A12 PQ row described as a sanity check that the key depends on ss_mlkem (crypto minor 8).

## Sub-task RW (paper + spec text; after RP and RC)
Reframe per the headline decision. Plus: TCB = host + wallet (AI C2); "binds the exact call cryptographically; the user sees tool name, full server id, argument-hash prefix and expiry, not the arguments" — tool-level consent, blind to arguments (AI C1, crypto M6); Code Mode prototype is a scripted Rust harness, A16 arguments are constant (AI C3, M1, M2); A17 baseline is a plain MCP client and the classic re-signed rug pull is v1's pin (AI M3/M4); A14 not via the harness (AI M7); limitations: only the server triggers step-up, approval fatigue, wallet connectivity, origin checks (Phantom; MetaMask only if an S source is found), MCP spec 2025-11-25 cited (paper 1 entry, verify), registered-publisher poisoning out of scope (AI M5, M8, M9, M12); A15 coverage reworded + encodings injective and pairwise disjoint as a model assumption (crypto M4); Solana: ocm1 argued via the reserved version 127 (S row); "as a transaction" dropped for sol-raw and the delegation text (crypto M5, AI M10); P6 injectivity wording (crypto M7, after RP); five vacuous mutants disclosed with explanations (crypto M8); combiner assumption = HMAC-SHA256 as random oracle / dual-PRF as RFC 9954 (crypto M9); H3b/H4/H5 marked pending until the idle run (crypto M10); library assurance paragraph (libcrux =0.0.12, verified scope, advisories, not CMVP, seed not zeroized) (PQ M5); vector provenance (lamps-wg repo commit f0627ab) (PQ M7); SP 800-227 "follows the form approved by" (PQ M8, crypto minor 11); degenerate ek = ML-KEM secret public, X25519-only session (PQ M9); ADR-013 presented as naming an anonymous client (crypto minor 2); KEM pin is TOFU, non-injective KEM agreement query (minor 3); abstract: 66 new queries in 8 models (+22 v1), drop the per-message-signature straw man (minor 9); Solana signIn vs signMessage limitation (minor 10); FULL T abstraction (tier, ht) listed (minor 12); seed "drops" wording (minor 5); not-SUF-CMA one-line argument (minor 6); remaining PQ minors (HMAC adequacy sentence, RFC 9954 "a similar", verify_strict interop, misplaced cite problem.tex:11-12).
