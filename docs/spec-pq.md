# TMCP-PQ v1 — delta to TMCP v1 (draft 1, 2026-12-06)

Base: `../tmcp/docs/spec.md` at commit 8e7f399 ("v1 §n" below). Everything that this file does not change stays as in v1.
Sources: `related-work.md`. Plan and rationale: `plan.md`.

## 1 Scope
- Two configurations, claimed separately. **Hybrid configuration**: the hybrid KEM (§3) with `ed25519` certificates (the default): it protects the session keys only against an attacker that is passive during the handshake and breaks X25519 before the session's `not_after`; it gives nothing against an attacker that recovers the long-term Ed25519 keys offline (it forges `sig_s` and `sig_c` and sits in the middle). **Full PQ configuration**: the hybrid KEM plus `mldsa65-ed25519` (§4) on every cert key from the trust anchor (registry/CA) down, because a cert follows its issuer's `alg`. Its claim rests on the joint-leak models (§9). The TLS layer under the transport is outside TMCP: the passive attacker of §3 sees the handshake only at a gateway that ends TLS, on a local/stdio transport, or on a classical TLS link.
- TMCP-PQ adds three optional features to v1: (1) a hybrid key exchange (§3), (2) hybrid signatures for cert keys (§4), (3) wallet step-up in FULL (§5). §6 is a host profile for Code Mode; it adds no wire member.
- `v` stays 1. A peer that sends none of the new members gets the v1 behaviour, byte for byte. The v1 transcript `T`, keys and test vectors do not change in that case (regression test in D1).
- The per-message path does not change (v1 §4): HMAC-SHA256, 256-bit keys, same members, same checks. No new member is added to an ordinary message; `tmcp.stepup` (§5.3) occurs only on a `tools/call` that needs it.

## 2 Encodings (adds to v1 §2)
- New typed-signature tag: `tmcp1/stepup` (step-up body, §5.3). It is never signed by a TMCP key; only a wallet signs it, through the chain encodings of §5.4.
- New HKDF `info` strings: `INFO_PQ_C2S` = `tmcp1pq c2s`, `INFO_PQ_S2C` = `tmcp1pq s2c`.
- KEM names: `x25519` (v1) and `x25519-mlkem768`. Order of strength: `x25519` < `x25519-mlkem768`.
- Signature algorithm names: `ed25519` (v1) and `mldsa65-ed25519` (§4).
- Sizes (FIPS 203 Table 3, FIPS 204 Table 2): ML-KEM-768 ek 1184 B, ct 1088 B, ss 32 B; seed form of dk 64 B. ML-DSA-65 pk 1952 B, sig 3309 B.

## 3 Hybrid key exchange (changes v1 §5)
### 3.1 Wire members
- `Hello` adds `kem` (optional, a list of KEM names in preference order) and `ek_c` (lowercase hex of the 1184-byte ML-KEM-768 encapsulation key).
  - `kem` absent means `["x25519"]`. A present `kem` is not empty, has no repeated name and contains only known names (`BadKemOffer`). `ek_c` is present if and only if `kem` contains `x25519-mlkem768` (`BadKemOffer`).
  - `epk_c` (X25519) stays required in every case.
- `ServerHello` adds `kem` (the chosen name) and, for the hybrid, `ct` (hex of the 1088-byte ciphertext). For `x25519` both members are absent, so the v1 server message is unchanged; a reply with an explicit `kem: "x25519"` is refused (`Malformed`), because that member would be outside `T`. A JSON `null` for any of the four members is read as absent (the signature covers the parsed value, v1 §2).
- The FULL wire types nest the LITE ones (v1 §5); the new members are in the nested `lite` objects.
### 3.2 Server (`respond`, `full_respond`)
After the v1 checks of `v`, the tier, `nc` and `epk_c`:
1. Form of `kem` and `ek_c` (`BadKemOffer`). The server supports both names, so it takes the first name of `kem`.
2. For the hybrid: `ek_c` has 1184 bytes and passes the FIPS 203 encapsulation-key check (modulus check; `BadEk`). Then `(ct, ss_mlkem) = ML-KEM-768.Encaps(ek_c)`. The modulus check accepts degenerate keys such as all zeros; such a key makes `ss_mlkem` public (t = 0, so m and `ss_mlkem` follow from `ct`), so that session has only X25519 security. Only the client can cause this, because `sig_s` binds `ek_c` to that client's own hello; the server cannot detect it.
3. X25519 as in v1 (`ss_x25519`, contributory check `WeakSecret`).
### 3.3 Transcript and keys
- `T = canon({hello, tier, ns, epk_s, hc, ht, ext, kem, ct})`. `ext` as in v1 (FULL only). `kem` and `ct` are present only for the hybrid. `hello` already holds `kem`, `ek_c` and `epk_c`, so `T` covers both public shares, the offer and the ciphertext. `h = H(T)`, `sid`, `sig_s` and `sig_c` are as in v1 over this `T`.
- Classical keys: as in v1.
- Hybrid keys: `ikm = ss_mlkem ‖ ss_x25519` (64 bytes, RFC 10024 order); `k_c2s = HKDF(salt = nc‖ns, ikm, info = INFO_PQ_C2S ‖ h)`, `k_s2c` with `INFO_PQ_S2C`. This is the SP 800-56C two-step combiner of SP 800-227 §4.6.2 with FixedInfo `info ‖ h`.
- The transcript binding (`ek`, `ct` in `T`, `h` in the KDF info) answers the PQXDH re-encapsulation issue and the ML-KEM misbinding of malformed keys (Schmieg); the client also stores the decapsulation key in its 64-byte seed form (d‖z), which avoids malformed expanded keys. The API drops the seed after `finish` returns; the prototype does not zeroize it (nor the composite private key).
- Assumptions: the extract step (HMAC-SHA256 keyed by the public salt `nc‖ns`) acts as a dual PRF in its message input, as RFC 9954 states for a similar concatenation; the ProVerif models treat it as a random oracle on the pair of secrets. No IND-CCA proof of the combiner is claimed (SP 800-227 §4.6.3). The form is the one SP 800-227 §4.6.2 approves (ML-KEM secret first, as the approved secret); the prototype uses no validated ML-KEM module.
### 3.4 Client (`finish`, `full_finish`)
Before the v1 step 6 (`sig_s`):
1. The chosen `kem` is in the offered list (`KemNotOffered`); a reply without `kem` means `x25519`.
2. For the hybrid: `ct` has 1088 bytes (`BadCt`); `ss_mlkem = Decaps(dk, ct)` (implicit rejection as in FIPS 203).
Then the v1 checks with the new `T`.
### 3.5 KEM pin
- The client stores the strongest KEM seen per `server_id`, next to the v1 tier pin. A reply with a weaker KEM from a pinned server: strict and prompt reject (`KemDowngrade`), permissive warns. Prompt does not ask. The check runs in `LiteClient::connect` / `FullHost::connect` after `finish`, as the tier pin. The pin is trust on first use: a classical reply to a hybrid offer from an unpinned server is accepted, so first contact has no downgrade protection. A downgrade is never silent: an entry point that returns no warnings to its caller reports a permissive downgrade as the error `KemDowngrade`; only an entry point that returns the warnings may continue (threat T4).

## 4 Hybrid signatures for cert keys (changes v1 §2, §3, §5)
- `CapabilityCert` and `IdentityCert` add an optional member `alg`: `ed25519` (default when absent) or `mldsa65-ed25519`. An unknown `alg` is `BadAlg`.
- For `mldsa65-ed25519`, `pk` = hex(mldsaPK ‖ edPK) (1952 + 32 bytes) and `id(pk)` is computed over these bytes. The id rule `id == id(pk)` (v1 §2) does not change.
- Composite signature (RFC 10073, id-MLDSA65-Ed25519-SHA512): for message `m` (the v1 typed bytes),
  `M' = "CompositeAlgorithmSignatures2025" ‖ Label ‖ len(ctx) ‖ ctx ‖ SHA-512(m)`, ctx empty;
  `sig = ML-DSA-65.Sign(skM, M', ctx = Label) ‖ Ed25519.Sign(skE, M')` (3309 + 64 = 3373 B).
  Verification checks both parts; either failure is `BadSignature`. `Label` = ASCII `COMPSIG-MLDSA65-Ed25519-SHA512` (RFC 10073 §6; checked against the RFC test vector in D3a).
- Rule: every signature made with a cert's key uses that cert's `alg`. So `sig_s` and the tool records follow the capability cert; `sig_c` follows the agent identity cert; the delegation token follows the user identity cert; a cert follows the `alg` of its issuer or registry key in the trust store.
- Not changed (measured only, plan §7 E3): validator votes, audit entries, Revoke, AnchorAudit, STH. Their keys are not cert keys.
- A composite key never signs with one of its parts alone. The Ed25519 half uses `verify_strict`, which rejects some signatures that the RFC 8032 verification equations permit; another RFC 10073 implementation may accept a signature that ours rejects.
- The evidence keys above stay Ed25519 by design: after offline recovery of long-term Ed25519 keys by a quantum attacker they can be forged retroactively, and they lose their evidential value (a MAC transcript is no third-party evidence). Composite keys for them are measured only.
- The RFC 10073 test vector comes from the lamps-wg repository (`draft-composite-sigs`, `src/testvectors.json`, commit f0627ab), not from the RFC text. The ACVP vectors (ML-KEM keyGen, encapsulation, decapsulation, ek check; ML-DSA-65 sigVer) show functional agreement; they are not a CAVP/CMVP validation.
- No two keys that the server compares share a component (RFC 10073 §3.1): a subject that shares the Ed25519 part (or, when both are composite, the ML-DSA part) with its issuer or registry key is `SelfSigned`; an agent cert that shares a component with the user cert is `SelfDelegation` (ADR-015).

## 5 Wallet step-up (FULL only; changes v1 §3, §5, §6)
### 5.1 Wallet link
- The user `IdentityCert` adds an optional member `wallet`: a CAIP-10 account id. It must match CAIP-10 and have the namespace `eip155` or `solana` (`UnsupportedChain`). For `eip155` the chain id must fit in a u64 (EIP-155 allows uint256; we accept this limit) and the address is stored as lowercase hex; a `solana` key must be a valid Ed25519 point that is not of small order. The registry signs it with the rest of the cert. How the registry checks control of the wallet is out of scope (a CAIP-122 sign-in is the expected way).
- A step-up (§5.2, §5.3) is valid only for the account in `wallet`. No `wallet` member: every step-up for that user fails (`NoWallet`).
### 5.2 Delegation step-up (reuses CAIP-122)
- `FullHello` adds an optional member `deleg_stepup = {type, issued_at, sig}`. It is in `ext` (v1 §5), so `sig_s` covers it.
- The wallet signs a CAIP-122 message in the text form of the namespace profile: ERC-4361 for `eip155` (address in EIP-55 form), the CAIP-122 solana text for `solana`. The message is not sent: both sides build it byte for byte from the values below, and the server checks the signature over its own rebuilt bytes (ADR-016). Its fields:
  - `domain` = the expected `server_id` (32 hex chars; a valid RFC 3986 reg-name); `uri` = `tmcp://` + `server_id`;
  - `address` and `chain-id` from `wallet`; `version` = 1;
  - `nonce` = hex(`nc`) (32 alphanumerics, ≥ 8 as ERC-4361 requires);
  - `issued-at` ≤ the server's `now`; `expiration-time` = the token `exp` (RFC 3339 UTC, `YYYY-MM-DDTHH:MM:SSZ`); a value at or after 10000-01-01T00:00:00Z (Unix 253402300800) cannot be written with a 4-digit year and is refused (`BadStepUp`);
  - `statement` = `Delegate TMCP tools to agent <agent_id>: <scope joined by ", ">`. The agent id and every scope name must be non-empty and use only characters that the ERC-4361 `statement` grammar allows, without the separator `,` and space (A-Z a-z 0-9 `- . _ ~ : / ? # [ ] @ ! $ & ' ( ) * + ; =`); otherwise no delegation step-up can be made (`BadStepUp`). No escaping is used here;
  - `resources` = [`urn:tmcp:deleg:` + hex(H(canon(token)))].
- `type` per profile: `eip191` (EOA), `eip1271` (contract wallet), `solana:ed25519` (raw bytes, as the CAIP-122 solana profile).
- The server rebuilds the message from the handshake, the token and `issued_at` (`issued_at` ≤ `now` and < token `exp`, else `BadStepUp`), then checks `sig` over the rebuilt bytes (§5.4; failure `BadStepUp`). Order: after the v1 token checks (v1 §5 step 4). A present `deleg_stepup` is checked even when the server does not require one. On success the server session takes the user cert's `wallet` for later call step-ups.
- When the server flag `require_deleg_stepup` (§5.5) is set and `deleg_stepup` is absent, `full_respond` fails with `StepUpRequired`.
- The delegation step-up approves the token, not a connection: its message binds the server, the token and `nc`, and `nc` is chosen by the agent, so `nc` gives no freshness. An agent that holds the token and the step-up (a compromised agent) can send both again in a later handshake with the same `nc`, and the server accepts it until the token expires. This replay is possible by design (A19); the approval is as long-lived as the v1 token itself.
- Limits (state in the paper): wallets that bind sign-in to a web origin (Phantom checks `domain` against the page host) may warn or refuse, because an MCP host has no web origin; we did not verify other wallets. The user sees a sign-in prompt, not a delegation of tools. On Solana a sign-in API builds the message in the wallet, while the prototype signs the host-built text bytes. How a host reaches a wallet (extension, wallet connection service, hardware) is out of scope. The prototype signs with software keys.
### 5.3 Call step-up (new body)
- A `tools/call` c2s message may carry `tmcp.stepup = {enc, nonce, exp, sig}`. It is inside `tmcp`, so the message MAC covers it.
- Signed body (never sent; both sides build it): `StepUp = {t: "tmcp1/stepup", account, chain, sid, ctx, server, tool, args, nonce, exp, text}`:
  - `account` = `wallet`; `chain` = its CAIP-2 part; `sid`, `ctx` = the session values; `server` = session `server_id`; `tool` = `params.name`; `args` = hex(H(canon(params.arguments))), where a missing `arguments` member counts as `{}` (a float is `Error::Float`, as v1); `nonce` 16 bytes hex; `exp` Unix seconds.
  - Consent scope: the signature binds the exact call; the user sees the tool name, the full server id, the first 16 hex characters of the argument hash and the expiry, not the arguments. This is tool-level consent that is blind to the arguments (a host that shows them is trusted). The host builds the body, so a compromised host or wallet is out of scope.
  - `text` = `TMCP step-up: allow tool "<tool>" on server <server>, arguments <args[0..16]>, until <exp as YYYY-MM-DDTHH:MM:SSZ>`, where `[0..16]` is the first 16 characters of the hex `args`, `server` is the whole `server_id` (32 hex characters, no prefix: an 8-character prefix could be ground for at about 2^32 work) and every character of `tool` and `server` outside printable ASCII (0x20-0x7E), and the double quote and the backslash, is written as `\u{XXXX}` (uppercase hex), so control, bidi and zero-width characters cannot change what the wallet shows. Deterministic, so the server rebuilds it; the wallet shows it.
- Server PEP order (after the v1 checks up to the scope and the PDP; `check_stepup` in `server.rs`): if the decision has `wallet_stepup`: `stepup` present (`StepUpRequired`); the user cert has a `wallet` (`NoWallet`); the members parse, `nonce` is 16 bytes of hex and `sig` is hex (`BadStepUp`); `enc` fits the `wallet` namespace (`BadStepUp`); `exp > now` (`StepUpExpired`); `exp ≤ now + 300` (the wallet check raises `StaleTimestamp`, which the server reports as `BadStepUp`); signature (§5.4, `BadStepUp`); then the replay state: the clock-stepped-back test and nonce not used before in this session (`StepUpReplay`). A step-up nonce is kept until its `exp`; at most 1000 are live per session (`WindowFull`). The server keeps the highest `now` it has seen in the session; a step-up checked at a lower `now` (the clock stepped back) is refused as `StepUpReplay` until the clock catches up, so a pruned nonce can never be accepted again while it is live. A failure is audited `deny`. The audit entry (v1 §7) of the call is written as in v1.
- A `stepup` on a call whose decision has no `wallet_stepup` is ignored (no error, no nonce burned).
### 5.4 Chain encodings (the only chain-specific part)
| `enc` | Namespace / account | Bytes the wallet signs | Server check |
|---|---|---|---|
| `eip712` | `eip155` EOA | EIP-712: domain `{name: "TMCP", version: "1", chainId}`; type `TmcpStepUp(string account,string sid,bytes32 ctx,string server,string tool,bytes32 args,bytes16 nonce,uint64 exp,string text)` (`account` = canonical CAIP-10 id, so an EIP-1271 signature cannot be replayed for another contract account, ADR-018) | secp256k1 recover (65-byte sig, low-s), address equals `account` |
| `eip1271` | `eip155` contract | same EIP-712 hash | `isValidSignature(hash, sig)` returns 0x1626ba7e, through a `ContractVerifier` that the server supplies (prototype: a mock in tests; cost not measured, ADR-017) |
| `sol-ocm1` | `solana` | off-chain message v1: `\xffsolana offchain` ‖ 0x01 ‖ 0x01 ‖ account key (32 B) ‖ content | Ed25519 `verify_strict` |
| `sol-raw` | `solana` | raw `signMessage` bytes: content prefixed by `TMCP step-up v1` and a newline | Ed25519 `verify_strict` |
- Solana content = `text` ‖ `\n` ‖ canon(StepUp). The delegation step-up (§5.2) uses the same verifiers with the CAIP-122 message bytes (`eip191` = ERC-191 personal message hash).
- EIP-1271 reads chain state. The `ContractVerifier` (an RPC endpoint in a deployment) is trusted; there are no state proofs. The step-up path is the only path that may wait for it.
- Wallet signatures are classical (secp256k1, Ed25519). Step-up adds a user-held key; it adds no post-quantum security.
### 5.5 Policy (adds to v1 §6)
- New obligation `wallet_stepup` next to `audit` and `user_confirm`. For a call, the server PEP enforces it as in §5.3.
- The delegation step-up is not a PDP decision (the PDP sees calls, not handshakes). A server configuration flag `require_deleg_stepup` (default false) makes `full_respond` require `deleg_stepup`.
- The host PEP does not check step-ups; it only obtains them from the wallet when the server policy (published with the records) says so. The prototype's host learns this from the error `StepUpRequired` and retries once with a step-up; so each stepped-up call costs one refused call, one `deny` audit entry, one more round trip and one wallet prompt. Only the server policy asks for a step-up (a user cannot ask for one on a server that does not); one approval covers one call, not a session.

## 6 Code Mode host profile (no wire change)
For agents that write code against a typed tool API in a sandbox (Cloudflare Code Mode and similar):
- CM1 Placement. The TMCP host (session keys, MACs, records, pins, PDP, taint, step-up) runs in the supervisor at the bindings. Generated code never holds a TMCP key or a step-up signature. Each binding call is one TMCP `tools/call`.
- CM2 Stubs from verified records. The host generates the typed API only from tool definitions that passed `check_tool` (v1 §3). A definition with `RecordMismatch`, `DefHashChanged` (also under Permissive), or any warning from `check_tool` never becomes a stub; with no record, Strict refuses, Prompt asks, Permissive pins. CM2 reuses the v1 record check; it stops substitution and silent change, not a poisoned description that the registered server signed itself.
- CM3 Taint stays as in v1. The host cannot see data flow between calls inside generated code. The v1 host already labels every later call with the labels of all results it has read (v1 §5 cross-server rule, §6 PDP), not per call, so the rule is conservative in Code Mode without change: every later call carries the labels of all results read through this host. It is tested, not proved, and covers only flows through TMCP calls of one host, in one host lifetime, with an honest host and honest record output levels. After one secret read, Strict blocks every later cross-server call and Prompt asks for each. TMCP-PQ adds no taint mechanism (ADR-014).
- CM4 Step-up binds the generated call. When a call needs `wallet_stepup`, the binding stops the run until the wallet signs the step-up for that exact `tool` and `args`. The signature covers the exact call that the code makes, not what the model said it would do; whether the user understood the arguments is out of scope. The Code Mode prototype is a scripted Rust harness (constant arguments, no JavaScript sandbox, no model): it tests host mediation only.
- CM5 Limit. With server-side Code Mode (an `execute` tool, plus `search`), TMCP pins and authorizes only `execute`, not the API behind it.

## 7 New errors
`BadKemOffer`, `BadEk`, `BadCt`, `KemNotOffered`, `KemDowngrade`, `BadAlg`, `UnsupportedChain`, `NoWallet`, `StepUpRequired`, `BadStepUp`, `StepUpExpired`, `StepUpReplay`.

## 8 Threats added to v1 §9 (expected: v1 FULL / TMCP-PQ FULL)
| # | Scenario | Mechanism | v1 | PQ |
|---|---|---|---|---|
| A12 | Recorded handshake, X25519 broken later (oracle), forged MAC in a live session | hybrid KEM | pass | block |
| A13 | KEM downgrade on a pinned server, strict or prompt mode (offer stripped or agent reconfigured) | offer in T + KEM pin | n/a | block |
| A13p | KEM downgrade on a pinned server, permissive mode (offer stripped or agent reconfigured) | offer in T + KEM pin | n/a | flag |
| A14 | Step-up replay: other sid, other call, other args, expired | StepUp body binding + nonce + exp | n/a | block |
| A15 | Cross-chain or cross-encoding replay (chainId changed; Solana message reused) | CAIP-2 in body, EIP-712 domain chainId, off-chain prefix | n/a | block |
| A16 | Code Mode run reads a secret result from server A, then calls server B | v1 accumulated labels at the binding | block | block |
| A17 | Rug-pulled definition offered as a stub (v1 column: a Code Mode API built from the raw tools/list, without CM2) | CM2 | pass | block |
| A18 | Forged handshake signature after offline recovery of the server's long-term Ed25519 key | `mldsa65-ed25519` | pass | block |
| A19 | Delegation step-up replayed by a compromised agent in a later handshake with the same token | none (approves the token for its lifetime) | n/a | pass |

Notes on §8: the A12 PQ row is a key-dependence check (the derived key depends on `ss_mlkem`), not an attack on the KEM. A16 has constant scripted arguments: it shows that any call on B after a secret read is blocked, not that A's result passed to B is. The A17 v1 column is a plain MCP client; the v1 pin catches the classic re-signed rug pull. A14 runs at the server, not through the Code Mode harness. A18 means a compromise of the Ed25519 key (offline recovery, T3).

## 9 Properties to prove (ProVerif, plan §8)
- P4 (LITE-PQ) and P5 (FULL-PQ): v1 P1/P2 queries hold (a) when the attacker gets every X25519 secret (DH broken), and (b) separately when it gets every ML-KEM decapsulation key; key secrecy fails when both leak (sanity mutant). Mutants: `ct` out of `T`; KEM offer out of `T` (expect a downgrade trace).
- P6 (step-up): `ServerAcceptCall(sid, tool, args) ∧ needs_stepup ⇒ WalletSigned(account, sid, tool, args, nonce)`, injective on the nonce. Mutants: drop `sid`, drop `args`, drop `chain`.
- A18, joint leak (the quantum attacker): with every X25519 secret and every Ed25519 key public, the v1 queries and KEM agreement hold with composite certs and signatures (`lite_pq_sig_dhleak.pv`; FULL with composite server, agent, user certs, `sig_c` and delegation: `full_pq_sig_dhleak.pv`); the Ed25519-only mutant under the same leak gives a man in the middle. Other direction: ML-DSA keys leaked, Ed25519 intact (`lite_pq_sig_mlleak.pv`).
- P6 nonce cache: the model takes two calls of a session as one input and checks call 2 against the nonce of call 1; a table encoding (get/insert are not atomic) and sequential inputs cannot be proved in ProVerif 2.05. The query covers sessions of at most two accepted calls and assumes an atomic cache. The injective queries say every acceptance has its own wallet signature; they do not prove the implementation's cache. The signed bytes of the four encodings are assumed injective and pairwise disjoint (one abstract wallet signature).
- Not modelled: the timestamp window, expiry, wallet UI, EIP-1271 chain state, taint labels (tests only), the delegation step-up, the FULL tier and tool-record hash in `T`, the composite prefix/label/pre-hash, the TLS layer under the transport.
