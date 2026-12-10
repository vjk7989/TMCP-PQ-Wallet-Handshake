# TMCP v1 — Tiered Secure Model Context Protocol

## 1 Scope
TMCP adds a `tmcp` object to MCP JSON-RPC 2.0 messages. LITE is backward compatible: a legacy peer ignores the object. FULL is LITE plus identity, context, policy, taint and audit. The ledger holds data that is not on the hot path. No message waits for consensus. TMCP does not encrypt the payload: the transport (stdio, TLS) gives confidentiality. Every check that depends on time takes `now: u64` (Unix seconds). The ledger clients take no `now` and do not check time.

## 2 Encodings
- Canonical JSON (`canon`) is NOT RFC 8785 (JCS). Keys are sorted at every depth by their UTF-8 bytes (code point order). JCS sorts by UTF-16 code units; the two orders differ only between U+E000..U+FFFF and the supplementary planes. Output is compact. Escaping and whitespace are as in JCS.
- Numbers must be integers. `canon` writes them exactly over the whole i64/u64 range. JCS treats every number as an IEEE 754 double. An integer above 2^53 in magnitude that is not exactly a double is written as its nearest double. `canon` writes it exactly. Any other number is an error (`Error::Float`). Signed fields contain no floats.
- A MAC or signature over `canon(v)` covers the parsed value, not the received bytes. Whitespace and key order are not authenticated. `parse_strict` rejects a repeated object key; `Session::open` uses it.
- Bytes are lowercase hex. `from_hex` accepts only `0-9a-f` and an even length. Hash `H` = SHA-256.
- `id(pk)` = hex(H(pk)[0..16]), a 32-char identity code. 128 bits give about 2^64 collision resistance and about 2^128 second-preimage resistance for one target. Cert checks require `id == id(pk)`.
- Typed signature bodies: `typed_bytes(v, tag)` = `canon(v)` without its `sig` member and with `"t": tag` added. It fails (`NotObject`, `TagPresent`) if `v` is not an object or already has a `t` member. Tags (`TAG_*` in `tmcp-core/src/canon.rs`):

  | Tag | Signed object |
  |---|---|
  | `tmcp1/cap` | capability cert |
  | `tmcp1/id` | identity cert |
  | `tmcp1/tool` | tool record |
  | `tmcp1/deleg` | delegation token |
  | `tmcp1/hs` | handshake transcript signature |
  | `tmcp1/fin` | handshake finish signature |
  | `tmcp1/vote` | validator vote |
  | `tmcp1/revoke` | Revoke transaction |
  | `tmcp1/anchor` | AnchorAudit transaction |
  | `tmcp1/sth` | signed tree head |
  | `tmcp1/audit` | audit entry |
  | `tmcp1/header` | block header hash |

  The `tmcp1/vote` and `tmcp1/audit` signatures cover H(`typed_bytes`), not the bytes themselves. `tmcp1/header` is hashed, never signed.

- HKDF `info` strings: `INFO_C2S` = `tmcp1 c2s`, `INFO_S2C` = `tmcp1 s2c`.
- Signatures: Ed25519, checked with ed25519-dalek `verify_strict`. It rejects a non-canonical `s` (s >= l), a non-canonical `R`, and a small-order `R` or key. It does not reject keys of mixed order. It does not reject non-canonical key encodings (y >= p). A cofactored verifier may accept a signature that this one rejects. The check is cofactorless. A key that is not a curve point, or has small order, reports `BadKey`. A signature of the wrong length, or one that fails the check, reports `BadSignature`. Non-hex input reports `Hex`.
- MAC: HMAC-SHA256. KDF: HKDF-SHA256 (RFC 5869, built on `hmac`). Key exchange: ephemeral X25519.
- Replay window (`ReplayWindow`): one per session, not per peer. A message is fresh if its nonce is new and `|eff - ts| <= 30` seconds. Here `eff` is the largest `now` seen so far in this session (a high-water mark of the local clock). It holds at most 1000 live nonces. A nonce leaves the window once `ts + 30 < eff`. When 1000 nonces are live, a fresh message with a new nonce is rejected with `WindowFull`. A stale timestamp or a repeated nonce is still reported first. A live nonce is never evicted.

## 3 Records (each is signed over canon(record without `sig`, plus `"t": "tmcp1/<type>"`); ADR-020)
All four record types reject an unknown member when they are parsed (`deny_unknown_fields`). The tags are in §2.
- CapabilityCert: `{server_id, pk, capabilities:[..], issuer, issued_at, expires_at, sig}`. `server_id` must equal `id(pk)` (ADR-020). An issuer in the client trust store signs it. Federation = the trust store holds more than one issuer root. No cross-signing chains in v1.
- IdentityCert (FULL): `{id, kind: user|agent|tool|server, pk, registry, issued_at, expires_at, sig}`. `id` must equal `id(pk)`.
- ToolRecord: `{server_id, name, version, def_hash, output_level: public|internal|secret, risk: low|medium|high, sig}`. The server cert key signs it.
  - `def_hash` = hex(H(canon(tool))) over the whole tool object that is given to `check_tool`: every member, not a fixed subset. A float anywhere in the object is an error (`Error::Float`).
  - `ToolRecord::check_signed_by(cert)` checks the signature under `cert.pk` (`BadSignature`) and then `record.server_id == cert.server_id` (`ServerMismatch`). The handshake uses it for every record (§5).
  - A tool list with two records of the same `name` is refused (§5). Tool names compare by bytes: `Echo`, `echo ` and a different Unicode normalisation of the same text are different names. The same byte comparison applies to the scope (§6) and to the PDP `tool` match. A user interface must handle look-alike names; the protocol does not.
- DelegationToken (FULL): `{from, to, scope:[tool names], exp, sig}`. `from` is the user id. The user key signs it. The token has no key member: the verifier takes the key from the user's identity cert. A session has exactly one token, user → agent (§5).

Records and pins (ADR-035). A valid signature does not replace the pin, because the rug-pull attacker is the server, and the server can sign any definition.
- The client keeps the verified records of the latest handshake of each server. A new handshake with a server replaces the records of that server only.
- `check_tool(server_id, tool)` reads the string `name` (`BadTool`), computes `def_hash_of(tool)` (a float is an error), then compares it with the record of the same name. A difference is `RecordMismatch` in every mode.
- If the server has no such record: Strict rejects (`NoRecord`). Prompt asks the user and pins on approval. Permissive pins without a question.
- A record that matches is itself the first pin, in every mode, without a question.
- If a pin exists and the hash differs: Permissive warns and keeps the pin. Prompt asks and replaces the pin on approval. Strict rejects (`DefHashChanged`). A server that stops sending a record falls back to its pin in Prompt and Permissive. This is trust on first use, as the modes define.
- The legitimate update path in Strict is registration on the anchor (ledger or transparency log). The ledger and translog clients enforce the rollback rule (§8) and pass each accepted registration to a pin callback `(server_id, name, def_hash)`. The host connects that callback to `LiteClient::pin_tool`; the crates do not do this.

## 4 Message format
```
{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{...},
 "tmcp":{"v":1,"tier":"lite|full","sid":"<16B hex>","dir":"c2s|s2c",
         "ts":1700000000,"nonce":"<16B hex>",
         "origin":"<server_id>",            // s2c sampling/createMessage only
         "ctx":"<32B hex>",                 // FULL only: H(canon(SecurityContext))
         "labels":[{"o":"srvA","l":"secret"}], // FULL only, c2s calls that carry data
         "mac":"<32B hex>"}}
```
`mac` = HMAC(k_dir, canon(message without tmcp.mac)). One key per direction.
The receiver rejects the message when: the MAC is wrong; `sid` is wrong; `|now − ts| > 30 s`; the nonce is already in the per-session window (1000 nonces); `origin` ≠ the session server_id. FULL also rejects when `ctx` ≠ the session context hash.

## 5 Handshake
The handshake messages are JSON objects. Design: the handshake rides on `initialize`. The crates implement the wire types and their checks, not the transport or the message names `tmcp_hello`, `tmcp_server` and `tmcp_finish`. Every handshake wire type rejects a repeated key and an unknown member (`deny_unknown_fields`). The wire types are `Hello`, `ServerHello`, `FullHello`, `FullServerHello`, `Finish` and `SecurityContext`, and the four record types (§3).

LITE (server-authenticated; rides on `initialize`):
1. C→S `tmcp_hello {v, tiers_offered, nc, epk_c}`. `v` = 1. `tiers_offered` is a list of `"lite"` and `"full"`. `nc` is 16 bytes and `epk_c` is 32 bytes, both lowercase hex.
2. S→C `tmcp_server {cert, tool_records[], tier, ns, epk_s, sig_s}`. The server checks `v`, then it takes the first tier of `tiers_offered` that it supports (`NoCommonTier` if none). Then it checks the form of `nc` and `epk_c`.
   - The LITE `respond` refuses the tier `full` (`WrongTier`), before it does any key work. FULL goes only through the FULL functions.
   - The tier is chosen by the server from the client's list. The tier pin (below) is client-side.
3. The client checks, in this order:
   1. The tier is not `full` (`WrongTier`).
   2. `ns` has the right form; then the cert: issuer in the trust store, not self-signed, signature, `server_id == id(pk)`, validity window (`now >= expires_at` is `Expired`, `now < issued_at` is `NotYetValid`), not revoked.
   3. `cert.server_id` equals `expected_server_id`, byte for byte (`ServerIdMismatch`). `expected_server_id` is a required argument. The empty string and a case variant do not match.
   4. The advertised capabilities are a subset of `cert.capabilities` (`CapabilityOverclaim`). The advertised list is a local argument of the client. It is not in the hello and not in T. The cert hash in T covers `cert.capabilities`.
   5. The chosen tier is in `tiers_offered` (`TierNotOffered`).
   6. `sig_s` is valid under `cert.pk`.
   7. The tool records have no repeated `name` (refused as malformed), and each record passes `check_signed_by(cert)` (§3).
   8. The chosen tier is not lower than the pinned tier of this server (see Downgrade pin below).
   Steps 1-7 run in `finish`. `finish` then derives the session (it checks the form of `epk_s` and that the DH result is contributory: `WeakSecret`). Step 8, the tier pin, runs afterwards in `LiteClient::connect`.

The transcript is one function for both tiers:
- `T = canon({hello, tier, ns, epk_s, hc, ht, ext})`. `hello` is the hello object. `hc` = hex(H(canon(cert))). `ht` = hex(H(canon(tool_records))). `ext` is present only in FULL (see below). In LITE the member `ext` is absent, so the LITE `T` does not depend on FULL.
- `h = H(T)`. `sid = hex(h[0..16])`: 32 characters, 128 bits of the hash. The keys bind the full `h`, so authentication does not rest on the truncation. A `sid` collision between two sessions with different `h` can only make two sessions share a label (the `sid` in audit entries, or a lookup that an integrator keys by `sid`); the MACs still fail across sessions. A collision among all sessions costs about 2^64 work; reaching the `sid` of one given session costs about 2^128.
- `sig_s = Sign(sk_S, typed_bytes({"h": hex(h)}, tmcp1/hs))`.
- Session keys, in both tiers: `k_c2s, k_s2c = HKDF(salt=nc‖ns, ikm=DH(e_c, e_s), info="tmcp1 c2s"/"tmcp1 s2c" followed by the 32 bytes of h)`. The `info` strings are `INFO_C2S` and `INFO_S2C` (§2). The binding of `h` into the keys is defence in depth: the `sid` in every MAC gives the same separation (§10).
- The session keys are plain byte arrays in `Session` and are not erased when it is dropped. The copy of the DH shared secret and the HKDF intermediates are plain locals of the handshake and are not erased either. The ephemeral X25519 secret is an `x25519_dalek::StaticSecret`, which that crate zeroizes on drop.

FULL (mutual). The FULL hello offers only `"full"`. The wire types nest the LITE messages:
- `hello` adds `{agent_cert, user_cert, delegation[]}`. `tmcp_server` adds `server_identity`. In the wire form the LITE hello is the member `lite` of the FULL hello, and the LITE server message is the member `lite` of the FULL server message: `{"lite": {...}, "agent_cert": .., "user_cert": .., "delegation": [..]}` and `{"lite": {...}, "server_identity": ..}`.
- `ext = hex(H(canon({agent_cert, user_cert, delegation, server_identity})))`, in the same `T`. So `sig_s` covers the agent cert, the user cert, the delegation and the server identity that the server saw. A second agent cannot forward the hello of an honest agent with its own certificates and obtain a session that the honest client accepts (the relay changes `ext`; `sig_s` then fails at the honest client).
- 3. C→S `tmcp_finish {ctx, sig_c}`; `sig_c` = Sign(sk_agent, typed_bytes({"h": hex(H(h ‖ H(canon(ctx))))}, tmcp1/fin)). `h` is the same `h` as above.
- SecurityContext = `{sid, user_id, agent_id, delegation:[H(token)..], risk}`. `risk` is chosen by the agent. Only `sig_c` binds it; the server has no reference value for it.
- The server checks, in this order (`full_respond`):
  1. `v`, then the tier (`full` must be offered, else `NoCommonTier`), then the form of `nc` and `epk_c`.
  2. The shape of the delegation, before any signature: no token is `NoDelegation`; more than one token is `MultiHopDelegation` (v1 has one hop); a token with `to == from` is `SelfDelegation`.
  3. The agent cert (kind `agent`) and the user cert (kind `user`): kind (`WrongKind`), registry, not self-signed, signature, `id == id(pk)`, window, not revoked.
  4. The token: `from` is the user id (`BrokenChain`), `now < exp` (`DelegationExpired`), the signature is valid under the user cert key (`BadDelegationSig`), `to` is the agent id (`WrongDelegate`).
  Then it computes `ext`, `h` and `sig_s`.
- On `tmcp_finish` the server checks `sig_c` under the agent cert key (`BadFinish`, also for a malformed signature). Then `ctx.sid`, `user_id`, `agent_id` and `delegation` must equal the values of the handshake (`CtxMismatch`).
- The FULL client (`full_finish`) computes `ext` from its own hello and from the received `server_identity`, and checks the LITE steps with that `T`. A reply with a tier other than `full` is checked as LITE, without `ext`. If the hello offered only `full`, it fails with `TierNotOffered` (or earlier). If the hello also offered `lite` and the LITE checks pass, it fails with `NotFull`. The client then checks `server_identity`: kind (`WrongKind`, here `server`), registry, not self-signed, signature, `id == id(pk)`, window, not revoked; then `id == cert.server_id` and `pk == cert.pk` (`ServerMismatch`). The client does not check the agent cert, the user cert or the delegation: it sent them.
- `FullHost::connect` runs `full_finish`. On success it pins the server to `full` (a later LITE reply is a downgrade) and replaces the stored records of that server with the verified records. It also drops the pending requests of that server: a reply of the new session cannot complete a request of the old one. On error it stores and pins nothing.
- Every later message carries `ctx` (hex of H(canon(ctx))).

Session lifetime:
- A session ends at `not_after`. LITE: `cert.expires_at`. FULL: the earliest of `cert.expires_at`, the `server_identity`, the agent cert and the user cert `expires_at`, and the `exp` of the token.
- `seal` and `open` both refuse when `now >= not_after` (`SessionExpired`). This is the first check, so it burns no nonce. A revoke does not end a live session; the session ends at `not_after` (§10).
- `respond` takes no `now`. `full_respond` uses `now` only for the agent cert, the user cert and the token. Neither checks the server's own capability cert or server identity. A server whose capability cert or server identity has expired still answers, and its session has `not_after <= now`. The client refuses that answer (`Expired`).

Message checks (`open`), in this order: `now < not_after`; strict parse (a repeated key is an error); MAC; `ts` present; `v` = 1 and `tier` equals the session tier (a LITE session refuses `full` and the reverse); `sid`; `dir`; `origin`; FULL: `ctx`; the form of the nonce; then the replay window (§2). The nonce enters the window only after all earlier checks pass. A message with a wrong `ctx` burns no nonce.
- `origin` rule: a present `origin` must equal the session `server_id`, in both directions (`BadOrigin`). A `sampling/createMessage` request from the server without `origin` is `MissingOrigin`. The sender adds `origin` only to `s2c` sampling requests.

Modes (client): permissive (accept legacy, warn), prompt (ask the user about an unsigned server, a new tool or a changed definition), strict (reject an unsigned server, a tool without a record and a changed definition).
Downgrade pin: the client stores the highest tier seen per server_id. A lower tier or a legacy reply for a pinned server is rejected (strict, prompt) or warned (permissive). A prompt-mode client does not ask here. The signature covers `tiers_offered`.
Rug pull: see "Records and pins" in §3.
Cross-server flow: LITE — the host labels every result with its server; a call to B with data from A ≠ B is rejected in strict and goes to a user prompt in prompt and permissive. FULL — labels go to the PDP (§6).

## 6 Policy (FULL)
- PDP input is a `Request`: `ctx` (the SecurityContext), `tool`, `tool_risk`, `target_server` and `labels`. There is no `method` member: the PEPs run only for `tools/call`.
- Effective risk = max(`ctx.risk`, `tool_risk`). `tool_risk` is the `risk` of the signed ToolRecord of the called tool, not a caller argument. A declared risk that is low never relaxes a high record risk. The host refuses a call to a tool that has no verified record (`NoRecord`).
- Rules: `{effect: allow|deny, match:{tool?, agent?, user?, max_risk?, label_level_from_other_origin?}, obligations:[audit|user_confirm]}`. `tool`, `agent` and `user` are exact string matches. `max_risk` matches when the effective risk is not above it. `label_level_from_other_origin` matches when the highest label level among labels of an origin other than `target_server` is at least that level. A rule or a match with an unknown member, and a rule set that is not an array of objects, is an error (`Pdp::from_json`).
- Combining: no match → deny; any deny wins; else allow with the union of obligations.
- `Pdp::demo_policy()` is a demonstration policy, not a default. Its first rule allows every request with `audit`. So "no match → deny" applies only to an empty rule set or to a request that no rule matches. Its next rules: a label of level internal from another origin adds `user_confirm`; a label of level secret from another origin denies.
- Scope: a call is allowed only if the tool name is in the `scope` of every delegation token of the session (one token in v1). The match is exact (§3). `"*"` is an ordinary name and grants only a tool named `*`. An empty scope grants nothing.
- Two PEPs share one PDP: the server PEP (access control) and the host PEP (taint check before a cross-server call).
  - The server checks, in this order: a missing tool name, an unknown tool or malformed `labels` is a `reject`; then the scope; then the PDP. A `user_confirm` obligation is a denial, because the server cannot ask. An `audit` obligation records an allowed call.
  - The host runs the PDP over the labels of the results read so far. For `user_confirm` it asks the user for every foreign origin; strict rejects.
- The audit decisions (`allow`, `deny`, `reject`, `error`) and the calls that are audited are in §7.

## 7 Audit (FULL)
- Entry `{seq, ts, sid, user_id, actor, action, decision, prev, hash, sig}`. `seq` counts from 0. `actor` is the agent id. `action` is `tools/call <name>` (or `tools/call` without a name) or `seal reply`.
- `decision` is one of four lowercase strings:
  - `allow`, `deny`: the policy decision point (PDP) or the scope check allowed or denied a call.
  - `reject`: a `tools/call` with no tool name, an unknown tool, or malformed `labels`. A malformed JSON-RPC message or an unknown method gets an error reply but no audit entry.
  - `error`: the server could not seal its reply to an opened request, whether or not a tool ran. It records the entry with action `seal reply` and returns the error.
- The server audits a denial, a rejected call and a seal failure. It audits an allowed call only when the policy returns the `audit` obligation. A `user_confirm` obligation is recorded as `deny`.
- `hash` = H(`typed_bytes(entry without hash, sig, TAG_AUDIT)`), so the signed body has `t = tmcp1/audit` and includes `user_id`. The logger key signs the 32 hash bytes with Ed25519.
- `prev` is the previous entry's `hash`. For `seq` 0 it is `zero_prev` = 64 characters `0` (hex of 32 zero bytes).
- `verify` checks `seq`, `prev`, `hash` and the signature of every entry. It checks a log from `seq` 0: a later batch fails with `BadSeq`. It cannot see a dropped tail; the anchored batch root covers that.
- A batch is a slice of entries that the caller chooses. `batch_root` is the RFC 6962 Merkle root over the raw 32-byte entry hashes. The root goes to the ledger (or translog) as AnchorAudit.

## 8 Ledger and transparency log
- Merkle: RFC 6962 (leaf H(0x00‖d), node H(0x01‖l‖r)). An inclusion proof does not bind the tree size. The signed STH binds (size, root). A block header binds only `tx_root`, so a light proof's `index` and `size` are not authenticated. The leaf is still a leaf of that block (leaf/node domain separation), and the client does not use its position. A Merkle leaf is `canon(tx)` with its signature.
- Tx kinds: `RegisterTool{ToolRecord}`, `Revoke{subject_id, issuer, reason, sig}`, `AnchorAudit{log_id, first_seq, last_seq, root, sig}`.
  - Signed body: `typed_bytes` with `tmcp1/tool`, `tmcp1/revoke` or `tmcp1/anchor`.
  - `KeyLookup` has one key map per role: `issuers` (Revoke), `servers` (RegisterTool), `loggers` (AnchorAudit). A key in one role cannot sign in another.
  - A RegisterTool key must satisfy `id(pk)` = the record's `server_id`; otherwise `IdMismatch`.
  - AnchorAudit with `first_seq > last_seq` fails with `BadRange` before the signature check. `first_seq == last_seq` is valid.
  - A signature of the wrong length is `BadSignature`.
- Validators (`ValidatorSet`): N = 3f+1 distinct keys, fixed at genesis, indexed by position. Quorum = 2f+1.
  - A vote list longer than N counts as no votes. A repeated validator index counts once (the first valid vote).
  - Genesis `prev` (for height 1) = hex(H(canon([hex pk in index order]))). Every later `prev` = the previous header hash.
- Header `{height, prev, ts, proposer, tx_root}`. Header hash = H(canon(header + `"t":"tmcp1/header"`)). Vote = Sign(sk_v, H(canon(header + `"t":"tmcp1/vote"`))), in the block as `(validator_idx, sig)`.
- Chain: proposer = `validators[height mod N]`. An honest validator signs at most one header per height. It signs only after it checks prev, tx_root and every tx signature (and the height and the proposer). A block is final at ≥ 2f+1 distinct valid votes. Safety only, no view change (a faulty proposer stalls the height).
- Light proof `{header, votes, tx, merkle_path}`: checked against the genesis validator set only. The `LightProof` struct names the path `path` and also holds `index` and `size` (tx position and block tx count). The client does not check `prev` linkage between headers. Safety needs at most f Byzantine validators. With f+1 or more, two conflicting headers can both reach quorum. With 2f+1 or more, a header that no honest validator would sign can reach quorum. The client does not check the proposer or `ts` of a header.
  - Order of checks: equivocation latch; finality; equivocation; stale height; inclusion; tx signature; anchor rule; apply. A non-final proof below the processed height reports `StaleHeight`, not `NotFinal`. `Rollback` is found while applying.
  - Revoke: applied at any height once its header is final, the tx is included and the signature is valid.
  - RegisterTool: the pin callback runs only if the server is not revoked. For a revoked server the result is `Ok` with no pin. A definition hash that was seen before and later replaced (A→B→A) is `Rollback`; the current hash again is accepted. The translog client applies the same rule through its own `ToolHistory`. The two clients share no state.
  - AnchorAudit: the first range of a log may start anywhere. A later range must start at the previous `last_seq + 1` (`AnchorGap`). An exact repeat is accepted. After a range that ends at `u64::MAX`, only an exact repeat is accepted.
  - The client records the first final header per height, except a non-Revoke proof below the processed height at an unrecorded height. A repeat of a recorded header adds its valid voters to that record. A second, different final header at a recorded height is `Equivocation`. The evidence holds the height, both headers, the valid votes of each (ascending index) and the validators that voted for both (`double_signers`). A third party verifies it with the genesis keys: each vote is an Ed25519 signature by `keys[idx]` over the vote digest above. The client keeps the first evidence (latch): every later ingest returns it and changes nothing.
  - A RegisterTool or AnchorAudit proof below the processed height, at a height the client never recorded, is only `StaleHeight` and is not recorded. A late Revoke there is recorded and applied. The client detects a split only if it receives both headers.
  - On any error no applied state changes (processed height, anchors, pins, tool history, trust store). A final header that passed the stale check is still recorded, and the first `Equivocation` sets the latch, so a later conflicting header is reported.
- Translog baseline: one operator; STH `{size, root, ts, sig_op}`. The client is stateful: it keeps `head: Option<Sth>`, the latest tree head it accepted. A newer head needs a consistency proof (RFC 9162 §2.1.4, `verify_consistency(old, new)`), which the caller passes with the ingest. Two clients that never share a head are not protected (same as the ledger with f+1 double signers, L1b).
  - `TransLogClient.ingest` checks, in order:
    1. the STH signature (`BadSth`);
    2. the latch: after an equivocation every later ingest returns the same evidence and applies nothing. The latch is permanent: no later registration or revocation is applied. The translog client checks the STH signature before the latch (a bad-signature STH after a latch returns `BadSth`); the ledger client checks the latch first;
    3. the head rule:
       - no head: accept;
       - same size and same root: ok. On a fully successful ingest the stored head is replaced by the accepted one, which has the same size and root (only `ts` may differ);
       - same size and a different root (both heads signed by the operator): `Equivocation(Fork{first, second})`, and the latch is set;
       - larger size: `verify_consistency(old, new)` must pass, else `BadConsistency`. The ingest is rejected, the old head is kept, the latch is not set and nothing is attributed, because a consistency proof is unsigned and a network attacker can forge it;
       - smaller size: `StaleHead`;
    4. that the leaf parses as a tx and equals `canon(tx)` byte for byte, so another encoding or a repeated member is refused (`BadLeaf`);
    5. the inclusion proof against the new head (`NotIncluded`);
    6. the tx signature (`BadTx`).

    It then applies the tx with the same Revoke, RegisterTool and AnchorAudit rules as the light client, and applies nothing on error. The head is updated only when the whole ingest succeeds.
  - `TlogEvidence::check(op_pk)` is true iff both signatures verify under `op_pk`, the two sizes are equal and the two roots differ.
  - The STH `ts` is not checked. The client has no heights. Repeating an ingest is accepted and leaves the applied state unchanged (for a RegisterTool the pin callback runs again).
  - `TransLog::prove` refuses a size beyond the log (`SizeBeyondLog`).

## 9 Threat → mechanism (expected: plain / LITE / FULL)
| # | Scenario | Mechanism | plain | LITE | FULL |
|---|---|---|---|---|---|
| A1a | Poisoned tool, unregistered/forged publisher | trusted issuer for the capability cert, strict | pass | block | block |
| A1b | Poisoned description, registered publisher | none (semantic) | pass | pass | pass |
| A2 | Rug pull | signed tool record (def_hash) | pass | block | block |
| A3 | Sampling with forged origin | MAC-bound origin | pass | block | block |
| A3b | Sampling with real server origin | origin tag + prompt | pass | flag | flag |
| A4 | Cross-server exfiltration A→B | LITE prompt (scripted deny) / FULL taint + PDP | pass | flag | block |
| A5 | Replay | nonce + ts window | pass | block | block |
| A6 | Forged/self-signed capability or overclaim | cert check | pass | block | block |
| A7 | Downgrade on pinned server | tier pin + signed offer | pass | block | block |
| A8 | Revoked server (ledger proof / translog) | revocation set | pass | block | block |
| A9 | Audit entry tampering | hash chain + anchored root | n/a | n/a | block |
| A10 | Context swap / delegation misuse | ctx hash in MAC, delegation check | n/a | n/a | block |
| A11 | Unregistered agent impersonation | mutual auth | pass | pass | block |
| L1 | Split view ($\le f$ faulty) | stateful head + consistency proof / quorum 2f+1 | — | translog: detect | ledger: block |
| L1b | Split view, f+1 double signers | quorum 2f+1 (outside the threat model) | — | — | ledger: detect |

Detect means the client reports the split with Fork evidence when it holds two operator-signed heads of one size; a view at another size is rejected (`BadConsistency` or `StaleHead`) without evidence. In the detect cases (translog L1, ledger L1b), two isolated clients accept.

`equivocation.csv` (columns `anchor,variant,outcome,evidence`):

| anchor | variant | outcome | evidence |
|---|---|---|---|
| translog | one-client | detected | `Fork`, both STHs of size 2 |
| translog | two-clients | passed | (none) |
| ledger | f-faulty | blocked | validator 0 signs both headers, honest validators 1 to 3 split, the second header lacks 2f+1 votes |
| ledger | f+1-one-client | detected | `Equivocation`, double signers 0 and 1 |
| ledger | f+1-two-clients | passed | (none) |

## 10 Properties to prove (ProVerif + proptest)
- P1 (LITE, `proofs/lite.pv`). The claims are for the honest server S, except `o = s`, which holds for any server.
  - Session key secrecy for the sessions of a client with S.
  - Injective authentication of server-to-client messages from S: `inj ClientAccept(S,sid,n,m) ⇒ inj ServerSend(S,sid,n,m)`.
  - Client-to-server: a message that the honest server accepts in a session whose hello came from an honest client was sent by that client in that session (`ServerAccept(S,sid,m,e) ∧ HonestEpk(e) ⇒ ClientSend(S,sid,m)`). This is not injective: the client is anonymous in LITE.
  - Origin authenticity `ClientAcceptSampling(S,o,p) ⇒ o = S ∧ ServerSendSampling(S,p)`. For any server, `o = s`.
  - Tier/offer agreement `ClientFinish(S,t,o) ⇒ ServerChose(S,t,o)` on (tier, offer): the attacker cannot change the tier or the offered list. The tier choice is an abstract function. The legacy fallback and the client tier pin are not modelled.
- P2 (FULL, `proofs/full.pv`):
  - injective mutual authentication both ways;
  - context binding `ServerAcceptCall(sid,ctx,m) ⇒ ClientSendCall(sid,ctx,m)`;
  - authentication of s2c messages (q6): `inj ClientAcceptS2C(sid,ctx,m) ⇒ inj ServerSendS2C(sid,ctx,m)`;
  - server-side agent binding (q7): a session that the honest client finished with the honest server is accepted by the server for that client's agent and no other (no unknown-key-share);
  - the user of an accepted context really delegated to the agent (q5), and the delegation names the agent that the server accepted, for any agent (q5b);
  - key secrecy with other users, agents and servers compromised.
- Not modelled in either model: the timestamp window and the nonce cache; expiry; tool records and the tier pin; the 128-bit `sid` truncation; the signature tags (each key signs one message type); the separation of LITE and FULL transcripts under one server key. Rust tests pin that separation: `full_reply_rewritten_to_lite_fails_closed_at_sig_s`, `lite_reply_rewritten_to_full_fails_closed_at_sig_s` and `lite_path_signature_never_verifies_as_full_and_back`.
- Replay protection is not a ProVerif claim (ADR-036). Each modelled session has one receiver per message kind. LITE has one client-to-server message at the server and one response plus one sampling request at the client. FULL has one finish and one call at the server and one response at the client. A replay into another session is excluded by the injective server-to-client and handshake queries (LITE `ClientAccept`; FULL q1, q2, q6) and by the `sid` binding of the client-to-server correspondences (LITE `ServerAccept`, FULL q3). Replay inside one session is covered by tests: the `tmcp-core` replay tests (including the proptest that, for any clock sequence, no (nonce, ts) message is accepted twice and a nonce is accepted again only after it left the window, and the clock step-back test) and the session tests in `tmcp-proto`.
- The binding of `h` into the session keys is defence in depth, not a proved necessity. In LITE, the `sid` in every MAC and the `h` in the key derivation each suffice (checked by hand, FW1-41: removing either binding alone keeps all 7 LITE queries true; the mutant that removes both, `proofs/mutants/lite_no_transcript_binding.pv`, falsifies `ServerAccept`).
- P3 (revocation, `proofs/revocation.pv`): once the client has taken in a light proof of a final Revoke(S) (votes from 3 distinct genesis validators, one of the 4 compromised), it accepts no later handshake with S: `ClientRevokes(s) ∧ ClientAccept(s) ⇒ false`. A revocation reaches the client only if the honest issuer made it. The genesis keys are a ProVerif table (`get genesis(=p) in`); the client holds one revoked id; handshakes are in phase 1. A revoke does not end a live session: a session ends at its `not_after` (§5). Not modelled: ts window, consensus liveness.
