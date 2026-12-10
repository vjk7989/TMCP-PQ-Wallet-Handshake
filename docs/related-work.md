# Related work for TMCP-PQ (R1 done 2026-12-06)

Status column:
- **S** = checked on the source (full text, the official page, or the standard itself) on 2026-12-06.
- **S-abs** = only the abstract/landing page was read; cite only the abstract-level claim.
- **R** = still open. Do not cite the detail until it is checked.
- `[sum]` = the reading tool returned a model summary for that part of a long page, not the verbatim text. Re-check before the paper quotes a number from it.
Paraphrase; quote at most 10 words.

## 1 Post-quantum primitives and NIST guidance

| Key | Source | Status | Fact for the paper |
|---|---|---|---|
| fips203 | NIST FIPS 203, ML-KEM, 13 Aug 2024 | S (PDF Table 3) | ML-KEM-768: ek 1184 B, dk 2400 B, ct 1088 B, ss 32 B. ML-KEM-768 is claimed to be in security category 3 (§8, read 2026-12-08). |
| fips204 | NIST FIPS 204, ML-DSA, 13 Aug 2024 | S (PDF Table 2) | sk/pk/sig in bytes: ML-DSA-44 2560/1312/2420; ML-DSA-65 4032/1952/3309; ML-DSA-87 4896/2592/4627. A 32-byte seed can replace the private key. ML-DSA-44/65/87 are claimed to be in security categories 2/3/5 (§4, read 2026-12-08). |
| sp800227 | NIST SP 800-227, Recommendations for KEMs, final 18 Sep 2025 | S (PDF §4.6) | §4.6.2: a combiner built from an SP 800-56C KDM with Z = (S1, S2) is approved if at least one secret comes from an approved scheme or approved KEM; FixedInfo may carry ciphertexts and encapsulation keys. §4.6.3: NIST encourages combiners that keep IND-CCA if one ingredient is IND-CCA. Concatenation combiners must pass through a KDF. |
| ir8547 | NIST IR 8547, Transition to PQC Standards, final 27 Oct 2026 | S (PDF, re-read 2026-12-10) | §4.1.1 and Table 2 (quantum-vulnerable digital signature algorithms): ECDSA (112-bit rows), **EdDSA (128 bits of classical security strength)** and RSA: "Deprecated after 2030", "Disallowed after 2035"; §4.1.1 verbatim (read from the PDF): "NIST will instead deprecate all quantum-vulnerable digital signature algorithms after 2030 and disallow their use under NIST standards and guidelines after 2035" (22 words). (The 2024 draft differed; cite the final.) §3.2 discusses hybrid key establishment and dual signatures as temporary measures. Federal high-value systems: PQC key establishment by 31 Dec 2030, signatures by 31 Dec 2031 (citing OMB M-26-15). |

## 1b Tools

| Key | Source | Status | Fact for the paper |
|---|---|---|---|
| blanchet2016proverif | B. Blanchet. Modeling and Verifying Security Protocols with the Applied Pi Calculus and ProVerif. Foundations and Trends in Privacy and Security 1(1-2):1-135, 2016, doi 10.1561/3300000004 | S (publisher page and dblp, checked 2026-12-10) | The ProVerif tool and its applied pi calculus semantics; cited for the symbolic models. |

## 1c Earlier work of the same authors

| Key | Source | Status | Fact for the paper |
|---|---|---|---|
| tmcp1 / tmcp1anon | Tadepalli Vijaya Krishna (Buckleson). TMCP: A Tiered Secure Model Context Protocol with a Quorum-Signed Ledger for Off-Path Trust. Zenodo preprint, 2026, doi 10.5281/zenodo.25034023 (`curl -sI https://doi.org/10.5281/zenodo.25034023` returned HTTP 302 to zenodo.org on 2026-12-10, and 200 after redirects); public repository https://github.com/vjk7989/TMCP-Tiered-Secure-MCP | S (the DOI resolves; the paper and the repository are the authors' own work, text read) | TMCP v1: two tiers LITE and FULL in one wire format, HMAC-SHA256 per message, X25519 handshake, tier pin, one-hop delegation, policy point, formal models (ProVerif) and the attack suite A1-A11 that this paper reuses. The anonymous build cites the key `tmcp1anon` (author "Anonymous", reference withheld). |

## 2 Hybrid key exchange

| Key | Source | Status | Fact for the paper |
|---|---|---|---|
| rfc10024 | RFC 10024, Post-Quantum Traditional (PQ/T) Hybrid Key Agreement Mechanisms for TLS 1.3 (Kwiatkowski, Kampanakis, Westerbaan, Stebila), Standards Track, Aug 2026 | S | X25519MLKEM768 (4588, 0x11EC, Recommended). Client share = ek ‖ x25519 (1216 B); server share = ct ‖ x25519 (1120 B); secret = ss_mlkem ‖ ss_x25519 (64 B), ML-KEM first so FIPS derivation needs a certified ML-KEM. Server runs the FIPS 203 ek check. Cites SP 800-227 §4.6. |
| rfc9954 | RFC 9954, Hybrid Key Exchange in TLS 1.3 (Stebila et al.), Informational, Jul 2026 | S | Concatenation of shares and of fixed-length secrets into the TLS 1.3 HKDF schedule; ties security to the dual-PRF combiner of Bindel et al. |
| xwing | draft-connolly-cfrg-xwing-kem-11 (Sep 2026), individual | S | X25519 + ML-KEM-768 KEM with SHA3-256 combiner; ek 1216, ct 1120; not an authenticated KEM. Rust crate `x-wing` targets draft -06 and is unaudited. |
| giacon2018 | Giacon, Heuer, Poettering. KEM Combiners. PKC 2018, LNCS 10769, 190-218 | S-abs | CCA-preserving combiners. |
| bindel2019 | Bindel, Brendel, Fischlin, Goncalves, Stebila. Hybrid KEMs and AKE. PQCrypto 2019, LNCS 11505, 206-226 | S-abs | Hybrid AKE model with time-varying quantum adversaries. |
| bhargavan2024pqxdh | Bhargavan, Jacomme, Kiefer, Schmidt. Formal verification of the PQXDH post-quantum key agreement protocol for end-to-end secure messaging. USENIX Security 2024, 469-486 | S-abs | ProVerif + CryptoVerif; found re-encapsulation (unbound ek) and key-confusion issues; fixed spec meets classical, PQ and HNDL goals. |
| cremers2024kems | Cremers, Dax, Medinger. Keeping Up with the KEMs: Stronger Security Notions for KEMs and Automated Analysis of KEM-based Protocols. ACM CCS 2024, pp. 1046-1060, doi 10.1145/3658644.3670283 (ePrint 2023/1933) | S (venue, pages and DOI verified on Crossref and dblp, 2026-12-10); content: abstract only | KEM binding notions; Tamarin method. The paper cites the abstract-level claim only. |
| schmieg2024 | S. Schmieg. Unbindable Kemmy Schmidt: ML-KEM is neither MAL-BIND-K-CT nor MAL-BIND-K-PK. ePrint 2024/523 | S-abs | Misbinding with malformed private keys; seed-format keys avoid it. |
| kobeissi2026fatt | N. Kobeissi. FATT Chance: On the Robustness of Standalone and Hybrid ML-KEM Key Exchange in TLS 1.3. ePrint 2026/1147 (Jun 2026), preprint | S-abs | ProVerif: standalone ML-KEM is a single point of failure; the hybrid holds unless both parts break. Extends reftls with a non-commutative KEM. |
| nothingbreaks2026 | Y. Han. Nothing Breaks: No Single Peer Can Soundly Gate Post-Quantum Delivery. arXiv:2609.07849 (Sep 2026), under submission | S | Removing a hybrid key exchange causes no functional failure (a silent regression). An agent was steered to a validated downgrade in 40/40 episodes by a plausible note, including through an MCP tool description or server instructions `[sum]`. **Direct motivation for our signed KEM offer and per-server KEM pin.** |
| cfradar | Cloudflare (Feb 2026 changelog) | S | Client PQ support rose from < 3 % (early 2024) to > 60 % (Feb 2026). |

## 3 Hybrid signatures

| Key | Source | Status | Fact for the paper |
|---|---|---|---|
| rfc10073 | RFC 10073, Composite ML-DSA for Use in X.509 PKI, Standards Track, Nov 2026 | S (text read verbatim from rfc10073.txt to Appendix E, 2026-12-06; signature, keygen and layout also confirmed by the RFC test vector in D3a) | Composites of ML-DSA with RSA-PKCS1, RSA-PSS, ECDSA, Ed25519, Ed448. M' = Prefix ‖ Label ‖ len(ctx) ‖ ctx ‖ PH(M) (§2.2), Prefix = "CompositeAlgorithmSignatures2025", len(ctx) one byte, no randomizer; ML-DSA (pure) signs M' with Label as its context; the traditional part signs M' (§3.2). §6: id-MLDSA44-Ed25519-SHA512 and id-MLDSA65-Ed25519-SHA512 (label COMPSIG-MLDSA65-Ed25519-SHA512, PH SHA-512) and id-MLDSA87-Ed448-SHAKE256 exist. Signature = mldsaSig ‖ tradSig; ML-DSA-65+Ed25519 sizes pk 1984 / sk 64 / sig 3373 B (Table 6). §3.1 and §5.3: component keys MUST NOT be reused between composite and non-composite keys or between composite keys. §9.2.2: Composite ML-DSA is not SUF-CMA. |
| sshcomposite | draft-ietf-sshm-composite-sigs-00 | S-abs | `ssh-mldsa44-ed25519`. |

## 4 Post-quantum MCP and agent protocols

| Key | Source | Status | Fact for the paper |
|---|---|---|---|
| yoon2025camcpq | S. Yoon, H. Kim, H. Seo (Hansung Univ.). CA-MCPQ: A Context-Aware Post-Quantum Protocol for AI Agent Integrity and Security. IACR ePrint 2025/1790, received 1 Oct 2025, preprint | S-abs / **R (full text blocked by a bot check on eprint.iacr.org)** | PQ mutual authentication, KEM-derived session keys, authenticated sequencing against replay, RBAC, AI-inferred security tier, token auth removed, "preserving interoperability"; overhead said to be negligible vs model computation. Algorithms, hybrid or not, numbers and proofs unknown. **The paper cannot claim novelty on PQ-for-MCP until this is read.** |
| qsc2026 | A. K. Bishwas, M. Sen, A. Nieto-Morales, J. J. Varghese. Quantum-Secure-By-Construction (QSC). arXiv:2603.15668 (Mar 2026) | S `[sum]` for numbers | Design paradigm, not one protocol. "Hybrid" means PQC with QKD/QRNG, not classical + PQ. Names Kyber and Dilithium. MCP only as a coordination substrate. States formal proofs are out of scope. |
| mcpspec | Anthropic / MCP project. Model Context Protocol Specification, version 2025-11-25, https://modelcontextprotocol.io/specification/2025-11-25 | S (page fetched 2026-12-10: HTTP 200; the page text names the schema `schema/2025-11-25`) | The date-versioned MCP specification revision that TMCP v1 builds on. The paper cites it for the protocol version only. |

## 5 Wallet signing: Ethereum

| Key | Source | Status | Fact for the paper |
|---|---|---|---|
| eip712 | EIP-712, Typed structured data hashing and signing. Final, created 2017-09-12 | S | Hash = keccak256("\x19\x01" ‖ domainSeparator ‖ hashStruct(m)). No replay protection of its own. |
| erc1271 | ERC-1271, Standard Signature Validation Method for Contracts. Final, 2018-07-25 | S | `isValidSignature(bytes32, bytes)` returns 0x1626ba7e; a view function; the result may depend on time or state. |
| erc4361 | ERC-4361, Sign-In with Ethereum. Final, 2021-10-11 | S | Required: domain, address, uri, version (1), chain-id, nonce (≥ 8 alphanumerics), issued-at; optional: scheme, statement, expiration-time, not-before, request-id, resources. EOAs ERC-191; contracts ERC-1271; result can change with chain state. |
| erc5573 | ERC-5573, SIWE ReCaps. Draft | S | `urn:recap:` as last resource + generated statement text. Draft: we only borrow the idea, not a dependency. |
| erc7715 | ERC-7715, Request Permissions from Wallets. Draft, 2024-05-24 | S | `wallet_requestExecutionPermissions`; redeemed via ERC-7710. Out of scope. |
| erc7730 | ERC-7730, Structured Data Clear Signing Format. Draft, 2024-02-07 | S | JSON descriptor for wallet display of calldata and EIP-712. We may ship one descriptor for `TmcpStepUp` (cheap) — decide in D4. |
| tob7730 | Trail of Bits blog, 27 Aug 2025 | S | EIP-712 did not make the Bybit transaction human-verifiable. |

## 6 Wallet signing: Solana and chain-agnostic

| Key | Source | Status | Fact for the paper |
|---|---|---|---|
| caip2 / caip10 | CAIP-2 Blockchain ID (Final, 2019-12-05); CAIP-10 Account ID (Final, 2020-03-13) | S | `namespace:reference`; `chain_id:address`. Solana mainnet `solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp` (first 32 chars of the genesis hash; Draft namespace profile). |
| caip122 | CAIP-122, Sign in With X. **Review** (not Final), 2022-06-23 | S | Required: domain, account_address, uri, version, chain_id, signature, type; optional: statement, nonce, issued-at, expiration-time, not-before, request-id, resources. Each namespace profile defines the algorithms, the `type` string and how to build the signing input. eip155 profile: types eip191, eip1271, EIP-4361 text. solana profile: type `solana:ed25519`, EIP-4361-like text signed as raw bytes, no off-chain envelope. The standard's pages are not fully consistent on the Solana chain id form. |
| caip74 | CAIP-74, CACAO. Review | S | Container for a CAIP-122 signature. Rust crate `cacaos` 0.5.1 (2022) and its repo were archived 2026-03-27: **not used**. |
| siws | Phantom, Sign In With Solana (GitHub README) | S | Modelled on EIP-4361 (CAIP-122 not named). chainId values like `mainnet`, `solana:mainnet` (not CAIP-2 form). The wallet builds the message. Phantom checks that domain equals the page host. |
| solocm | Anza proposal "Off-chain message signing" and sRFC 38 (Offchain Message Specification Version 1, solana-foundation/SRFCs discussion 3, Sep 2025) | S | v1 = `\xffsolana offchain` (16 B) ‖ version 0x01 ‖ signer count (≥ 1) ‖ sorted unique 32-B signer keys ‖ non-empty UTF-8 content; Ed25519 over all bytes. Transaction version 127 reserved so 0xff-prefixed bytes are never transactions (PR #29807). Wallet feature `solana:signOffchainMessage`: per sRFC comments (Jun and Sep 2026), wallets are "working on" it; **no page states that a wallet ships it**. Raw `solana:signMessage` is the widely supported path. |

## 7 Wallet signing for AI agents and per-call approval

| Key | Source | Status | Fact for the paper |
|---|---|---|---|
| closure2026 | S. You, A. Joshi, A. Kuehlkamp, J. Nabrzyski (Notre Dame). Signed, Valid, and Unauthorized: Authority Closure at the Trust Boundary Between Agent Commerce Protocols and Crypto Wallets. arXiv:2611.24989 (18 Nov 2026) | S (first 40k chars verbatim, rest `[sum]`) | Wallet-side checker "Closure" over 13 EVM payment object families; mandate = (chain, asset, payees, cap, window). Rejected 1,680/1,680 unauthorized, accepted 450/450 authorized; median 3-12 µs. EVM only; payments only; no MCP; no session, tool or argument binding. |
| mandatelock2026 | Same authors. Signed but Unbound: The Authority Gap Between Agent Commerce Mandates and Crypto Wallet Signatures. arXiv:2611.25821 (19 Nov 2026) | S (same caveat) | MandateLock: EIP-3009 authorization whose nonce commits to the mandate (chain, payee, amount, order, window, facilitator). Base only, EOA only, payments only, no MCP, no session/tool/argument binding. Gas +25 %. Game-based proof (ECDSA EUF-CMA, Keccak CR). |
| whisper2026 | Y. Louck, A. Dvir, A. Stulman. Signing the Transaction but Not the Decision: Whisper Attacks and a Binding Defense for AP2. arXiv:2609.11757 (10 Sep 2026) | S (partial) | Attacks on AP2 shopping agents (90 %, 56 %, 73.3 % success on default builds). A-VIP: single-use token bound to session id, cart hash, merchant, nonce, expiry; TLA+/TLC model. No blockchain, no wallet typed data. |
| ap2analysis2026 | A. Aviv, P. A. Gandhi, R. Bitton, A. Shabtai. Beyond the Mandate: A Systematic Security Analysis of the Agent Payments Protocol (AP2). arXiv:2608.23858 (24 Aug 2026) | S | 48 threats; recommends (AM2) signing every MCP call with caller identity, role and transaction id, and per-transaction capability tokens; no schema; no formal analysis. |
| invariants2026 | T. Liu. From Tool Connection to Execution Control: Benchmarking Security Invariants in MCP-Style Agent Runtimes. arXiv:2606.29073 (v2 7 Nov 2026) | S `[sum]` for numbers | Eight runtime invariants incl. single-use approval: state with principal, capability, request digest, nonce, expiry, MAC-protected; states a valid MAC does not prove a human reviewed the action. Does not cover generated code; labels only at explicit transfers. **Closest prior per-call approval binding.** TMCP-PQ differs: the approval is a user wallet signature (not a server MAC), it is chain-agnostic, and it covers Code Mode. |
| blindmsg2024 | K. Yan, X. Zhang, W. Diao. Stealing Trust: Unraveling Blind Message Attacks in Web3 Authentication. ACM CCS 2024, doi 10.1145/3658644.3670323 (arXiv:2406.00523 v4) | S | 22/29 login cases at risk; Web3AuthGuard (MetaMask) alerts in 20/25. Motivates domain + nonce + session binding in our step-up. |
| ap2 | Google AP2 announcement; FIDO Alliance note | S-abs | Mandates are signed VCs; extension to A2A and MCP. |

Gap check (2026-12-06): none of §7 defines a chain-agnostic step-up message, binds a wallet approval to one MCP tool call (session, tool, argument hash), or covers Solana.

## 8 Code Mode

| Key | Source | Status | Fact for the paper |
|---|---|---|---|
| codemode2025 | K. Varda, S. Pai. Code Mode: the better way to use MCP. Cloudflare blog, 26 Sep 2025 | S | Tools become a TypeScript API; code runs in a V8 isolate (Worker Loader, closed beta then); bindings in `env` are already-authorized clients; the supervisor adds tokens; global fetch/connect throw. Key-leak claim is a vendor claim without a threat model. No per-call approval, taint or signed tools discussed. |
| codemodemcp2026 | M. Carey. Code Mode: give agents an entire API in 1,000 tokens. Cloudflare blog, Feb 2026 | S-abs | Server-side Code Mode with `search()` and `execute()`. |
| cfcodemodedocs | Cloudflare docs, Build a Code Mode MCP server (modified 27 Oct 2026; experimental) | S | `codeMcpServer()` gives no durable approval per upstream call; enforce authorization and per-operation approval in each upstream handler or host callback; "Code execution does not replace authorization." |
| cemcp2026 | Y. Felendler, P. A. Gandhi, I. Habler, Y. Elovici, A. Shabtai. From Tool Orchestration to Code Execution: A Study of MCP Design Choices. arXiv:2602.15945 (Feb 2026) | S-abs (abstract and a model summary; full text not read; audit 2026-12-10) | 16 attack classes over 5 phases for code-execution MCP; 4 demonstrated; defences: sandbox, pre-execution validation, post-execution semantic gate. No per-call approval, no taint tracking, no signed tools. |
| beyondplain2026 | A. Rai. Beyond Plain MCP. arXiv:2611.19123 (Nov 2026) | S `[sum]` | Code mode cuts tokens 70-90 %; stub return-shape hints matter (22.7-39.5 points). Security section is small and exploratory. |
| balkan2026 | M. Rashidi. The Balkanization of Execution-Security Research for AI Coding Agents. arXiv:2607.05743 (Jul 2026) | S `[sum]` | SoK of 39 papers; notes approval and permission scoping are barely studied. |

Gap check: no paper above binds human approval to one tool call made by generated code, or tracks labels across calls chained inside generated code.

## 9 Rust crates (crates.io API and READMEs, 2026-12-06)

| Crate | Version (date) | Assurance | Advisories |
|---|---|---|---|
| libcrux-ml-kem | 0.0.12 (2026-11-19) | hax/F*: portable + AVX2 arithmetic, NTT, serialization and generic high-level code; constant time best effort; pre-release; no audit stated; repo moved to celabshq/libcrux | none listed |
| libcrux-ml-dsa | 0.0.12 (2026-11-19) | hax/F*: arithmetic, NTT, serialization only (not sampling or top-level sign/verify) | RUSTSEC-2026-0076, -0077, -0125, -0126 (two HIGH, in verification/AVX2); fixed versions confirmed on rustsec.org 2026-12-10: -0076 and -0077 patched >= 0.0.8 (verification: panic in hint decoding, wrong response-norm check), -0125 and -0126 patched >= 0.0.9 (AVX2); the pinned 0.0.12 is newer; `cargo audit` on the lock file lists none for it |
| ml-kem (RustCrypto) | 0.3.4 (2026-10-31) | "never been independently audited" | none listed |
| ml-dsa (RustCrypto) | 0.1.2 (2026-10-31) | never audited | RUSTSEC-2025-0144 (timing in `decompose`, fixed ≥ 0.1.0-rc.3) |
| k256 | 0.14.0 (2026-07-08) | NCC Group audit per README (year/version R) | none listed |
| alloy-sol-types | 1.7.3 (2026-09-10) | `Eip712Domain`, `SolStruct::eip712_signing_hash` | none listed |
| revm | 43.0.3 (2026-09-24) | MSRV 1.91 | none listed |
| ed25519-dalek / x25519-dalek | 3.0.0 (2026-07-06); TMCP v1 uses 2.x | | RUSTSEC-2022-0093 (2.x fixed; keep the v1 versions) |
| x-wing | 0.1.1 | unaudited, draft -06 | not used |
Test vectors: NIST ACVP-Server `gen-val/json-files` has ML-KEM keyGen/encapDecap and ML-DSA keyGen/sigGen/sigVer folders. `@solana/offchain-messages` has v1 unit tests but no published vector file.

## Gap statement (after R1, pending CA-MCPQ full text)
To our knowledge (2026-12-06), no published MCP extension combines: (1) a hybrid X25519 + ML-KEM-768 handshake with a signed, pinned KEM offer and a symbolic model where either part is broken; (2) PQ cost only at the handshake with an unchanged symmetric per-message path; (3) a chain-agnostic wallet step-up bound to one session and one concrete tool call (eip155 and solana); (4) a Code Mode deployment profile with stubs only from verified records and approval bound to the exact generated call. Closest prior work: CA-MCPQ for (1)-(2) (to be read), invariants2026 for per-call approval binding, closure2026/mandatelock2026 for wallet authority binding in payments.
