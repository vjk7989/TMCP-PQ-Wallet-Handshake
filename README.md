# Pay Once, Approve Once: Handshake-Only Post-Quantum Protection and Chain-Agnostic Wallet Step-Up for Agent Tool Calls

Tadepalli Vijaya Krishna, Buckleson, vijay@buckleson.com

## Links

- https://www.buckleson.com
- https://www.pavii.tech
- https://hyper0x.org

## Summary

Agents call tools through the Model Context Protocol (MCP).
TMCP v1 protects each message of a session with a MAC under keys from an X25519 handshake.
A server cannot check that the user approved a risky call.
A quantum computer would break X25519 and also the Ed25519 certificate keys.

TMCP-PQ pays for post-quantum protection once, in the handshake.
It combines X25519 with ML-KEM-768 (hybrid KEM).
In a second configuration, it puts composite ML-DSA-65 and Ed25519 keys (RFC 10073) on every certificate.
The user's wallet, on an Ethereum-style or Solana chain, approves one tool call by tool name, server and argument hash.

A hybrid key exchange alone protects the session keys only against a passive attacker that breaks X25519 during the session.
Against an attacker that also recovers the long-term Ed25519 keys, the full configuration with composite certificate keys is needed.

## At a glance

![TMCP-PQ at a glance: one post-quantum handshake, many cheap MACed messages, one wallet approval](docs/img/teaser.svg)

## How it works

### Hybrid handshake

![Hybrid handshake of TMCP-PQ](docs/img/handshake-pq.svg)

The hello carries an ML-KEM-768 encapsulation key next to the X25519 share.
The server encapsulates; the transcript covers both shares, the KEM offer and the ciphertext; the session keys come from HKDF over both secrets.
Every later message keeps the v1 HMAC-SHA256 path.

### Wallet step-up

![Wallet step-up](docs/img/stepup-flow.svg)

The delegation step-up is a CAIP-122 sign-in message (ERC-4361 on Ethereum, the CAIP-122 Solana text on Solana).
A risky call carries a step-up: the wallet signs one body that binds the session, the server, the tool, the argument hash, a nonce and an expiry (EIP-712, EIP-1271 or a Solana off-chain message).

### Code Mode

![TMCP in Code Mode](docs/img/codemode-placement.svg)

The TMCP host sits at the bindings of a Code Mode sandbox: the generated code never holds a key, typed stubs come only from verified tool records, and a step-up binds the exact call the code makes.

## Results

- In the symbolic model, ProVerif proves 117 queries in 14 models, 95 of them in 11 new models. The full configuration keeps the v1 queries true when every X25519 secret and every Ed25519 key leaks; the configuration with Ed25519 certificates fails under the same leak.
- The hybrid KEM adds 2272 raw bytes to a handshake. On one machine, it adds 126.6 µs (LITE) or 150.4 µs (FULL) to the handshake time. A later message gets no new member.
- The attack suite (18 rows, `paper/data/attacks_pq.csv`) runs every attack against the prototype; each block has an accepted control.
- Full results and limits: the paper and `docs/test-results.md`.

## Contents

| Path | Content |
|------|---------|
| `paper/pdf/` | the paper (named and anonymous builds) |
| `paper/` | LaTeX sources, figures, data (`paper/data/*.csv` with READMEs) |
| `crates/` | Rust prototype: `tmcp-core` (hybrid KEM, composite signatures, wallet step-up), `tmcp-proto` (LITE/FULL handshakes, server and host), `tmcp-ledger`, `tmcp-eval` (benchmarks, attack suite, Code Mode harness) |
| `proofs/` | ProVerif models, mutants, checkers and the gate log |
| `docs/spec-pq.md` | the TMCP-PQ specification (a delta to `docs/spec.md`, the v1 specification) |
| `docs/decisions.md` | design decisions (ADR-nnn in the specification refer to this file) |
| `docs/review-round1.md`, `docs/audit-final.md` | the expert review round and the final audit, with dispositions |
| `docs/related-work.md` | the sources and what was checked in each |
| `docs/test-results.md` | what was run and what it showed |

## Build and check

```
cargo test --locked --workspace
cargo run -p tmcp-eval --bin attacks_pq
bash proofs/gate.sh
bash scripts/build_paper.sh
```

The scripts contain the tool paths of the author's machine (ProVerif 2.05, Tectonic); set them for your machine.

## Related work

TMCP v1, which this work extends: Tadepalli Vijaya Krishna, "TMCP: A Tiered Secure Model Context Protocol with a Quorum-Signed Ledger for Off-Path Trust", Zenodo, 2026, https://doi.org/10.5281/zenodo.25034023 (code: https://github.com/vjk7989/TMCP-Tiered-Secure-MCP).

## Licence

- Code, ProVerif models, tests and scripts: Apache-2.0 (`LICENSE`).
- Paper and figures: CC BY 4.0 (`LICENSE-CC-BY-4.0`).

## AI use

The paper's acknowledgment states how AI assistants were used in this work.
