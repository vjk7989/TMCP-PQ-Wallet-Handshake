//! Cryptographic and data-model core of TMCP (Trusted Model Context Protocol).
//!
//! The crate has no I/O and no protocol state machines; it provides the primitives the
//! protocol and ledger crates build on:
//!
//! - [`canon`]: canonical JSON, typed signature bytes and their tags, hex, SHA-256, ids.
//! - [`crypto`]: Ed25519 signatures, X25519, HMAC-SHA256 and HKDF.
//! - [`cert`]: signed certificates, tool records, delegation tokens and the [`TrustStore`](cert::TrustStore).
//! - [`replay`]: the per-session replay window.
//! - [`merkle`]: an RFC 6962 Merkle tree with inclusion proofs.
//! - [`error`]: the shared [`Error`](error::Error) type.
//! - [`kem`]: the hybrid X25519 + ML-KEM-768 key exchange (TMCP-PQ).
//! - [`composite`]: composite ML-DSA-65 + Ed25519 signatures, RFC 10073 (TMCP-PQ).
//! - [`wallet`]: chain-agnostic wallet step-up bodies and their chain encodings (TMCP-PQ).

#![forbid(unsafe_code)]

pub mod canon;
pub mod cert;
pub mod composite;
pub mod crypto;
pub mod error;
pub mod kem;
pub mod merkle;
pub mod replay;
pub mod wallet;
