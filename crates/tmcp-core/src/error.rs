//! Shared error type.
//!
//! The variants are grouped by area and their order carries no meaning (in particular it is
//! not the order in which checks run; that order is documented on each checking function).

use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum Error {
    #[error("floating point numbers are not allowed in canonical JSON")]
    Float,
    #[error("invalid hex: {0}")]
    Hex(&'static str),
    #[error("invalid key or signature")]
    BadKey,
    #[error("signature verification failed")]
    BadSignature,
    #[error("MAC verification failed")]
    BadMac,
    #[error("requested output length too large")]
    BadLength,
    #[error("degenerate x25519 shared secret")]
    WeakSecret,
    #[error("unknown issuer")]
    UnknownIssuer,
    #[error("self-signed certificate")]
    SelfSigned,
    #[error("certificate expired")]
    Expired,
    #[error("certificate not yet valid")]
    NotYetValid,
    #[error("subject revoked")]
    Revoked,
    #[error("id does not match public key")]
    IdMismatch,
    #[error("server id mismatch")]
    ServerMismatch,
    #[error("timestamp outside replay window")]
    StaleTimestamp,
    #[error("duplicate nonce")]
    DuplicateNonce,
    #[error("duplicate key in JSON object")]
    DuplicateKey,
    #[error("replay window full")]
    WindowFull,
    #[error("leaf index {index} out of range for tree of size {size}")]
    IndexOutOfRange { index: usize, size: usize },
    #[error("invalid range")]
    BadRange,
    #[error("signed value is not a JSON object")]
    NotObject,
    #[error("signed value already has a \"t\" member")]
    TagPresent,
    #[error("invalid ML-KEM encapsulation key")]
    BadEk,
    #[error("invalid ML-KEM ciphertext")]
    BadCt,
    #[error("unknown signature algorithm")]
    BadAlg,
    #[error("invalid or unsupported wallet account")]
    UnsupportedChain,
    #[error("serialization error: {0}")]
    Json(String),
}

pub type Result<T> = std::result::Result<T, Error>;
