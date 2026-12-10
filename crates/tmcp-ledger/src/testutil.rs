//! Helpers shared by the unit tests: deterministic keys, the role-key lookup and the
//! transactions the tests sign with them.

use crate::block::{tx_root, Header};
use crate::tx::{KeyLookup, Tx};
use tmcp_core::canon::id_of;
use tmcp_core::cert::{OutputLevel, Risk, ToolRecord};
use tmcp_core::crypto::SigningKey;

/// The signing key with the 32-byte seed `[seed; 32]`.
pub(crate) fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

/// The public key of [`key`]`(seed)`.
pub(crate) fn pk(seed: u8) -> [u8; 32] {
    key(seed).verifying_key().to_bytes()
}

/// Validators 1..=n: validator `i` signs with `key(i + 1)`.
pub(crate) fn vals(n: u8) -> Vec<[u8; 32]> {
    (1..=n).map(pk).collect()
}

/// Role keys: issuer "ca" = key 50, logger "log" = key 51, one server = key 52.
pub(crate) fn keys() -> KeyLookup {
    let mut k = KeyLookup::new();
    k.issuers.insert("ca".into(), pk(50));
    k.loggers.insert("log".into(), pk(51));
    k.servers.insert(id_of(&pk(52)), pk(52));
    k
}

/// A Revoke of `id` signed by issuer "ca".
pub(crate) fn revoke(id: &str) -> Tx {
    Tx::new_revoke(id, "ca", "key leak", &key(50)).unwrap()
}

/// An AnchorAudit of `first..=last` for log "log".
pub(crate) fn anchor(first: u64, last: u64, root: &str) -> Tx {
    Tx::new_anchor("log", first, last, root, &key(51)).unwrap()
}

/// A RegisterTool of tool `name` by the [`keys`] server.
pub(crate) fn tool(name: &str) -> Tx {
    let mut r = ToolRecord {
        server_id: id_of(&pk(52)),
        name: name.into(),
        version: "1".into(),
        def_hash: "ab".repeat(32),
        output_level: OutputLevel::Public,
        risk: Risk::Low,
        sig: String::new(),
    };
    r.sign(&key(52)).unwrap();
    Tx::RegisterTool(r)
}

/// A height-1 header over no transactions.
pub(crate) fn header() -> Header {
    Header {
        height: 1,
        prev: "0".repeat(64),
        ts: 5,
        proposer: 1,
        tx_root: tx_root(&[]).unwrap(),
    }
}
