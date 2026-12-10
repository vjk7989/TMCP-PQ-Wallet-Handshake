//! Ledger transactions (ADR-009): RegisterTool, Revoke, AnchorAudit.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use tmcp_core::canon::{canon, from_hex, id_of, to_hex, typed_bytes, TAG_ANCHOR, TAG_REVOKE};
use tmcp_core::cert::ToolRecord;
use tmcp_core::crypto::{self, SigningKey};
use tmcp_core::error::{Error, Result};

/// Signer keys by role: a key registered in one role cannot sign in another.
#[derive(Debug, Clone, Default)]
pub struct KeyLookup {
    /// Revoke signers.
    pub issuers: HashMap<String, [u8; 32]>,
    /// RegisterTool signers (by server id).
    pub servers: HashMap<String, [u8; 32]>,
    /// AnchorAudit signers (by log id).
    pub loggers: HashMap<String, [u8; 32]>,
}

impl KeyLookup {
    /// An empty lookup: no key is trusted.
    pub fn new() -> Self {
        Self::default()
    }
}

/// A ledger transaction (ADR-009).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Tx {
    /// A server's signed tool record.
    RegisterTool(ToolRecord),
    /// An issuer's signed revocation of `subject_id`.
    Revoke {
        /// The revoked identity (a server, agent or user id).
        subject_id: String,
        /// The issuer key id that signed.
        issuer: String,
        /// Free-text reason.
        reason: String,
        /// Hex issuer signature.
        sig: String,
    },
    /// A logger's signed anchor of an audit range.
    AnchorAudit {
        /// The audit log.
        log_id: String,
        /// First sequence number of the anchored range.
        first_seq: u64,
        /// Last sequence number of the anchored range.
        last_seq: u64,
        /// Hex Merkle root of the anchored audit entries.
        root: String,
        /// Hex logger signature.
        sig: String,
    },
}

fn revoke_body(subject_id: &str, issuer: &str, reason: &str) -> Value {
    json!({"subject_id": subject_id, "issuer": issuer, "reason": reason})
}

fn anchor_body(log_id: &str, first_seq: u64, last_seq: u64, root: &str) -> Value {
    json!({"log_id": log_id, "first_seq": first_seq, "last_seq": last_seq, "root": root})
}

fn check_sig(body: &Value, tag: &str, sig: &str, pk: &[u8; 32]) -> Result<()> {
    let sig: [u8; 64] = from_hex(sig)?.try_into().map_err(|_| Error::BadSignature)?;
    crypto::verify(pk, &typed_bytes(body, tag)?, &sig)
}

impl Tx {
    /// Revoke signed by the issuer key.
    pub fn new_revoke(subject_id: &str, issuer: &str, reason: &str, sk: &SigningKey) -> Result<Tx> {
        let body = revoke_body(subject_id, issuer, reason);
        let sig = to_hex(&crypto::sign(sk, &typed_bytes(&body, TAG_REVOKE)?));
        Ok(Tx::Revoke {
            subject_id: subject_id.into(),
            issuer: issuer.into(),
            reason: reason.into(),
            sig,
        })
    }

    /// AnchorAudit signed by the logger key.
    pub fn new_anchor(
        log_id: &str,
        first_seq: u64,
        last_seq: u64,
        root: &str,
        sk: &SigningKey,
    ) -> Result<Tx> {
        let body = anchor_body(log_id, first_seq, last_seq, root);
        let sig = to_hex(&crypto::sign(sk, &typed_bytes(&body, TAG_ANCHOR)?));
        Ok(Tx::AnchorAudit {
            log_id: log_id.into(),
            first_seq,
            last_seq,
            root: root.into(),
            sig,
        })
    }

    /// Check the signature against the key registered for the signer id.
    pub fn verify(&self, keys: &KeyLookup) -> Result<()> {
        match self {
            Tx::RegisterTool(r) => {
                let pk = keys.servers.get(&r.server_id).ok_or(Error::UnknownIssuer)?;
                // A server key counts only under its own id.
                if id_of(pk) != r.server_id {
                    return Err(Error::IdMismatch);
                }
                r.verify(pk)
            }
            Tx::Revoke {
                subject_id,
                issuer,
                reason,
                sig,
            } => {
                let pk = keys.issuers.get(issuer).ok_or(Error::UnknownIssuer)?;
                check_sig(
                    &revoke_body(subject_id, issuer, reason),
                    TAG_REVOKE,
                    sig,
                    pk,
                )
            }
            Tx::AnchorAudit {
                log_id,
                first_seq,
                last_seq,
                root,
                sig,
            } => {
                if first_seq > last_seq {
                    return Err(Error::BadRange);
                }
                let pk = keys.loggers.get(log_id).ok_or(Error::UnknownIssuer)?;
                check_sig(
                    &anchor_body(log_id, *first_seq, *last_seq, root),
                    TAG_ANCHOR,
                    sig,
                    pk,
                )
            }
        }
    }

    /// Canonical bytes of the whole transaction (signature included): the Merkle leaf.
    pub fn leaf(&self) -> Result<Vec<u8>> {
        canon(&serde_json::to_value(self).map_err(|e| Error::Json(e.to_string()))?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::key;
    use tmcp_core::canon::id_of;
    use tmcp_core::cert::{OutputLevel, Risk};

    fn keys() -> KeyLookup {
        let mut m = KeyLookup::new();
        m.issuers
            .insert("ca".into(), key(1).verifying_key().to_bytes());
        m.loggers
            .insert("log".into(), key(2).verifying_key().to_bytes());
        let srv = key(3).verifying_key().to_bytes();
        m.servers.insert(id_of(&srv), srv);
        m
    }

    fn tool(sk: &SigningKey) -> Tx {
        let mut r = ToolRecord {
            server_id: id_of(&sk.verifying_key().to_bytes()),
            name: "echo".into(),
            version: "1".into(),
            def_hash: "00".repeat(32),
            output_level: OutputLevel::Public,
            risk: Risk::Low,
            sig: String::new(),
        };
        r.sign(sk).unwrap();
        Tx::RegisterTool(r)
    }

    #[test]
    fn valid_txs_verify() {
        let k = keys();
        assert!(tool(&key(3)).verify(&k).is_ok());
        assert!(Tx::new_revoke("s", "ca", "", &key(1))
            .unwrap()
            .verify(&k)
            .is_ok());
        assert!(Tx::new_anchor("log", 0, 0, "ab", &key(2))
            .unwrap()
            .verify(&k)
            .is_ok());
    }

    #[test]
    fn wrong_key_unknown_signer_and_tamper_rejected() {
        let k = keys();
        assert_eq!(tool(&key(9)).verify(&k), Err(Error::UnknownIssuer));
        assert_eq!(
            Tx::new_revoke("s", "ca", "r", &key(2)).unwrap().verify(&k),
            Err(Error::BadSignature)
        );
        assert_eq!(
            Tx::new_revoke("s", "nobody", "r", &key(1))
                .unwrap()
                .verify(&k),
            Err(Error::UnknownIssuer)
        );
        let mut t = Tx::new_anchor("log", 1, 5, "ab", &key(2)).unwrap();
        if let Tx::AnchorAudit { last_seq, .. } = &mut t {
            *last_seq = 6;
        }
        assert_eq!(t.verify(&k), Err(Error::BadSignature));
        let mut r = Tx::new_revoke("s", "ca", "r", &key(1)).unwrap();
        if let Tx::Revoke { sig, .. } = &mut r {
            *sig = "zz".into();
        }
        assert!(r.verify(&k).is_err());
    }

    #[test]
    fn revoke_and_anchor_signatures_are_not_interchangeable() {
        // same key signs both; types differ so neither body verifies as the other
        let sk = key(1);
        let body = revoke_body("s", "ca", "r");
        let as_anchor = to_hex(&crypto::sign(&sk, &typed_bytes(&body, TAG_ANCHOR).unwrap()));
        let t = Tx::Revoke {
            subject_id: "s".into(),
            issuer: "ca".into(),
            reason: "r".into(),
            sig: as_anchor,
        };
        assert_eq!(t.verify(&keys()), Err(Error::BadSignature));
    }

    #[test]
    fn roles_are_separated() {
        let k = keys();
        // the logger key cannot sign a Revoke, even naming itself as issuer
        let r = Tx::new_revoke("s", "log", "r", &key(2)).unwrap();
        assert_eq!(r.verify(&k), Err(Error::UnknownIssuer));
        // a server key cannot sign an AnchorAudit
        let srv = key(3).verifying_key().to_bytes();
        let a = Tx::new_anchor(&id_of(&srv), 0, 1, "ab", &key(3)).unwrap();
        assert_eq!(a.verify(&k), Err(Error::UnknownIssuer));
        // an issuer key cannot register a tool
        let mut k2 = KeyLookup::new();
        k2.issuers.insert(id_of(&srv), srv);
        assert_eq!(tool(&key(3)).verify(&k2), Err(Error::UnknownIssuer));
    }

    #[test]
    fn inverted_anchor_range_rejected() {
        let a = Tx::new_anchor("log", 2, 1, "ab", &key(2)).unwrap();
        assert_eq!(a.verify(&keys()), Err(Error::BadRange));
        // the range is checked before the signer lookup and the signature
        let mut bad_sig = a.clone();
        if let Tx::AnchorAudit { sig, .. } = &mut bad_sig {
            *sig = "00".repeat(64);
        }
        assert_eq!(bad_sig.verify(&keys()), Err(Error::BadRange));
        assert_eq!(a.verify(&KeyLookup::new()), Err(Error::BadRange));
        assert!(Tx::new_anchor("log", 1, 1, "ab", &key(2))
            .unwrap()
            .verify(&keys())
            .is_ok());
    }

    #[test]
    fn leaf_is_deterministic_and_serde_roundtrips() {
        let t = Tx::new_revoke("s", "ca", "r", &key(1)).unwrap();
        assert_eq!(t.leaf().unwrap(), t.clone().leaf().unwrap());
        let back: Tx = serde_json::from_slice(&serde_json::to_vec(&t).unwrap()).unwrap();
        assert_eq!(back, t);
        assert_ne!(t.leaf().unwrap(), tool(&key(3)).leaf().unwrap());
    }
}

#[cfg(test)]
mod edge_tests {
    use super::*;
    use crate::testutil::key;
    use tmcp_core::canon::id_of;
    use tmcp_core::cert::{OutputLevel, Risk};

    fn keys() -> KeyLookup {
        let mut m = KeyLookup::new();
        m.issuers
            .insert("ca".into(), key(1).verifying_key().to_bytes());
        m.loggers
            .insert("log".into(), key(2).verifying_key().to_bytes());
        m
    }

    fn tool(sk: &SigningKey) -> Tx {
        let mut r = ToolRecord {
            server_id: id_of(&sk.verifying_key().to_bytes()),
            name: "echo".into(),
            version: "1".into(),
            def_hash: "00".repeat(32),
            output_level: OutputLevel::Public,
            risk: Risk::Low,
            sig: String::new(),
        };
        r.sign(sk).unwrap();
        Tx::RegisterTool(r)
    }

    #[test]
    fn revoke_signed_by_another_registered_key_is_rejected() {
        // "log" is in KeyLookup, but the Revoke names issuer "ca"
        let t = Tx::new_revoke("s", "ca", "r", &key(2)).unwrap();
        assert_eq!(t.verify(&keys()), Err(Error::BadSignature));
        // anchor for "log" signed by the ca key
        let a = Tx::new_anchor("log", 1, 2, "ab", &key(1)).unwrap();
        assert_eq!(a.verify(&keys()), Err(Error::BadSignature));
    }

    #[test]
    fn rewriting_issuer_or_subject_breaks_the_signature() {
        let k = keys();
        let mut t = Tx::new_revoke("s", "ca", "r", &key(1)).unwrap();
        if let Tx::Revoke { subject_id, .. } = &mut t {
            *subject_id = "s2".into();
        }
        assert_eq!(t.verify(&k), Err(Error::BadSignature));
        let mut t = Tx::new_revoke("s", "ca", "r", &key(1)).unwrap();
        if let Tx::Revoke { reason, .. } = &mut t {
            *reason = String::new();
        }
        assert_eq!(t.verify(&k), Err(Error::BadSignature));
        let mut t = Tx::new_anchor("log", 1, 2, "ab", &key(2)).unwrap();
        if let Tx::AnchorAudit { root, .. } = &mut t {
            *root = "ac".into();
        }
        assert_eq!(t.verify(&k), Err(Error::BadSignature));
    }

    #[test]
    fn empty_key_lookup_rejects_every_kind() {
        let k = KeyLookup::new();
        assert_eq!(tool(&key(3)).verify(&k), Err(Error::UnknownIssuer));
        assert_eq!(
            Tx::new_revoke("s", "ca", "r", &key(1)).unwrap().verify(&k),
            Err(Error::UnknownIssuer)
        );
        assert_eq!(
            Tx::new_anchor("log", 0, 0, "", &key(2)).unwrap().verify(&k),
            Err(Error::UnknownIssuer)
        );
    }

    #[test]
    fn empty_strings_sign_and_verify() {
        let mut k = keys();
        k.issuers
            .insert(String::new(), key(4).verifying_key().to_bytes());
        k.loggers
            .insert(String::new(), key(4).verifying_key().to_bytes());
        assert!(Tx::new_revoke("", "", "", &key(4))
            .unwrap()
            .verify(&k)
            .is_ok());
        assert!(Tx::new_anchor("", 0, 0, "", &key(4))
            .unwrap()
            .verify(&k)
            .is_ok());
    }

    #[test]
    fn anchor_extreme_and_inverted_ranges() {
        let k = keys();
        let t = Tx::new_anchor("log", u64::MAX, u64::MAX, "ab", &key(2)).unwrap();
        assert!(t.verify(&k).is_ok());
        assert!(t.leaf().is_ok());
        let back: Tx = serde_json::from_slice(&serde_json::to_vec(&t).unwrap()).unwrap();
        assert_eq!(back.leaf().unwrap(), t.leaf().unwrap());
        // first_seq > last_seq is rejected by verify (G1-f1), before the signature
        let inv = Tx::new_anchor("log", 5, 1, "ab", &key(2)).unwrap();
        assert_eq!(inv.verify(&k), Err(Error::BadRange));
        // moving first_seq changes the signed bytes
        let mut sw = Tx::new_anchor("log", 1, 5, "ab", &key(2)).unwrap();
        if let Tx::AnchorAudit { first_seq, .. } = &mut sw {
            *first_seq = 2;
        }
        assert_eq!(sw.verify(&k), Err(Error::BadSignature));
    }

    #[test]
    fn signature_of_wrong_length_or_case_is_rejected() {
        let k = keys();
        let good = Tx::new_revoke("s", "ca", "r", &key(1)).unwrap();
        let Tx::Revoke { sig, .. } = &good else {
            unreachable!()
        };
        // 0, 63 and 65 bytes: BadSignature, not BadKey
        for bad in [String::new(), sig[..126].to_string(), format!("{sig}00")] {
            let mut t = good.clone();
            if let Tx::Revoke { sig, .. } = &mut t {
                *sig = bad;
            }
            assert_eq!(t.verify(&k), Err(Error::BadSignature));
        }
        let mut a = Tx::new_anchor("log", 1, 2, "ab", &key(2)).unwrap();
        if let Tx::AnchorAudit { sig, .. } = &mut a {
            sig.push_str("00");
        }
        assert_eq!(a.verify(&k), Err(Error::BadSignature));
    }

    #[test]
    fn server_key_must_sit_under_its_own_id() {
        let srv = key(3).verifying_key().to_bytes();
        let other = key(4).verifying_key().to_bytes();
        // the map entry for the record's server id holds another key
        let mut k = KeyLookup::new();
        k.servers.insert(id_of(&srv), other);
        assert_eq!(tool(&key(3)).verify(&k), Err(Error::IdMismatch));
        // the right key under the right id verifies
        k.servers.insert(id_of(&srv), srv);
        assert!(tool(&key(3)).verify(&k).is_ok());
        // the right key under a foreign id is not reachable by the record
        let mut k = KeyLookup::new();
        k.servers.insert("other".into(), srv);
        assert_eq!(tool(&key(3)).verify(&k), Err(Error::UnknownIssuer));
    }

    #[test]
    fn signed_bodies_are_golden_and_typed_bytes_errors_surface() {
        assert_eq!(
            typed_bytes(&revoke_body("s", "ca", "r"), TAG_REVOKE).unwrap(),
            br#"{"issuer":"ca","reason":"r","subject_id":"s","t":"tmcp1/revoke"}"#
        );
        assert_eq!(
            typed_bytes(&anchor_body("log", 1, 2, "ab"), TAG_ANCHOR).unwrap(),
            br#"{"first_seq":1,"last_seq":2,"log_id":"log","root":"ab","t":"tmcp1/anchor"}"#
        );
        let sig = "00".repeat(64);
        let pk = key(1).verifying_key().to_bytes();
        assert_eq!(
            check_sig(&json!([1]), TAG_REVOKE, &sig, &pk),
            Err(Error::NotObject)
        );
        assert_eq!(
            check_sig(&json!({"t": "x"}), TAG_REVOKE, &sig, &pk),
            Err(Error::TagPresent)
        );
    }

    #[test]
    fn serde_roundtrip_preserves_leaf_for_every_kind() {
        for t in [
            tool(&key(3)),
            Tx::new_revoke("s", "ca", "r\n\"x\"", &key(1)).unwrap(),
            Tx::new_anchor("log", 3, 9, "ab", &key(2)).unwrap(),
        ] {
            let json = serde_json::to_vec(&t).unwrap();
            let back: Tx = serde_json::from_slice(&json).unwrap();
            assert_eq!(back, t);
            assert_eq!(back.leaf().unwrap(), t.leaf().unwrap());
            // via a generic Value as well
            let v: Value = serde_json::from_slice(&json).unwrap();
            let back2: Tx = serde_json::from_value(v).unwrap();
            assert_eq!(back2.leaf().unwrap(), t.leaf().unwrap());
        }
    }

    #[test]
    fn leaf_covers_the_signature() {
        let a = Tx::new_revoke("s", "ca", "r", &key(1)).unwrap();
        let mut b = a.clone();
        if let Tx::Revoke { sig, .. } = &mut b {
            *sig = "00".repeat(64);
        }
        assert_ne!(a.leaf().unwrap(), b.leaf().unwrap());
    }
}

#[cfg(test)]
mod fw1_14_tests {
    use super::*;
    use crate::testutil::{key, pk};
    use tmcp_core::cert::{OutputLevel, Risk};

    fn keys() -> KeyLookup {
        let mut m = KeyLookup::new();
        m.issuers.insert("ca".into(), pk(1));
        m.loggers.insert("log".into(), pk(2));
        m.servers.insert(id_of(&pk(3)), pk(3));
        m
    }

    fn record(server_id: &str, sk: &SigningKey) -> ToolRecord {
        let mut r = ToolRecord {
            server_id: server_id.into(),
            name: "echo".into(),
            version: "1".into(),
            def_hash: "00".repeat(32),
            output_level: OutputLevel::Public,
            risk: Risk::Low,
            sig: String::new(),
        };
        r.sign(sk).unwrap();
        r
    }

    fn with_sig(t: &Tx, s: &str) -> Tx {
        let mut t = t.clone();
        match &mut t {
            Tx::RegisterTool(r) => r.sig = s.into(),
            Tx::Revoke { sig, .. } | Tx::AnchorAudit { sig, .. } => *sig = s.into(),
        }
        t
    }

    /// Flip the low bit of the first byte (ASCII stays ASCII).
    fn flip(s: &str) -> String {
        let mut b = s.as_bytes().to_vec();
        b[0] ^= 1;
        String::from_utf8(b).unwrap()
    }

    /// Flip one bit of the first signature byte, keeping the hex well formed.
    fn flip_hex(s: &str) -> String {
        let mut b = from_hex(s).unwrap();
        b[0] ^= 1;
        to_hex(&b)
    }

    const REVOKE_GOLDEN: &[u8] =
        br#"{"issuer":"ca","reason":"r","subject_id":"s","t":"tmcp1/revoke"}"#;
    const ANCHOR_GOLDEN: &[u8] =
        br#"{"first_seq":1,"last_seq":2,"log_id":"log","root":"ab","t":"tmcp1/anchor"}"#;

    #[test]
    fn revoke_signature_over_golden_literal_verifies_and_each_field_binds() {
        // a signature over the literal pre-change bytes is the one new_revoke makes
        let sig = to_hex(&crypto::sign(&key(1), REVOKE_GOLDEN));
        let good = Tx::new_revoke("s", "ca", "r", &key(1)).unwrap();
        assert_eq!(good, with_sig(&good, &sig));
        assert_eq!(good.verify(&keys()), Ok(()));
        let mut k = keys();
        k.issuers.insert(flip("ca"), pk(1));
        let r = |subject_id: String, issuer: String, reason: String| Tx::Revoke {
            subject_id,
            issuer,
            reason,
            sig: sig.clone(),
        };
        for t in [
            r(flip("s"), "ca".into(), "r".into()),
            r("s".into(), flip("ca"), "r".into()),
            r("s".into(), "ca".into(), flip("r")),
            with_sig(&good, &flip_hex(&sig)),
        ] {
            assert_eq!(t.verify(&k), Err(Error::BadSignature), "{t:?}");
        }
    }

    #[test]
    fn anchor_signature_over_golden_literal_verifies_and_each_field_binds() {
        let sig = to_hex(&crypto::sign(&key(2), ANCHOR_GOLDEN));
        let good = Tx::new_anchor("log", 1, 2, "ab", &key(2)).unwrap();
        assert_eq!(good, with_sig(&good, &sig));
        assert_eq!(good.verify(&keys()), Ok(()));
        let mut k = keys();
        k.loggers.insert(flip("log"), pk(2));
        let a = |log_id: String, first_seq: u64, last_seq: u64, root: String| Tx::AnchorAudit {
            log_id,
            first_seq,
            last_seq,
            root,
            sig: sig.clone(),
        };
        for t in [
            a(flip("log"), 1, 2, "ab".into()),
            a("log".into(), 0, 2, "ab".into()),
            a("log".into(), 1, 3, "ab".into()),
            a("log".into(), 1, 2, flip("ab")),
            with_sig(&good, &flip_hex(&sig)),
        ] {
            assert_eq!(t.verify(&k), Err(Error::BadSignature), "{t:?}");
        }
    }

    #[test]
    fn anchor_range_boundaries() {
        let k = keys();
        let anchor = |f: u64, l: u64| Tx::new_anchor("log", f, l, "ab", &key(2)).unwrap();
        // first == last is a valid one-entry range at both ends of u64
        for s in [0, u64::MAX] {
            assert_eq!(anchor(s, s).verify(&k), Ok(()), "{s}");
        }
        assert_eq!(anchor(0, u64::MAX).verify(&k), Ok(()));
        // first = last + 1 (and wider) is rejected even when correctly signed
        for (f, l) in [(1, 0), (u64::MAX, u64::MAX - 1), (u64::MAX, 0)] {
            assert_eq!(anchor(f, l).verify(&k), Err(Error::BadRange), "{f}>{l}");
        }
    }

    #[test]
    fn bad_range_is_checked_before_signer_lookup_hex_and_crypto() {
        // unknown signer AND an unparseable or bogus signature: only the range check fires
        let long = "00".repeat(64);
        let ff = "ff".repeat(64);
        for sig in ["", "zz", "abc", "00", long.as_str(), ff.as_str()] {
            let t = Tx::AnchorAudit {
                log_id: "nobody".into(),
                first_seq: 1,
                last_seq: 0,
                root: String::new(),
                sig: sig.into(),
            };
            assert_eq!(t.verify(&KeyLookup::new()), Err(Error::BadRange), "{sig:?}");
            assert_eq!(t.verify(&keys()), Err(Error::BadRange), "{sig:?}");
        }
        // the same garbage on a valid range reaches the lookup, then the hex parse
        let ok_range = |sig: &str| Tx::AnchorAudit {
            log_id: "log".into(),
            first_seq: 0,
            last_seq: 0,
            root: String::new(),
            sig: sig.into(),
        };
        assert_eq!(
            ok_range("zz").verify(&KeyLookup::new()),
            Err(Error::UnknownIssuer)
        );
        assert_eq!(
            ok_range("zz").verify(&keys()),
            Err(Error::Hex("non-hex character"))
        );
    }

    #[test]
    fn register_tool_key_must_sit_under_its_own_id() {
        let id3 = id_of(&pk(3));
        let reg = |id: &str, seed: u8| Tx::RegisterTool(record(id, &key(seed)));
        // correct pair verifies
        assert_eq!(reg(&id3, 3).verify(&keys()), Ok(()));
        // the id differing only by case: the map has it, but id_of(pk) is lowercase hex
        let upper = id3.to_uppercase();
        assert_ne!(upper, id3);
        let mut k = KeyLookup::new();
        k.servers.insert(upper.clone(), pk(3));
        assert_eq!(reg(&upper, 3).verify(&k), Err(Error::IdMismatch));
        // empty server id mapped to a real key
        let mut k = KeyLookup::new();
        k.servers.insert(String::new(), pk(3));
        assert_eq!(reg("", 3).verify(&k), Err(Error::IdMismatch));
        // a valid key of another server under this server's id, whoever signed
        let mut k = KeyLookup::new();
        k.servers.insert(id3.clone(), pk(4));
        assert_eq!(reg(&id3, 4).verify(&k), Err(Error::IdMismatch));
        assert_eq!(reg(&id3, 3).verify(&k), Err(Error::IdMismatch));
        // the id check runs before the signature: a garbage sig still yields IdMismatch
        assert_eq!(
            with_sig(&reg(&id3, 3), "zz").verify(&k),
            Err(Error::IdMismatch)
        );
        // right id/key pair, record signed by another key: BadSignature
        let id4 = id_of(&pk(4));
        let mut k = KeyLookup::new();
        k.servers.insert(id4.clone(), pk(4));
        assert_eq!(reg(&id4, 3).verify(&k), Err(Error::BadSignature));
        // an id absent from the map stays UnknownIssuer (lookup precedes the id check)
        assert_eq!(reg(&id4, 4).verify(&keys()), Err(Error::UnknownIssuer));
    }

    #[test]
    fn wrong_length_signature_is_bad_signature_for_every_kind() {
        let k = keys();
        let txs = [
            Tx::RegisterTool(record(&id_of(&pk(3)), &key(3))),
            Tx::new_revoke("s", "ca", "r", &key(1)).unwrap(),
            Tx::new_anchor("log", 1, 2, "ab", &key(2)).unwrap(),
        ];
        let odd127 = "ab".repeat(64)[..127].to_string();
        for t in &txs {
            assert_eq!(t.verify(&k), Ok(()));
            for n in [0usize, 1, 63, 65, 128] {
                let bad = with_sig(t, &"ab".repeat(n));
                assert_eq!(bad.verify(&k), Err(Error::BadSignature), "{n}: {t:?}");
            }
            // odd-length hex is a Hex error, not BadSignature (current behaviour)
            for odd in ["a", "abc", odd127.as_str()] {
                assert_eq!(with_sig(t, odd).verify(&k), Err(Error::Hex("odd length")));
            }
            // a well-formed 64-byte signature that does not verify
            assert_eq!(
                with_sig(t, &"00".repeat(64)).verify(&k),
                Err(Error::BadSignature)
            );
        }
    }
}

#[cfg(test)]
mod fw1_16_tests {
    use super::*;
    use crate::testutil::{anchor, revoke, tool};
    use serde_json::json;

    /// Every variant refuses an unknown member in its body (the enum is externally
    /// tagged, so `deny_unknown_fields` applies to each struct variant; the RegisterTool
    /// body is a `ToolRecord`, which denies them itself).
    #[test]
    fn every_variant_refuses_an_unknown_member() {
        for tx in [tool("echo"), revoke("srv"), anchor(0, 4, "cd")] {
            let v = serde_json::to_value(&tx).unwrap();
            assert_eq!(serde_json::from_value::<Tx>(v.clone()).unwrap(), tx);
            let mut bad = v;
            let body = bad.as_object_mut().unwrap().values_mut().next().unwrap();
            body["extra"] = json!(1);
            assert!(serde_json::from_value::<Tx>(bad).is_err(), "{tx:?}");
        }
    }
}

#[cfg(test)]
mod fw1_16_edge_tests {
    use super::*;
    use crate::testutil::{anchor, revoke, tool};
    use serde_json::{json, Value};

    fn all() -> [Tx; 3] {
        [tool("echo"), revoke("srv"), anchor(0, 4, "cd")]
    }

    /// (tag, body) of the externally tagged JSON of `tx`.
    fn tag_body(tx: &Tx) -> (String, Value) {
        let v = serde_json::to_value(tx).unwrap();
        let (tag, body) = v.as_object().unwrap().iter().next().unwrap();
        (tag.clone(), body.clone())
    }

    /// The variant tag is matched exactly: other cases, padding and suffixes are refused,
    /// from a Value and from text.
    #[test]
    fn tag_spelling_variants_are_refused() {
        for tx in all() {
            let (tag, body) = tag_body(&tx);
            let ok = json!({ tag.clone(): body.clone() });
            assert_eq!(serde_json::from_value::<Tx>(ok).unwrap(), tx);
            let mut first_lower = tag.clone();
            first_lower[..1].make_ascii_lowercase();
            for bad in [
                tag.to_lowercase(),
                tag.to_uppercase(),
                first_lower,
                format!(" {tag}"),
                format!("{tag} "),
                format!("{tag}x"),
                String::new(),
            ] {
                let v = json!({ bad.clone(): body.clone() });
                assert!(serde_json::from_value::<Tx>(v.clone()).is_err(), "{bad:?}");
                assert!(
                    serde_json::from_str::<Tx>(&v.to_string()).is_err(),
                    "{bad:?} text"
                );
            }
        }
    }

    /// A second top-level member next to the tag is refused, before or after it.
    #[test]
    fn second_top_level_member_is_refused() {
        for tx in all() {
            let (tag, body) = tag_body(&tx);
            let after = format!("{{\"{tag}\":{body},\"extra\":1}}");
            let before = format!("{{\"extra\":1,\"{tag}\":{body}}}");
            let twice = format!("{{\"{tag}\":{body},\"{tag}\":{body}}}");
            for text in [&after, &before, &twice] {
                assert!(serde_json::from_str::<Tx>(text).is_err(), "{text}");
            }
            for text in [&after, &before] {
                let v: Value = serde_json::from_str(text).unwrap();
                assert!(serde_json::from_value::<Tx>(v).is_err(), "{text} value");
            }
        }
    }

    /// Empty and null shapes are refused: `{}`, `null`, `[]`, a bare tag string, and a
    /// null, empty-object or empty-array body.
    #[test]
    fn empty_and_null_shapes_are_refused() {
        for text in ["{}", "null", "[]", "\"Revoke\"", "\"AnchorAudit\""] {
            assert!(serde_json::from_str::<Tx>(text).is_err(), "{text}");
        }
        for tx in all() {
            let (tag, _) = tag_body(&tx);
            for body in [Value::Null, json!({}), json!([])] {
                let v = json!({ tag.clone(): body });
                assert!(serde_json::from_value::<Tx>(v).is_err(), "{tag}");
            }
        }
    }

    /// An extra member in text form (not only through a Value) is refused in every body,
    /// at the first, middle and last position.
    #[test]
    fn extra_member_in_body_text_is_refused_at_any_position() {
        for tx in all() {
            let (tag, body) = tag_body(&tx);
            let parts: Vec<String> = body
                .as_object()
                .unwrap()
                .iter()
                .map(|(k, v)| format!("{}:{v}", Value::String(k.clone())))
                .collect();
            // control: the same construction without the extra member parses
            let text = format!("{{\"{tag}\":{{{}}}}}", parts.join(","));
            assert_eq!(serde_json::from_str::<Tx>(&text).unwrap(), tx);
            for pos in [0, parts.len() / 2, parts.len()] {
                let mut p = parts.clone();
                p.insert(pos, "\"zz\":null".into());
                let text = format!("{{\"{tag}\":{{{}}}}}", p.join(","));
                assert!(serde_json::from_str::<Tx>(&text).is_err(), "{text}");
            }
        }
    }
}
