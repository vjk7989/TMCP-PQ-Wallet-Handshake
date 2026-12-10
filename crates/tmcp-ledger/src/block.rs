//! Ledger blocks and votes.

use crate::tx::Tx;
use serde::{Deserialize, Serialize};
use tmcp_core::canon::{from_hex, sha256, to_hex, typed_bytes, TAG_HEADER, TAG_VOTE};
use tmcp_core::crypto::{self, SigningKey};
use tmcp_core::error::{Error, Result};
use tmcp_core::merkle;

/// A block header: what the votes sign and the next header hashes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Header {
    /// Height, from 1.
    pub height: u64,
    /// Hex hash of the previous header.
    pub prev: String,
    /// Proposer timestamp.
    pub ts: u64,
    /// Index into the genesis validator list.
    pub proposer: u32,
    /// Hex Merkle root of the transaction leaves.
    pub tx_root: String,
}

/// (validator index, hex signature)
pub type Vote = (u32, String);

/// A header, its transactions and the votes collected so far.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Block {
    /// The header the votes are on.
    pub header: Header,
    /// Transactions, committed to by `header.tx_root`.
    pub txs: Vec<Tx>,
    /// Votes on `header`; only the valid ones count.
    pub votes: Vec<Vote>,
}

impl Header {
    /// Hex hash of the header: what the next header's `prev` holds.
    /// H(canon(header + "t":"tmcp1/header")).
    pub fn hash(&self) -> Result<String> {
        let v = serde_json::to_value(self).map_err(|e| Error::Json(e.to_string()))?;
        Ok(to_hex(&sha256(&typed_bytes(&v, TAG_HEADER)?)))
    }

    /// H(canon(header + "t":"tmcp1/vote")): the bytes a validator signs.
    fn vote_digest(&self) -> Result<[u8; 32]> {
        let v = serde_json::to_value(self).map_err(|e| Error::Json(e.to_string()))?;
        Ok(sha256(&typed_bytes(&v, TAG_VOTE)?))
    }
}

/// Hex Merkle root of the transactions' canonical leaves.
///
/// # Errors
/// A transaction that cannot be canonicalised.
pub fn tx_root(txs: &[Tx]) -> Result<String> {
    let leaves = txs.iter().map(Tx::leaf).collect::<Result<Vec<_>>>()?;
    Ok(to_hex(&merkle::root(&leaves)))
}

/// Validator `idx`'s vote on header `h`.
///
/// # Errors
/// `h` cannot be canonicalised.
pub fn sign_vote(sk: &SigningKey, idx: u32, h: &Header) -> Result<Vote> {
    Ok((idx, to_hex(&crypto::sign(sk, &h.vote_digest()?))))
}

/// Check that `sig` (hex) is `pk`'s vote on `h`.
///
/// # Errors
/// `BadSignature` for a wrong or malformed signature, or a hex error.
pub fn verify_vote(pk: &[u8; 32], h: &Header, sig: &str) -> Result<()> {
    let sig: [u8; 64] = from_hex(sig)?.try_into().map_err(|_| Error::BadSignature)?;
    crypto::verify(pk, &h.vote_digest()?, &sig)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::header;
    use tmcp_core::canon::canon;

    #[test]
    fn vote_roundtrip_and_binding() {
        let sk = SigningKey::from_bytes(&[1; 32]);
        let pk = sk.verifying_key().to_bytes();
        let h = header();
        let (idx, sig) = sign_vote(&sk, 2, &h).unwrap();
        assert_eq!(idx, 2);
        assert!(verify_vote(&pk, &h, &sig).is_ok());
        let mut h2 = h.clone();
        h2.ts += 1;
        assert_eq!(verify_vote(&pk, &h2, &sig), Err(Error::BadSignature));
        let other = SigningKey::from_bytes(&[2; 32]).verifying_key().to_bytes();
        assert!(verify_vote(&other, &h, &sig).is_err());
        assert!(verify_vote(&pk, &h, "xyz").is_err());
    }

    #[test]
    fn wrong_length_vote_signature_is_bad_signature() {
        let sk = SigningKey::from_bytes(&[1; 32]);
        let pk = sk.verifying_key().to_bytes();
        let h = header();
        let (_, sig) = sign_vote(&sk, 0, &h).unwrap();
        for bad in [String::new(), sig[..126].to_string(), format!("{sig}00")] {
            assert_eq!(verify_vote(&pk, &h, &bad), Err(Error::BadSignature));
        }
    }

    #[test]
    fn header_and_vote_bytes_are_golden() {
        let h = header();
        let v = serde_json::to_value(&h).unwrap();
        let body = format!(
            r#""height":1,"prev":"{}","proposer":1,"t":"tmcp1/"#,
            "0".repeat(64)
        );
        let tail = format!(r#","ts":5,"tx_root":"{}"}}"#, h.tx_root);
        let want = |tag: &str| format!("{{{body}{tag}\"{tail}");
        assert_eq!(
            typed_bytes(&v, TAG_VOTE).unwrap(),
            want("vote").into_bytes()
        );
        assert_eq!(
            typed_bytes(&v, TAG_HEADER).unwrap(),
            want("header").into_bytes()
        );
        assert_eq!(
            h.hash().unwrap(),
            to_hex(&sha256(&typed_bytes(&v, TAG_HEADER).unwrap()))
        );
    }

    #[test]
    fn vote_is_not_a_plain_header_hash_signature() {
        let sk = SigningKey::from_bytes(&[1; 32]);
        let pk = sk.verifying_key().to_bytes();
        let h = header();
        let plain = to_hex(&crypto::sign(
            &sk,
            &sha256(&canon(&serde_json::to_value(&h).unwrap()).unwrap()),
        ));
        assert!(verify_vote(&pk, &h, &plain).is_err());
    }

    #[test]
    fn header_hash_changes_with_any_field() {
        let h = header();
        let base = h.hash().unwrap();
        assert_eq!(base.len(), 64);
        for f in [
            Header {
                height: 2,
                ..h.clone()
            },
            Header {
                prev: "11".repeat(32),
                ..h.clone()
            },
            Header { ts: 6, ..h.clone() },
            Header {
                proposer: 2,
                ..h.clone()
            },
            Header {
                tx_root: "22".repeat(32),
                ..h.clone()
            },
        ] {
            assert_ne!(f.hash().unwrap(), base);
        }
    }

    #[test]
    fn empty_tx_root_is_hash_of_empty() {
        assert_eq!(tx_root(&[]).unwrap(), to_hex(&sha256(b"")));
    }
}

#[cfg(test)]
mod edge_tests {
    use super::*;
    use crate::testutil::header;

    #[test]
    fn vote_sig_wrong_length_or_empty_is_rejected() {
        let sk = SigningKey::from_bytes(&[1; 32]);
        let pk = sk.verifying_key().to_bytes();
        let h = header();
        let (_, sig) = sign_vote(&sk, 0, &h).unwrap();
        assert!(verify_vote(&pk, &h, "").is_err());
        assert!(verify_vote(&pk, &h, &sig[..126]).is_err());
        assert!(verify_vote(&pk, &h, &format!("{sig}00")).is_err());
        assert!(verify_vote(&pk, &h, &"00".repeat(64)).is_err());
    }

    #[test]
    fn vote_index_is_not_signed_so_signature_binds_only_the_header() {
        // documents current behaviour: the signed digest covers the header only
        let sk = SigningKey::from_bytes(&[1; 32]);
        let h = header();
        assert_eq!(
            sign_vote(&sk, 0, &h).unwrap().1,
            sign_vote(&sk, 7, &h).unwrap().1
        );
    }

    #[test]
    fn extreme_header_values_hash_and_vote() {
        let sk = SigningKey::from_bytes(&[1; 32]);
        let pk = sk.verifying_key().to_bytes();
        let h = Header {
            height: u64::MAX,
            prev: String::new(),
            ts: u64::MAX,
            proposer: u32::MAX,
            tx_root: String::new(),
        };
        assert_eq!(h.hash().unwrap().len(), 64);
        let (_, sig) = sign_vote(&sk, u32::MAX, &h).unwrap();
        assert!(verify_vote(&pk, &h, &sig).is_ok());
        let mut h2 = h.clone();
        h2.height = u64::MAX - 1;
        assert!(verify_vote(&pk, &h2, &sig).is_err());
    }

    #[test]
    fn block_serde_roundtrip_keeps_header_hash() {
        let sk = SigningKey::from_bytes(&[1; 32]);
        let h = header();
        let b = Block {
            votes: vec![sign_vote(&sk, 0, &h).unwrap()],
            header: h,
            txs: vec![],
        };
        let back: Block = serde_json::from_slice(&serde_json::to_vec(&b).unwrap()).unwrap();
        assert_eq!(back, b);
        assert_eq!(back.header.hash().unwrap(), b.header.hash().unwrap());
    }
}

#[cfg(test)]
mod fw1_14_tests {
    use super::*;
    use crate::testutil::header;
    use tmcp_core::canon::canon;

    fn key() -> SigningKey {
        SigningKey::from_bytes(&[1; 32])
    }

    #[test]
    fn header_hash_is_domain_separated_from_vote_digest_and_old_hash() {
        for h in [
            header(),
            Header {
                height: 0,
                prev: String::new(),
                ts: 0,
                proposer: 0,
                tx_root: String::new(),
            },
            // a field value that spells a tag member stays a quoted string
            Header {
                prev: r#"","t":"tmcp1/vote"#.into(),
                tx_root: "tmcp1/vote".into(),
                ..header()
            },
        ] {
            let hash = h.hash().unwrap();
            assert_ne!(hash, to_hex(&h.vote_digest().unwrap()), "{h:?}");
            let old = to_hex(&sha256(&canon(&serde_json::to_value(&h).unwrap()).unwrap()));
            assert_ne!(hash, old, "{h:?}");
        }
    }

    #[test]
    fn header_json_t_member_is_refused_on_deserialise() {
        // Header denies unknown members, so an incoming "t" can neither collide with the
        // hash tag nor reach typed_bytes (TagPresent) through a parsed header.
        let h = header();
        let mut v = serde_json::to_value(&h).unwrap();
        for tag in [TAG_VOTE, TAG_HEADER, "x"] {
            v.as_object_mut()
                .unwrap()
                .insert("t".into(), serde_json::Value::String(tag.into()));
            assert!(serde_json::from_value::<Header>(v.clone()).is_err());
        }
        // and the tagged value itself is refused by typed_bytes
        assert_eq!(typed_bytes(&v, TAG_HEADER), Err(Error::TagPresent));
    }

    #[test]
    fn vote_over_golden_literal_verifies_and_each_field_binds() {
        let h = header();
        let golden = format!(
            r#"{{"height":1,"prev":"{}","proposer":1,"t":"tmcp1/vote","ts":5,"tx_root":"{}"}}"#,
            "0".repeat(64),
            h.tx_root
        );
        let sig = to_hex(&crypto::sign(&key(), &sha256(golden.as_bytes())));
        assert_eq!(sign_vote(&key(), 0, &h).unwrap().1, sig);
        let pk = key().verifying_key().to_bytes();
        assert_eq!(verify_vote(&pk, &h, &sig), Ok(()));
        for f in [
            Header {
                height: 0,
                ..h.clone()
            },
            Header {
                prev: format!("1{}", "0".repeat(63)),
                ..h.clone()
            },
            Header { ts: 4, ..h.clone() },
            Header {
                proposer: 0,
                ..h.clone()
            },
            Header {
                tx_root: "f".to_string() + &h.tx_root[1..],
                ..h.clone()
            },
        ] {
            assert_ne!(f, h);
            assert_eq!(
                verify_vote(&pk, &f, &sig),
                Err(Error::BadSignature),
                "{f:?}"
            );
        }
        let mut b = from_hex(&sig).unwrap();
        b[0] ^= 1;
        assert_eq!(verify_vote(&pk, &h, &to_hex(&b)), Err(Error::BadSignature));
        // a header-hash-tag signature over the same fields is not a vote
        let as_header = to_hex(&crypto::sign(
            &key(),
            &sha256(&typed_bytes(&serde_json::to_value(&h).unwrap(), TAG_HEADER).unwrap()),
        ));
        assert_eq!(verify_vote(&pk, &h, &as_header), Err(Error::BadSignature));
    }

    #[test]
    fn vote_wrong_length_is_bad_signature_odd_hex_is_hex_error() {
        let pk = key().verifying_key().to_bytes();
        let h = header();
        for n in [0usize, 1, 63, 65, 128] {
            assert_eq!(
                verify_vote(&pk, &h, &"ab".repeat(n)),
                Err(Error::BadSignature),
                "{n}"
            );
        }
        for odd in ["a", "abc"] {
            assert_eq!(verify_vote(&pk, &h, odd), Err(Error::Hex("odd length")));
        }
        assert_eq!(
            verify_vote(&pk, &h, "zz"),
            Err(Error::Hex("non-hex character"))
        );
    }
}

#[cfg(test)]
mod fw1_16_tests {
    use super::*;
    use crate::testutil::header;
    use serde_json::{json, Value};

    /// `v` with one extra member.
    fn with_extra(mut v: Value) -> Value {
        v["extra"] = json!(1);
        v
    }

    #[test]
    fn header_refuses_an_unknown_member() {
        let h = header();
        let v = serde_json::to_value(&h).unwrap();
        assert_eq!(serde_json::from_value::<Header>(v.clone()).unwrap(), h);
        assert!(serde_json::from_value::<Header>(with_extra(v)).is_err());
    }

    #[test]
    fn block_refuses_an_unknown_member() {
        let b = Block {
            header: header(),
            txs: Vec::new(),
            votes: vec![(0, "ab".into())],
        };
        let v = serde_json::to_value(&b).unwrap();
        assert_eq!(serde_json::from_value::<Block>(v.clone()).unwrap(), b);
        assert!(serde_json::from_value::<Block>(with_extra(v)).is_err());
    }
}

#[cfg(test)]
mod fw1_16_edge_tests {
    use super::*;
    use crate::testutil::{anchor, header, revoke, tool};
    use serde_json::{json, Value};

    fn block() -> Block {
        let txs = vec![tool("echo"), revoke("srv"), anchor(0, 4, "cd")];
        let mut h = header();
        h.tx_root = tx_root(&txs).unwrap();
        let sk = SigningKey::from_bytes(&[1; 32]);
        let votes = vec![sign_vote(&sk, 0, &h).unwrap()];
        Block {
            header: h,
            txs,
            votes,
        }
    }

    /// Refused both through a Value and from text.
    fn refused(v: &Value) -> bool {
        serde_json::from_value::<Block>(v.clone()).is_err()
            && serde_json::from_str::<Block>(&v.to_string()).is_err()
    }

    #[test]
    fn control_block_roundtrips_from_value_and_text() {
        let b = block();
        let v = serde_json::to_value(&b).unwrap();
        assert_eq!(serde_json::from_value::<Block>(v.clone()).unwrap(), b);
        assert_eq!(serde_json::from_str::<Block>(&v.to_string()).unwrap(), b);
    }

    /// An extra member in the nested header is refused.
    #[test]
    fn extra_member_in_nested_header_is_refused() {
        let mut v = serde_json::to_value(block()).unwrap();
        v["header"]["extra"] = json!(1);
        assert!(refused(&v));
    }

    /// An extra member in any nested transaction body, or next to its tag, is refused.
    #[test]
    fn extra_member_in_each_nested_tx_is_refused() {
        let base = serde_json::to_value(block()).unwrap();
        for i in 0..3 {
            let mut v = base.clone();
            let tx = v["txs"][i].as_object_mut().unwrap();
            let body = tx.values_mut().next().unwrap();
            body["extra"] = json!(1);
            assert!(refused(&v), "tx {i} body");
            let mut v = base.clone();
            v["txs"][i]["extra"] = json!(1);
            assert!(refused(&v), "tx {i} outer");
        }
    }

    /// A vote is a 2-element array: a third element, one element, none, swapped
    /// elements, an object form or null is refused.
    #[test]
    fn vote_with_wrong_arity_or_shape_is_refused() {
        let base = serde_json::to_value(block()).unwrap();
        let (idx, sig) = block().votes[0].clone();
        for bad in [
            json!([idx, sig, "extra"]),
            json!([idx, sig, null]),
            json!([idx]),
            json!([]),
            json!([sig, idx]),
            json!({"0": idx, "1": sig}),
            json!({"idx": idx, "sig": sig}),
            json!(null),
        ] {
            let mut v = base.clone();
            v["votes"][0] = bad.clone();
            assert!(refused(&v), "{bad}");
        }
    }

    /// Null or missing members are refused (no silent default).
    #[test]
    fn null_or_missing_members_are_refused() {
        let base = serde_json::to_value(block()).unwrap();
        for field in ["header", "txs", "votes"] {
            let mut v = base.clone();
            v[field] = Value::Null;
            assert!(refused(&v), "{field} null");
            let mut v = base.clone();
            v.as_object_mut().unwrap().remove(field);
            assert!(refused(&v), "{field} missing");
        }
        for field in ["height", "prev", "ts", "proposer", "tx_root"] {
            let mut v = base.clone();
            v["header"].as_object_mut().unwrap().remove(field);
            assert!(refused(&v), "header.{field} missing");
        }
    }

    /// Member names are matched exactly: a differently cased known member is refused,
    /// and so is a duplicate member in text.
    #[test]
    fn header_member_case_variant_and_duplicate_are_refused() {
        let v = serde_json::to_value(header()).unwrap();
        let mut obj = v.as_object().unwrap().clone();
        let h = obj.remove("height").unwrap();
        obj.insert("Height".into(), h);
        assert!(serde_json::from_value::<Header>(Value::Object(obj)).is_err());
        let dup = v.to_string().replacen('{', "{\"height\":1,", 1);
        assert!(serde_json::from_str::<Header>(&dup).is_err(), "{dup}");
    }
}
