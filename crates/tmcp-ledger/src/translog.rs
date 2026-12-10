//! Transparency log baseline: one operator, signed tree heads, inclusion proofs, and a client
//! that keeps its latest head and checks consistency proofs between heads (spec section 8).

use crate::proof::{check_anchor, Admit, Anchor, AnchorGap, ToolHistory};
use crate::tx::{KeyLookup, Tx};
use serde_json::json;
use std::collections::HashMap;
use tmcp_core::canon::{from_hex, to_hex, typed_bytes, TAG_STH};
use tmcp_core::cert::TrustStore;
use tmcp_core::crypto::{self, SigningKey};
use tmcp_core::error::{Error, Result};
use tmcp_core::merkle::{self, Hash};

/// A signed tree head: the operator's signature over (size, root, ts).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sth {
    /// Number of leaves.
    pub size: u64,
    /// Hex Merkle root.
    pub root: String,
    /// Signing time.
    pub ts: u64,
    /// Hex Ed25519 signature over canon({size, root, ts, "t":"tmcp1/sth"}).
    pub sig_op: String,
}

/// Two operator-signed tree heads of the same size with different roots: a fork of the log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlogEvidence {
    /// The head the client held first.
    pub first: Sth,
    /// The conflicting head.
    pub second: Sth,
}

impl TlogEvidence {
    /// True iff both signatures verify under `op_pk`, the sizes are equal, both roots are
    /// hashes and the roots differ.
    pub fn check(&self, op_pk: &[u8; 32]) -> bool {
        verify_sth(&self.first, op_pk).is_ok()
            && verify_sth(&self.second, op_pk).is_ok()
            && self.first.size == self.second.size
            && root_hash(&self.first.root).is_some()
            && root_hash(&self.second.root).is_some()
            && self.first.root != self.second.root
    }
}

fn sth_msg(size: u64, root: &str, ts: u64) -> Result<Vec<u8>> {
    typed_bytes(&json!({"size": size, "root": root, "ts": ts}), TAG_STH)
}

/// The operator's append-only log: leaves plus the key that signs tree heads.
pub struct TransLog {
    leaves: Vec<Vec<u8>>,
    op_key: SigningKey,
}

impl TransLog {
    /// An empty log signed by `op_key`.
    pub fn new(op_key: SigningKey) -> Self {
        Self {
            leaves: Vec::new(),
            op_key,
        }
    }

    /// The operator's public key, for [`TransLogClient::new`].
    pub fn op_pk(&self) -> [u8; 32] {
        self.op_key.verifying_key().to_bytes()
    }

    /// The leaves in append order.
    pub fn leaves(&self) -> &[Vec<u8>] {
        &self.leaves
    }

    /// Append a leaf; returns its index.
    pub fn append(&mut self, data: &[u8]) -> usize {
        self.leaves.push(data.to_vec());
        self.leaves.len() - 1
    }

    /// A tree head over all leaves, signed at time `now`.
    ///
    /// # Errors
    /// The head cannot be canonicalised.
    pub fn sth(&self, now: u64) -> Result<Sth> {
        let size = self.leaves.len() as u64;
        let root = to_hex(&merkle::root(&self.leaves));
        let msg = sth_msg(size, &root, now)?;
        Ok(Sth {
            size,
            root,
            ts: now,
            sig_op: to_hex(&crypto::sign(&self.op_key, &msg)),
        })
    }

    /// Audit path for `index` in the tree of the first `size` leaves.
    ///
    /// # Errors
    /// [`TransLogError::SizeBeyondLog`] if `size` exceeds the log, [`TransLogError::BadPath`] for a bad index.
    pub fn prove(
        &self,
        index: usize,
        size: usize,
    ) -> std::result::Result<Vec<Hash>, TransLogError> {
        if size > self.leaves.len() {
            return Err(TransLogError::SizeBeyondLog {
                size,
                len: self.leaves.len(),
            });
        }
        merkle::prove(&self.leaves[..size], index).map_err(TransLogError::BadPath)
    }

    /// Consistency proof between the trees of the first `old` and the first `new` leaves.
    ///
    /// # Errors
    /// [`TransLogError::SizeBeyondLog`] if `new` exceeds the log, [`TransLogError::BadPath`] if
    /// `old` is 0 or above `new`.
    pub fn consistency(
        &self,
        old: usize,
        new: usize,
    ) -> std::result::Result<Vec<Hash>, TransLogError> {
        if new > self.leaves.len() {
            return Err(TransLogError::SizeBeyondLog {
                size: new,
                len: self.leaves.len(),
            });
        }
        merkle::consistency_proof(&self.leaves[..new], old).map_err(TransLogError::BadPath)
    }
}

/// Check the operator signature on a tree head.
///
/// # Errors
/// `BadSignature` or a hex error.
pub fn verify_sth(sth: &Sth, op_pk: &[u8; 32]) -> Result<()> {
    let sig: [u8; 64] = from_hex(&sth.sig_op)?
        .try_into()
        .map_err(|_| Error::BadSignature)?;
    crypto::verify(op_pk, &sth_msg(sth.size, &sth.root, sth.ts)?, &sig)
}

/// Checks inclusion against the STH's root and size (this is where size is bound).
/// The caller must have checked the STH with `verify_sth`.
pub fn verify_inclusion(sth: &Sth, leaf: &[u8], index: usize, path: &[Hash]) -> bool {
    let Ok(root) = from_hex(&sth.root) else {
        return false;
    };
    let Ok(root) = Hash::try_from(root) else {
        return false;
    };
    let Ok(size) = usize::try_from(sth.size) else {
        return false;
    };
    merkle::verify(leaf, index, size, path, &root)
}

/// Why a log entry or an audit path is refused.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum TransLogError {
    /// The tree head is not signed by the operator.
    #[error("STH signature invalid: {0}")]
    BadSth(Error),
    /// The leaf is not in the tree head's tree.
    #[error("leaf is not in the STH's tree")]
    NotIncluded,
    /// The leaf is not the canonical encoding of a transaction.
    #[error("leaf is not a transaction")]
    BadLeaf,
    /// The transaction is invalid.
    #[error("invalid transaction: {0}")]
    BadTx(Error),
    /// An anchor range that does not follow the recorded one.
    #[error(transparent)]
    AnchorGap(#[from] AnchorGap),
    /// A tree larger than the log was requested.
    #[error("requested a tree of {size} leaves but the log holds {len}")]
    SizeBeyondLog {
        /// The requested tree size.
        size: usize,
        /// The number of leaves in the log.
        len: usize,
    },
    /// The audit path could not be built.
    #[error("cannot build the audit path: {0}")]
    BadPath(Error),
    /// Two signed heads of the same size disagree on the root: the operator forked the log.
    #[error("the operator signed two different trees of {} leaves", .0.first.size)]
    Equivocation(Box<TlogEvidence>),
    /// The consistency proof from the held head to the new head does not verify. The proof is
    /// unsigned, so nothing is attributed and the old head is kept.
    #[error("consistency proof from the held head does not verify")]
    BadConsistency,
    /// The head is older than the one already held.
    #[error("head of {got} leaves is older than the held head of {have}")]
    StaleHead {
        /// The size of the held head.
        have: u64,
        /// The size of the offered head.
        got: u64,
    },
    /// A tool definition that was replaced came back.
    #[error("tool {name} of server {server_id} returns to a replaced definition")]
    Rollback {
        /// The server that registered the tool.
        server_id: String,
        /// The tool name.
        name: String,
    },
}

/// A client of the transparency log baseline: trusts one operator key for STHs and the role
/// keys for the transactions in the leaves.
pub struct TransLogClient {
    op_pk: [u8; 32],
    keys: KeyLookup,
    /// AnchorAudit ranges per log_id, like `LightClient`.
    anchors: HashMap<String, Anchor>,
    /// Registered tool definitions, for the rollback rule.
    tools: ToolHistory,
    /// The latest accepted tree head.
    head: Option<Sth>,
    /// The first fork found; every later ingest returns it.
    latch: Option<Box<TlogEvidence>>,
}

/// Parse a hex root into a hash.
fn root_hash(root: &str) -> Option<Hash> {
    Hash::try_from(from_hex(root).ok()?).ok()
}

impl TransLogClient {
    /// A client trusting `op_pk` for tree heads and `keys` for the transactions.
    pub fn new(op_pk: [u8; 32], keys: KeyLookup) -> Self {
        Self {
            op_pk,
            keys,
            anchors: HashMap::new(),
            tools: ToolHistory::default(),
            head: None,
            latch: None,
        }
    }

    /// The latest accepted tree head.
    pub fn head(&self) -> Option<&Sth> {
        self.head.as_ref()
    }

    /// The fork evidence, once an equivocation was found.
    pub fn evidence(&self) -> Option<&TlogEvidence> {
        self.latch.as_deref()
    }

    /// Check a head against the held one: same size and root, a consistent larger head, or an
    /// error. The first fork sets the latch.
    fn check_head(
        &mut self,
        sth: &Sth,
        consistency: &[Hash],
    ) -> std::result::Result<(), TransLogError> {
        let Some(old) = &self.head else {
            return Ok(());
        };
        // A fork is two real trees: a root that is not a hash is no evidence of one.
        let Some(new_root) = root_hash(&sth.root) else {
            return Err(TransLogError::BadConsistency);
        };
        if sth.size == old.size {
            if sth.root == old.root {
                return Ok(());
            }
            if root_hash(&old.root).is_none() {
                return Err(TransLogError::BadConsistency);
            }
            let ev = Box::new(TlogEvidence {
                first: old.clone(),
                second: sth.clone(),
            });
            self.latch = Some(ev.clone());
            return Err(TransLogError::Equivocation(ev));
        }
        if sth.size < old.size {
            return Err(TransLogError::StaleHead {
                have: old.size,
                got: sth.size,
            });
        }
        let consistent = match (
            usize::try_from(old.size),
            usize::try_from(sth.size),
            root_hash(&old.root),
        ) {
            (Ok(m), Ok(n), Some(old_root)) => {
                merkle::verify_consistency(m, n, &old_root, &new_root, consistency)
            }
            _ => false,
        };
        if consistent {
            Ok(())
        } else {
            Err(TransLogError::BadConsistency)
        }
    }

    /// The anchored audit ranges per log id.
    pub fn anchors(&self) -> &HashMap<String, Anchor> {
        &self.anchors
    }

    /// Check the STH, its place after the held head (`consistency` is the proof from the held
    /// head to `sth`; empty for the first head or the same head), the inclusion proof and the
    /// tx signature, then apply the tx: Revoke
    /// goes to `trust`, RegisterTool to `tool_pins(server_id, name, def_hash)` (not for a
    /// revoked server; a definition that returns after being replaced is `Rollback`),
    /// AnchorAudit to `anchors` (contiguous ranges only, see `proof::check_anchor`).
    /// `Ok` without a pin call means the server is revoked: check `TrustStore::is_revoked`.
    /// Nothing is applied on error. The held head moves only when the whole ingest succeeds;
    /// the first fork latches and is returned by every later ingest.
    #[allow(clippy::too_many_arguments)] // the contract fixes this signature (spec section 8)
    pub fn ingest(
        &mut self,
        sth: &Sth,
        consistency: &[Hash],
        leaf: &[u8],
        index: usize,
        path: &[Hash],
        trust: &mut TrustStore,
        tool_pins: &mut impl FnMut(&str, &str, &str),
    ) -> std::result::Result<(), TransLogError> {
        verify_sth(sth, &self.op_pk).map_err(TransLogError::BadSth)?;
        if let Some(ev) = &self.latch {
            return Err(TransLogError::Equivocation(ev.clone()));
        }
        self.check_head(sth, consistency)?;
        let tx: Tx = serde_json::from_slice(leaf).map_err(|_| TransLogError::BadLeaf)?;
        // the proof and the signature cover the canonical leaf: any other encoding of the
        // same transaction is refused
        if tx.leaf().map_err(TransLogError::BadTx)? != leaf {
            return Err(TransLogError::BadLeaf);
        }
        if !verify_inclusion(sth, leaf, index, path) {
            return Err(TransLogError::NotIncluded);
        }
        tx.verify(&self.keys).map_err(TransLogError::BadTx)?;
        let anchor = Anchor::from_tx(&tx);
        if let Some((log_id, a)) = &anchor {
            check_anchor(&self.anchors, log_id, a)?;
        }
        match tx {
            Tx::Revoke { subject_id, .. } => trust.revoke(&subject_id),
            Tx::RegisterTool(r) => match self.tools.admit(trust, &r) {
                Admit::Pin => tool_pins(&r.server_id, &r.name, &r.def_hash),
                Admit::Revoked => {}
                Admit::Rollback => {
                    return Err(TransLogError::Rollback {
                        server_id: r.server_id,
                        name: r.name,
                    })
                }
            },
            Tx::AnchorAudit { .. } => self.anchors.extend(anchor),
        }
        self.head = Some(sth.clone());
        Ok(())
    }
}

/// Test feed: one growing operator log, so that every ingest is consistent with the head the
/// client holds.
#[cfg(test)]
mod fed {
    use super::*;
    use std::ops::{Deref, DerefMut};

    pub(super) struct Fed {
        pub(super) c: TransLogClient,
        pub(super) log: TransLog,
    }

    impl Fed {
        pub(super) fn new(c: TransLogClient, op_key: SigningKey) -> Self {
            Self {
                c,
                log: TransLog::new(op_key),
            }
        }

        /// Append `leaf` to the log and ingest it under a head over the whole log, with the
        /// consistency proof from the client's held head.
        pub(super) fn push(
            &mut self,
            leaf: &[u8],
            trust: &mut TrustStore,
            pins: &mut impl FnMut(&str, &str, &str),
        ) -> std::result::Result<(), TransLogError> {
            let old = self.c.head().map(|h| h.size as usize);
            let index = self.log.append(leaf);
            let n = index + 1;
            let proof = old.map_or_else(Vec::new, |m| self.log.consistency(m, n).unwrap());
            let sth = self.log.sth(10).unwrap();
            let path = self.log.prove(index, n).unwrap();
            self.c.ingest(&sth, &proof, leaf, index, &path, trust, pins)
        }
    }

    impl Deref for Fed {
        type Target = TransLogClient;
        fn deref(&self) -> &TransLogClient {
            &self.c
        }
    }

    impl DerefMut for Fed {
        fn deref_mut(&mut self) -> &mut TransLogClient {
            &mut self.c
        }
    }
}

#[cfg(test)]
mod client_tests {
    use super::*;
    use crate::testutil::{key, pk};
    use tmcp_core::cert::{OutputLevel, Risk, ToolRecord};

    fn client() -> TransLogClient {
        let mut keys = KeyLookup::new();
        keys.issuers.insert("ca".into(), pk(50));
        keys.loggers.insert("log".into(), pk(51));
        keys.servers
            .insert(tmcp_core::canon::id_of(&pk(52)), pk(52));
        TransLogClient::new(pk(1), keys)
    }

    fn revoke(signer: u8) -> Tx {
        Tx::new_revoke("srv-x", "ca", "key leak", &key(signer)).unwrap()
    }

    /// Log with an unrelated entry, then `leaf` at index 1.
    fn log_with(leaf: &[u8]) -> (TransLog, Sth, Vec<Hash>) {
        let mut l = TransLog::new(key(1));
        l.append(b"other");
        l.append(leaf);
        let sth = l.sth(10).unwrap();
        let path = l.prove(1, 2).unwrap();
        (l, sth, path)
    }

    fn ingest(
        c: &mut TransLogClient,
        sth: &Sth,
        leaf: &[u8],
        path: &[Hash],
    ) -> (
        std::result::Result<(), TransLogError>,
        TrustStore,
        Vec<String>,
    ) {
        let mut ts = TrustStore::new();
        let mut pins = Vec::new();
        let r = c.ingest(sth, &[], leaf, 1, path, &mut ts, &mut |s, n, h| {
            pins.push(format!("{s}/{n}/{h}"))
        });
        (r, ts, pins)
    }

    #[test]
    fn valid_revoke_and_register_are_applied() {
        let leaf = revoke(50).leaf().unwrap();
        let (_, sth, path) = log_with(&leaf);
        let (r, ts, pins) = ingest(&mut client(), &sth, &leaf, &path);
        assert_eq!(r, Ok(()));
        assert!(ts.is_revoked("srv-x"));
        assert!(pins.is_empty());
        let mut rec = ToolRecord {
            server_id: tmcp_core::canon::id_of(&pk(52)),
            name: "echo".into(),
            version: "1".into(),
            def_hash: "ab".repeat(32),
            output_level: OutputLevel::Public,
            risk: Risk::Low,
            sig: String::new(),
        };
        rec.sign(&key(52)).unwrap();
        let leaf = Tx::RegisterTool(rec).leaf().unwrap();
        let (_, sth, path) = log_with(&leaf);
        let (r, ts, pins) = ingest(&mut client(), &sth, &leaf, &path);
        assert_eq!(r, Ok(()));
        assert!(!ts.is_revoked("srv-x"));
        assert_eq!(pins.len(), 1);
    }

    #[test]
    fn bad_sth_signature_applies_nothing() {
        let leaf = revoke(50).leaf().unwrap();
        let (_, mut sth, path) = log_with(&leaf);
        sth.ts += 1;
        let (r, ts, _) = ingest(&mut client(), &sth, &leaf, &path);
        assert_eq!(r, Err(TransLogError::BadSth(Error::BadSignature)));
        assert!(!ts.is_revoked("srv-x"));
        // STH signed by another operator key
        let mut other = TransLog::new(key(2));
        other.append(b"other");
        other.append(&leaf);
        let (r, _, _) = ingest(
            &mut client(),
            &other.sth(10).unwrap(),
            &leaf,
            &other.prove(1, 2).unwrap(),
        );
        assert_eq!(r, Err(TransLogError::BadSth(Error::BadSignature)));
    }

    #[test]
    fn bad_path_or_wrong_leaf_is_not_included() {
        let leaf = revoke(50).leaf().unwrap();
        let (_, sth, mut path) = log_with(&leaf);
        path[0][0] ^= 1;
        let (r, ts, _) = ingest(&mut client(), &sth, &leaf, &path);
        assert_eq!(r, Err(TransLogError::NotIncluded));
        assert!(!ts.is_revoked("srv-x"));
        let (_, sth, path) = log_with(&leaf);
        let other = Tx::new_revoke("srv-y", "ca", "x", &key(50))
            .unwrap()
            .leaf()
            .unwrap();
        let (r, _, _) = ingest(&mut client(), &sth, &other, &path);
        assert_eq!(r, Err(TransLogError::NotIncluded));
        let (r, _, _) = ingest(&mut client(), &sth, &leaf, &[]);
        assert_eq!(r, Err(TransLogError::NotIncluded));
    }

    #[test]
    fn tx_signed_with_the_wrong_role_key_is_rejected() {
        // Revoke signed by the logger key, not the issuer key.
        let leaf = revoke(51).leaf().unwrap();
        let (_, sth, path) = log_with(&leaf);
        let (r, ts, _) = ingest(&mut client(), &sth, &leaf, &path);
        assert_eq!(r, Err(TransLogError::BadTx(Error::BadSignature)));
        assert!(!ts.is_revoked("srv-x"));
        // Unknown issuer name.
        let leaf = Tx::new_revoke("srv-x", "nobody", "x", &key(50))
            .unwrap()
            .leaf()
            .unwrap();
        let (_, sth, path) = log_with(&leaf);
        let (r, _, _) = ingest(&mut client(), &sth, &leaf, &path);
        assert_eq!(r, Err(TransLogError::BadTx(Error::UnknownIssuer)));
    }

    #[test]
    fn non_tx_or_empty_leaf_is_rejected() {
        for leaf in [&b"not a tx"[..], b"", b"{}"] {
            let (_, sth, path) = log_with(leaf);
            let (r, ts, pins) = ingest(&mut client(), &sth, leaf, &path);
            assert_eq!(r, Err(TransLogError::BadLeaf), "{leaf:?}");
            assert!(!ts.is_revoked("srv-x") && pins.is_empty());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::OsRng;

    fn log(n: usize) -> TransLog {
        let mut l = TransLog::new(SigningKey::generate(&mut OsRng));
        for i in 0..n {
            l.append(format!("entry-{i}").as_bytes());
        }
        l
    }

    fn pk(l: &TransLog) -> [u8; 32] {
        l.op_key.verifying_key().to_bytes()
    }

    #[test]
    fn append_sth_inclusion() {
        let mut l = log(5);
        assert_eq!(l.append(b"entry-5"), 5);
        let mut l = l;
        l.leaves.pop();
        let sth = l.sth(100).unwrap();
        assert_eq!(sth.size, 5);
        verify_sth(&sth, &pk(&l)).unwrap();
        for i in 0..5 {
            let p = l.prove(i, 5).unwrap();
            assert!(verify_inclusion(
                &sth,
                format!("entry-{i}").as_bytes(),
                i,
                &p
            ));
        }
    }

    #[test]
    fn empty_log_sth_verifies() {
        let l = log(0);
        let sth = l.sth(1).unwrap();
        assert_eq!(sth.size, 0);
        assert_eq!(sth.root, to_hex(&tmcp_core::canon::sha256(b"")));
        verify_sth(&sth, &pk(&l)).unwrap();
        assert!(l.prove(0, 0).is_err());
    }

    #[test]
    fn tampered_sth_fails() {
        let l = log(3);
        let good = l.sth(10).unwrap();
        let pk = pk(&l);
        let mut s = good.clone();
        s.size += 1;
        assert!(verify_sth(&s, &pk).is_err());
        let mut s = good.clone();
        s.ts += 1;
        assert!(verify_sth(&s, &pk).is_err());
        let mut s = good.clone();
        s.root = to_hex(&[0u8; 32]);
        assert!(verify_sth(&s, &pk).is_err());
        let mut s = good.clone();
        let mut sig = from_hex(&s.sig_op).unwrap();
        sig[0] ^= 1;
        s.sig_op = to_hex(&sig);
        assert!(verify_sth(&s, &pk).is_err());
        s.sig_op = "zz".into();
        assert!(verify_sth(&s, &pk).is_err());
        s.sig_op = String::new();
        assert!(verify_sth(&s, &pk).is_err());
        assert!(verify_sth(&good, &[7u8; 32]).is_err());
    }

    #[test]
    fn wrong_path_or_leaf_fails_inclusion() {
        let l = log(6);
        let sth = l.sth(1).unwrap();
        let p = l.prove(2, 6).unwrap();
        assert!(verify_inclusion(&sth, b"entry-2", 2, &p));
        assert!(!verify_inclusion(&sth, b"entry-3", 2, &p));
        assert!(!verify_inclusion(&sth, b"entry-2", 3, &p));
        let other = l.prove(3, 6).unwrap();
        assert!(!verify_inclusion(&sth, b"entry-2", 2, &other));
        assert!(!verify_inclusion(&sth, b"entry-2", 2, &[]));
    }

    #[test]
    fn prove_for_older_size_and_bounds() {
        let l = log(6);
        let old = l.sth(1).unwrap();
        let mut l2 = log(0);
        l2.op_key = l.op_key.clone();
        for i in 0..4 {
            l2.append(format!("entry-{i}").as_bytes());
        }
        let sth4 = l2.sth(2).unwrap();
        let p = l.prove(1, 4).unwrap();
        assert!(verify_inclusion(&sth4, b"entry-1", 1, &p));
        assert!(!verify_inclusion(&old, b"entry-1", 1, &p));
        assert!(l.prove(4, 4).is_err());
        assert!(l.prove(0, 7).is_err());
    }

    /// One operator key signs two STHs with the same size but different roots (two forked
    /// logs). Separate clients each see only one fork and accept it: a client that never
    /// sees both heads cannot detect the split view (`head_tests` covers a client that
    /// sees both).
    #[test]
    fn equivocation_is_not_detected() {
        let key = SigningKey::generate(&mut OsRng);
        let mut a = TransLog::new(key.clone());
        let mut b = TransLog::new(key);
        for l in [&mut a, &mut b] {
            l.append(b"shared-0");
        }
        a.append(b"fork-A");
        b.append(b"fork-B");
        let (sth_a, sth_b) = (a.sth(5).unwrap(), b.sth(5).unwrap());
        assert_eq!(sth_a.size, sth_b.size);
        assert_ne!(sth_a.root, sth_b.root);
        let op_pk = pk(&a);
        // client 1 only talks to fork A, client 2 only to fork B
        assert!(verify_sth(&sth_a, &op_pk).is_ok());
        assert!(verify_sth(&sth_b, &op_pk).is_ok());
        assert!(verify_inclusion(
            &sth_a,
            b"fork-A",
            1,
            &a.prove(1, 2).unwrap()
        ));
        assert!(verify_inclusion(
            &sth_b,
            b"fork-B",
            1,
            &b.prove(1, 2).unwrap()
        ));
    }
}

#[cfg(test)]
mod head_tests {
    use super::*;
    use crate::testutil::{key, pk};

    fn client() -> TransLogClient {
        let mut keys = KeyLookup::new();
        keys.issuers.insert("ca".into(), pk(50));
        TransLogClient::new(pk(1), keys)
    }

    fn leaf(name: &str) -> Vec<u8> {
        Tx::new_revoke(name, "ca", "x", &key(50))
            .unwrap()
            .leaf()
            .unwrap()
    }

    /// A log of the named revocations.
    fn log_of(names: &[&str]) -> TransLog {
        let mut l = TransLog::new(key(1));
        for n in names {
            l.append(&leaf(n));
        }
        l
    }

    /// Ingest leaf `idx` of `log` under `sth` (a head of `log`).
    fn ingest(
        c: &mut TransLogClient,
        log: &TransLog,
        sth: &Sth,
        consistency: &[Hash],
        idx: usize,
    ) -> (std::result::Result<(), TransLogError>, TrustStore) {
        let mut trust = TrustStore::new();
        let path = log.prove(idx, sth.size as usize).unwrap();
        let r = c.ingest(
            sth,
            consistency,
            &log.leaves()[idx],
            idx,
            &path,
            &mut trust,
            &mut |_, _, _| {},
        );
        (r, trust)
    }

    /// The same first leaf, then a different second one: two forks of size 2.
    fn fork() -> (TransLog, TransLog) {
        (log_of(&["s0", "sa"]), log_of(&["s0", "sb"]))
    }

    #[test]
    fn first_head_needs_no_proof() {
        let l = log_of(&["s0"]);
        let sth = l.sth(1).unwrap();
        let mut c = client();
        assert!(c.head().is_none());
        let (r, trust) = ingest(&mut c, &l, &sth, &[], 0);
        assert_eq!(r, Ok(()));
        assert!(trust.is_revoked("s0"));
        assert_eq!(c.head(), Some(&sth));
        assert!(c.evidence().is_none());
    }

    #[test]
    fn growth_with_a_valid_proof_moves_the_head() {
        let mut l = log_of(&["s0"]);
        let mut c = client();
        assert_eq!(ingest(&mut c, &l, &l.sth(1).unwrap(), &[], 0).0, Ok(()));
        l.append(&leaf("s1"));
        l.append(&leaf("s2"));
        let sth = l.sth(2).unwrap();
        let (r, trust) = ingest(&mut c, &l, &sth, &l.consistency(1, 3).unwrap(), 2);
        assert_eq!(r, Ok(()));
        assert!(trust.is_revoked("s2"));
        assert_eq!(c.head(), Some(&sth));
    }

    #[test]
    fn garbage_proof_is_rejected_without_latch_and_a_good_one_then_succeeds() {
        let mut l = log_of(&["s0"]);
        let mut c = client();
        let sth1 = l.sth(1).unwrap();
        assert_eq!(ingest(&mut c, &l, &sth1, &[], 0).0, Ok(()));
        l.append(&leaf("s1"));
        let sth2 = l.sth(2).unwrap();
        let good = l.consistency(1, 2).unwrap();
        let mut flipped = good.clone();
        flipped[0][0] ^= 1;
        let doubled = [good[0], good[0]];
        for bad in [&[[7u8; 32]][..], &[], &flipped, &doubled] {
            let (r, trust) = ingest(&mut c, &l, &sth2, bad, 1);
            assert_eq!(r, Err(TransLogError::BadConsistency));
            assert!(!trust.is_revoked("s1"));
            assert_eq!(c.head(), Some(&sth1));
            assert!(c.evidence().is_none());
        }
        let (r, trust) = ingest(&mut c, &l, &sth2, &good, 1);
        assert_eq!(r, Ok(()));
        assert!(trust.is_revoked("s1"));
        assert_eq!(c.head(), Some(&sth2));
    }

    #[test]
    fn signed_but_malformed_root_is_bad_consistency() {
        let mut l = log_of(&["s0"]);
        let mut c = client();
        assert_eq!(ingest(&mut c, &l, &l.sth(1).unwrap(), &[], 0).0, Ok(()));
        l.append(&leaf("s1"));
        let mut sth = l.sth(2).unwrap();
        sth.root = "zz".into();
        sth.sig_op = to_hex(&crypto::sign(
            &key(1),
            &sth_msg(sth.size, &sth.root, sth.ts).unwrap(),
        ));
        let r = ingest(&mut c, &l, &sth, &l.consistency(1, 2).unwrap(), 1).0;
        assert_eq!(r, Err(TransLogError::BadConsistency));
    }

    #[test]
    fn same_size_head_with_a_root_that_is_not_a_hash_is_no_fork() {
        let l = log_of(&["s0", "s1"]);
        let mut c = client();
        let sth = l.sth(1).unwrap();
        assert_eq!(ingest(&mut c, &l, &sth, &[], 1).0, Ok(()));
        let mut bad = l.sth(2).unwrap();
        bad.root = "zz".into();
        bad.sig_op = to_hex(&crypto::sign(
            &key(1),
            &sth_msg(bad.size, &bad.root, bad.ts).unwrap(),
        ));
        let (r, trust) = ingest(&mut c, &l, &bad, &[], 1);
        assert_eq!(r, Err(TransLogError::BadConsistency));
        assert!(!trust.is_revoked("s1"));
        assert_eq!(c.head(), Some(&sth));
        assert!(c.evidence().is_none());
        // evidence built from it does not check either
        let ev = TlogEvidence {
            first: sth,
            second: bad,
        };
        assert!(!ev.check(&pk(1)));
    }

    #[test]
    fn same_size_fork_is_evidence_and_latches() {
        let (a, mut b) = fork();
        let (sth_a, sth_b) = (a.sth(5).unwrap(), b.sth(5).unwrap());
        let mut c = client();
        assert_eq!(ingest(&mut c, &a, &sth_a, &[], 1).0, Ok(()));
        let (r, trust) = ingest(&mut c, &b, &sth_b, &[], 1);
        let Err(TransLogError::Equivocation(ev)) = r else {
            panic!("{r:?}");
        };
        assert_eq!(ev.first, sth_a);
        assert_eq!(ev.second, sth_b);
        assert!(ev.check(&pk(1)));
        assert!(!trust.is_revoked("sb"));
        assert_eq!(c.evidence(), Some(&*ev));
        // later, a good growth of fork A returns the same evidence and applies nothing
        let mut a = a;
        a.append(&leaf("s2"));
        let sth3 = a.sth(6).unwrap();
        let (r, trust) = ingest(&mut c, &a, &sth3, &a.consistency(2, 3).unwrap(), 2);
        assert_eq!(r, Err(TransLogError::Equivocation(ev.clone())));
        assert!(!trust.is_revoked("s2"));
        assert_eq!(c.head(), Some(&sth_a));
        // a head that is not signed by the operator is still BadSth, before the latch
        let mut forged = sth3.clone();
        forged.sig_op = "00".repeat(64);
        let r = ingest(&mut c, &a, &forged, &[], 2).0;
        assert!(matches!(r, Err(TransLogError::BadSth(_))));
        // fork B growing keeps returning the first evidence
        b.append(&leaf("s2"));
        let sth_b3 = b.sth(7).unwrap();
        let r = ingest(&mut c, &b, &sth_b3, &b.consistency(2, 3).unwrap(), 2).0;
        assert_eq!(r, Err(TransLogError::Equivocation(ev)));
    }

    #[test]
    fn smaller_head_is_stale_and_applies_nothing() {
        let l = log_of(&["s0", "s1", "s2"]);
        let mut c = client();
        let sth3 = l.sth(3).unwrap();
        assert_eq!(ingest(&mut c, &l, &sth3, &[], 2).0, Ok(()));
        let sth1 = log_of(&["s0"]).sth(1).unwrap();
        let (r, trust) = ingest(&mut c, &l, &sth1, &[], 0);
        assert_eq!(r, Err(TransLogError::StaleHead { have: 3, got: 1 }));
        assert!(!trust.is_revoked("s0"));
        assert_eq!(c.head(), Some(&sth3));
        assert!(c.evidence().is_none());
    }

    #[test]
    fn exact_repeat_is_accepted() {
        let l = log_of(&["s0", "s1"]);
        let sth = l.sth(1).unwrap();
        let mut c = client();
        assert_eq!(ingest(&mut c, &l, &sth, &[], 1).0, Ok(()));
        let (r, trust) = ingest(&mut c, &l, &sth, &[], 1);
        assert_eq!(r, Ok(()));
        assert!(trust.is_revoked("s1"));
        assert_eq!(c.head(), Some(&sth));
        // the same tree signed again at another time is the same head
        let again = l.sth(9).unwrap();
        assert_eq!(ingest(&mut c, &l, &again, &[], 0).0, Ok(()));
    }

    #[test]
    fn failed_ingest_does_not_move_the_head() {
        let mut l = log_of(&["s0"]);
        let mut c = client();
        let sth1 = l.sth(1).unwrap();
        assert_eq!(ingest(&mut c, &l, &sth1, &[], 0).0, Ok(()));
        l.append(&leaf("s1"));
        let sth2 = l.sth(2).unwrap();
        let cons = l.consistency(1, 2).unwrap();
        // a consistent head, but the leaf is not at that index
        let mut trust = TrustStore::new();
        let path = l.prove(1, 2).unwrap();
        let r = c.ingest(
            &sth2,
            &cons,
            &l.leaves()[1],
            0,
            &path,
            &mut trust,
            &mut |_, _, _| {},
        );
        assert_eq!(r, Err(TransLogError::NotIncluded));
        assert_eq!(c.head(), Some(&sth1));
    }

    #[test]
    fn evidence_check_is_exact() {
        let (a, b) = fork();
        let (sth_a, sth_b) = (a.sth(5).unwrap(), b.sth(5).unwrap());
        let ev = TlogEvidence {
            first: sth_a.clone(),
            second: sth_b.clone(),
        };
        assert!(ev.check(&pk(1)));
        assert!(!ev.check(&pk(2)));
        // equal roots: the same head twice is not a fork
        let same = TlogEvidence {
            first: sth_a.clone(),
            second: sth_a.clone(),
        };
        assert!(!same.check(&pk(1)));
        // different sizes are not a fork (the longer log may extend the shorter one)
        let mut longer = a;
        longer.append(&leaf("s2"));
        let diff = TlogEvidence {
            first: sth_a.clone(),
            second: longer.sth(5).unwrap(),
        };
        assert!(!diff.check(&pk(1)));
        // one forged signature
        let mut forged = sth_b;
        forged.sig_op = "00".repeat(64);
        let bad = TlogEvidence {
            first: sth_a,
            second: forged,
        };
        assert!(!bad.check(&pk(1)));
    }

    #[test]
    fn two_isolated_clients_each_accept_one_side_of_a_fork() {
        let (a, b) = fork();
        let (sth_a, sth_b) = (a.sth(5).unwrap(), b.sth(5).unwrap());
        let (mut c1, mut c2) = (client(), client());
        assert_eq!(ingest(&mut c1, &a, &sth_a, &[], 1).0, Ok(()));
        assert_eq!(ingest(&mut c2, &b, &sth_b, &[], 1).0, Ok(()));
        assert!(c1.evidence().is_none() && c2.evidence().is_none());
    }

    #[test]
    fn consistency_from_the_log() {
        let l = log_of(&["s0", "s1", "s2"]);
        let proof = l.consistency(2, 3).unwrap();
        let (r2, r3) = (merkle::root(&l.leaves[..2]), merkle::root(&l.leaves));
        assert!(merkle::verify_consistency(2, 3, &r2, &r3, &proof));
        assert_eq!(
            l.consistency(2, 4),
            Err(TransLogError::SizeBeyondLog { size: 4, len: 3 })
        );
        assert_eq!(
            l.consistency(0, 3),
            Err(TransLogError::BadPath(Error::BadRange))
        );
        assert_eq!(
            l.consistency(4, 3),
            Err(TransLogError::BadPath(Error::BadRange))
        );
        assert_eq!(l.consistency(3, 3), Ok(vec![]));
    }
}

#[cfg(test)]
mod edge_tests {
    use super::*;
    use rand::rngs::OsRng;
    use tmcp_core::canon::{canon, sha256};

    fn key() -> SigningKey {
        SigningKey::generate(&mut OsRng)
    }

    fn log_with(n: usize) -> TransLog {
        let mut l = TransLog::new(key());
        for i in 0..n {
            assert_eq!(l.append(format!("e{i}").as_bytes()), i);
        }
        l
    }

    fn pk(l: &TransLog) -> [u8; 32] {
        l.op_key.verifying_key().to_bytes()
    }

    /// An STH signed by `sk` over arbitrary fields (operator-signed but odd content).
    fn signed(sk: &SigningKey, size: u64, root: &str, ts: u64) -> Sth {
        let msg = sth_msg(size, root, ts).unwrap();
        Sth {
            size,
            root: root.to_string(),
            ts,
            sig_op: to_hex(&crypto::sign(sk, &msg)),
        }
    }

    /// The log's first `n` leaves under the same operator key.
    fn prefix(l: &TransLog, n: usize) -> TransLog {
        let mut p = TransLog::new(l.op_key.clone());
        for leaf in &l.leaves[..n] {
            p.append(leaf);
        }
        p
    }

    // AC: STH is signed by the operator over canonical JSON {root, size, t, ts}.
    #[test]
    fn sth_signature_is_over_exact_canonical_json() {
        let l = log_with(3);
        let sth = l.sth(42).unwrap();
        let expected = format!(
            "{{\"root\":\"{}\",\"size\":3,\"t\":\"tmcp1/sth\",\"ts\":42}}",
            sth.root
        );
        assert_eq!(sth_msg(3, &sth.root, 42).unwrap(), expected.as_bytes());
        let sig: [u8; 64] = from_hex(&sth.sig_op).unwrap().try_into().unwrap();
        crypto::verify(&pk(&l), expected.as_bytes(), &sig).unwrap();
        assert_eq!(sth.root, to_hex(&merkle::root(&l.leaves)));
        assert_eq!(sth.root.len(), 64);
        assert_eq!(sth.sig_op.len(), 128);
        // Ed25519 is deterministic: same state and ts give the same STH.
        assert_eq!(l.sth(42).unwrap(), sth);
    }

    // AC: empty log has size 0 and root SHA-256(""); no inclusion verifies against it.
    #[test]
    fn empty_sth_rejects_every_inclusion() {
        let l = log_with(0);
        let sth = l.sth(0).unwrap();
        assert_eq!(sth.size, 0);
        assert_eq!(sth.root, to_hex(&sha256(b"")));
        verify_sth(&sth, &pk(&l)).unwrap();
        assert!(!verify_inclusion(&sth, b"", 0, &[]));
        assert!(!verify_inclusion(&sth, b"e0", 0, &[]));
        assert!(l.prove(0, 0).is_err());
        assert!(l.prove(0, 1).is_err());
    }

    // Edge: appending empty data is a real leaf, distinct from the empty tree.
    #[test]
    fn empty_leaf_is_distinct_from_empty_log() {
        let mut l = TransLog::new(key());
        assert_eq!(l.append(b""), 0);
        let sth = l.sth(1).unwrap();
        assert_eq!(sth.size, 1);
        assert_ne!(sth.root, to_hex(&sha256(b"")));
        verify_sth(&sth, &pk(&l)).unwrap();
        let p = l.prove(0, 1).unwrap();
        assert!(p.is_empty());
        assert!(verify_inclusion(&sth, b"", 0, &p));
        assert!(!verify_inclusion(&sth, b"\0", 0, &p));
    }

    // Boundary: index == size-1 accepted; index == size and beyond rejected, sizes 1..=17.
    #[test]
    fn last_index_ok_and_index_at_size_rejected() {
        let l = log_with(17);
        for size in 1..=17usize {
            let sth = prefix(&l, size).sth(size as u64).unwrap();
            let last = size - 1;
            let leaf = format!("e{last}");
            let p = l.prove(last, size).unwrap();
            assert!(
                verify_inclusion(&sth, leaf.as_bytes(), last, &p),
                "size {size}"
            );
            assert!(l.prove(size, size).is_err(), "size {size}");
            assert!(
                !verify_inclusion(&sth, leaf.as_bytes(), size, &p),
                "size {size}"
            );
            assert!(!verify_inclusion(&sth, b"e0", usize::MAX, &p));
        }
        assert!(l.prove(0, 18).is_err());
        assert!(l.prove(usize::MAX, 17).is_err());
    }

    // AC: inclusion is bound to the STH's size and root: a size-k proof fails against k+1.
    #[test]
    fn proof_for_k_fails_against_sth_k_plus_one() {
        let l = log_with(17);
        for k in 1..=16usize {
            let sth_k1 = prefix(&l, k + 1).sth(1).unwrap();
            for i in 0..k {
                let leaf = format!("e{i}");
                let old = l.prove(i, k).unwrap();
                assert!(
                    !verify_inclusion(&sth_k1, leaf.as_bytes(), i, &old),
                    "k={k} i={i}"
                );
                let new = l.prove(i, k + 1).unwrap();
                assert!(verify_inclusion(&sth_k1, leaf.as_bytes(), i, &new));
            }
        }
    }

    // AC: a changed size alone (root and sig untouched) fails verify_sth.
    // Contract: verify_inclusion does not check the signature; the caller must run
    // verify_sth first. Without it, a size-edited STH can still pass inclusion.
    #[test]
    fn size_edit_caught_by_verify_sth_not_by_inclusion() {
        let l = log_with(3);
        let good = l.sth(7).unwrap();
        let mut bad = good.clone();
        bad.size = 4;
        assert!(verify_sth(&bad, &pk(&l)).is_err());
        let p0 = l.prove(0, 3).unwrap();
        assert!(verify_inclusion(&good, b"e0", 0, &p0));
        // Documented contract gap: leaf 0 of a 3-tree has the same path shape as in a 4-tree.
        assert!(verify_inclusion(&bad, b"e0", 0, &p0));
        // The last leaf's path does not fit the edited size.
        let p2 = l.prove(2, 3).unwrap();
        assert!(!verify_inclusion(&bad, b"e2", 2, &p2));
    }

    // Contract: an unsigned forged STH can "prove" anything; only verify_sth rejects it.
    #[test]
    fn forged_unsigned_sth_needs_verify_sth() {
        let l = log_with(2);
        let forged_leaf = b"not-in-log";
        let forged = Sth {
            size: 1,
            root: to_hex(&merkle::leaf_hash(forged_leaf)),
            ts: 1,
            sig_op: to_hex(&[0u8; 64]),
        };
        assert!(verify_inclusion(&forged, forged_leaf, 0, &[]));
        assert!(verify_sth(&forged, &pk(&l)).is_err());
    }

    // Rejection: wrong operator key, invalid or weak key bytes, imposter signer.
    #[test]
    fn wrong_operator_key_rejected() {
        let l = log_with(4);
        let sth = l.sth(9).unwrap();
        let other = key().verifying_key().to_bytes();
        assert_eq!(verify_sth(&sth, &other), Err(Error::BadSignature));
        assert!(verify_sth(&sth, &[0u8; 32]).is_err());
        assert!(verify_sth(&sth, &[0xffu8; 32]).is_err());
        let imposter = signed(&key(), sth.size, &sth.root, sth.ts);
        assert!(verify_sth(&imposter, &pk(&l)).is_err());
    }

    // Error path: malformed hex in sig or root must be an Err, never a panic.
    #[test]
    fn malformed_hex_is_error_not_panic() {
        let l = log_with(2);
        let good = l.sth(3).unwrap();
        let op = pk(&l);
        let long = "a".repeat(130);
        let short = "a".repeat(126);
        let nonhex = "g".repeat(128);
        for bad_sig in [
            "",
            "0",
            "zz",
            short.as_str(),
            long.as_str(),
            nonhex.as_str(),
        ] {
            let mut s = good.clone();
            s.sig_op = bad_sig.to_string();
            assert!(verify_sth(&s, &op).is_err(), "sig {bad_sig:?}");
        }
        // Upper-case sig hex is not canonical (from_hex is lowercase-only): rejected.
        let mut s = good.clone();
        s.sig_op = good.sig_op.to_uppercase();
        assert_eq!(
            verify_sth(&s, &op),
            Err(tmcp_core::error::Error::Hex("non-hex character"))
        );
        let trunc = good.root[..62].to_string();
        let ext = format!("{}00", good.root);
        let p = l.prove(0, 2).unwrap();
        for bad_root in ["", "zz", "0", trunc.as_str(), ext.as_str()] {
            let mut s = good.clone();
            s.root = bad_root.to_string();
            assert!(verify_sth(&s, &op).is_err(), "root {bad_root:?}");
            assert!(!verify_inclusion(&s, b"e0", 0, &p), "root {bad_root:?}");
        }
        // Root changed only in case is a different signed string, so rejected.
        if good.root != good.root.to_uppercase() {
            let mut s = good.clone();
            s.root = good.root.to_uppercase();
            assert!(verify_sth(&s, &op).is_err());
        }
    }

    // Operator-signed STH with a malformed root: the signature is fine, inclusion is false.
    #[test]
    fn signed_but_malformed_root_fails_inclusion() {
        let l = log_with(2);
        let p = l.prove(0, 2).unwrap();
        let r31 = "ab".repeat(31);
        let r33 = "ab".repeat(33);
        for root in ["", "zz", "abc", r31.as_str(), r33.as_str()] {
            let s = signed(&l.op_key, 2, root, 1);
            verify_sth(&s, &pk(&l)).unwrap();
            assert!(!verify_inclusion(&s, b"e0", 0, &p), "root {root:?}");
        }
    }

    // Boundary: ts 0 and u64::MAX sign and verify; tampering is still detected.
    #[test]
    fn extreme_ts_values() {
        let l = log_with(1);
        for ts in [0u64, 1, u64::MAX - 1, u64::MAX] {
            let sth = l.sth(ts).unwrap();
            assert_eq!(sth.ts, ts);
            verify_sth(&sth, &pk(&l)).unwrap();
            let mut s = sth.clone();
            s.ts = ts.wrapping_add(1);
            assert!(verify_sth(&s, &pk(&l)).is_err());
        }
    }

    // Boundary: size u64::MAX in an operator-signed STH must not panic in inclusion.
    #[test]
    fn huge_size_in_sth_no_panic() {
        let l = log_with(1);
        let root = to_hex(&merkle::root(&l.leaves));
        let s = signed(&l.op_key, u64::MAX, &root, 1);
        verify_sth(&s, &pk(&l)).unwrap();
        assert!(!verify_inclusion(&s, b"e0", 0, &[]));
        assert!(!verify_inclusion(&s, b"e0", usize::MAX, &[]));
    }

    // Scale: 1000 appends, inclusion for first, around the split and last.
    #[test]
    fn thousand_appends_first_and_last() {
        let l = log_with(1000);
        let sth = l.sth(1).unwrap();
        assert_eq!(sth.size, 1000);
        verify_sth(&sth, &pk(&l)).unwrap();
        for i in [0usize, 511, 512, 999] {
            let p = l.prove(i, 1000).unwrap();
            assert!(
                verify_inclusion(&sth, format!("e{i}").as_bytes(), i, &p),
                "i={i}"
            );
            assert!(!verify_inclusion(&sth, b"e1000", i, &p));
        }
        assert!(l.prove(1000, 1000).is_err());
    }

    // AC equivocation: same size, different roots, both accepted; the forks do not cross.
    #[test]
    fn equivocating_sths_both_verify_but_do_not_cross() {
        let k = key();
        let mut a = TransLog::new(k.clone());
        let mut b = TransLog::new(k);
        a.append(b"x");
        b.append(b"y");
        let (sa, sb) = (a.sth(1).unwrap(), b.sth(1).unwrap());
        assert_eq!(sa.size, sb.size);
        assert_ne!(sa.root, sb.root);
        verify_sth(&sa, &pk(&a)).unwrap();
        verify_sth(&sb, &pk(&a)).unwrap();
        assert!(!verify_inclusion(&sa, b"y", 0, &[]));
        assert!(!verify_inclusion(&sb, b"x", 0, &[]));
    }

    #[test]
    fn untagged_old_format_sth_rejected() {
        let l = log_with(2);
        let (size, ts) = (2u64, 7u64);
        let root = to_hex(&merkle::root(&l.leaves));
        let old = canon(&json!({"size": size, "root": root, "ts": ts})).unwrap();
        let sth = Sth {
            size,
            root,
            ts,
            sig_op: to_hex(&crypto::sign(&l.op_key, &old)),
        };
        assert!(verify_sth(&sth, &pk(&l)).is_err());
    }

    // AC (ADR-020): only the "tmcp1/sth" tag verifies; another type's tag, a near-miss or an
    // empty tag over the same {size, root, ts} is rejected.
    #[test]
    fn sth_signed_with_foreign_tag_rejected() {
        let l = log_with(3);
        let good = l.sth(9).unwrap();
        verify_sth(&good, &pk(&l)).unwrap();
        for tag in [
            "tmcp1/audit",
            "tmcp1/cap",
            "",
            "tmcp1/STH",
            "tmcp1/sth ",
            "tmcp2/sth",
        ] {
            let msg =
                canon(&json!({"size": good.size, "root": good.root, "ts": good.ts, "t": tag}))
                    .unwrap();
            let sth = Sth {
                sig_op: to_hex(&crypto::sign(&l.op_key, &msg)),
                ..good.clone()
            };
            assert!(verify_sth(&sth, &pk(&l)).is_err(), "tag {tag:?}");
        }
    }

    // `Sth` has no "t" field, so the tag cannot be set through the struct. The only attacker
    // input is the field contents: a root string carrying `","t":"..."` stays one escaped
    // string and the body keeps exactly one tag, "tmcp1/sth".
    #[test]
    fn injected_tag_in_root_cannot_change_signed_body() {
        let l = log_with(1);
        let evil = "00\",\"t\":\"tmcp1/audit";
        let msg = sth_msg(1, evil, 5).unwrap();
        let v: serde_json::Value = serde_json::from_slice(&msg).unwrap();
        let obj = v.as_object().unwrap();
        assert_eq!(obj.len(), 4);
        assert_eq!(obj["t"], "tmcp1/sth");
        assert_eq!(obj["root"], evil);
        // A signature over the evil root verifies as that (useless) STH, never with a
        // different tag, and fails inclusion because the root is not hex.
        let sth = signed(&l.op_key, 1, evil, 5);
        verify_sth(&sth, &pk(&l)).unwrap();
        assert!(!verify_inclusion(&sth, &l.leaves[0], 0, &[]));
    }

    // Old untagged signature on an empty log (boundary size 0) is also rejected.
    #[test]
    fn untagged_old_format_empty_sth_rejected() {
        let l = log_with(0);
        let good = l.sth(0).unwrap();
        verify_sth(&good, &pk(&l)).unwrap();
        let old = canon(&json!({"size": 0, "root": good.root, "ts": 0})).unwrap();
        let sth = Sth {
            sig_op: to_hex(&crypto::sign(&l.op_key, &old)),
            ..good
        };
        assert!(verify_sth(&sth, &pk(&l)).is_err());
    }
}

/// Edge tests of `TransLogClient::ingest`: every rejection applies nothing, the callback
/// fires exactly once for RegisterTool, AnchorAudit is verified and recorded per log.
#[cfg(test)]
mod ingest_edge_tests {
    use super::fed::Fed;
    use super::*;
    use crate::testutil::{key, pk};
    use tmcp_core::canon::id_of;
    use tmcp_core::cert::{OutputLevel, Risk, ToolRecord};

    const OP: u8 = 1;
    const CA: u8 = 50;
    const LOGGER: u8 = 51;
    const SRV: u8 = 52;

    fn client() -> Fed {
        let mut keys = KeyLookup::new();
        keys.issuers.insert("ca".into(), pk(CA));
        keys.loggers.insert("log".into(), pk(LOGGER));
        keys.servers.insert(id_of(&pk(SRV)), pk(SRV));
        Fed::new(TransLogClient::new(pk(OP), keys), key(OP))
    }

    fn revoke_leaf(subject: &str) -> Vec<u8> {
        Tx::new_revoke(subject, "ca", "key leak", &key(CA))
            .unwrap()
            .leaf()
            .unwrap()
    }

    fn register_leaf() -> Vec<u8> {
        let mut rec = ToolRecord {
            server_id: id_of(&pk(SRV)),
            name: "echo".into(),
            version: "1".into(),
            def_hash: "ab".repeat(32),
            output_level: OutputLevel::Public,
            risk: Risk::Low,
            sig: String::new(),
        };
        rec.sign(&key(SRV)).unwrap();
        Tx::RegisterTool(rec).leaf().unwrap()
    }

    fn anchor_leaf() -> Vec<u8> {
        Tx::new_anchor("log", 0, 4, &"cd".repeat(32), &key(LOGGER))
            .unwrap()
            .leaf()
            .unwrap()
    }

    fn log_of(op: u8, leaves: &[&[u8]]) -> TransLog {
        let mut l = TransLog::new(key(op));
        for x in leaves {
            l.append(x);
        }
        l
    }

    /// Operator-signed STH over arbitrary fields.
    fn signed_sth(size: u64, root: &str, ts: u64) -> Sth {
        let msg = sth_msg(size, root, ts).unwrap();
        Sth {
            size,
            root: root.into(),
            ts,
            sig_op: to_hex(&crypto::sign(&key(OP), &msg)),
        }
    }

    struct Applied {
        r: std::result::Result<(), TransLogError>,
        trust: TrustStore,
        pins: Vec<(String, String, String)>,
    }

    fn run(c: &mut TransLogClient, sth: &Sth, leaf: &[u8], index: usize, path: &[Hash]) -> Applied {
        let mut trust = TrustStore::new();
        let mut pins = Vec::new();
        let r = c.ingest(sth, &[], leaf, index, path, &mut trust, &mut |s, n, h| {
            pins.push((s.to_string(), n.to_string(), h.to_string()))
        });
        Applied { r, trust, pins }
    }

    fn assert_nothing_applied(a: &Applied, subject: &str, want: TransLogError) {
        assert_eq!(a.r, Err(want));
        assert!(!a.trust.is_revoked(subject), "revoke applied on error");
        assert!(a.pins.is_empty(), "pin applied on error");
    }

    #[test]
    fn sth_from_another_operator_applies_nothing() {
        let leaf = revoke_leaf("srv-x");
        let other = log_of(2, &[b"e0", &leaf]);
        let a = run(
            &mut client(),
            &other.sth(10).unwrap(),
            &leaf,
            1,
            &other.prove(1, 2).unwrap(),
        );
        assert_eq!(a.r, Err(TransLogError::BadSth(Error::BadSignature)));
        assert_nothing_applied(&a, "srv-x", TransLogError::BadSth(Error::BadSignature));
        // Mutant: the same STH under a client that trusts operator 2 applies the revoke.
        let mut c = client();
        c.op_pk = pk(2);
        let a = run(
            &mut c,
            &other.sth(10).unwrap(),
            &leaf,
            1,
            &other.prove(1, 2).unwrap(),
        );
        assert_eq!(a.r, Ok(()));
        assert!(a.trust.is_revoked("srv-x"));
    }

    #[test]
    fn index_at_or_beyond_size_is_not_included() {
        let leaf = revoke_leaf("srv-x");
        let l = log_of(OP, &[b"e0", &leaf]);
        let sth = l.sth(10).unwrap();
        let path = l.prove(1, 2).unwrap();
        for idx in [2usize, 3, usize::MAX] {
            let a = run(&mut client(), &sth, &leaf, idx, &path);
            assert_eq!(a.r, Err(TransLogError::NotIncluded), "index {idx}");
            assert_nothing_applied(&a, "srv-x", TransLogError::NotIncluded);
        }
        // Boundary: the last valid index works.
        assert_eq!(run(&mut client(), &sth, &leaf, 1, &path).r, Ok(()));
    }

    #[test]
    fn wrong_index_for_a_valid_path_is_not_included() {
        let leaf = revoke_leaf("srv-x");
        let l = log_of(OP, &[&leaf, b"e1"]);
        let path = l.prove(0, 2).unwrap();
        let a = run(&mut client(), &l.sth(10).unwrap(), &leaf, 1, &path);
        assert_eq!(a.r, Err(TransLogError::NotIncluded));
        assert_nothing_applied(&a, "srv-x", TransLogError::NotIncluded);
    }

    #[test]
    fn size_aliased_path_is_rejected_by_the_sth_size() {
        // The path is valid for size 2; the STH binds size 3 and its root.
        let leaf = revoke_leaf("srv-x");
        let l = log_of(OP, &[b"e0", &leaf, b"e2"]);
        let path2 = l.prove(1, 2).unwrap();
        let a = run(&mut client(), &l.sth(10).unwrap(), &leaf, 1, &path2);
        assert_eq!(a.r, Err(TransLogError::NotIncluded));
        assert_nothing_applied(&a, "srv-x", TransLogError::NotIncluded);
        // An operator-signed STH that pairs the size-2 root with size 3 also fails.
        let root2 = to_hex(&merkle::root(&l.leaves[..2]));
        let a = run(&mut client(), &signed_sth(3, &root2, 10), &leaf, 1, &path2);
        assert_eq!(a.r, Err(TransLogError::NotIncluded));
        // Editing the size of a real STH breaks its signature.
        let mut sth = l.sth(10).unwrap();
        sth.size = 2;
        let a = run(&mut client(), &sth, &leaf, 1, &path2);
        assert_eq!(a.r, Err(TransLogError::BadSth(Error::BadSignature)));
        // Control: the matching size-3 path is accepted.
        assert_eq!(
            run(
                &mut client(),
                &l.sth(10).unwrap(),
                &leaf,
                1,
                &l.prove(1, 3).unwrap()
            )
            .r,
            Ok(())
        );
    }

    #[test]
    fn empty_log_and_malformed_signed_root_are_not_included() {
        let leaf = revoke_leaf("srv-x");
        let empty = log_of(OP, &[]);
        let a = run(&mut client(), &empty.sth(10).unwrap(), &leaf, 0, &[]);
        assert_eq!(a.r, Err(TransLogError::NotIncluded));
        assert_nothing_applied(&a, "srv-x", TransLogError::NotIncluded);
        for root in ["", "zz", "ab"] {
            let a = run(&mut client(), &signed_sth(1, root, 10), &leaf, 0, &[]);
            assert_eq!(a.r, Err(TransLogError::NotIncluded), "root {root:?}");
        }
    }

    #[test]
    fn register_tool_calls_back_exactly_once_with_record_fields() {
        let leaf = register_leaf();
        let l = log_of(OP, &[b"e0", &leaf]);
        let a = run(
            &mut client(),
            &l.sth(10).unwrap(),
            &leaf,
            1,
            &l.prove(1, 2).unwrap(),
        );
        assert_eq!(a.r, Ok(()));
        assert_eq!(
            a.pins,
            vec![(id_of(&pk(SRV)), "echo".to_string(), "ab".repeat(32))]
        );
        assert!(!a.trust.is_revoked(&id_of(&pk(SRV))));
    }

    #[test]
    fn register_tool_signed_by_unknown_server_applies_nothing() {
        let mut c = client();
        c.keys.servers.clear();
        let leaf = register_leaf();
        let l = log_of(OP, &[b"e0", &leaf]);
        let a = run(
            &mut c,
            &l.sth(10).unwrap(),
            &leaf,
            1,
            &l.prove(1, 2).unwrap(),
        );
        assert!(matches!(a.r, Err(TransLogError::BadTx(_))), "{:?}", a.r);
        assert!(a.pins.is_empty());
    }

    #[test]
    fn included_leaf_with_bad_tx_signature_applies_nothing() {
        // STH and inclusion are fine; only the tx signature is wrong (signed by logger).
        let leaf = Tx::new_revoke("srv-x", "ca", "x", &key(LOGGER))
            .unwrap()
            .leaf()
            .unwrap();
        let l = log_of(OP, &[&leaf]);
        let a = run(&mut client(), &l.sth(10).unwrap(), &leaf, 0, &[]);
        assert_eq!(a.r, Err(TransLogError::BadTx(Error::BadSignature)));
        assert_nothing_applied(&a, "srv-x", TransLogError::BadTx(Error::BadSignature));
    }

    #[test]
    fn anchor_audit_is_verified_then_recorded() {
        let leaf = anchor_leaf();
        let l = log_of(OP, &[&leaf]);
        let mut c = client();
        let a = run(&mut c, &l.sth(10).unwrap(), &leaf, 0, &[]);
        assert_eq!(a.r, Ok(()));
        assert!(a.pins.is_empty());
        assert_eq!(
            c.anchors["log"],
            Anchor {
                first_seq: 0,
                last_seq: 4,
                root: "cd".repeat(32)
            }
        );
        // Verified: an anchor signed by the wrong key is rejected.
        let bad = Tx::new_anchor("log", 0, 4, &"cd".repeat(32), &key(CA))
            .unwrap()
            .leaf()
            .unwrap();
        let l = log_of(OP, &[&bad]);
        let mut c = client();
        let a = run(&mut c, &l.sth(10).unwrap(), &bad, 0, &[]);
        assert_eq!(a.r, Err(TransLogError::BadTx(Error::BadSignature)));
        assert!(c.anchors.is_empty());
    }

    fn anchor_range(first: u64, last: u64, root: &str) -> Vec<u8> {
        Tx::new_anchor("log", first, last, root, &key(LOGGER))
            .unwrap()
            .leaf()
            .unwrap()
    }

    fn ingest_anchor(c: &mut Fed, leaf: &[u8]) -> std::result::Result<(), TransLogError> {
        c.push(leaf, &mut TrustStore::new(), &mut |_, _, _| {})
    }

    #[test]
    fn a_leaf_that_is_not_the_canonical_encoding_is_refused_before_the_proof() {
        let canonical = revoke_leaf("srv-x");
        let value: serde_json::Value = serde_json::from_slice(&canonical).unwrap();
        let pretty = serde_json::to_vec_pretty(&value).unwrap();
        assert_ne!(pretty, canonical);
        // validly included and signed, but not the canonical bytes
        let l = log_of(OP, &[&pretty]);
        let (sth, path) = (l.sth(10).unwrap(), l.prove(0, 1).unwrap());
        let a = run(&mut client(), &sth, &pretty, 0, &path);
        assert_eq!(a.r, Err(TransLogError::BadLeaf));
        assert_nothing_applied(&a, "srv-x", TransLogError::BadLeaf);
        // BadLeaf comes before the inclusion check: a bad path does not change it
        let bad_path = [[7u8; 32]];
        let a = run(&mut client(), &sth, &pretty, 0, &bad_path);
        assert_eq!(a.r, Err(TransLogError::BadLeaf));
        // the canonical leaf passes
        let l = log_of(OP, &[&canonical]);
        let (sth, path) = (l.sth(10).unwrap(), l.prove(0, 1).unwrap());
        assert_eq!(run(&mut client(), &sth, &canonical, 0, &path).r, Ok(()));
    }

    #[test]
    fn contiguous_anchors_are_accepted() {
        let mut c = client();
        assert_eq!(ingest_anchor(&mut c, &anchor_range(0, 4, "aa")), Ok(()));
        assert_eq!(ingest_anchor(&mut c, &anchor_range(5, 9, "bb")), Ok(()));
        assert_eq!(
            c.anchors["log"],
            Anchor {
                first_seq: 5,
                last_seq: 9,
                root: "bb".into()
            }
        );
    }

    #[test]
    fn anchor_gap_is_rejected_and_keeps_the_record() {
        let mut c = client();
        ingest_anchor(&mut c, &anchor_range(0, 4, "aa")).unwrap();
        for first in [4, 6] {
            assert_eq!(
                ingest_anchor(&mut c, &anchor_range(first, 9, "bb")),
                Err(TransLogError::AnchorGap(AnchorGap {
                    log_id: "log".into(),
                    first_seq: first,
                    expected: 5
                }))
            );
        }
        assert_eq!(
            c.anchors["log"],
            Anchor {
                first_seq: 0,
                last_seq: 4,
                root: "aa".into()
            }
        );
    }

    #[test]
    fn exact_anchor_repeat_is_idempotent() {
        let mut c = client();
        let leaf = anchor_range(0, 4, "aa");
        ingest_anchor(&mut c, &leaf).unwrap();
        assert_eq!(ingest_anchor(&mut c, &leaf), Ok(()));
        assert_eq!(
            c.anchors["log"],
            Anchor {
                first_seq: 0,
                last_seq: 4,
                root: "aa".into()
            }
        );
        assert_eq!(c.anchors.len(), 1);
    }

    #[test]
    fn single_leaf_log_with_empty_path() {
        let leaf = revoke_leaf("srv-x");
        let l = log_of(OP, &[&leaf]);
        let a = run(&mut client(), &l.sth(10).unwrap(), &leaf, 0, &[]);
        assert_eq!(a.r, Ok(()));
        assert!(a.trust.is_revoked("srv-x"));
        // A non-empty path on a one-leaf tree is rejected.
        let a = run(&mut client(), &l.sth(10).unwrap(), &leaf, 0, &[[0u8; 32]]);
        assert_eq!(a.r, Err(TransLogError::NotIncluded));
    }

    #[test]
    fn same_leaf_ingested_twice_is_idempotent() {
        let leaf = revoke_leaf("srv-x");
        let l = log_of(OP, &[&leaf]);
        let mut c = client();
        let mut trust = TrustStore::new();
        for _ in 0..2 {
            c.ingest(
                &l.sth(10).unwrap(),
                &[],
                &leaf,
                0,
                &[],
                &mut trust,
                &mut |_, _, _| {},
            )
            .unwrap();
        }
        assert!(trust.is_revoked("srv-x"));
    }
}

/// FW1-01 (core-m6, core-m1): `TransLog::prove` returns the crate-wide error with the right
/// fields; the STH body equals `typed_bytes(.., TAG_STH)`.
#[cfg(test)]
mod edge_tests_fw1_01 {
    use super::*;
    use tmcp_core::canon::{typed_bytes, TAG_STH};

    fn log_with(n: usize) -> TransLog {
        let mut l = TransLog::new(SigningKey::from_bytes(&[7; 32]));
        for i in 0..n {
            l.append(format!("e{i}").as_bytes());
        }
        l
    }

    #[test]
    fn prove_index_equal_to_size_is_index_out_of_range() {
        let l = log_with(5);
        let out = |index, size| {
            Err(TransLogError::BadPath(Error::IndexOutOfRange {
                index,
                size,
            }))
        };
        for size in 1..=5 {
            assert_eq!(l.prove(size, size), out(size, size), "size {size}");
        }
        assert_eq!(l.prove(0, 0), out(0, 0));
        assert_eq!(log_with(0).prove(0, 0), out(0, 0));
    }

    /// A tree larger than the log is its own error, naming the requested size and the log
    /// length (it used to be an `IndexOutOfRange` with the size in `index`).
    #[test]
    fn prove_size_beyond_log_is_size_beyond_log() {
        let l = log_with(3);
        assert!(l.prove(0, 3).is_ok());
        let beyond = |size, len| Err(TransLogError::SizeBeyondLog { size, len });
        assert_eq!(l.prove(0, 4), beyond(4, 3));
        assert_eq!(log_with(0).prove(0, 1), beyond(1, 0));
        assert_eq!(l.prove(0, usize::MAX), beyond(usize::MAX, 3));
    }

    #[test]
    fn sth_body_equals_typed_bytes_with_sth_tag() {
        for (size, root, ts) in [(0u64, "", 0u64), (3, "ab", 42), (u64::MAX, "00", u64::MAX)] {
            assert_eq!(
                sth_msg(size, root, ts).unwrap(),
                typed_bytes(&json!({"size": size, "root": root, "ts": ts}), TAG_STH).unwrap()
            );
        }
    }
}

#[cfg(test)]
mod rollback_tests {
    use super::fed::Fed;
    use super::*;
    use crate::proof::rollback_rules::*;
    use tmcp_core::cert::ToolRecord;

    pub(super) struct Logged {
        pub(super) c: Fed,
        pub(super) trust: TrustStore,
    }

    impl Logged {
        pub(super) fn new() -> Self {
            Self {
                c: Fed::new(TransLogClient::new(pk(1), keys()), key(1)),
                trust: TrustStore::new(),
            }
        }

        pub(super) fn ingest(
            &mut self,
            tx: &Tx,
        ) -> (std::result::Result<(), TransLogError>, usize) {
            let leaf = tx.leaf().unwrap();
            let mut pins = 0;
            let r = self
                .c
                .push(&leaf, &mut self.trust, &mut |_, _, _| pins += 1);
            (r, pins)
        }
    }

    impl World for Logged {
        fn register(&mut self, r: &ToolRecord) -> Outcome {
            match self.ingest(&Tx::RegisterTool(r.clone())) {
                (Ok(()), 1) => Outcome::Pinned,
                (Ok(()), 0) => Outcome::NoPin,
                (Err(TransLogError::Rollback { .. }), 0) => Outcome::Rollback,
                other => panic!("{other:?}"),
            }
        }

        fn revoke(&mut self, subject: &str) {
            assert_eq!(self.ingest(&revoke(subject)), (Ok(()), 0));
        }
    }

    #[test]
    fn rollback_and_revoked_server_rules() {
        all(|| Box::new(Logged::new()));
    }
}

#[cfg(test)]
mod edge_tests_fw1_13 {
    use super::rollback_tests::Logged;
    use super::*;
    use crate::proof::edge_rules_fw1_13::*;
    use crate::proof::rollback_rules::{key, record, server_id, Outcome, World, S1};

    impl Revoked for Logged {
        fn is_revoked(&self, seed: u8) -> bool {
            self.trust.is_revoked(&server_id(seed))
        }
    }

    #[test]
    fn translog_client_agrees_with_the_model_on_random_sequences() {
        // same seeds and lengths as the light client test: both match one model
        agree_with_model(Logged::new, 4, 30);
    }

    #[test]
    fn translog_client_long_history() {
        long_history(&mut Logged::new(), 60);
    }

    #[test]
    fn translog_client_revocation_is_a_dead_end() {
        revocation_is_a_dead_end(&mut Logged::new());
    }

    #[test]
    fn translog_empty_def_hash_is_a_plain_hash() {
        let mut w = Logged::new();
        assert_eq!(w.register(&record(S1, "t", "")), Outcome::Pinned);
        assert_eq!(w.register(&record(S1, "t", "")), Outcome::Pinned);
        assert_eq!(w.register(&record(S1, "t", "a")), Outcome::Pinned);
        assert_eq!(w.register(&record(S1, "t", "")), Outcome::Rollback);
    }

    #[test]
    fn translog_rollback_error_names_the_tool_and_changes_no_state() {
        let mut w = Logged::new();
        let anchor = Tx::new_anchor("log", 0, 4, "ab", &key(51)).unwrap();
        assert_eq!(w.ingest(&anchor), (Ok(()), 0));
        assert_eq!(w.register(&record(S1, "t", "a")), Outcome::Pinned);
        assert_eq!(w.register(&record(S1, "t", "b")), Outcome::Pinned);
        let anchors = w.c.anchors.clone();
        let tools = format!("{:?}", w.c.tools);

        let (r, pins) = w.ingest(&Tx::RegisterTool(record(S1, "t", "a")));
        assert_eq!(
            r,
            Err(TransLogError::Rollback {
                server_id: server_id(S1),
                name: "t".into()
            })
        );
        assert_eq!(pins, 0);
        assert_eq!(w.c.anchors, anchors);
        assert_eq!(format!("{:?}", w.c.tools), tools);
        assert!(!w.trust.is_revoked(&server_id(S1)));
        // B is still current, the anchor range still continues at 5
        assert_eq!(w.register(&record(S1, "t", "b")), Outcome::Pinned);
        let next = Tx::new_anchor("log", 5, 6, "cd", &key(51)).unwrap();
        assert_eq!(w.ingest(&next), (Ok(()), 0));
    }

    #[test]
    fn translog_check_failures_before_the_rule_record_nothing() {
        // a rollback leaf behind a bad inclusion proof is NotIncluded-class, not Rollback,
        // and a later valid "c" still pins as the next version after "b"
        let mut w = Logged::new();
        assert_eq!(w.register(&record(S1, "t", "a")), Outcome::Pinned);
        assert_eq!(w.register(&record(S1, "t", "b")), Outcome::Pinned);
        let mut log = TransLog::new(key(1));
        let leaf = Tx::RegisterTool(record(S1, "t", "a")).leaf().unwrap();
        log.append(&leaf);
        let mut pins = 0;
        let r = w.c.ingest(
            &log.sth(1).unwrap(),
            &[],
            b"not the leaf",
            0,
            &[],
            &mut w.trust,
            &mut |_, _, _| pins += 1,
        );
        assert!(
            r.is_err() && !matches!(r, Err(TransLogError::Rollback { .. })),
            "{r:?}"
        );
        assert_eq!(pins, 0);
        assert_eq!(w.register(&record(S1, "t", "c")), Outcome::Pinned);
        assert_eq!(w.register(&record(S1, "t", "b")), Outcome::Rollback);
    }
}

/// FW1-15 (ledger-m3, n1, n2, n8, n9): leaf binding, STH bytes, `prove` bounds, anchors and
/// no state change on error for the transparency-log baseline.
#[cfg(test)]
mod edge_tests_fw1_15 {
    use super::fed::Fed;
    use super::*;
    use crate::testutil::{key, pk};
    use tmcp_core::canon::{canon, id_of};
    use tmcp_core::cert::{OutputLevel, Risk, ToolRecord};

    const OP: u8 = 1;
    const CA: u8 = 50;
    const LOGGER: u8 = 51;
    const SRV: u8 = 52;

    fn client() -> Fed {
        let mut keys = KeyLookup::new();
        keys.issuers.insert("ca".into(), pk(CA));
        keys.loggers.insert("log".into(), pk(LOGGER));
        keys.servers.insert(id_of(&pk(SRV)), pk(SRV));
        Fed::new(TransLogClient::new(pk(OP), keys), key(OP))
    }

    fn revoke_tx(subject: &str) -> Tx {
        Tx::new_revoke(subject, "ca", "key leak", &key(CA)).unwrap()
    }

    fn register_leaf(def: &str) -> Vec<u8> {
        let mut rec = ToolRecord {
            server_id: id_of(&pk(SRV)),
            name: "echo".into(),
            version: "1".into(),
            def_hash: def.repeat(32),
            output_level: OutputLevel::Public,
            risk: Risk::Low,
            sig: String::new(),
        };
        rec.sign(&key(SRV)).unwrap();
        Tx::RegisterTool(rec).leaf().unwrap()
    }

    fn anchor_leaf(first: u64, last: u64, root: &str) -> Vec<u8> {
        Tx::new_anchor("log", first, last, root, &key(LOGGER))
            .unwrap()
            .leaf()
            .unwrap()
    }

    fn log_of(leaves: &[&[u8]]) -> TransLog {
        let mut l = TransLog::new(key(OP));
        for x in leaves {
            l.append(x);
        }
        l
    }

    fn numbered(n: usize) -> TransLog {
        let mut l = TransLog::new(key(OP));
        for i in 0..n {
            l.append(format!("e{i}").as_bytes());
        }
        l
    }

    struct Out {
        r: std::result::Result<(), TransLogError>,
        trust: TrustStore,
        pins: Vec<(String, String, String)>,
    }

    fn run(c: &mut TransLogClient, sth: &Sth, leaf: &[u8], index: usize, path: &[Hash]) -> Out {
        run_with(c, sth, &[], leaf, index, path)
    }

    fn run_with(
        c: &mut TransLogClient,
        sth: &Sth,
        consistency: &[Hash],
        leaf: &[u8],
        index: usize,
        path: &[Hash],
    ) -> Out {
        let mut trust = TrustStore::new();
        let mut pins = Vec::new();
        let r = c.ingest(
            sth,
            consistency,
            leaf,
            index,
            path,
            &mut trust,
            &mut |s, n, h| pins.push((s.to_string(), n.to_string(), h.to_string())),
        );
        Out { r, trust, pins }
    }

    /// Ingest `leaf` as the single leaf of a fresh operator log (valid STH and inclusion).
    fn ingest_alone(c: &mut Fed, leaf: &[u8]) -> Out {
        let mut trust = TrustStore::new();
        let mut pins = Vec::new();
        let r = c.push(leaf, &mut trust, &mut |s, n, h| {
            pins.push((s.to_string(), n.to_string(), h.to_string()))
        });
        Out { r, trust, pins }
    }

    fn replace_once(bytes: &[u8], from: &str, to: &str) -> Vec<u8> {
        let s = String::from_utf8(bytes.to_vec()).unwrap();
        assert!(s.contains(from), "{from} not in {s}");
        s.replacen(from, to, 1).into_bytes()
    }

    /// Encodings that parse to the same `Tx` as the canonical leaf but differ in bytes.
    fn same_tx_other_bytes(canonical: &[u8], tx: &Tx) -> Vec<(&'static str, Vec<u8>)> {
        let Tx::Revoke {
            subject_id,
            issuer,
            reason,
            sig,
        } = tx
        else {
            unreachable!()
        };
        let reordered = format!(
            "{{\"Revoke\":{{\"subject_id\":\"{subject_id}\",\"sig\":\"{sig}\",\"reason\":\"{reason}\",\"issuer\":\"{issuer}\"}}}}"
        )
        .into_bytes();
        let mut newline = canonical.to_vec();
        newline.push(b'\n');
        let mut crlf = canonical.to_vec();
        crlf.extend_from_slice(b"\r\n");
        let mut leading = b" ".to_vec();
        leading.extend_from_slice(canonical);
        let pretty = {
            let v: serde_json::Value = serde_json::from_slice(canonical).unwrap();
            serde_json::to_vec_pretty(&v).unwrap()
        };
        vec![
            ("key order", reordered),
            (
                "space after colon",
                replace_once(canonical, "\":\"", "\": \""),
            ),
            (
                "tab between members",
                replace_once(canonical, ",\"", ",\t\""),
            ),
            (
                "unicode escape",
                replace_once(canonical, "srv-x", "\\u0073rv-x"),
            ),
            (
                "escaped space",
                replace_once(canonical, "key leak", "key\\u0020leak"),
            ),
            ("trailing newline", newline),
            ("trailing crlf", crlf),
            ("leading space", leading),
            ("pretty", pretty),
        ]
    }

    // AC ledger-m3: every non-canonical encoding of the same Tx is BadLeaf even though the
    // operator really included those bytes and the Tx signature is valid.
    #[test]
    fn same_tx_in_other_bytes_is_bad_leaf_even_when_included() {
        let tx = revoke_tx("srv-x");
        let canonical = tx.leaf().unwrap();
        for (what, bytes) in same_tx_other_bytes(&canonical, &tx) {
            assert_ne!(bytes, canonical, "{what}");
            assert_eq!(
                serde_json::from_slice::<Tx>(&bytes).unwrap(),
                tx,
                "{what} must parse to the same tx"
            );
            let mut c = client();
            let a = ingest_alone(&mut c, &bytes);
            assert_eq!(a.r, Err(TransLogError::BadLeaf), "{what}");
            assert!(!a.trust.is_revoked("srv-x"), "{what}");
            assert!(a.pins.is_empty() && c.anchors.is_empty(), "{what}");
        }
        // control: the canonical leaf is applied
        let a = ingest_alone(&mut client(), &canonical);
        assert_eq!(a.r, Ok(()));
        assert!(a.trust.is_revoked("srv-x"));
    }

    // An unknown member is refused when the leaf is parsed (the Tx denies them).
    #[test]
    fn unknown_member_is_bad_leaf() {
        let canonical = revoke_tx("srv-x").leaf().unwrap();
        let extra = replace_once(&canonical, "{\"issuer\"", "{\"zz\":1,\"issuer\"");
        assert!(serde_json::from_slice::<Tx>(&extra).is_err());
        let mut c = client();
        let a = ingest_alone(&mut c, &extra);
        assert_eq!(a.r, Err(TransLogError::BadLeaf));
        assert!(!a.trust.is_revoked("srv-x"));
        assert!(a.pins.is_empty() && c.anchors.is_empty());
    }

    // Duplicate member: serde refuses it or keeps one; either way the bytes are refused.
    #[test]
    fn duplicate_member_is_bad_leaf() {
        let canonical = revoke_tx("srv-x").leaf().unwrap();
        for dup in [
            replace_once(
                &canonical,
                "{\"issuer\"",
                "{\"reason\":\"other\",\"issuer\"",
            ),
            replace_once(&canonical, "{\"issuer\"", "{\"issuer\":\"ca\",\"issuer\""),
        ] {
            let a = ingest_alone(&mut client(), &dup);
            assert_eq!(a.r, Err(TransLogError::BadLeaf));
            assert!(!a.trust.is_revoked("srv-x"));
        }
    }

    // The leaf check runs before the inclusion proof: a bad path or index does not turn
    // BadLeaf into NotIncluded.
    #[test]
    fn bad_leaf_wins_over_a_bad_path_and_index() {
        let tx = revoke_tx("srv-x");
        let canonical = tx.leaf().unwrap();
        let l = log_of(&[b"e0", &canonical]);
        let sth = l.sth(10).unwrap();
        for (what, bytes) in same_tx_other_bytes(&canonical, &tx) {
            for (index, path) in [
                (1usize, l.prove(1, 2).unwrap()),
                (0, l.prove(1, 2).unwrap()),
                (1, vec![[7u8; 32]]),
                (usize::MAX, vec![]),
            ] {
                let a = run(&mut client(), &sth, &bytes, index, &path);
                assert_eq!(a.r, Err(TransLogError::BadLeaf), "{what} index {index}");
            }
        }
        // control: the canonical bytes at the wrong index are NotIncluded
        let a = run(&mut client(), &sth, &canonical, 0, &l.prove(1, 2).unwrap());
        assert_eq!(a.r, Err(TransLogError::NotIncluded));
    }

    // The leaf check runs before the Tx signature: a non-canonical encoding of a badly
    // signed Tx is BadLeaf, the canonical one is BadTx.
    #[test]
    fn bad_leaf_wins_over_a_bad_tx_signature() {
        let forged = Tx::new_revoke("srv-x", "ca", "key leak", &key(99)).unwrap();
        let canonical = forged.leaf().unwrap();
        assert_eq!(
            ingest_alone(&mut client(), &canonical).r,
            Err(TransLogError::BadTx(Error::BadSignature))
        );
        for (what, bytes) in same_tx_other_bytes(&canonical, &forged) {
            assert_eq!(
                ingest_alone(&mut client(), &bytes).r,
                Err(TransLogError::BadLeaf),
                "{what}"
            );
        }
    }

    // Current order: the STH is checked first, so a bad STH with a bad leaf is BadSth.
    #[test]
    fn bad_sth_wins_over_a_bad_leaf() {
        let mut bytes = revoke_tx("srv-x").leaf().unwrap();
        bytes.push(b'\n');
        let l = log_of(&[&bytes]);
        let mut sth = l.sth(10).unwrap();
        sth.ts += 1;
        let a = run(&mut client(), &sth, &bytes, 0, &[]);
        assert_eq!(a.r, Err(TransLogError::BadSth(Error::BadSignature)));
    }

    // A canonical leaf of another Tx is self-consistent: the leaf check passes it and the
    // inclusion proof (built for the real leaf) refuses it.
    #[test]
    fn canonical_leaf_of_another_tx_is_not_included() {
        let real = revoke_tx("srv-x").leaf().unwrap();
        let other = revoke_tx("srv-y").leaf().unwrap();
        let l = log_of(&[b"e0", &real]);
        let (sth, path) = (l.sth(10).unwrap(), l.prove(1, 2).unwrap());
        let a = run(&mut client(), &sth, &other, 1, &path);
        assert_eq!(a.r, Err(TransLogError::NotIncluded));
        assert!(!a.trust.is_revoked("srv-y") && !a.trust.is_revoked("srv-x"));
        assert_eq!(run(&mut client(), &sth, &real, 1, &path).r, Ok(()));
    }

    // Empty, whitespace-only, non-object and non-UTF-8 leaves are BadLeaf before inclusion.
    #[test]
    fn empty_and_garbage_leaves_are_bad_leaf() {
        let l = log_of(&[b""]);
        let sth = l.sth(10).unwrap();
        for leaf in [&b""[..], b" ", b"null", b"{}", b"\xff\xfe", b"[]"] {
            let a = run(&mut client(), &sth, leaf, 0, &[[1u8; 32]]);
            assert_eq!(a.r, Err(TransLogError::BadLeaf), "{leaf:?}");
        }
    }

    // AC n1: sth(now) is Ok on an empty log and after every append; the signature verifies
    // with the operator key only.
    #[test]
    fn sth_ok_for_every_size_and_bound_to_the_operator_key() {
        let mut l = TransLog::new(key(OP));
        for n in 0..=6usize {
            let sth = l.sth(n as u64).unwrap();
            assert_eq!(sth.size, n as u64);
            assert_eq!(sth.root, to_hex(&merkle::root(&l.leaves)));
            assert_eq!(verify_sth(&sth, &pk(OP)), Ok(()));
            assert_eq!(verify_sth(&sth, &pk(OP + 1)), Err(Error::BadSignature));
            l.append(format!("e{n}").as_bytes());
        }
    }

    // AC n9: the STH body equals the pre-FW1-15 `canon({size, root, ts, "t": "tmcp1/sth"})`
    // byte for byte, and the signature covers exactly those bytes.
    #[test]
    fn sth_bytes_and_signature_golden() {
        let l = numbered(3);
        let sth = l.sth(42).unwrap();
        let golden = format!(
            "{{\"root\":\"{}\",\"size\":3,\"t\":\"tmcp1/sth\",\"ts\":42}}",
            sth.root
        );
        let msg = sth_msg(3, &sth.root, 42).unwrap();
        assert_eq!(msg, golden.as_bytes());
        let old = canon(&json!({"size": 3, "root": sth.root, "ts": 42, "t": "tmcp1/sth"})).unwrap();
        assert_eq!(msg, old);
        assert_eq!(
            sth.sig_op,
            to_hex(&crypto::sign(&key(OP), golden.as_bytes()))
        );
        // boundary values keep integer form
        let max = format!(
            "{{\"root\":\"\",\"size\":{m},\"t\":\"tmcp1/sth\",\"ts\":{m}}}",
            m = u64::MAX
        );
        assert_eq!(sth_msg(u64::MAX, "", u64::MAX).unwrap(), max.as_bytes());
    }

    // Spec change (section 8): the client holds the latest head, so a smaller head than the
    // one it accepted is StaleHead and applies nothing (it used to be accepted).
    #[test]
    fn older_smaller_sth_is_stale_after_a_larger_one() {
        let a = revoke_tx("a").leaf().unwrap();
        let b = revoke_tx("b").leaf().unwrap();
        let l = log_of(&[&a, &b, b"e2"]);
        let mut c = client();
        let sth3 = l.sth(20).unwrap();
        assert_eq!(run(&mut c, &sth3, &b, 1, &l.prove(1, 3).unwrap()).r, Ok(()));
        let sth1 = log_of(&[&a]).sth(10).unwrap();
        assert!(sth1.size < sth3.size && sth1.ts < sth3.ts);
        let out = run(&mut c, &sth1, &a, 0, &[]);
        assert_eq!(out.r, Err(TransLogError::StaleHead { have: 3, got: 1 }));
        assert!(!out.trust.is_revoked("a"));
        assert_eq!(c.head(), Some(&sth3));
    }

    // AC n8: every (index, size) boundary of `prove`; each produced proof verifies with
    // merkle::verify (RFC 6962) against the size-prefix root and with verify_inclusion.
    #[test]
    fn prove_all_boundaries_typed_and_every_proof_verifies() {
        for len in 0..=9usize {
            let l = numbered(len);
            for size in 0..=len + 1 {
                for index in 0..=size + 1 {
                    let r = l.prove(index, size);
                    let at = format!("len {len} size {size} index {index}");
                    if size > len {
                        assert_eq!(r, Err(TransLogError::SizeBeyondLog { size, len }), "{at}");
                    } else if index >= size {
                        assert_eq!(
                            r,
                            Err(TransLogError::BadPath(Error::IndexOutOfRange {
                                index,
                                size
                            })),
                            "{at}"
                        );
                    } else {
                        let path = r.unwrap();
                        let root = merkle::root(&l.leaves[..size]);
                        let leaf = format!("e{index}");
                        assert!(
                            merkle::verify(leaf.as_bytes(), index, size, &path, &root),
                            "{at}"
                        );
                        assert!(!merkle::verify(b"x", index, size, &path, &root), "{at}");
                        let mut p = TransLog::new(key(OP));
                        p.leaves = l.leaves[..size].to_vec();
                        let sth = p.sth(1).unwrap();
                        assert!(
                            verify_inclusion(&sth, leaf.as_bytes(), index, &path),
                            "{at}"
                        );
                    }
                }
            }
            // extreme values: a size beyond the log wins over the index
            for index in [0, usize::MAX] {
                assert_eq!(
                    l.prove(index, usize::MAX),
                    Err(TransLogError::SizeBeyondLog {
                        size: usize::MAX,
                        len
                    })
                );
            }
            assert_eq!(
                l.prove(usize::MAX, len),
                Err(TransLogError::BadPath(Error::IndexOutOfRange {
                    index: usize::MAX,
                    size: len
                }))
            );
        }
    }

    #[test]
    fn prove_errors_display_their_fields() {
        let l = numbered(2);
        assert_eq!(
            l.prove(0, 5).unwrap_err().to_string(),
            "requested a tree of 5 leaves but the log holds 2"
        );
        assert!(l
            .prove(3, 2)
            .unwrap_err()
            .to_string()
            .starts_with("cannot build the audit path: "));
    }

    fn anchor(first_seq: u64, last_seq: u64, root: &str) -> Anchor {
        Anchor {
            first_seq,
            last_seq,
            root: root.into(),
        }
    }

    fn gap(first_seq: u64, expected: u64) -> std::result::Result<(), TransLogError> {
        Err(TransLogError::AnchorGap(AnchorGap {
            log_id: "log".into(),
            first_seq,
            expected,
        }))
    }

    // AC n2: contiguous ranges (including one-entry ranges) are accepted; a gap or an
    // overlap is AnchorGap with the right fields; the record is kept on error.
    #[test]
    fn anchor_chain_gap_and_overlap() {
        let mut c = client();
        for (f, l, r) in [(0, 4, "aa"), (5, 5, "bb"), (6, 100, "cc")] {
            assert_eq!(ingest_alone(&mut c, &anchor_leaf(f, l, r)).r, Ok(()));
            assert_eq!(c.anchors["log"], anchor(f, l, r));
        }
        for first in [0u64, 6, 100, 102, u64::MAX] {
            let last = first.max(101);
            assert_eq!(
                ingest_alone(&mut c, &anchor_leaf(first, last, "dd")).r,
                gap(first, 101),
                "first {first}"
            );
            assert_eq!(c.anchors["log"], anchor(6, 100, "cc"));
        }
        assert_eq!(c.anchors.len(), 1);
        let e = ingest_alone(&mut c, &anchor_leaf(7, 200, "dd"))
            .r
            .unwrap_err();
        assert_eq!(
            e.to_string(),
            "anchor for log log starts at 7, expected 101"
        );
    }

    // An exact repeat is idempotent; the same range with a different root (an equivocating
    // log) is refused; an older range repeated after the record moved on is refused.
    #[test]
    fn anchor_repeat_same_root_ok_different_root_refused() {
        let mut c = client();
        let leaf = anchor_leaf(0, 4, "aa");
        assert_eq!(ingest_alone(&mut c, &leaf).r, Ok(()));
        assert_eq!(ingest_alone(&mut c, &leaf).r, Ok(()));
        assert_eq!(c.anchors["log"], anchor(0, 4, "aa"));
        assert_eq!(ingest_alone(&mut c, &anchor_leaf(0, 4, "bb")).r, gap(0, 5));
        assert_eq!(ingest_alone(&mut c, &anchor_leaf(0, 3, "aa")).r, gap(0, 5));
        assert_eq!(c.anchors["log"], anchor(0, 4, "aa"));
        assert_eq!(ingest_alone(&mut c, &anchor_leaf(5, 9, "bb")).r, Ok(()));
        assert_eq!(ingest_alone(&mut c, &leaf).r, gap(0, 10));
        assert_eq!(c.anchors["log"], anchor(5, 9, "bb"));
    }

    // A reversed range is BadTx (BadRange) and records nothing, even as the first anchor.
    #[test]
    fn reversed_anchor_range_is_bad_tx() {
        let mut c = client();
        assert_eq!(
            ingest_alone(&mut c, &anchor_leaf(5, 4, "aa")).r,
            Err(TransLogError::BadTx(Error::BadRange))
        );
        assert!(c.anchors.is_empty());
    }

    // No state change on any error: anchors, trust and pins are unchanged, and a rejected
    // RegisterTool does not enter the tool history (the first definition coming back is not
    // a Rollback).
    #[test]
    fn no_state_change_on_any_error() {
        let mut c = client();
        assert_eq!(ingest_alone(&mut c, &anchor_leaf(0, 4, "aa")).r, Ok(()));
        let reg_a = register_leaf("aa");
        assert_eq!(ingest_alone(&mut c, &reg_a).r, Ok(()));
        let before = c.anchors.clone();

        let reg_b = register_leaf("bb");
        let mut reg_b_nl = reg_b.clone();
        reg_b_nl.push(b'\n');
        let rev = revoke_tx("srv-x").leaf().unwrap();
        let mut rev_nl = rev.clone();
        rev_nl.push(b'\n');
        let forged = Tx::new_revoke("srv-x", "ca", "x", &key(99))
            .unwrap()
            .leaf()
            .unwrap();
        let mut anchor_nl = anchor_leaf(5, 9, "bb");
        anchor_nl.push(b'\n');

        // a head over the fed log plus reg_b and rev, which are not ingested
        let (i0, i1) = (c.log.append(&reg_b), c.log.append(&rev));
        let n = c.log.leaves().len();
        let sth = c.log.sth(10).unwrap();
        let cons = c.log.consistency(2, n).unwrap();
        let mut bad_sth = sth.clone();
        bad_sth.sig_op = "00".repeat(64);
        let p0 = c.log.prove(i0, n).unwrap();
        let p1 = c.log.prove(i1, n).unwrap();
        let cases: Vec<(&str, Out)> = vec![
            ("BadSth", run(&mut c, &bad_sth, &reg_b, i0, &p0)),
            ("BadLeaf reg", ingest_alone(&mut c, &reg_b_nl)),
            ("BadLeaf rev", ingest_alone(&mut c, &rev_nl)),
            ("BadLeaf anchor", ingest_alone(&mut c, &anchor_nl)),
            (
                "NotIncluded reg",
                run_with(&mut c, &sth, &cons, &reg_b, i0 + 1, &p0),
            ),
            (
                "NotIncluded rev",
                run_with(&mut c, &sth, &cons, &rev, i1 - 1, &p1),
            ),
            ("BadTx", ingest_alone(&mut c, &forged)),
            ("AnchorGap", ingest_alone(&mut c, &anchor_leaf(9, 9, "bb"))),
            (
                "AnchorGap root",
                ingest_alone(&mut c, &anchor_leaf(0, 4, "bb")),
            ),
        ];
        for (what, a) in &cases {
            let ok = match *what {
                "BadSth" => matches!(a.r, Err(TransLogError::BadSth(_))),
                w if w.starts_with("BadLeaf") => matches!(a.r, Err(TransLogError::BadLeaf)),
                w if w.starts_with("NotIncluded") => {
                    matches!(a.r, Err(TransLogError::NotIncluded))
                }
                "BadTx" => matches!(a.r, Err(TransLogError::BadTx(_))),
                w if w.starts_with("AnchorGap") => matches!(a.r, Err(TransLogError::AnchorGap(_))),
                w => panic!("no expected error for {w}"),
            };
            assert!(ok, "{what}: {:?}", a.r);
            assert!(!a.trust.is_revoked("srv-x"), "{what}");
            assert!(a.pins.is_empty(), "{what}");
        }
        assert_eq!(c.anchors, before);
        // reg_b was never admitted, so reg_a again is a repeat, not a Rollback
        let a = ingest_alone(&mut c, &reg_a);
        assert_eq!(a.r, Ok(()));
        assert_eq!(a.pins.len(), 1);
        // control: once reg_b is admitted, reg_a returning is a Rollback that pins nothing
        assert_eq!(ingest_alone(&mut c, &reg_b).r, Ok(()));
        let a = ingest_alone(&mut c, &reg_a);
        assert!(
            matches!(a.r, Err(TransLogError::Rollback { .. })),
            "{:?}",
            a.r
        );
        assert!(a.pins.is_empty());
        assert_eq!(c.anchors, before);
    }
}

/// R1-C2 review: edge cases of the stateful client (spec section 8), from the diff and the
/// acceptance criteria only.
#[cfg(test)]
mod edge_tests_r1_c2 {
    use super::*;
    use crate::testutil::{key, pk};

    const OP: u8 = 1;

    type R = std::result::Result<(), TransLogError>;

    fn client() -> TransLogClient {
        let mut keys = KeyLookup::new();
        keys.issuers.insert("ca".into(), pk(50));
        keys.loggers.insert("log".into(), pk(51));
        TransLogClient::new(pk(OP), keys)
    }

    fn leaf(name: &str) -> Vec<u8> {
        Tx::new_revoke(name, "ca", "x", &key(50))
            .unwrap()
            .leaf()
            .unwrap()
    }

    fn anchor(first: u64, last: u64) -> Vec<u8> {
        Tx::new_anchor("log", first, last, &"cd".repeat(32), &key(51))
            .unwrap()
            .leaf()
            .unwrap()
    }

    fn log_of(names: &[&str]) -> TransLog {
        let mut l = TransLog::new(key(OP));
        for n in names {
            l.append(&leaf(n));
        }
        l
    }

    /// A log of `n` revocations named "s0".."s{n-1}".
    fn numbered(n: usize) -> TransLog {
        let mut l = TransLog::new(key(OP));
        for i in 0..n {
            l.append(&leaf(&format!("s{i}")));
        }
        l
    }

    /// An STH over arbitrary fields signed by `key(signer)`.
    fn signed_by(signer: u8, size: u64, root: &str, ts: u64) -> Sth {
        Sth {
            size,
            root: root.into(),
            ts,
            sig_op: to_hex(&crypto::sign(
                &key(signer),
                &sth_msg(size, root, ts).unwrap(),
            )),
        }
    }

    /// Ingest `leaf` at `idx` with an explicit path; returns the result, the trust store and
    /// the number of pin callbacks.
    fn raw(
        c: &mut TransLogClient,
        sth: &Sth,
        cons: &[Hash],
        leaf: &[u8],
        idx: usize,
        path: &[Hash],
    ) -> (R, TrustStore, usize) {
        let mut trust = TrustStore::new();
        let mut pins = 0;
        let r = c.ingest(sth, cons, leaf, idx, path, &mut trust, &mut |_, _, _| {
            pins += 1
        });
        (r, trust, pins)
    }

    /// Ingest leaf `idx` of `log` under `sth`, a head over the first `sth.size` leaves.
    fn ingest(
        c: &mut TransLogClient,
        log: &TransLog,
        sth: &Sth,
        cons: &[Hash],
        idx: usize,
    ) -> (R, TrustStore) {
        let path = log.prove(idx, sth.size as usize).unwrap();
        let (r, trust, _) = raw(c, sth, cons, &log.leaves()[idx], idx, &path);
        (r, trust)
    }

    /// A client holding head A of the fork ("s0","sa"), and the other side B ("s0","sb").
    fn holding_a() -> (TransLogClient, TransLog, TransLog, Sth, Sth) {
        let (a, b) = (log_of(&["s0", "sa"]), log_of(&["s0", "sb"]));
        let (sth_a, sth_b) = (a.sth(5).unwrap(), b.sth(5).unwrap());
        let mut c = client();
        assert_eq!(ingest(&mut c, &a, &sth_a, &[], 1).0, Ok(()));
        (c, a, b, sth_a, sth_b)
    }

    // AC head rule, same size + different root "both operator-signed": a network attacker
    // without the operator key cannot set the latch. Each forgery is BadSth before the head
    // rule; the held head and the latch do not change; the genuine second head still latches.
    #[test]
    fn forged_second_head_of_the_same_size_is_bad_sth_and_never_latches() {
        let (mut c, _a, b, sth_a, sth_b) = holding_a();
        let path = b.prove(1, 2).unwrap();
        let mut zeros = sth_b.clone();
        zeros.sig_op = "00".repeat(64);
        let mut copied = sth_b.clone();
        copied.sig_op = sth_a.sig_op.clone();
        let other_key = signed_by(9, sth_b.size, &sth_b.root, sth_b.ts);
        let mut short = sth_b.clone();
        short.sig_op = "00".repeat(63);
        let mut empty = sth_b.clone();
        empty.sig_op = String::new();
        let mut non_hex = sth_b.clone();
        non_hex.sig_op = "zz".repeat(64);
        // the signature of A with only the root swapped
        let mut root_swapped = sth_a.clone();
        root_swapped.root = sth_b.root.clone();
        for (what, forged) in [
            ("zeros", zeros),
            ("signature of A", copied),
            ("other key", other_key),
            ("short", short),
            ("empty", empty),
            ("non-hex", non_hex),
            ("root swapped", root_swapped),
        ] {
            let (r, trust, pins) = raw(&mut c, &forged, &[], &b.leaves()[1], 1, &path);
            assert!(matches!(r, Err(TransLogError::BadSth(_))), "{what}: {r:?}");
            assert!(!trust.is_revoked("sb"), "{what}");
            assert_eq!(pins, 0, "{what}");
            assert_eq!(c.head(), Some(&sth_a), "{what}");
            assert!(c.evidence().is_none(), "{what}");
        }
        // control: the operator-signed second head is the fork
        let r = ingest(&mut c, &b, &sth_b, &[], 1).0;
        assert!(matches!(r, Err(TransLogError::Equivocation(_))), "{r:?}");
        assert!(c.evidence().is_some());
    }

    // An attacker replaying genuine operator heads (older, the same, larger without a proof)
    // cannot latch either: StaleHead, Ok and BadConsistency only.
    #[test]
    fn replayed_genuine_heads_never_latch() {
        let mut l = numbered(2);
        let mut c = client();
        let sth2 = l.sth(2).unwrap();
        assert_eq!(ingest(&mut c, &l, &sth2, &[], 1).0, Ok(()));
        let one = numbered(1);
        assert_eq!(
            ingest(&mut c, &one, &one.sth(1).unwrap(), &[], 0).0,
            Err(TransLogError::StaleHead { have: 2, got: 1 })
        );
        assert_eq!(ingest(&mut c, &l, &sth2, &[], 0).0, Ok(()));
        l.append(&leaf("s2"));
        let sth3 = l.sth(3).unwrap();
        assert_eq!(
            ingest(&mut c, &l, &sth3, &[], 2).0,
            Err(TransLogError::BadConsistency)
        );
        assert!(c.evidence().is_none());
        assert_eq!(c.head(), Some(&sth2));
    }

    // AC "same size + same root -> ok" with another ts and signature. The head is updated on
    // every successful ingest, so the client then holds the newer signature of the same tree
    // (spec: "the head is updated only when the whole ingest succeeds"). A later fork names
    // that held head as `first`. A failed same-root ingest keeps the older head.
    #[test]
    fn same_tree_signed_again_replaces_the_held_head_only_on_success() {
        let (a, b) = (log_of(&["s0", "sa"]), log_of(&["s0", "sb"]));
        let mut c = client();
        let early = a.sth(1).unwrap();
        assert_eq!(ingest(&mut c, &a, &early, &[], 1).0, Ok(()));
        // same tree, later ts, but a bad path: refused, the early head stays
        let late = a.sth(9).unwrap();
        assert_ne!(late.sig_op, early.sig_op);
        let (r, _, _) = raw(&mut c, &late, &[], &a.leaves()[1], 1, &[[0u8; 32]]);
        assert_eq!(r, Err(TransLogError::NotIncluded));
        assert_eq!(c.head(), Some(&early));
        // same tree, later ts, good path: accepted, the held head is now the later one
        assert_eq!(ingest(&mut c, &a, &late, &[], 0).0, Ok(()));
        assert_eq!(c.head(), Some(&late));
        // an older ts of the same tree is also accepted (ts is not checked)
        assert_eq!(ingest(&mut c, &a, &early, &[], 0).0, Ok(()));
        assert_eq!(c.head(), Some(&early));
        let sth_b = b.sth(5).unwrap();
        let Err(TransLogError::Equivocation(ev)) = ingest(&mut c, &b, &sth_b, &[], 1).0 else {
            panic!("no fork");
        };
        assert_eq!(ev.first, early);
        assert_eq!(ev.second, sth_b);
    }

    // The proof argument is ignored where the spec needs none: no head yet, or the same head.
    #[test]
    fn junk_proof_is_ignored_for_the_first_and_the_same_head() {
        let l = numbered(2);
        let sth = l.sth(3).unwrap();
        let junk = [[7u8; 32], [8u8; 32]];
        let mut c = client();
        assert_eq!(ingest(&mut c, &l, &sth, &junk, 0).0, Ok(()));
        assert_eq!(ingest(&mut c, &l, &sth, &junk, 1).0, Ok(()));
        assert_eq!(c.head(), Some(&sth));
    }

    /// The first `k` leaves of `l` as their own log.
    fn prefix(l: &TransLog, k: usize) -> TransLog {
        let mut p = TransLog::new(key(OP));
        for x in &l.leaves()[..k] {
            p.append(x);
        }
        p
    }

    // Growth by one leaf on both sides of each power of two, and doubling: the RFC 9162
    // proof moves the head; an empty proof, the proof from another old size and the proof
    // to another new size are BadConsistency and keep the head.
    #[test]
    fn growth_by_one_and_doubling_at_power_of_two_boundaries() {
        let l = numbered(34);
        for (m, n) in [
            (1, 2),
            (2, 3),
            (3, 4),
            (4, 5),
            (5, 6),
            (7, 8),
            (8, 9),
            (9, 10),
            (15, 16),
            (16, 17),
            (17, 18),
            (31, 32),
            (32, 33),
            (1, 3),
            (2, 4),
            (4, 8),
            (8, 16),
            (16, 32),
            (3, 6),
            (17, 34),
        ] {
            let (pm, pn) = (prefix(&l, m), prefix(&l, n));
            let mut c = client();
            let old = pm.sth(m as u64).unwrap();
            assert_eq!(ingest(&mut c, &pm, &old, &[], m - 1).0, Ok(()), "{m}");
            let new = pn.sth(1).unwrap();
            let mut wrong = vec![vec![]];
            if m > 1 {
                wrong.push(pn.consistency(m - 1, n).unwrap());
            }
            if m + 1 < n {
                wrong.push(pn.consistency(m + 1, n).unwrap());
                wrong.push(pn.consistency(m, n - 1).unwrap());
            }
            for bad in &wrong {
                let (r, trust) = ingest(&mut c, &pn, &new, bad, n - 1);
                assert_eq!(r, Err(TransLogError::BadConsistency), "{m}->{n} {bad:?}");
                assert!(!trust.is_revoked(&format!("s{}", n - 1)), "{m}->{n}");
                assert_eq!(c.head(), Some(&old), "{m}->{n}");
            }
            let good = pn.consistency(m, n).unwrap();
            let (r, trust) = ingest(&mut c, &pn, &new, &good, n - 1);
            assert_eq!(r, Ok(()), "{m}->{n}");
            assert!(trust.is_revoked(&format!("s{}", n - 1)), "{m}->{n}");
            assert_eq!(c.head(), Some(&new), "{m}->{n}");
            assert!(c.evidence().is_none(), "{m}->{n}");
        }
    }

    // A proof that is valid for another old head of the same size (the other side of a fork)
    // is BadConsistency: no latch, no attribution, the old head is kept.
    #[test]
    fn consistency_proof_valid_for_another_old_head_is_rejected() {
        let (mut c, _a, mut b, sth_a, _sth_b) = holding_a();
        b.append(&leaf("s2"));
        let sth_b3 = b.sth(6).unwrap();
        let proof = b.consistency(2, 3).unwrap();
        // the proof is valid, but from the size-2 root of B, not from the held head A
        let b2_root = merkle::root(&b.leaves()[..2]);
        let b3_root = merkle::root(b.leaves());
        assert!(merkle::verify_consistency(2, 3, &b2_root, &b3_root, &proof));
        let (r, trust) = ingest(&mut c, &b, &sth_b3, &proof, 2);
        assert_eq!(r, Err(TransLogError::BadConsistency));
        assert!(!trust.is_revoked("s2"));
        assert_eq!(c.head(), Some(&sth_a));
        assert!(c.evidence().is_none());
    }

    // Order: a valid larger head followed by a bad tx, an anchor gap, a bad leaf or a missing
    // inclusion does not move the head. After each failure the same larger head with no
    // proof is still BadConsistency, so the held head is still the old one.
    #[test]
    fn errors_after_a_valid_larger_head_never_move_the_head() {
        let mut l = TransLog::new(key(OP));
        l.append(&anchor(0, 4));
        let mut c = client();
        let sth1 = l.sth(1).unwrap();
        assert_eq!(ingest(&mut c, &l, &sth1, &[], 0).0, Ok(()));
        let anchors = c.anchors().clone();
        let forged = Tx::new_revoke("sx", "ca", "x", &key(99))
            .unwrap()
            .leaf()
            .unwrap();
        let gap = anchor(9, 9);
        let mut non_canon = leaf("sy");
        non_canon.push(b' ');
        let good = leaf("sz");
        for x in [&forged, &gap, &non_canon, &good] {
            l.append(x);
        }
        let n = l.leaves().len();
        let sth = l.sth(2).unwrap();
        let cons = l.consistency(1, n).unwrap();
        let p = |i: usize| l.prove(i, n).unwrap();
        let bad_tx = raw(&mut c, &sth, &cons, &forged, 1, &p(1));
        assert!(
            matches!(bad_tx.0, Err(TransLogError::BadTx(_))),
            "{:?}",
            bad_tx.0
        );
        let gap_r = raw(&mut c, &sth, &cons, &gap, 2, &p(2));
        assert!(
            matches!(gap_r.0, Err(TransLogError::AnchorGap(_))),
            "{:?}",
            gap_r.0
        );
        let cases = [
            ("BadTx", bad_tx, None),
            ("AnchorGap", gap_r, None),
            (
                "BadLeaf non-canonical",
                raw(&mut c, &sth, &cons, &non_canon, 3, &p(3)),
                Some(TransLogError::BadLeaf),
            ),
            (
                "BadLeaf garbage",
                raw(&mut c, &sth, &cons, b"{", 4, &p(4)),
                Some(TransLogError::BadLeaf),
            ),
            (
                "BadLeaf empty",
                raw(&mut c, &sth, &cons, b"", 4, &p(4)),
                Some(TransLogError::BadLeaf),
            ),
            (
                "NotIncluded",
                raw(&mut c, &sth, &cons, &good, 3, &p(4)),
                Some(TransLogError::NotIncluded),
            ),
        ];
        for (what, (r, trust, pins), want) in cases {
            if let Some(want) = want {
                assert_eq!(r, Err(want), "{what}");
            }
            assert!(r.is_err(), "{what}");
            assert!(!trust.is_revoked("sx") && !trust.is_revoked("sz"), "{what}");
            assert_eq!(pins, 0, "{what}");
            assert_eq!(c.head(), Some(&sth1), "{what}");
            assert!(c.evidence().is_none(), "{what}");
        }
        assert_eq!(c.anchors(), &anchors);
        assert_eq!(
            raw(&mut c, &sth, &[], &good, 4, &p(4)).0,
            Err(TransLogError::BadConsistency)
        );
        let (r, trust, _) = raw(&mut c, &sth, &cons, &good, 4, &p(4));
        assert_eq!(r, Ok(()));
        assert!(trust.is_revoked("sz"));
        assert_eq!(c.head(), Some(&sth));
    }

    // A failed first ingest leaves the client without a head.
    #[test]
    fn failed_first_ingest_leaves_no_head() {
        let l = numbered(2);
        let sth = l.sth(1).unwrap();
        let path = l.prove(0, 2).unwrap();
        let mut c = client();
        let (r, _, _) = raw(&mut c, &sth, &[], b"not a tx", 0, &path);
        assert_eq!(r, Err(TransLogError::BadLeaf));
        assert!(c.head().is_none());
        let (r, _, _) = raw(&mut c, &sth, &[], &l.leaves()[0], 1, &path);
        assert_eq!(r, Err(TransLogError::NotIncluded));
        assert!(c.head().is_none());
        // so a smaller head is still a first head, not StaleHead
        let one = numbered(1);
        assert_eq!(ingest(&mut c, &one, &one.sth(1).unwrap(), &[], 0).0, Ok(()));
    }

    // AC latch: after a fork the latch comes right after the STH check, before the head rule.
    // An exact repeat of the first head, the second head again, a smaller head (not
    // StaleHead) and a third fork all return the first evidence and apply nothing.
    #[test]
    fn latch_wins_over_repeat_stale_and_a_third_fork() {
        let (mut c, a, b, sth_a, sth_b) = holding_a();
        let Err(TransLogError::Equivocation(ev)) = ingest(&mut c, &b, &sth_b, &[], 1).0 else {
            panic!("no fork");
        };
        let one = log_of(&["s0"]);
        let third = log_of(&["s0", "sc"]);
        let cases = [
            ("repeat first", ingest(&mut c, &a, &sth_a, &[], 1)),
            ("repeat first, idx 0", ingest(&mut c, &a, &sth_a, &[], 0)),
            ("repeat second", ingest(&mut c, &b, &sth_b, &[], 1)),
            (
                "smaller",
                ingest(&mut c, &one, &one.sth(5).unwrap(), &[], 0),
            ),
            (
                "third fork",
                ingest(&mut c, &third, &third.sth(5).unwrap(), &[], 1),
            ),
        ];
        for (what, (r, trust)) in &cases {
            assert_eq!(r, &Err(TransLogError::Equivocation(ev.clone())), "{what}");
            for s in ["s0", "sa", "sb", "sc"] {
                assert!(!trust.is_revoked(s), "{what} {s}");
            }
        }
        assert_eq!(c.head(), Some(&sth_a));
        assert_eq!(c.evidence(), Some(&*ev));
        assert_eq!(ev.first, sth_a);
        assert_eq!(ev.second, sth_b);
    }

    // AC TlogEvidence::check: symmetric in first/second, transferable (only op_pk and the
    // two heads), and false when any signed field of either head is edited.
    #[test]
    fn evidence_check_is_symmetric_transferable_and_field_exact() {
        let (mut c, _a, b, sth_a, sth_b) = holding_a();
        let Err(TransLogError::Equivocation(ev)) = ingest(&mut c, &b, &sth_b, &[], 1).0 else {
            panic!("no fork");
        };
        drop(c);
        // a third party holding only the operator key and the two heads
        let moved = TlogEvidence {
            first: ev.first.clone(),
            second: ev.second.clone(),
        };
        assert!(moved.check(&pk(OP)));
        let swapped = TlogEvidence {
            first: sth_b.clone(),
            second: sth_a.clone(),
        };
        assert!(swapped.check(&pk(OP)));
        assert!(!swapped.check(&pk(2)));
        assert!(!swapped.check(&[0u8; 32]));
        let edits: [fn(&mut Sth); 4] = [
            |s| s.size += 1,
            |s| s.ts += 1,
            |s| s.root = "ab".repeat(32),
            |s| s.sig_op = String::new(),
        ];
        for (i, edit) in edits.iter().enumerate() {
            for side in 0..2 {
                let mut e = moved.clone();
                edit(if side == 0 {
                    &mut e.first
                } else {
                    &mut e.second
                });
                assert!(!e.check(&pk(OP)), "edit {i} side {side}");
            }
        }
        // different sizes, both validly signed, roots differ: not a fork
        let sized = TlogEvidence {
            first: sth_a,
            second: signed_by(OP, 3, &sth_b.root, 5),
        };
        assert!(!sized.check(&pk(OP)));
    }

    /// The root of a tree whose leaf 0 is `leaf` with the audit path `path` (at index 0 every
    /// step hashes the running node on the left).
    fn root_at_zero(leaf: &[u8], path: &[Hash]) -> Hash {
        path.iter()
            .fold(merkle::leaf_hash(leaf), |r, p| merkle::node_hash(&r, p))
    }

    // Huge sizes: a u64::MAX head (operator-signed, 64-step path) is a valid first head; then
    // a smaller head is StaleHead, another root at u64::MAX is a fork, and a small head cannot
    // grow to u64::MAX with a junk proof (BadConsistency), all without a panic.
    #[cfg(target_pointer_width = "64")]
    #[test]
    fn u64_max_size_head() {
        let s0 = leaf("s0");
        let path: Vec<Hash> = (0..64u8).map(|i| [i; 32]).collect();
        let max = signed_by(OP, u64::MAX, &to_hex(&root_at_zero(&s0, &path)), 0);
        let mut c = client();
        let (r, trust, _) = raw(&mut c, &max, &[], &s0, 0, &path);
        assert_eq!(r, Ok(()));
        assert!(trust.is_revoked("s0"));
        assert_eq!(c.head(), Some(&max));
        // one step short or one step long is not included
        let mut c2 = client();
        assert_eq!(
            raw(&mut c2, &max, &[], &s0, 0, &path[..63]).0,
            Err(TransLogError::NotIncluded)
        );
        let mut long = path.clone();
        long.push([0; 32]);
        assert_eq!(
            raw(&mut c2, &max, &[], &s0, 0, &long).0,
            Err(TransLogError::NotIncluded)
        );
        assert!(c2.head().is_none());
        // smaller: stale
        let l = numbered(2);
        assert_eq!(
            ingest(&mut c, &l, &l.sth(1).unwrap(), &[], 0).0,
            Err(TransLogError::StaleHead {
                have: u64::MAX,
                got: 2
            })
        );
        // another root at u64::MAX: fork
        let mut other = path.clone();
        other[0] = [0xff; 32];
        let max2 = signed_by(OP, u64::MAX, &to_hex(&root_at_zero(&s0, &other)), 0);
        let r = raw(&mut c, &max2, &[], &s0, 0, &other).0;
        let Err(TransLogError::Equivocation(ev)) = r else {
            panic!("{r:?}");
        };
        assert!(ev.check(&pk(OP)));
        // a small head cannot jump to u64::MAX with a junk proof
        let mut c3 = client();
        assert_eq!(ingest(&mut c3, &l, &l.sth(1).unwrap(), &[], 1).0, Ok(()));
        let held = c3.head().cloned();
        for junk in [vec![], path.clone(), vec![[0u8; 32]; 200]] {
            assert_eq!(
                raw(&mut c3, &max, &junk, &s0, 0, &path).0,
                Err(TransLogError::BadConsistency)
            );
        }
        assert_eq!(c3.head().cloned(), held);
        assert!(c3.evidence().is_none());
    }

    // ts is not checked: growth under an older ts (u64::MAX, then 0).
    #[test]
    fn ts_is_not_checked_on_growth() {
        let mut l = numbered(1);
        let mut c = client();
        let first = l.sth(u64::MAX).unwrap();
        assert_eq!(ingest(&mut c, &l, &first, &[], 0).0, Ok(()));
        l.append(&leaf("s1"));
        let next = l.sth(0).unwrap();
        let cons = l.consistency(1, 2).unwrap();
        assert_eq!(ingest(&mut c, &l, &next, &cons, 1).0, Ok(()));
        assert_eq!(c.head(), Some(&next));
    }
}
