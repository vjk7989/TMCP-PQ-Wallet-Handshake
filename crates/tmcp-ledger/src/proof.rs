//! Light proofs: a final header, a Merkle path and a tx, checked against the genesis
//! validator set. RegisterTool and AnchorAudit below the processed height are stale; a
//! Revoke is applied at any height once it is final, included and correctly signed.

use crate::block::{Block, Header, Vote};
use crate::chain::{Chain, ChainError};
use crate::tx::{KeyLookup, Tx};
use std::collections::{BTreeMap, HashMap};
use thiserror::Error;
use tmcp_core::canon::from_hex;
use tmcp_core::cert::{ToolRecord, TrustStore};
use tmcp_core::merkle::{self, Hash};

/// Why a light proof is refused.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum LightError {
    /// The proof is below the processed height.
    #[error("proof height {height} is below the processed height {processed}")]
    StaleHeight {
        /// Height of the refused proof.
        height: u64,
        /// The height already processed.
        processed: u64,
    },
    /// Fewer than a quorum of valid votes on the header.
    #[error("not enough distinct valid votes on the header")]
    NotFinal,
    /// The transaction is invalid (or cannot be hashed).
    #[error("invalid transaction: {0}")]
    BadTx(tmcp_core::error::Error),
    /// The transaction is not under the header's `tx_root`.
    #[error("transaction is not in the header's tx_root")]
    NotIncluded,
    /// The transaction index is outside the block.
    #[error("tx index out of range")]
    BadIndex,
    /// Two final headers at one height; the first detection is kept.
    #[error("two final headers at height {}; double signers {:?}", .0.height, .0.double_signers)]
    Equivocation(Box<Evidence>),
    /// An anchor range that does not follow the recorded one.
    #[error(transparent)]
    AnchorGap(#[from] AnchorGap),
    /// A tool definition that was replaced came back.
    #[error("tool {name} of server {server_id} returns to a replaced definition")]
    Rollback {
        /// The server that registered the tool.
        server_id: String,
        /// The tool name.
        name: String,
    },
}

/// Proof of equivocation: two different final headers at one height, each with the valid
/// votes of the proofs seen (ascending validator index), so a third party can re-verify
/// it against the validator keys without trusting this client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Evidence {
    /// The height of both headers.
    pub height: u64,
    /// The header seen first and its valid votes.
    pub first: (Header, Vec<Vote>),
    /// The conflicting header and its valid votes.
    pub second: (Header, Vec<Vote>),
    /// Validators with a valid vote on both headers.
    pub double_signers: Vec<u32>,
}

/// What a client does with a verified RegisterTool, see [`ToolHistory::admit`].
pub(crate) enum Admit {
    /// Hand the tool to the pin callback.
    Pin,
    /// The server is revoked: no pin, no error (the transaction is valid but moot).
    Revoked,
    /// The definition was seen before and has since been replaced.
    Rollback,
}

/// The `def_hash` values registered per (server_id, tool name), in order; the last one is
/// current. Shared by both clients so a replaced definition cannot come back.
#[derive(Debug, Default)]
pub(crate) struct ToolHistory(HashMap<(String, String), Vec<String>>);

impl ToolHistory {
    /// Decide on a RegisterTool and record it. The current hash again is idempotent and a
    /// new hash replaces the current one; a hash seen before and later replaced is a
    /// rollback and records nothing. A revoked server's registration is ignored entirely.
    pub(crate) fn admit(&mut self, trust: &TrustStore, r: &ToolRecord) -> Admit {
        if trust.is_revoked(&r.server_id) {
            return Admit::Revoked;
        }
        let seen = self
            .0
            .entry((r.server_id.clone(), r.name.clone()))
            .or_default();
        match seen.last() {
            Some(current) if *current == r.def_hash => {}
            _ if seen.contains(&r.def_hash) => return Admit::Rollback,
            _ => seen.push(r.def_hash.clone()),
        }
        Admit::Pin
    }
}

/// A log's anchored range of audit entries and its Merkle root (hex).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Anchor {
    /// First audit sequence number of the range.
    pub first_seq: u64,
    /// Last audit sequence number of the range.
    pub last_seq: u64,
    /// Hex Merkle root of the entries.
    pub root: String,
}

impl Anchor {
    /// The log id and anchor of an AnchorAudit transaction, `None` for other kinds.
    pub(crate) fn from_tx(tx: &Tx) -> Option<(String, Self)> {
        match tx {
            Tx::AnchorAudit {
                log_id,
                first_seq,
                last_seq,
                root,
                ..
            } => Some((
                log_id.clone(),
                Self {
                    first_seq: *first_seq,
                    last_seq: *last_seq,
                    root: root.clone(),
                },
            )),
            _ => None,
        }
    }
}

/// A new anchored range that neither repeats the recorded one nor starts right after it.
#[derive(Debug, Error, PartialEq, Eq)]
#[error("anchor for log {log_id} starts at {first_seq}, expected {expected}")]
pub struct AnchorGap {
    /// The log the range belongs to.
    pub log_id: String,
    /// First sequence number of the rejected range.
    pub first_seq: u64,
    /// The sequence number the range had to start at.
    pub expected: u64,
}

/// Anchored-range rule shared by both clients: a new range for a log must start right after
/// the recorded one; an exact repeat is idempotent.
pub(crate) fn check_anchor(
    anchors: &HashMap<String, Anchor>,
    log_id: &str,
    new: &Anchor,
) -> std::result::Result<(), AnchorGap> {
    let Some(old) = anchors.get(log_id) else {
        return Ok(());
    };
    let expected = old.last_seq.checked_add(1);
    if old == new || expected == Some(new.first_seq) {
        Ok(())
    } else {
        Err(AnchorGap {
            log_id: log_id.into(),
            first_seq: new.first_seq,
            expected: expected.unwrap_or(u64::MAX),
        })
    }
}

/// A final header with the votes on it, one transaction and its Merkle path.
#[derive(Debug, Clone, PartialEq)]
pub struct LightProof {
    /// The final header.
    pub header: Header,
    /// Votes on `header`.
    pub votes: Vec<Vote>,
    /// The proven transaction.
    pub tx: Tx,
    /// The transaction's index in the block.
    pub index: usize,
    /// Number of transactions in the block.
    pub size: usize,
    /// Audit path from the leaf to `header.tx_root`.
    pub path: Vec<Hash>,
}

impl LightProof {
    /// Proof for `block.txs[index]` of a final block.
    pub fn new(block: &Block, index: usize) -> Result<Self, LightError> {
        let leaves = block
            .txs
            .iter()
            .map(Tx::leaf)
            .collect::<Result<Vec<_>, _>>()
            .map_err(LightError::BadTx)?;
        let path = merkle::prove(&leaves, index).map_err(|_| LightError::BadIndex)?;
        Ok(Self {
            header: block.header.clone(),
            votes: block.votes.clone(),
            tx: block.txs[index].clone(),
            index,
            size: block.txs.len(),
            path,
        })
    }
}

/// A client holding only the genesis validator set: it applies transactions from final
/// headers with inclusion proofs.
pub struct LightClient {
    /// Genesis validator set and role keys; its block list stays empty.
    chain: Chain,
    /// Height of the newest proof applied; older heights are rejected.
    processed_height: u64,
    /// Anchored audit ranges per log_id.
    anchors: HashMap<String, Anchor>,
    /// First final header seen per height, with its valid votes (index -> hex signature).
    accepted: HashMap<u64, (Header, BTreeMap<u32, String>)>,
    /// Registered tool definitions, for the rollback rule.
    tools: ToolHistory,
    /// Set by the first equivocation: from then on every ingest returns it.
    equivocation: Option<Box<Evidence>>,
}

impl LightClient {
    /// A client for the genesis `validators` and the tx signer `keys`.
    ///
    /// # Errors
    /// [`ChainError::BadValidatorSet`] unless N is 3f + 1 with distinct keys.
    pub fn new(validators: Vec<[u8; 32]>, keys: KeyLookup) -> Result<Self, ChainError> {
        Ok(Self {
            chain: Chain::new(validators, keys)?,
            processed_height: 0,
            anchors: HashMap::new(),
            accepted: HashMap::new(),
            tools: ToolHistory::default(),
            equivocation: None,
        })
    }

    /// Votes needed for a header to be final.
    pub fn quorum(&self) -> usize {
        self.chain.validators().quorum()
    }

    /// The anchored audit ranges per log id.
    pub fn anchors(&self) -> &HashMap<String, Anchor> {
        &self.anchors
    }

    /// Check the proof, then apply the tx. `tool_pins(server_id, name, def_hash)` receives
    /// each registered tool, unless its server is revoked (then the transaction is
    /// valid but has no effect) or the definition is a rollback (`LightError::Rollback`).
    /// `Ok` without a pin call means the server is revoked: check `TrustStore::is_revoked`.
    /// On error no applied state changes (processed height, anchors, pins, tool history,
    /// trust store); a final header is still recorded in `accepted`, so a later
    /// conflicting header is reported as an equivocation. Heights below
    /// `processed_height` are refused, except for a Revoke, which is still checked
    /// (finality, inclusion, signature) and applied. A late Revoke's final header is
    /// recorded in `accepted` before the inclusion and signature checks, so a later
    /// different final header at that height is reported as Equivocation. The first
    /// Equivocation is kept: every later ingest returns it and changes nothing.
    pub fn ingest(
        &mut self,
        proof: &LightProof,
        trust_store: &mut TrustStore,
        tool_pins: &mut impl FnMut(&str, &str, &str),
    ) -> Result<(), LightError> {
        if let Some(evidence) = &self.equivocation {
            return Err(LightError::Equivocation(evidence.clone()));
        }
        let height = proof.header.height;
        // a late Revoke is still applied: revocation is monotone and must not be lost
        let stale = height < self.processed_height && !matches!(proof.tx, Tx::Revoke { .. });
        let stale_err = LightError::StaleHeight {
            height,
            processed: self.processed_height,
        };
        let votes = self
            .chain
            .validators()
            .valid_votes(&proof.header, &proof.votes);
        if votes.len() < self.chain.validators().quorum() {
            return Err(if stale {
                stale_err
            } else {
                LightError::NotFinal
            });
        }
        match self.accepted.get_mut(&height) {
            Some((first, first_votes)) if *first != proof.header => {
                let list = |m: &BTreeMap<u32, String>| -> Vec<Vote> {
                    m.iter().map(|(i, sig)| (*i, sig.clone())).collect()
                };
                let evidence = Box::new(Evidence {
                    height,
                    double_signers: first_votes
                        .keys()
                        .filter(|i| votes.contains_key(i))
                        .copied()
                        .collect(),
                    first: (first.clone(), list(first_votes)),
                    second: (proof.header.clone(), list(&votes)),
                });
                self.equivocation = Some(evidence.clone());
                return Err(LightError::Equivocation(evidence));
            }
            // same header again: merge its valid voters so equivocation evidence improves
            Some((_, first_votes)) => {
                first_votes.extend(votes);
                if stale {
                    return Err(stale_err);
                }
            }
            // unrecorded header at an old height: stale, nothing recorded
            None if stale => return Err(stale_err),
            None => {
                self.accepted.insert(height, (proof.header.clone(), votes));
            }
        }
        let root: Hash = from_hex(&proof.header.tx_root)
            .ok()
            .and_then(|r| r.try_into().ok())
            .ok_or(LightError::NotIncluded)?;
        let leaf = proof.tx.leaf().map_err(LightError::BadTx)?;
        if !merkle::verify(&leaf, proof.index, proof.size, &proof.path, &root) {
            return Err(LightError::NotIncluded);
        }
        proof
            .tx
            .verify(self.chain.keys())
            .map_err(LightError::BadTx)?;
        let anchor = Anchor::from_tx(&proof.tx);
        if let Some((log_id, a)) = &anchor {
            check_anchor(&self.anchors, log_id, a)?;
        }
        match &proof.tx {
            Tx::Revoke { subject_id, .. } => trust_store.revoke(subject_id),
            Tx::RegisterTool(r) => match self.tools.admit(trust_store, r) {
                Admit::Pin => tool_pins(&r.server_id, &r.name, &r.def_hash),
                Admit::Revoked => {}
                Admit::Rollback => {
                    return Err(LightError::Rollback {
                        server_id: r.server_id.clone(),
                        name: r.name.clone(),
                    })
                }
            },
            Tx::AnchorAudit { .. } => self.anchors.extend(anchor),
        }
        self.processed_height = self.processed_height.max(height);
        Ok(())
    }
}

/// The evidence a client must report for final blocks `first` and `second` at `height`,
/// taking every vote of both blocks as valid (test helper).
#[cfg(test)]
fn equivocation_of(
    height: u64,
    first: &crate::block::Block,
    second: &crate::block::Block,
    double_signers: Vec<u32>,
) -> LightError {
    let half = |b: &crate::block::Block| {
        let mut votes = b.votes.clone();
        votes.sort();
        votes.dedup_by_key(|v| v.0);
        (b.header.clone(), votes)
    };
    LightError::Equivocation(Box::new(Evidence {
        height,
        first: half(first),
        second: half(second),
        double_signers,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block::sign_vote;
    use crate::chain::propose;
    use crate::testutil::{key, keys, pk, revoke};
    use tmcp_core::canon::id_of;
    use tmcp_core::cert::{OutputLevel, Risk, ToolRecord};

    fn validators() -> Vec<[u8; 32]> {
        (1..=4).map(pk).collect()
    }

    fn client() -> LightClient {
        LightClient::new(validators(), keys()).unwrap()
    }

    fn tool() -> Tx {
        let sk = key(52);
        let mut r = ToolRecord {
            server_id: id_of(&pk(52)),
            name: "echo".into(),
            version: "1".into(),
            def_hash: "ab".repeat(32),
            output_level: OutputLevel::Public,
            risk: Risk::Low,
            sig: String::new(),
        };
        r.sign(&sk).unwrap();
        Tx::RegisterTool(r)
    }

    fn anchor() -> Tx {
        Tx::new_anchor("log", 0, 9, &"cd".repeat(32), &key(51)).unwrap()
    }

    /// A block at `height` (tx_root over `txs`) signed by the first `n_votes` validators.
    fn block(height: u64, txs: Vec<Tx>, n_votes: usize) -> Block {
        let chain = Chain::new(validators(), keys()).unwrap();
        let mut b = propose(&chain, 1, txs).unwrap();
        b.header.height = height;
        b.header.proposer = (height % 4) as u32;
        b.votes = (0..n_votes)
            .map(|i| sign_vote(&key(i as u8 + 1), i as u32, &b.header).unwrap())
            .collect();
        b
    }

    fn ingest(
        c: &mut LightClient,
        p: &LightProof,
    ) -> Result<(TrustStore, Vec<String>), LightError> {
        let mut ts = TrustStore::new();
        let mut pins = Vec::new();
        c.ingest(p, &mut ts, &mut |s, n, h| pins.push(format!("{s}/{n}/{h}")))?;
        Ok((ts, pins))
    }

    #[test]
    fn valid_proofs_are_applied() {
        let b = block(1, vec![revoke("srv-x"), tool(), anchor()], 3);
        let mut c = client();
        let (ts, pins) = ingest(&mut c, &LightProof::new(&b, 0).unwrap()).unwrap();
        assert!(ts.is_revoked("srv-x"));
        assert!(pins.is_empty());
        assert_eq!(c.processed_height, 1);
        // same height again: allowed (other txs of the same block)
        let (_, pins) = ingest(&mut c, &LightProof::new(&b, 1).unwrap()).unwrap();
        assert_eq!(
            pins,
            vec![format!("{}/echo/{}", id_of(&pk(52)), "ab".repeat(32))]
        );
        ingest(&mut c, &LightProof::new(&b, 2).unwrap()).unwrap();
        assert_eq!(
            c.anchors["log"],
            Anchor {
                first_seq: 0,
                last_seq: 9,
                root: "cd".repeat(32)
            }
        );
    }

    #[test]
    fn single_tx_block_and_all_indices() {
        let b = block(1, vec![revoke("a")], 3);
        ingest(&mut client(), &LightProof::new(&b, 0).unwrap()).unwrap();
        let b = block(
            1,
            vec![
                revoke("a"),
                revoke("b"),
                revoke("c"),
                revoke("d"),
                revoke("e"),
            ],
            4,
        );
        for i in 0..5 {
            ingest(&mut client(), &LightProof::new(&b, i).unwrap()).unwrap();
        }
        assert_eq!(LightProof::new(&b, 5), Err(LightError::BadIndex));
    }

    #[test]
    fn wrong_path_rejected() {
        let b = block(1, vec![revoke("a"), revoke("b"), revoke("c")], 3);
        let mut p = LightProof::new(&b, 1).unwrap();
        p.path[0][0] ^= 1;
        assert_eq!(
            ingest(&mut client(), &p).unwrap_err(),
            LightError::NotIncluded
        );
        let mut p = LightProof::new(&b, 1).unwrap();
        p.path.clear();
        assert_eq!(
            ingest(&mut client(), &p).unwrap_err(),
            LightError::NotIncluded
        );
        // path of another index
        let mut p = LightProof::new(&b, 1).unwrap();
        p.path = LightProof::new(&b, 2).unwrap().path;
        assert_eq!(
            ingest(&mut client(), &p).unwrap_err(),
            LightError::NotIncluded
        );
        // wrong index
        let mut p = LightProof::new(&b, 1).unwrap();
        p.index = 0;
        assert_eq!(
            ingest(&mut client(), &p).unwrap_err(),
            LightError::NotIncluded
        );
    }

    #[test]
    fn tx_not_in_tx_root_rejected() {
        let b = block(1, vec![revoke("a"), revoke("b")], 3);
        let mut p = LightProof::new(&b, 0).unwrap();
        p.tx = revoke("other"); // validly signed, but not in this block
        assert_eq!(
            ingest(&mut client(), &p).unwrap_err(),
            LightError::NotIncluded
        );
        let mut p = LightProof::new(&b, 0).unwrap();
        p.header.tx_root = "zz".into();
        assert_eq!(ingest(&mut client(), &p).unwrap_err(), LightError::NotFinal);
    }

    #[test]
    fn too_few_duplicate_and_outsider_votes_rejected() {
        let mut c = client();
        assert_eq!(c.quorum(), 3);
        let b = block(1, vec![revoke("a")], 2);
        assert_eq!(
            ingest(&mut c, &LightProof::new(&b, 0).unwrap()).unwrap_err(),
            LightError::NotFinal
        );
        // duplicates of one valid vote
        let mut b = block(1, vec![revoke("a")], 2);
        let v = b.votes[0].clone();
        b.votes.extend([v.clone(), v.clone(), v]);
        assert_eq!(
            ingest(&mut c, &LightProof::new(&b, 0).unwrap()).unwrap_err(),
            LightError::NotFinal
        );
        // a non-validator vote (index 7, and index 2 with a foreign key) does not count
        let mut b = block(1, vec![revoke("a")], 2);
        let rogue = key(99);
        b.votes.push(sign_vote(&rogue, 7, &b.header).unwrap());
        b.votes.push(sign_vote(&rogue, 2, &b.header).unwrap());
        assert_eq!(
            ingest(&mut c, &LightProof::new(&b, 0).unwrap()).unwrap_err(),
            LightError::NotFinal
        );
        // no votes at all
        let b = block(1, vec![revoke("a")], 0);
        assert_eq!(
            ingest(&mut c, &LightProof::new(&b, 0).unwrap()).unwrap_err(),
            LightError::NotFinal
        );
        // votes on a different header
        let mut b = block(1, vec![revoke("a")], 3);
        b.header.ts += 1;
        assert_eq!(
            ingest(&mut c, &LightProof::new(&b, 0).unwrap()).unwrap_err(),
            LightError::NotFinal
        );
        assert_eq!(c.processed_height, 0);
    }

    #[test]
    fn height_below_processed_rejected() {
        let mut c = client();
        ingest(
            &mut c,
            &LightProof::new(&block(5, vec![revoke("a")], 3), 0).unwrap(),
        )
        .unwrap();
        let old = LightProof::new(&block(4, vec![tool()], 3), 0).unwrap();
        assert_eq!(
            ingest(&mut c, &old).unwrap_err(),
            LightError::StaleHeight {
                height: 4,
                processed: 5
            }
        );
        assert_eq!(c.processed_height, 5);
        ingest(
            &mut c,
            &LightProof::new(&block(6, vec![revoke("c")], 3), 0).unwrap(),
        )
        .unwrap();
        assert_eq!(c.processed_height, 6);
    }

    #[test]
    fn tx_signed_by_the_wrong_role_rejected() {
        // Revoke signed by a server key, claiming issuer "ca"
        let bad = Tx::new_revoke("a", "ca", "", &key(52)).unwrap();
        let b = block(1, vec![bad], 3);
        assert!(matches!(
            ingest(&mut client(), &LightProof::new(&b, 0).unwrap()).unwrap_err(),
            LightError::BadTx(_)
        ));
        // Revoke by an issuer name that is only a logger
        let bad = Tx::new_revoke("a", "log", "", &key(51)).unwrap();
        let b = block(1, vec![bad], 3);
        assert!(matches!(
            ingest(&mut client(), &LightProof::new(&b, 0).unwrap()).unwrap_err(),
            LightError::BadTx(_)
        ));
        // AnchorAudit signed by an issuer key
        let bad = Tx::new_anchor("log", 0, 1, "ab", &key(50)).unwrap();
        let b = block(1, vec![bad], 3);
        assert!(matches!(
            ingest(&mut client(), &LightProof::new(&b, 0).unwrap()).unwrap_err(),
            LightError::BadTx(_)
        ));
    }

    #[test]
    fn rejected_proof_applies_nothing() {
        let b = block(1, vec![revoke("a")], 2);
        let mut c = client();
        let mut ts = TrustStore::new();
        let mut n = 0;
        let r = c.ingest(&LightProof::new(&b, 0).unwrap(), &mut ts, &mut |_, _, _| {
            n += 1
        });
        assert!(r.is_err());
        assert!(!ts.is_revoked("a"));
        assert_eq!((n, c.processed_height, c.anchors.len()), (0, 0, 0));
    }

    #[test]
    fn bad_genesis_rejected() {
        assert!(LightClient::new(vec![pk(1), pk(2)], keys()).is_err());
        assert!(LightClient::new(vec![], keys()).is_err());
        assert!(LightClient::new(vec![pk(1); 4], keys()).is_err());
    }
}

#[cfg(test)]
mod edge_tests {
    use super::*;
    use crate::block::sign_vote;
    use crate::chain::{propose, ValidatorSet};
    use crate::testutil::{anchor, key, keys, pk, revoke, tool, vals};
    use tmcp_core::canon::id_of;
    use tmcp_core::cert::{OutputLevel, Risk, ToolRecord};

    fn client_n(n: u8) -> LightClient {
        LightClient::new(vals(n), keys()).unwrap()
    }

    fn client() -> LightClient {
        client_n(4)
    }

    /// Unsigned block at `height` with `ts` over `txs` for an `n`-validator set.
    fn unsigned(n: u8, height: u64, ts: u64, txs: Vec<Tx>) -> Block {
        let chain = Chain::new(vals(n), keys()).unwrap();
        let mut b = propose(&chain, ts, txs).unwrap();
        b.header.height = height;
        b
    }

    /// Sign `b.header` with the validators at `signers` (each at its own index).
    fn sign_by(b: &mut Block, signers: &[u32]) {
        b.votes = signers
            .iter()
            .map(|&i| sign_vote(&key(i as u8 + 1), i, &b.header).unwrap())
            .collect();
    }

    fn block(height: u64, txs: Vec<Tx>, signers: &[u32]) -> Block {
        let mut b = unsigned(4, height, 1, txs);
        sign_by(&mut b, signers);
        b
    }

    /// Ingest with a fresh trust store; returns the store and the number of tool_pins calls.
    fn run(c: &mut LightClient, p: &LightProof) -> (Result<(), LightError>, TrustStore, usize) {
        let mut ts = TrustStore::new();
        let mut calls = 0usize;
        let r = c.ingest(p, &mut ts, &mut |_, _, _| calls += 1);
        (r, ts, calls)
    }

    // ---- genesis / LightClient::new ----

    #[test]
    fn new_rejects_empty_and_non_3f_plus_1_sets() {
        assert!(LightClient::new(vec![], keys()).is_err());
        for n in [2u8, 3, 5, 6, 8] {
            assert!(LightClient::new(vals(n), keys()).is_err(), "n={n}");
        }
        for (n, q) in [(1u8, 1usize), (4, 3), (7, 5), (10, 7)] {
            assert_eq!(client_n(n).quorum(), q, "n={n}");
        }
        // duplicate key inside an otherwise 3f+1 sized set
        let mut v = vals(7);
        v[6] = v[0];
        assert!(LightClient::new(v, keys()).is_err());
    }

    // ---- quorum boundary ----

    #[test]
    fn quorum_exactly_2f_plus_1_accepted_2f_rejected() {
        // N = 4: 3 accepted, 2 rejected
        let b = block(1, vec![revoke("a")], &[1, 2, 3]);
        assert_eq!(
            run(&mut client(), &LightProof::new(&b, 0).unwrap()).0,
            Ok(())
        );
        let b = block(1, vec![revoke("a")], &[0, 3]);
        assert_eq!(
            run(&mut client(), &LightProof::new(&b, 0).unwrap()).0,
            Err(LightError::NotFinal)
        );
        // N = 7: 5 accepted, 4 rejected
        let mut b = unsigned(7, 1, 1, vec![revoke("a")]);
        sign_by(&mut b, &[0, 2, 3, 5, 6]);
        assert_eq!(
            run(&mut client_n(7), &LightProof::new(&b, 0).unwrap()).0,
            Ok(())
        );
        sign_by(&mut b, &[0, 2, 3, 6]);
        assert_eq!(
            run(&mut client_n(7), &LightProof::new(&b, 0).unwrap()).0,
            Err(LightError::NotFinal)
        );
        // N = 1 (f = 0): the single vote is the quorum, zero votes are not
        let mut b = unsigned(1, 1, 1, vec![revoke("a")]);
        sign_by(&mut b, &[0]);
        assert_eq!(
            run(&mut client_n(1), &LightProof::new(&b, 0).unwrap()).0,
            Ok(())
        );
        b.votes.clear();
        assert_eq!(
            run(&mut client_n(1), &LightProof::new(&b, 0).unwrap()).0,
            Err(LightError::NotFinal)
        );
    }

    #[test]
    fn vote_by_validator_i_placed_at_index_j_does_not_count() {
        let mut b = block(1, vec![revoke("a")], &[0, 1]);
        // the key of validator 0 signing as index 2
        b.votes.push(sign_vote(&key(1), 2, &b.header).unwrap());
        assert_eq!(
            run(&mut client(), &LightProof::new(&b, 0).unwrap()).0,
            Err(LightError::NotFinal)
        );
        // three genuine signatures, but indices rotated
        let mut b = block(1, vec![revoke("a")], &[0, 1, 2]);
        let sigs: Vec<String> = b.votes.iter().map(|v| v.1.clone()).collect();
        b.votes = vec![
            (1, sigs[0].clone()),
            (2, sigs[1].clone()),
            (0, sigs[2].clone()),
        ];
        assert_eq!(
            run(&mut client(), &LightProof::new(&b, 0).unwrap()).0,
            Err(LightError::NotFinal)
        );
        // out-of-range indices do not panic
        let mut b = block(1, vec![revoke("a")], &[0, 1]);
        b.votes.push((u32::MAX, b.votes[0].1.clone()));
        b.votes.push((4, b.votes[1].1.clone()));
        assert_eq!(
            run(&mut client(), &LightProof::new(&b, 0).unwrap()).0,
            Err(LightError::NotFinal)
        );
    }

    #[test]
    fn garbage_vote_signature_is_ignored_not_fatal() {
        for garbage in [String::new(), "zz".into()] {
            let mut b = block(1, vec![revoke("a")], &[0, 1, 2]);
            b.votes.push((3, garbage));
            assert_eq!(
                run(&mut client(), &LightProof::new(&b, 0).unwrap()).0,
                Ok(())
            );
        }
    }

    // ---- headers ----

    #[test]
    fn votes_over_a_different_header_with_the_same_tx_root_rejected() {
        let txs = vec![revoke("a"), revoke("b")];
        let finalised = block(1, txs.clone(), &[0, 1, 2]);
        // never-final header with the same tx_root (different ts)
        let mut other = unsigned(4, 1, 999, txs.clone());
        assert_eq!(other.header.tx_root, finalised.header.tx_root);
        other.votes = finalised.votes.clone();
        assert_eq!(
            run(&mut client(), &LightProof::new(&other, 0).unwrap()).0,
            Err(LightError::NotFinal)
        );
        let mut other = finalised.clone();
        let genesis = ValidatorSet::new(vals(4)).unwrap().genesis_prev().unwrap();
        assert_eq!(other.header.prev, genesis);
        other.header.prev = "11".repeat(32);
        assert_eq!(
            run(&mut client(), &LightProof::new(&other, 0).unwrap()).0,
            Err(LightError::NotFinal)
        );
        let mut other = finalised.clone();
        other.header.height = 2;
        assert_eq!(
            run(&mut client(), &LightProof::new(&other, 0).unwrap()).0,
            Err(LightError::NotFinal)
        );
    }

    #[test]
    fn signed_header_with_malformed_tx_root_is_not_included() {
        let long = "ab".repeat(33);
        for root in ["", "zz", "ab", long.as_str()] {
            let mut b = unsigned(4, 1, 1, vec![revoke("a")]);
            b.header.tx_root = root.to_string();
            sign_by(&mut b, &[0, 1, 2]);
            let p = LightProof {
                header: b.header.clone(),
                votes: b.votes.clone(),
                tx: revoke("a"),
                index: 0,
                size: 1,
                path: vec![],
            };
            let (r, ts, _) = run(&mut client(), &p);
            assert_eq!(r, Err(LightError::NotIncluded), "root={root:?}");
            assert!(!ts.is_revoked("a"));
        }
    }

    /// Two DIFFERENT final headers at one height need more than f double-signers. The light
    /// client records the first header per height and reports the second as equivocation,
    /// naming the validators that voted for both (ADR-024).
    #[test]
    fn fork_two_headers_same_height_both_accepted_when_quorum_equivocates() {
        let a = block(3, vec![revoke("x")], &[0, 1, 2]);
        let mut b = unsigned(4, 3, 77, vec![revoke("y")]);
        sign_by(&mut b, &[1, 2, 3]); // validators 1 and 2 equivocate (more than f)
        assert_ne!(a.header, b.header);
        let mut c = client();
        let mut ts = TrustStore::new();
        c.ingest(&LightProof::new(&a, 0).unwrap(), &mut ts, &mut |_, _, _| {})
            .unwrap();
        let err = c
            .ingest(&LightProof::new(&b, 0).unwrap(), &mut ts, &mut |_, _, _| {})
            .unwrap_err();
        assert_eq!(err, equivocation_of(3, &a, &b, vec![1, 2]));
        assert!(ts.is_revoked("x") && !ts.is_revoked("y"));
        assert_eq!(c.processed_height, 3);
    }

    #[test]
    fn g2b_equivocation_at_old_accepted_height_is_named() {
        let a = block(3, vec![revoke("x")], &[0, 1, 2]);
        let newer = block(5, vec![revoke("n")], &[0, 1, 2]);
        let mut b = unsigned(4, 3, 77, vec![revoke("y")]);
        sign_by(&mut b, &[1, 2, 3]);
        let mut c = client();
        let mut ts = TrustStore::new();
        for blk in [&a, &newer] {
            c.ingest(
                &LightProof::new(blk, 0).unwrap(),
                &mut ts,
                &mut |_, _, _| {},
            )
            .unwrap();
        }
        let err = c
            .ingest(&LightProof::new(&b, 0).unwrap(), &mut ts, &mut |_, _, _| {})
            .unwrap_err();
        assert_eq!(err, equivocation_of(3, &a, &b, vec![1, 2]));
        assert!(!ts.is_revoked("y"));
        assert_eq!(c.processed_height, 5);
        // latched: the first header replayed returns the same evidence, nothing moves
        let again = c.ingest(&LightProof::new(&a, 0).unwrap(), &mut ts, &mut |_, _, _| {});
        assert_eq!(again, Err(equivocation_of(3, &a, &b, vec![1, 2])));
        assert_eq!(c.processed_height, 5);
    }

    #[test]
    fn g2b_non_final_conflicting_header_at_old_height_is_stale() {
        let a = block(3, vec![revoke("x")], &[0, 1, 2]);
        let newer = block(5, vec![revoke("n")], &[0, 1, 2]);
        let mut b = unsigned(4, 3, 77, vec![tool("y")]);
        sign_by(&mut b, &[1, 2]); // below quorum
        let mut c = client();
        run(&mut c, &LightProof::new(&a, 0).unwrap()).0.unwrap();
        run(&mut c, &LightProof::new(&newer, 0).unwrap()).0.unwrap();
        let (r, _, calls) = run(&mut c, &LightProof::new(&b, 0).unwrap());
        assert_eq!(
            r,
            Err(LightError::StaleHeight {
                height: 3,
                processed: 5
            })
        );
        assert_eq!(calls, 0);
    }

    #[test]
    fn fork_with_f_byzantine_plus_non_equivocating_honest_is_not_final() {
        // A is final with {0 (byzantine), 1, 2}. Honest 1 and 2 never sign B at height 3.
        let a = block(3, vec![revoke("x")], &[0, 1, 2]);
        let mut b = unsigned(4, 3, 77, vec![revoke("y")]);
        sign_by(&mut b, &[0, 3]); // byzantine 0 + the only remaining honest validator 3
        let mut c = client();
        assert_eq!(run(&mut c, &LightProof::new(&a, 0).unwrap()).0, Ok(()));
        let (r, ts, _) = run(&mut c, &LightProof::new(&b, 0).unwrap());
        assert_eq!(r, Err(LightError::NotFinal));
        assert!(!ts.is_revoked("y"));
    }

    // ---- heights ----

    #[test]
    fn replaying_the_same_proof_is_idempotent() {
        let b = block(4, vec![revoke("a"), anchor(0, 9, "cd")], &[0, 1, 2]);
        let mut c = client();
        let mut ts = TrustStore::new();
        let p = LightProof::new(&b, 0).unwrap();
        c.ingest(&p, &mut ts, &mut |_, _, _| {}).unwrap();
        c.ingest(&p, &mut ts, &mut |_, _, _| {}).unwrap();
        assert!(ts.is_revoked("a"));
        assert_eq!(c.processed_height, 4);
        let p = LightProof::new(&b, 1).unwrap();
        c.ingest(&p, &mut ts, &mut |_, _, _| {}).unwrap();
        c.ingest(&p, &mut ts, &mut |_, _, _| {}).unwrap();
        assert_eq!(c.anchors.len(), 1);
        assert_eq!(
            c.anchors["log"],
            Anchor {
                first_seq: 0,
                last_seq: 9,
                root: "cd".into()
            }
        );
        assert_eq!(c.processed_height, 4);
    }

    #[test]
    fn proof_at_h_after_h_plus_5_is_stale_and_applies_nothing() {
        let mut c = client();
        let newer = block(10, vec![revoke("a"), revoke("c")], &[0, 1, 2]);
        assert_eq!(run(&mut c, &LightProof::new(&newer, 0).unwrap()).0, Ok(()));
        for (h, tx) in [(5, tool("u")), (9, tool("t")), (0, anchor(1, 2, "ee"))] {
            let old = block(h, vec![tx], &[0, 1, 2]);
            let (r, _, calls) = run(&mut c, &LightProof::new(&old, 0).unwrap());
            assert_eq!(
                r,
                Err(LightError::StaleHeight {
                    height: h,
                    processed: 10
                })
            );
            assert_eq!(calls, 0);
        }
        assert!(c.anchors.is_empty());
        assert_eq!(c.processed_height, 10);
        // the boundary: exactly the processed height is still accepted
        assert_eq!(run(&mut c, &LightProof::new(&newer, 1).unwrap()).0, Ok(()));
    }

    #[test]
    fn unsigned_proof_below_the_processed_height_reports_stale() {
        let mut c = client();
        let first = block(3, vec![revoke("a")], &[0, 1, 2]);
        run(&mut c, &LightProof::new(&first, 0).unwrap()).0.unwrap();
        // unsigned and stale: reported as stale
        let p = LightProof::new(&block(2, vec![tool("b")], &[]), 0).unwrap();
        assert!(matches!(
            run(&mut c, &p).0,
            Err(LightError::StaleHeight { .. })
        ));
    }

    #[test]
    fn height_zero_and_u64_max() {
        let mut c = client();
        let zero = block(0, vec![revoke("z")], &[0, 1, 2]);
        assert_eq!(run(&mut c, &LightProof::new(&zero, 0).unwrap()).0, Ok(()));
        assert_eq!(c.processed_height, 0);
        let txs = vec![revoke("m"), revoke("n")];
        let max = block(u64::MAX, txs.clone(), &[0, 1, 2]);
        assert_eq!(run(&mut c, &LightProof::new(&max, 0).unwrap()).0, Ok(()));
        assert_eq!(c.processed_height, u64::MAX);
        let again = block(u64::MAX, txs, &[1, 2, 3]); // same header, another quorum
        assert_eq!(run(&mut c, &LightProof::new(&again, 1).unwrap()).0, Ok(()));
        let below = block(u64::MAX - 1, vec![tool("o")], &[0, 1, 2]);
        assert_eq!(
            run(&mut c, &LightProof::new(&below, 0).unwrap()).0,
            Err(LightError::StaleHeight {
                height: u64::MAX - 1,
                processed: u64::MAX
            })
        );
    }

    /// Client at processed height 10 plus a trust store, for late-Revoke tests.
    fn advanced() -> LightClient {
        let mut c = client();
        let newer = block(10, vec![revoke("n")], &[0, 1, 2]);
        run(&mut c, &LightProof::new(&newer, 0).unwrap()).0.unwrap();
        c
    }

    #[test]
    fn revoke_at_h_after_h_plus_5_is_applied_and_height_does_not_decrease() {
        let mut c = advanced();
        let old = block(5, vec![revoke("late")], &[0, 1, 2]);
        let (r, ts, _) = run(&mut c, &LightProof::new(&old, 0).unwrap());
        assert_eq!(r, Ok(()));
        assert!(ts.is_revoked("late"));
        assert_eq!(c.processed_height, 10);
    }

    #[test]
    fn late_revoke_still_needs_finality_inclusion_and_signature() {
        let mut c = advanced();
        // not final: below quorum
        let p = LightProof::new(&block(5, vec![revoke("late")], &[0, 1]), 0).unwrap();
        assert_eq!(run(&mut c, &p).0, Err(LightError::NotFinal));
        // not included, and also badly signed: inclusion is reported first
        let forged = Tx::new_revoke("late", "ca", "key leak", &key(99)).unwrap();
        let b = block(5, vec![revoke("a"), revoke("b")], &[0, 1, 2]);
        let mut p = LightProof::new(&b, 0).unwrap();
        p.tx = forged.clone();
        assert_eq!(run(&mut c, &p).0, Err(LightError::NotIncluded));
        // included but badly signed
        let p = LightProof::new(&block(6, vec![forged], &[0, 1, 2]), 0).unwrap();
        let (r, ts, _) = run(&mut c, &p);
        assert!(matches!(r, Err(LightError::BadTx(_))));
        assert!(!ts.is_revoked("late"));
        assert_eq!(c.processed_height, 10);
    }

    // ---- Merkle path / index / size ----

    #[test]
    fn index_at_or_past_size_rejected_without_panic() {
        let b = block(1, vec![revoke("a"), revoke("b"), revoke("c")], &[0, 1, 2]);
        for (index, size) in [
            (3, 3),
            (4, 3),
            (usize::MAX, 3),
            (0, 0),
            (usize::MAX, usize::MAX),
        ] {
            let mut p = LightProof::new(&b, 0).unwrap();
            p.index = index;
            p.size = size;
            let (r, ts, _) = run(&mut client(), &p);
            assert_eq!(r, Err(LightError::NotIncluded), "index={index} size={size}");
            assert!(!ts.is_revoked("a"));
        }
        assert_eq!(LightProof::new(&b, 3), Err(LightError::BadIndex));
        assert_eq!(LightProof::new(&b, usize::MAX), Err(LightError::BadIndex));
    }

    #[test]
    fn empty_block_has_no_proof() {
        let b = block(1, vec![], &[0, 1, 2]);
        assert_eq!(LightProof::new(&b, 0), Err(LightError::BadIndex));
    }

    /// Merkle aliasing. `size` and `index` are not committed by the header, so a path can
    /// verify under a different (index, size). The guarantee that still holds: the leaf
    /// hash is a real leaf of the tree under `tx_root` (leaf/node domain separation), so the
    /// tx IS in the final block; only its claimed position is unauthenticated. ingest does
    /// not use the position, so nothing is mis-applied.
    #[test]
    fn size_aliasing_still_proves_the_tx_is_in_the_block() {
        // index 0 of size 3: path [leaf1, leaf2] also verifies as index 0 of size 4
        let b = block(1, vec![revoke("a"), revoke("b"), revoke("c")], &[0, 1, 2]);
        let mut p = LightProof::new(&b, 0).unwrap();
        p.size = 4;
        let (r, ts, _) = run(&mut client(), &p);
        assert_eq!(r, Ok(()));
        assert!(ts.is_revoked("a"), "the aliased tx is still block.txs[0]");
        // last leaf of size 3 (promoted) also verifies as index 1 of size 2
        let mut p = LightProof::new(&b, 2).unwrap();
        p.index = 1;
        p.size = 2;
        let (r, ts, _) = run(&mut client(), &p);
        assert_eq!(r, Ok(()));
        assert!(ts.is_revoked("c"));
        // a size that changes the path length is rejected
        for size in [1usize, 2, 5, 8] {
            let mut p = LightProof::new(&b, 0).unwrap();
            p.size = size;
            assert_eq!(
                run(&mut client(), &p).0,
                Err(LightError::NotIncluded),
                "size={size}"
            );
        }
        // a different tx never verifies under an aliased position
        let mut p = LightProof::new(&b, 0).unwrap();
        p.size = 4;
        p.tx = revoke("b");
        assert_eq!(run(&mut client(), &p).0, Err(LightError::NotIncluded));
    }

    #[test]
    fn extra_path_element_rejected() {
        let b = block(1, vec![revoke("a"), revoke("b")], &[0, 1, 2]);
        let mut p = LightProof::new(&b, 0).unwrap();
        p.path.push([0u8; 32]);
        assert_eq!(run(&mut client(), &p).0, Err(LightError::NotIncluded));
        // single-tx block: any path element at all is rejected
        let b = block(1, vec![revoke("a")], &[0, 1, 2]);
        let mut p = LightProof::new(&b, 0).unwrap();
        assert!(p.path.is_empty());
        p.path.push([0u8; 32]);
        assert_eq!(run(&mut client(), &p).0, Err(LightError::NotIncluded));
    }

    // ---- application ----

    #[test]
    fn revoke_for_an_unknown_id_is_recorded() {
        let b = block(1, vec![revoke(""), revoke("never-seen")], &[0, 1, 2]);
        let mut c = client();
        let mut ts = TrustStore::new();
        for i in 0..2 {
            c.ingest(&LightProof::new(&b, i).unwrap(), &mut ts, &mut |_, _, _| {})
                .unwrap();
        }
        assert!(ts.is_revoked("never-seen"));
        assert!(ts.is_revoked(""));
        assert!(!ts.is_revoked("other"));
    }

    #[test]
    fn register_tool_callback_exactly_once_per_proof_never_on_failure() {
        let b = block(2, vec![tool("t1"), tool("t2"), revoke("r")], &[0, 1, 2]);
        let mut c = client();
        let mut seen = Vec::new();
        let mut ts = TrustStore::new();
        for i in 0..3 {
            c.ingest(&LightProof::new(&b, i).unwrap(), &mut ts, &mut |s, n, h| {
                seen.push((s.to_string(), n.to_string(), h.to_string()))
            })
            .unwrap();
        }
        assert_eq!(seen.len(), 2);
        assert_eq!(seen[0].1, "t1");
        assert_eq!(seen[1].1, "t2");
        assert_eq!(seen[0].0, id_of(&pk(52)));
        // failures: not final, not included, bad signature, stale
        let mut failures = vec![LightProof::new(&block(3, vec![tool("t")], &[0, 1]), 0).unwrap()];
        let two = block(3, vec![tool("t"), tool("u")], &[0, 1, 2]);
        let mut p = LightProof::new(&two, 0).unwrap();
        p.path[0][5] ^= 0xff;
        failures.push(p);
        let mut p = LightProof::new(&block(3, vec![tool("t")], &[0, 1, 2]), 0).unwrap();
        if let Tx::RegisterTool(r) = &mut p.tx {
            r.name = "evil".into(); // signature no longer matches
        }
        failures.push(p);
        failures.push(LightProof::new(&block(1, vec![tool("t")], &[0, 1, 2]), 0).unwrap());
        for p in &failures {
            let (r, _, calls) = run(&mut c, p);
            assert!(r.is_err());
            assert_eq!(calls, 0);
        }
        assert_eq!(c.processed_height, 2);
    }

    #[test]
    fn register_tool_from_an_unknown_server_rejected() {
        let mut r = ToolRecord {
            server_id: id_of(&pk(77)),
            name: "x".into(),
            version: "1".into(),
            def_hash: "ab".repeat(32),
            output_level: OutputLevel::Public,
            risk: Risk::Low,
            sig: String::new(),
        };
        r.sign(&key(77)).unwrap();
        let b = block(1, vec![Tx::RegisterTool(r)], &[0, 1, 2]);
        let (res, _, calls) = run(&mut client(), &LightProof::new(&b, 0).unwrap());
        assert!(matches!(res, Err(LightError::BadTx(_))));
        assert_eq!(calls, 0);
    }

    /// Anchors for one log_id must be contiguous: the next first_seq is the previous
    /// last_seq + 1. An out-of-order anchor is rejected and the stored one stays.
    #[test]
    fn anchor_ranges_must_follow_each_other_and_the_last_one_is_kept() {
        let mut c = client();
        let b1 = block(1, vec![anchor(0, 9, "aa")], &[0, 1, 2]);
        run(&mut c, &LightProof::new(&b1, 0).unwrap()).0.unwrap();
        let b2 = block(
            2,
            vec![anchor(10, 19, "bb"), anchor(0, 4, "cc")],
            &[0, 1, 2],
        );
        run(&mut c, &LightProof::new(&b2, 0).unwrap()).0.unwrap();
        assert_eq!(
            c.anchors["log"],
            Anchor {
                first_seq: 10,
                last_seq: 19,
                root: "bb".into()
            }
        );
        let r = run(&mut c, &LightProof::new(&b2, 1).unwrap()).0;
        assert!(matches!(r, Err(LightError::AnchorGap { .. })));
        assert_eq!(
            c.anchors["log"],
            Anchor {
                first_seq: 10,
                last_seq: 19,
                root: "bb".into()
            }
        );
        assert_eq!(c.anchors.len(), 1);
    }

    #[test]
    fn anchor_with_first_after_last_rejected() {
        let b = block(1, vec![anchor(5, 4, "aa")], &[0, 1, 2]);
        let mut c = client();
        assert!(matches!(
            run(&mut c, &LightProof::new(&b, 0).unwrap()).0,
            Err(LightError::BadTx(_))
        ));
        assert!(c.anchors.is_empty());
        let b = block(2, vec![anchor(u64::MAX, u64::MAX, "aa")], &[0, 1, 2]);
        assert_eq!(run(&mut c, &LightProof::new(&b, 0).unwrap()).0, Ok(()));
        assert_eq!(
            c.anchors["log"],
            Anchor {
                first_seq: u64::MAX,
                last_seq: u64::MAX,
                root: "aa".into()
            }
        );
    }

    #[test]
    fn equivocation_names_exactly_the_double_signers() {
        let a = block(3, vec![revoke("x")], &[0, 1, 2]);
        let mut b = unsigned(4, 3, 77, vec![revoke("y")]);
        sign_by(&mut b, &[2, 3, 1, 1]); // 1 and 2 double-sign; a duplicate vote counts once
        let mut c = client();
        run(&mut c, &LightProof::new(&a, 0).unwrap()).0.unwrap();
        match run(&mut c, &LightProof::new(&b, 0).unwrap()).0 {
            Err(LightError::Equivocation(e)) => {
                assert_eq!(e.double_signers, vec![1, 2]);
            }
            other => panic!("{other:?}"),
        }
        // latched: even the first header's proofs now return the evidence
        assert!(matches!(
            run(&mut c, &LightProof::new(&a, 0).unwrap()).0,
            Err(LightError::Equivocation(_))
        ));
    }

    #[test]
    fn anchor_sequence_must_be_contiguous() {
        let mut c = client();
        let steps = [(0, 9, true), (10, 19, true), (5, 14, false), (20, 29, true)];
        for (h, (first, last, ok)) in steps.into_iter().enumerate() {
            let b = block(h as u64 + 1, vec![anchor(first, last, "aa")], &[0, 1, 2]);
            let r = run(&mut c, &LightProof::new(&b, 0).unwrap()).0;
            if ok {
                assert_eq!(r, Ok(()), "{first}-{last}");
            } else {
                assert_eq!(
                    r,
                    Err(LightError::AnchorGap(AnchorGap {
                        log_id: "log".into(),
                        first_seq: first,
                        expected: 20
                    }))
                );
            }
        }
        assert_eq!(
            c.anchors["log"],
            Anchor {
                first_seq: 20,
                last_seq: 29,
                root: "aa".into()
            }
        );
    }
}

#[cfg(test)]
mod edge_tests_g2b {
    use super::*;
    use crate::block::sign_vote;
    use crate::chain::propose;
    use crate::testutil::{anchor, key, keys, revoke, tool, vals};

    fn client_n(n: u8) -> LightClient {
        LightClient::new(vals(n), keys()).unwrap()
    }

    /// Block for an `n`-validator set at `height`; `ts` makes conflicting headers differ.
    fn blk(n: u8, height: u64, ts: u64, txs: Vec<Tx>, signers: &[u32]) -> Block {
        let chain = Chain::new(vals(n), keys()).unwrap();
        let mut b = propose(&chain, ts, txs).unwrap();
        b.header.height = height;
        b.votes = signers
            .iter()
            .map(|&i| sign_vote(&key(i as u8 + 1), i, &b.header).unwrap())
            .collect();
        b
    }

    fn b4(height: u64, ts: u64, txs: Vec<Tx>, signers: &[u32]) -> Block {
        blk(4, height, ts, txs, signers)
    }

    fn proof(b: &Block) -> LightProof {
        LightProof::new(b, 0).unwrap()
    }

    /// Ingest into `ts`; returns the result and the number of tool_pins calls.
    fn ing(
        c: &mut LightClient,
        p: &LightProof,
        ts: &mut TrustStore,
    ) -> (Result<(), LightError>, usize) {
        let mut calls = 0usize;
        let r = c.ingest(p, ts, &mut |_, _, _| calls += 1);
        (r, calls)
    }

    fn hash(b: &Block) -> String {
        b.header.hash().unwrap()
    }

    #[test]
    fn equivocation_at_the_oldest_accepted_height_after_several_newer() {
        let mut c = client_n(4);
        let mut ts = TrustStore::new();
        let a = b4(1, 1, vec![revoke("a")], &[0, 1, 2]);
        ing(&mut c, &proof(&a), &mut ts).0.unwrap();
        for h in [2u64, 4, 7, 20] {
            ing(
                &mut c,
                &proof(&b4(h, 1, vec![revoke("n")], &[1, 2, 3])),
                &mut ts,
            )
            .0
            .unwrap();
        }
        assert_eq!(c.processed_height, 20);
        let fork = b4(1, 99, vec![revoke("evil")], &[0, 2, 3]);
        let (r, calls) = ing(&mut c, &proof(&fork), &mut ts);
        assert_eq!(r, Err(equivocation_of(1, &a, &fork, vec![0, 2])));
        assert_eq!(calls, 0);
        assert!(!ts.is_revoked("evil"));
        assert_eq!(c.processed_height, 20);
        // the recorded header at height 1 is still the first one
        assert_eq!(c.accepted[&1].0, a.header);
    }

    #[test]
    fn conflicting_old_headers_in_both_orders_name_the_first_seen() {
        let a = b4(3, 1, vec![revoke("a")], &[0, 1, 2]);
        let b = b4(3, 2, vec![revoke("b")], &[1, 2, 3]);
        let newer = b4(6, 1, vec![revoke("n")], &[0, 1, 2]);
        for (first, second) in [(&a, &b), (&b, &a)] {
            let mut c = client_n(4);
            let mut ts = TrustStore::new();
            ing(&mut c, &proof(first), &mut ts).0.unwrap();
            ing(&mut c, &proof(&newer), &mut ts).0.unwrap();
            let (r, _) = ing(&mut c, &proof(second), &mut ts);
            assert_eq!(r, Err(equivocation_of(3, first, second, vec![1, 2])));
            assert_eq!(c.accepted[&3].0, first.header);
            assert_eq!(c.processed_height, 6);
        }
    }

    #[test]
    fn double_signers_exactly_f_plus_1_and_all_n() {
        // N = 4, f = 1: overlap of two quorums of 3 is exactly 2
        let mut c = client_n(4);
        let mut ts = TrustStore::new();
        let a = b4(2, 1, vec![revoke("a")], &[0, 1, 2]);
        let b = b4(2, 2, vec![revoke("b")], &[3, 2, 0]);
        ing(&mut c, &proof(&a), &mut ts).0.unwrap();
        ing(
            &mut c,
            &proof(&b4(5, 1, vec![revoke("n")], &[0, 1, 2])),
            &mut ts,
        )
        .0
        .unwrap();
        assert_eq!(
            ing(&mut c, &proof(&b), &mut ts).0,
            Err(equivocation_of(2, &a, &b, vec![0, 2]))
        );
        // N = 7, f = 2: overlap of two quorums of 5 is exactly 3
        let mut c = client_n(7);
        let a = blk(7, 2, 1, vec![revoke("a")], &[0, 1, 2, 3, 4]);
        let b = blk(7, 2, 2, vec![revoke("b")], &[2, 3, 4, 5, 6]);
        ing(&mut c, &proof(&a), &mut ts).0.unwrap();
        ing(
            &mut c,
            &proof(&blk(7, 9, 1, vec![revoke("n")], &[0, 1, 2, 3, 4])),
            &mut ts,
        )
        .0
        .unwrap();
        assert_eq!(
            ing(&mut c, &proof(&b), &mut ts).0,
            Err(equivocation_of(2, &a, &b, vec![2, 3, 4]))
        );
        // all N sign both headers
        let mut c = client_n(7);
        let all: Vec<u32> = (0..7).collect();
        let a = blk(7, 2, 1, vec![revoke("a")], &all);
        let b = blk(7, 2, 2, vec![revoke("b")], &all);
        ing(&mut c, &proof(&a), &mut ts).0.unwrap();
        ing(
            &mut c,
            &proof(&blk(7, 3, 1, vec![revoke("n")], &all)),
            &mut ts,
        )
        .0
        .unwrap();
        assert_eq!(
            ing(&mut c, &proof(&b), &mut ts).0,
            Err(equivocation_of(2, &a, &b, all.clone()))
        );
        assert!(!ts.is_revoked("b"));
    }

    #[test]
    fn equivocating_revoke_tool_or_anchor_applies_nothing() {
        let mut c = client_n(4);
        let mut ts = TrustStore::new();
        let a = b4(2, 1, vec![anchor(0, 9, "aa")], &[0, 1, 2]);
        ing(&mut c, &proof(&a), &mut ts).0.unwrap();
        ing(
            &mut c,
            &proof(&b4(4, 1, vec![revoke("n")], &[0, 1, 2])),
            &mut ts,
        )
        .0
        .unwrap();
        let before = c.anchors.clone();
        // a fork at the old height carrying each tx kind
        let fork = b4(
            2,
            50,
            vec![revoke("victim"), anchor(10, 19, "bb"), tool("t")],
            &[1, 2, 3],
        );
        for i in 0..3 {
            let (r, calls) = ing(&mut c, &LightProof::new(&fork, i).unwrap(), &mut ts);
            assert!(
                matches!(r, Err(LightError::Equivocation(e)) if e.height == 2),
                "i={i}"
            );
            assert_eq!(calls, 0);
        }
        assert!(!ts.is_revoked("victim"));
        assert_eq!(c.anchors, before);
        assert_eq!(c.processed_height, 4);
        // also at the current (non-stale) height; latched: the first evidence is returned
        let cur = b4(
            4,
            50,
            vec![revoke("victim2"), anchor(10, 19, "cc")],
            &[1, 2, 3],
        );
        for i in 0..2 {
            let (r, _) = ing(&mut c, &LightProof::new(&cur, i).unwrap(), &mut ts);
            assert!(matches!(r, Err(LightError::Equivocation(e)) if e.height == 2));
        }
        assert!(!ts.is_revoked("victim2"));
        assert_eq!(c.anchors, before);
        assert_eq!(c.processed_height, 4);
    }

    #[test]
    fn equivocation_reported_even_when_the_rest_of_the_proof_is_bad() {
        let mut c = client_n(4);
        let mut ts = TrustStore::new();
        let a = b4(2, 1, vec![revoke("a"), revoke("b")], &[0, 1, 2]);
        ing(&mut c, &proof(&a), &mut ts).0.unwrap();
        let fork = b4(2, 2, vec![revoke("x"), revoke("y")], &[1, 2, 3]);
        let mut p = proof(&fork);
        p.path[0][0] ^= 1;
        assert!(matches!(
            ing(&mut c, &p, &mut ts).0,
            Err(LightError::Equivocation(_))
        ));
        assert_eq!(c.processed_height, 2);
    }

    #[test]
    fn non_final_conflicting_old_header_is_stale_and_records_nothing() {
        let mut c = client_n(4);
        let mut ts = TrustStore::new();
        let a = b4(3, 1, vec![revoke("a")], &[0, 1, 2]);
        ing(&mut c, &proof(&a), &mut ts).0.unwrap();
        ing(
            &mut c,
            &proof(&b4(5, 1, vec![revoke("n")], &[0, 1, 2])),
            &mut ts,
        )
        .0
        .unwrap();
        let snapshot = c.accepted.clone();
        for signers in [&[][..], &[3][..], &[1, 3][..]] {
            let b = b4(3, 9, vec![tool("y")], signers);
            let (r, calls) = ing(&mut c, &proof(&b), &mut ts);
            assert_eq!(
                r,
                Err(LightError::StaleHeight {
                    height: 3,
                    processed: 5
                })
            );
            assert_eq!(calls, 0);
        }
        assert_eq!(c.accepted, snapshot);
        assert_eq!(c.processed_height, 5);
        // non-final conflicting header at the current height: NotFinal, nothing recorded
        let b = b4(5, 9, vec![revoke("y")], &[1, 3]);
        assert_eq!(
            ing(&mut c, &proof(&b), &mut ts).0,
            Err(LightError::NotFinal)
        );
        assert_eq!(c.accepted, snapshot);
    }

    #[test]
    fn same_header_at_old_height_is_stale_and_does_not_reapply() {
        let mut c = client_n(4);
        let mut ts = TrustStore::new();
        let a = b4(3, 1, vec![revoke("a"), tool("t")], &[0, 1, 2]);
        ing(&mut c, &proof(&a), &mut ts).0.unwrap();
        ing(
            &mut c,
            &proof(&b4(5, 1, vec![revoke("n")], &[0, 1, 2])),
            &mut ts,
        )
        .0
        .unwrap();
        // same header hash, a different vote subset and another tx of the block
        let mut again = a.clone();
        again.votes = b4(3, 1, vec![revoke("a"), tool("t")], &[1, 2, 3]).votes;
        let (r, calls) = ing(&mut c, &LightProof::new(&again, 1).unwrap(), &mut ts);
        assert_eq!(
            r,
            Err(LightError::StaleHeight {
                height: 3,
                processed: 5
            })
        );
        assert_eq!(calls, 0);
        assert_eq!(c.accepted[&3].0, a.header);
    }

    #[test]
    fn final_header_at_a_skipped_old_height_is_stale_and_not_recorded() {
        let mut c = client_n(4);
        let mut ts = TrustStore::new();
        ing(
            &mut c,
            &proof(&b4(3, 1, vec![revoke("a")], &[0, 1, 2])),
            &mut ts,
        )
        .0
        .unwrap();
        ing(
            &mut c,
            &proof(&b4(5, 1, vec![revoke("b")], &[0, 1, 2])),
            &mut ts,
        )
        .0
        .unwrap();
        let stale = LightError::StaleHeight {
            height: 4,
            processed: 5,
        };
        let x = b4(4, 1, vec![tool("x")], &[0, 1, 2]);
        let (r, calls) = ing(&mut c, &proof(&x), &mut ts);
        assert_eq!(
            r,
            Err(LightError::StaleHeight {
                height: 4,
                processed: 5
            })
        );
        assert_eq!(calls, 0);
        assert!(!c.accepted.contains_key(&4));
        // a second, conflicting final header at the skipped height is also only stale
        let y = b4(4, 2, vec![tool("y")], &[1, 2, 3]);
        let (r, calls) = ing(&mut c, &proof(&y), &mut ts);
        assert_eq!((r, calls), (Err(stale), 0));
        assert_eq!(c.processed_height, 5);
        // height 0 when never accepted is also stale
        let z = b4(0, 1, vec![tool("z")], &[0, 1, 2]);
        let (r, calls) = ing(&mut c, &proof(&z), &mut ts);
        assert!(matches!(r, Err(LightError::StaleHeight { height: 0, .. })));
        assert_eq!(calls, 0);
    }

    /// Valid voters of every final proof of the first header are merged, so a validator
    /// absent from the first proof but present in a later one is still named.
    #[test]
    fn double_signers_use_all_voters_seen() {
        let mut c = client_n(4);
        let mut ts = TrustStore::new();
        let a = b4(2, 1, vec![revoke("a")], &[0, 1, 2]);
        ing(&mut c, &proof(&a), &mut ts).0.unwrap();
        let a_all = b4(2, 1, vec![revoke("a")], &[0, 1, 2, 3]);
        assert_eq!(hash(&a_all), hash(&a));
        ing(&mut c, &proof(&a_all), &mut ts).0.unwrap();
        let b = b4(2, 2, vec![revoke("b")], &[1, 2, 3]);
        assert_eq!(
            ing(&mut c, &proof(&b), &mut ts).0,
            Err(equivocation_of(2, &a_all, &b, vec![1, 2, 3]))
        );
    }

    #[test]
    fn stale_same_hash_proof_still_merges_voters() {
        let mut c = client_n(4);
        let mut ts = TrustStore::new();
        let a = b4(2, 1, vec![tool("a")], &[0, 1, 2]);
        ing(&mut c, &proof(&a), &mut ts).0.unwrap();
        ing(
            &mut c,
            &proof(&b4(5, 1, vec![revoke("n")], &[0, 1, 2])),
            &mut ts,
        )
        .0
        .unwrap();
        let a_all = b4(2, 1, vec![tool("a")], &[0, 1, 2, 3]);
        assert!(matches!(
            ing(&mut c, &proof(&a_all), &mut ts).0,
            Err(LightError::StaleHeight { .. })
        ));
        let b = b4(2, 2, vec![revoke("b")], &[1, 2, 3]);
        assert_eq!(
            ing(&mut c, &proof(&b), &mut ts).0,
            Err(equivocation_of(2, &a_all, &b, vec![1, 2, 3]))
        );
    }

    #[test]
    fn invalid_and_out_of_range_votes_are_not_named_as_double_signers() {
        let mut c = client_n(4);
        let mut ts = TrustStore::new();
        let a = b4(2, 1, vec![revoke("a")], &[0, 1, 2]);
        ing(&mut c, &proof(&a), &mut ts).0.unwrap();
        // validator 0's signature over A, an out-of-range index and an empty
        // signature, each placed beside B's three valid votes (N = 4 entries)
        let junk = [
            a.votes[0].clone(),
            (u32::MAX, a.votes[1].1.clone()),
            (0, String::new()),
        ];
        // the evidence lists only the three valid votes of B
        let valid = b4(2, 2, vec![revoke("b")], &[1, 2, 3]);
        for extra in junk {
            let mut b = valid.clone();
            b.votes.push(extra);
            assert_eq!(
                ing(&mut c, &proof(&b), &mut ts).0,
                Err(equivocation_of(2, &a, &valid, vec![1, 2]))
            );
        }
    }

    #[test]
    fn equivocation_at_u64_max_height() {
        let mut c = client_n(4);
        let mut ts = TrustStore::new();
        let a = b4(u64::MAX, 1, vec![revoke("a")], &[0, 1, 2]);
        let b = b4(u64::MAX, 2, vec![revoke("b")], &[0, 1, 3]);
        ing(&mut c, &proof(&a), &mut ts).0.unwrap();
        assert_eq!(
            ing(&mut c, &proof(&b), &mut ts).0,
            Err(equivocation_of(u64::MAX, &a, &b, vec![0, 1]))
        );
        assert_eq!(c.processed_height, u64::MAX);
    }

    // ---- evidence and latch (FW1-12) ----

    /// Ingest `a` then the conflicting `b` at height 3; returns the client, trust store
    /// and the evidence.
    fn equivocated() -> (LightClient, TrustStore, Block, Block, Box<Evidence>) {
        let a = b4(3, 1, vec![revoke("a")], &[0, 1, 2]);
        let b = b4(3, 2, vec![revoke("b")], &[1, 2, 3]);
        let mut c = client_n(4);
        let mut ts = TrustStore::new();
        ing(&mut c, &proof(&a), &mut ts).0.unwrap();
        let Err(LightError::Equivocation(e)) = ing(&mut c, &proof(&b), &mut ts).0 else {
            panic!("no equivocation");
        };
        (c, ts, a, b, e)
    }

    #[test]
    fn evidence_re_verifies_without_the_client() {
        let (_, _, a, b, e) = equivocated();
        let keys = vals(4);
        assert_eq!(e.height, 3);
        assert_eq!((&e.first.0, &e.second.0), (&a.header, &b.header));
        assert_eq!(e.first.0.height, e.second.0.height);
        assert_ne!(e.first.0, e.second.0);
        for (header, votes) in [&e.first, &e.second] {
            assert!(votes.len() >= 3, "a quorum of votes per header");
            for (i, sig) in votes {
                assert!(crate::block::verify_vote(&keys[*i as usize], header, sig).is_ok());
            }
        }
        let idx = |votes: &[Vote]| votes.iter().map(|v| v.0).collect::<Vec<_>>();
        assert_eq!(idx(&e.first.1), vec![0, 1, 2]);
        assert_eq!(idx(&e.second.1), vec![1, 2, 3]);
        assert_eq!(e.double_signers, vec![1, 2]);
    }

    #[test]
    fn evidence_excludes_garbage_votes() {
        let a = b4(3, 1, vec![revoke("a")], &[0, 1, 2]);
        let mut b = b4(3, 2, vec![revoke("b")], &[1, 2, 3]);
        b.votes.push((0, "zz".into()));
        let mut c = client_n(4);
        let mut ts = TrustStore::new();
        ing(&mut c, &proof(&a), &mut ts).0.unwrap();
        let Err(LightError::Equivocation(e)) = ing(&mut c, &proof(&b), &mut ts).0 else {
            panic!("no equivocation");
        };
        assert!(e.second.1.iter().all(|v| v.1 != "zz"));
        assert_eq!(e.second.1.len(), 3);
    }

    #[test]
    fn display_text_is_unchanged() {
        let (_, _, _, _, e) = equivocated();
        assert_eq!(
            LightError::Equivocation(e).to_string(),
            "two final headers at height 3; double signers [1, 2]"
        );
    }

    #[test]
    fn latch_returns_the_stored_evidence_and_changes_nothing() {
        let (mut c, mut ts, a, _, e) = equivocated();
        let before = (c.processed_height, c.accepted.clone());
        let later = [
            // a valid proof at a higher height, every tx kind
            b4(6, 1, vec![revoke("z")], &[0, 1, 2]),
            b4(6, 2, vec![tool("t")], &[0, 1, 2]),
            b4(6, 3, vec![anchor(0, 9, "aa")], &[0, 1, 2]),
            // not final
            b4(7, 1, vec![revoke("w")], &[0]),
            // a stale proof and a late Revoke below a processed height
            b4(1, 1, vec![tool("old")], &[0, 1, 2]),
            b4(2, 1, vec![revoke("late")], &[0, 1, 2]),
            // the first header again
            a.clone(),
        ];
        for blk in &later {
            let (r, calls) = ing(&mut c, &proof(blk), &mut ts);
            assert_eq!(r, Err(LightError::Equivocation(e.clone())));
            assert_eq!(calls, 0);
        }
        for id in ["z", "w", "late", "b"] {
            assert!(!ts.is_revoked(id), "{id}");
        }
        assert!(c.anchors.is_empty());
        assert_eq!((c.processed_height, c.accepted.clone()), before);
    }

    #[test]
    fn late_revoke_header_conflict_yields_evidence() {
        let mut c = client_n(4);
        let mut ts = TrustStore::new();
        ing(
            &mut c,
            &proof(&b4(5, 1, vec![revoke("n")], &[0, 1, 2])),
            &mut ts,
        )
        .0
        .unwrap();
        // a late Revoke records its final header at the skipped height 3 ...
        let x = b4(3, 1, vec![revoke("x")], &[0, 1, 2]);
        ing(&mut c, &proof(&x), &mut ts).0.unwrap();
        // ... and a different final header there is equivocation with both halves valid
        let y = b4(3, 2, vec![revoke("y")], &[1, 2, 3]);
        let r = ing(&mut c, &proof(&y), &mut ts).0;
        assert_eq!(r, Err(equivocation_of(3, &x, &y, vec![1, 2])));
        assert!(!ts.is_revoked("y"));
        assert_eq!(c.processed_height, 5);
    }
}

#[cfg(test)]
mod edge_tests_fw1_10 {
    use super::*;
    use crate::block::sign_vote;
    use crate::chain::{propose, Validator, ValidatorSet};
    use crate::testutil::revoke;
    use tmcp_core::crypto::SigningKey;

    /// Validator i (0-based) has key seed i + 1.
    fn key(i: u32) -> SigningKey {
        SigningKey::from_bytes(&[i as u8 + 1; 32])
    }

    fn vals(n: u32) -> Vec<[u8; 32]> {
        (0..n).map(|i| key(i).verifying_key().to_bytes()).collect()
    }

    fn keys() -> KeyLookup {
        let mut k = KeyLookup::new();
        k.issuers.insert(
            "ca".into(),
            SigningKey::from_bytes(&[50; 32]).verifying_key().to_bytes(),
        );
        k
    }

    fn chain(n: u32) -> Chain {
        Chain::new(vals(n), keys()).unwrap()
    }

    /// Unsigned height-`height` block with `ts` over one revoke for an `n`-validator set.
    fn unsigned(n: u32, height: u64, ts: u64, subject: &str) -> Block {
        let mut b = propose(&chain(n), ts, vec![revoke(subject)]).unwrap();
        b.header.height = height;
        b
    }

    /// Vote by validator `signer` placed at index `idx`.
    fn sv(signer: u32, idx: u32, h: &Header) -> Vote {
        sign_vote(&key(signer), idx, h).unwrap()
    }

    fn honest(signers: &[u32], h: &Header) -> Vec<Vote> {
        signers.iter().map(|&i| sv(i, i, h)).collect()
    }

    fn ingest(c: &mut LightClient, b: &Block) -> Result<(), LightError> {
        let mut ts = TrustStore::new();
        c.ingest(&LightProof::new(b, 0).unwrap(), &mut ts, &mut |_, _, _| {})
    }

    #[test]
    fn chain_is_final_and_light_client_agree() {
        type Case = (&'static str, u32, fn(&Header) -> Vec<Vote>, bool);
        let cases: Vec<Case> = vec![
            ("0 votes", 4, |_| vec![], false),
            ("quorum - 1", 4, |h| honest(&[0, 1], h), false),
            (
                "quorum - 1 + garbage to N",
                4,
                |h| {
                    let mut v = honest(&[0, 1], h);
                    v.push((2, String::new()));
                    v.push((3, "zz".into()));
                    v
                },
                false,
            ),
            ("quorum exactly", 4, |h| honest(&[1, 2, 3], h), true),
            ("N exactly", 4, |h| honest(&[0, 1, 2, 3], h), true),
            (
                "N + 1 (duplicate)",
                4,
                |h| {
                    let mut v = honest(&[0, 1, 2, 3], h);
                    v.push(sv(0, 0, h));
                    v
                },
                false,
            ),
            (
                "quorum + garbage to N + 1",
                4,
                |h| {
                    let mut v = honest(&[0, 1, 2], h);
                    v.push((3, String::new()));
                    v.push((3, "zz".into()));
                    v
                },
                false,
            ),
            (
                "repeated valid index",
                4,
                |h| vec![sv(0, 0, h), sv(0, 0, h), sv(0, 0, h), sv(1, 1, h)],
                false,
            ),
            (
                "bad first entry then valid same index",
                4,
                |h| vec![(0, "zz".into()), sv(0, 0, h), sv(1, 1, h), sv(2, 2, h)],
                true,
            ),
            (
                "other-header first entry then valid",
                4,
                |h| {
                    let mut o = h.clone();
                    o.ts += 1;
                    vec![sv(0, 0, &o), sv(0, 0, h), sv(1, 1, h), sv(2, 2, h)]
                },
                true,
            ),
            (
                "index == N + quorum - 1",
                4,
                |h| vec![sv(3, 4, h), sv(0, 0, h), sv(1, 1, h)],
                false,
            ),
            (
                "index == N + quorum",
                4,
                |h| vec![sv(3, 4, h), sv(0, 0, h), sv(1, 1, h), sv(2, 2, h)],
                true,
            ),
            (
                "wrong key at index",
                4,
                |h| vec![sv(1, 0, h), sv(2, 1, h), sv(3, 2, h)],
                false,
            ),
            ("f=0: 0 votes", 1, |_| vec![], false),
            ("f=0: 1 vote", 1, |h| honest(&[0], h), true),
            ("f=0: N + 1", 1, |h| vec![sv(0, 0, h), sv(0, 0, h)], false),
            ("f=0: index == N", 1, |h| vec![sv(0, 1, h)], false),
            ("N=7: quorum - 1", 7, |h| honest(&[0, 1, 2, 3], h), false),
            ("N=7: quorum", 7, |h| honest(&[2, 3, 4, 5, 6], h), true),
            (
                "N=7: N + 1",
                7,
                |h| {
                    let mut v = honest(&[0, 1, 2, 3, 4, 5, 6], h);
                    v.push((0, String::new()));
                    v
                },
                false,
            ),
        ];
        for (what, n, votes, expected) in cases {
            let mut b = unsigned(n, 1, 1, "s");
            b.votes = votes(&b.header);
            let c = chain(n);
            assert_eq!(c.is_final(&b), expected, "chain: {what}");
            let voters = c.validators().valid_votes(&b.header, &b.votes);
            assert_eq!(
                voters.len() >= c.validators().quorum(),
                expected,
                "voters: {what}"
            );
            let mut lc = LightClient::new(vals(n), keys()).unwrap();
            let got = ingest(&mut lc, &b);
            let want = if expected {
                Ok(())
            } else {
                Err(LightError::NotFinal)
            };
            assert_eq!(got, want, "light client: {what}");
        }
    }

    #[test]
    fn bad_first_entry_does_not_hide_a_double_signer() {
        let a = {
            let mut a = unsigned(4, 2, 1, "a");
            a.votes = honest(&[0, 1, 2], &a.header);
            a
        };
        for bad_first in ["garbage", "sig over A", "other key"] {
            let mut c = LightClient::new(vals(4), keys()).unwrap();
            ingest(&mut c, &a).unwrap();
            let mut b = unsigned(4, 2, 2, "b");
            let first = match bad_first {
                "garbage" => (0, "zz".to_string()),
                "sig over A" => sv(0, 0, &a.header),
                _ => sv(3, 0, &b.header),
            };
            b.votes = vec![
                first,
                sv(0, 0, &b.header),
                sv(1, 1, &b.header),
                sv(3, 3, &b.header),
            ];
            // the evidence carries only the valid votes
            let mut valid = b.clone();
            valid.votes = vec![
                sv(0, 0, &b.header),
                sv(1, 1, &b.header),
                sv(3, 3, &b.header),
            ];
            assert_eq!(
                ingest(&mut c, &b),
                Err(equivocation_of(2, &a, &valid, vec![0, 1])),
                "first entry: {bad_first}"
            );
        }
    }

    #[test]
    fn equivocation_with_both_lists_of_exactly_n_entries_names_the_double_signers() {
        let mut c = LightClient::new(vals(7), keys()).unwrap();
        let mut a = unsigned(7, 3, 1, "a");
        a.votes = honest(&[0, 1, 2, 3, 4], &a.header);
        a.votes.push((5, String::new()));
        a.votes.push((6, "zz".into()));
        assert_eq!(a.votes.len(), 7);
        ingest(&mut c, &a).unwrap();
        let mut b = unsigned(7, 3, 2, "b");
        b.votes = honest(&[2, 3, 4, 5, 6], &b.header);
        // validator 0's vote over A and an empty one: neither is a vote on B
        b.votes.push(a.votes[0].clone());
        b.votes.push((1, String::new()));
        assert_eq!(b.votes.len(), 7);
        // the evidence carries only the valid votes of both lists
        let (mut a_valid, mut b_valid) = (a.clone(), b.clone());
        a_valid.votes = honest(&[0, 1, 2, 3, 4], &a.header);
        b_valid.votes = honest(&[2, 3, 4, 5, 6], &b.header);
        let want = Err(equivocation_of(3, &a_valid, &b_valid, vec![2, 3, 4]));
        // padded to N + 1 the second list has no voters: NotFinal, nothing recorded
        let mut padded = b.clone();
        padded.votes.push((0, String::new()));
        assert_eq!(ingest(&mut c, &padded), Err(LightError::NotFinal));
        assert_eq!(ingest(&mut c, &b), want);
    }

    #[test]
    fn height_1_header_over_all_zero_prev_gets_no_honest_votes() {
        let ch = chain(4);
        let mut b = propose(&ch, 1, vec![revoke("s")]).unwrap();
        let genesis = ValidatorSet::new(vals(4)).unwrap().genesis_prev().unwrap();
        assert_eq!(b.header.prev, genesis);
        b.header.prev = "0".repeat(64);
        assert_eq!(ch.check_block(&b), Err(ChainError::BadPrev));
        b.votes = (0..4)
            .filter_map(|i| Validator::new(i, key(i)).vote(&b, &ch))
            .collect();
        assert!(b.votes.is_empty());
        let mut lc = LightClient::new(vals(4), keys()).unwrap();
        assert_eq!(ingest(&mut lc, &b), Err(LightError::NotFinal));
        // the genesis-prev header is signed and accepted
        let mut g = propose(&ch, 1, vec![revoke("s")]).unwrap();
        g.votes = (0..4)
            .filter_map(|i| Validator::new(i, key(i)).vote(&g, &ch))
            .collect();
        assert_eq!(g.votes.len(), 4);
        assert_eq!(ingest(&mut lc, &g), Ok(()));
    }
}

/// FW1-11 (ledger-M1, m4): a late Revoke is exempt from the stale rule but keeps
/// finality, inclusion and signature; inclusion is checked before the tx signature.
#[cfg(test)]
mod edge_tests_fw1_11 {
    use super::*;
    use crate::block::sign_vote;
    use crate::chain::propose;
    use crate::testutil::{anchor, key, keys, pk, revoke, tool};

    fn client() -> LightClient {
        LightClient::new((1..=4).map(pk).collect(), keys()).unwrap()
    }

    /// A Revoke signed by a key that is not the "ca" issuer key.
    fn forged_revoke(id: &str) -> Tx {
        Tx::new_revoke(id, "ca", "key leak", &key(99)).unwrap()
    }

    /// 4-validator block at `height`; `ts` makes conflicting headers differ.
    fn b4(height: u64, ts: u64, txs: Vec<Tx>, signers: &[u32]) -> Block {
        let chain = Chain::new((1..=4).map(pk).collect(), keys()).unwrap();
        let mut b = propose(&chain, ts, txs).unwrap();
        b.header.height = height;
        b.votes = signers
            .iter()
            .map(|&i| sign_vote(&key(i as u8 + 1), i, &b.header).unwrap())
            .collect();
        b
    }

    fn p(b: &Block, i: usize) -> LightProof {
        LightProof::new(b, i).unwrap()
    }

    /// Ingest into `ts`; returns the result and the number of tool_pins calls.
    fn ing(
        c: &mut LightClient,
        pr: &LightProof,
        ts: &mut TrustStore,
    ) -> (Result<(), LightError>, usize) {
        let mut calls = 0usize;
        let r = c.ingest(pr, ts, &mut |_, _, _| calls += 1);
        (r, calls)
    }

    /// Client with a final header at 3 (revokes "x") and processed height 10.
    fn at_10(ts: &mut TrustStore) -> (LightClient, Block) {
        let mut c = client();
        let a = b4(3, 1, vec![revoke("x")], &[0, 1, 2]);
        ing(&mut c, &p(&a, 0), ts).0.unwrap();
        ing(&mut c, &p(&b4(10, 1, vec![revoke("n")], &[0, 1, 2]), 0), ts)
            .0
            .unwrap();
        assert_eq!(c.processed_height, 10);
        (c, a)
    }

    // probe 1: a late Revoke whose final header conflicts with the accepted one at h
    #[test]
    fn late_revoke_conflicting_with_accepted_header_is_equivocation_and_not_applied() {
        let mut ts = TrustStore::new();
        let (mut c, a) = at_10(&mut ts);
        let fork = b4(3, 77, vec![revoke("y")], &[1, 2, 3]);
        assert_eq!(
            ing(&mut c, &p(&fork, 0), &mut ts).0,
            Err(equivocation_of(3, &a, &fork, vec![1, 2]))
        );
        assert!(!ts.is_revoked("y"));
        // nothing is un-revoked and the first header stays recorded
        assert!(ts.is_revoked("x") && ts.is_revoked("n"));
        assert_eq!(c.accepted[&3].0, a.header);
        assert_eq!(c.processed_height, 10);
    }

    // probe 2: a late Revoke at a skipped height records the header
    #[test]
    fn late_revoke_at_skipped_height_records_header_then_conflict_is_equivocation() {
        let mut ts = TrustStore::new();
        let (mut c, _) = at_10(&mut ts);
        assert!(!c.accepted.contains_key(&4));
        let x = b4(4, 1, vec![revoke("late")], &[0, 1, 2]);
        assert_eq!(ing(&mut c, &p(&x, 0), &mut ts).0, Ok(()));
        assert!(ts.is_revoked("late"));
        assert_eq!(c.accepted[&4].0, x.header);
        assert_eq!(c.processed_height, 10);
        // a different final header at that height, any tx kind: Equivocation, not stale;
        // the first one is latched and returned for the later proofs too
        let mut latched = None;
        for (stamp, tx) in [(2, revoke("y")), (3, tool("t")), (4, anchor(0, 9, "aa"))] {
            let y = b4(4, stamp, vec![tx], &[1, 2, 3]);
            let (r, calls) = ing(&mut c, &p(&y, 0), &mut ts);
            let want = latched.get_or_insert_with(|| equivocation_of(4, &x, &y, vec![1, 2]));
            assert_eq!(r.as_ref().unwrap_err(), &*want, "stamp={stamp}");
            assert_eq!(calls, 0);
        }
        assert!(!ts.is_revoked("y"));
        assert!(c.anchors.is_empty());
        assert_eq!(c.processed_height, 10);
    }

    // probe 3: replaying the same late Revoke twice
    #[test]
    fn late_revoke_replayed_twice_is_idempotent() {
        let mut ts = TrustStore::new();
        let (mut c, _) = at_10(&mut ts);
        let x = b4(5, 1, vec![revoke("late"), revoke("other")], &[0, 1, 2]);
        assert_eq!(ing(&mut c, &p(&x, 0), &mut ts).0, Ok(()));
        // HashSet Debug order is not stable: compare membership instead
        let revoked = |ts: &TrustStore| ["x", "n", "late", "other"].map(|id| ts.is_revoked(id));
        let after_first = revoked(&ts);
        let accepted_first = c.accepted.clone();
        assert_eq!(ing(&mut c, &p(&x, 0), &mut ts).0, Ok(()));
        assert_eq!(revoked(&ts), after_first);
        assert_eq!(c.accepted, accepted_first);
        assert!(ts.is_revoked("late") && !ts.is_revoked("other"));
        assert_eq!(c.processed_height, 10);
        // the same header from another quorum: voters merged, still applied once
        let again = b4(5, 1, vec![revoke("late"), revoke("other")], &[1, 2, 3]);
        assert_eq!(again.header, x.header);
        assert_eq!(ing(&mut c, &p(&again, 0), &mut ts).0, Ok(()));
        assert_eq!(revoked(&ts), after_first);
        assert_eq!(
            c.accepted[&5].1.keys().copied().collect::<Vec<_>>(),
            vec![0, 1, 2, 3]
        );
        assert_eq!(c.processed_height, 10);
    }

    // probe 4: boundary heights
    #[test]
    fn late_revoke_at_zero_and_processed_minus_one_and_exactly_processed() {
        let mut ts = TrustStore::new();
        let (mut c, _) = at_10(&mut ts);
        for h in [0, 9] {
            let b = b4(h, 1, vec![revoke(&format!("r{h}"))], &[0, 1, 2]);
            assert_eq!(ing(&mut c, &p(&b, 0), &mut ts).0, Ok(()), "h={h}");
            assert!(ts.is_revoked(&format!("r{h}")));
            assert_eq!(c.processed_height, 10);
        }
        // exactly the processed height is not stale (same header, another tx)
        let b = b4(10, 1, vec![revoke("n"), revoke("r10")], &[0, 1, 2]);
        let mut c2 = client();
        ing(&mut c2, &p(&b, 0), &mut ts).0.unwrap();
        assert_eq!(ing(&mut c2, &p(&b, 1), &mut ts).0, Ok(()));
        assert!(ts.is_revoked("r10"));
        assert_eq!(c2.processed_height, 10);
    }

    #[test]
    fn late_revoke_below_u64_max_applies_and_height_stays_max() {
        let mut c = client();
        let mut ts = TrustStore::new();
        let max = b4(u64::MAX, 1, vec![revoke("m")], &[0, 1, 2]);
        ing(&mut c, &p(&max, 0), &mut ts).0.unwrap();
        assert_eq!(c.processed_height, u64::MAX);
        for h in [u64::MAX - 1, 0] {
            let b = b4(h, 1, vec![revoke(&format!("r{h}"))], &[0, 1, 2]);
            assert_eq!(ing(&mut c, &p(&b, 0), &mut ts).0, Ok(()), "h={h}");
            assert!(ts.is_revoked(&format!("r{h}")));
            assert_eq!(c.processed_height, u64::MAX);
        }
        // the late Revoke did not open the door for other kinds below the max
        // (MAX - 1 now holds the Revoke's header, so another one there is a fork)
        let t = b4(u64::MAX - 2, 1, vec![tool("t")], &[0, 1, 2]);
        assert!(matches!(
            ing(&mut c, &p(&t, 0), &mut ts).0,
            Err(LightError::StaleHeight { .. })
        ));
    }

    // processed_height never decreases: a later non-Revoke between the late Revoke
    // and the processed height is still stale
    #[test]
    fn late_revoke_does_not_lower_the_stale_threshold() {
        let mut ts = TrustStore::new();
        let (mut c, _) = at_10(&mut ts);
        ing(
            &mut c,
            &p(&b4(2, 1, vec![revoke("late")], &[0, 1, 2]), 0),
            &mut ts,
        )
        .0
        .unwrap();
        assert_eq!(c.processed_height, 10);
        let t = b4(7, 1, vec![tool("t")], &[0, 1, 2]);
        let (r, calls) = ing(&mut c, &p(&t, 0), &mut ts);
        assert_eq!(
            r,
            Err(LightError::StaleHeight {
                height: 7,
                processed: 10
            })
        );
        assert_eq!(calls, 0);
    }

    // probe 5: late RegisterTool / AnchorAudit with otherwise valid proofs
    #[test]
    fn late_register_tool_and_anchor_are_stale_and_change_nothing() {
        let mut c = client();
        let mut ts = TrustStore::new();
        let cur = b4(10, 1, vec![anchor(0, 9, "aa")], &[0, 1, 2]);
        ing(&mut c, &p(&cur, 0), &mut ts).0.unwrap();
        let anchors = c.anchors.clone();
        let accepted = c.accepted.clone();
        // a contiguous anchor and a valid tool, both included and well signed
        let old = b4(5, 1, vec![anchor(10, 19, "bb"), tool("t")], &[0, 1, 2]);
        for i in 0..2 {
            let (r, calls) = ing(&mut c, &p(&old, i), &mut ts);
            assert_eq!(
                r,
                Err(LightError::StaleHeight {
                    height: 5,
                    processed: 10
                }),
                "i={i}"
            );
            assert_eq!(calls, 0);
        }
        assert_eq!(c.anchors, anchors);
        assert_eq!(c.accepted, accepted);
        assert_eq!(c.processed_height, 10);
    }

    // probe 6: check order
    #[test]
    fn stale_non_revoke_with_bad_proof_is_stale_but_late_revoke_is_not_included() {
        let mut ts = TrustStore::new();
        let (mut c, _) = at_10(&mut ts);
        let t = b4(5, 1, vec![tool("t"), tool("u")], &[0, 1, 2]);
        let mut pt = p(&t, 0);
        pt.path[0][0] ^= 1;
        assert!(matches!(
            ing(&mut c, &pt, &mut ts).0,
            Err(LightError::StaleHeight { height: 5, .. })
        ));
        let r = b4(6, 1, vec![revoke("late"), revoke("b")], &[0, 1, 2]);
        let mut pr = p(&r, 0);
        pr.path[0][0] ^= 1;
        assert_eq!(ing(&mut c, &pr, &mut ts).0, Err(LightError::NotIncluded));
        assert!(!ts.is_revoked("late"));
        assert_eq!(c.processed_height, 10);
    }

    #[test]
    fn late_revoke_with_bad_proof_and_bad_sig_is_not_included() {
        let mut ts = TrustStore::new();
        let (mut c, _) = at_10(&mut ts);
        let b = b4(5, 1, vec![forged_revoke("late"), revoke("b")], &[0, 1, 2]);
        let mut bad = p(&b, 0);
        bad.path[0][0] ^= 1;
        assert_eq!(ing(&mut c, &bad, &mut ts).0, Err(LightError::NotIncluded));
        // with a good path the forged signature is what fails
        assert!(matches!(
            ing(&mut c, &p(&b, 0), &mut ts).0,
            Err(LightError::BadTx(_))
        ));
        assert!(!ts.is_revoked("late"));
        assert_eq!(c.processed_height, 10);
    }

    #[test]
    fn current_height_tool_with_bad_proof_and_bad_sig_is_not_included() {
        let mut c = client();
        let mut ts = TrustStore::new();
        let mut t = tool("t");
        if let Tx::RegisterTool(r) = &mut t {
            r.name = "tampered".into(); // signature no longer matches
        }
        let b = b4(1, 1, vec![t, tool("u")], &[0, 1, 2]);
        let mut pr = p(&b, 0);
        pr.path[0][0] ^= 1;
        let (r, calls) = ing(&mut c, &pr, &mut ts);
        assert_eq!(r, Err(LightError::NotIncluded));
        assert_eq!(calls, 0);
        // good path: now the bad signature is reported
        let (r, calls) = ing(&mut c, &p(&b, 0), &mut ts);
        assert!(matches!(r, Err(LightError::BadTx(_))));
        assert_eq!(calls, 0);
        assert_eq!(c.processed_height, 0);
    }

    // a late Revoke still needs finality: NotFinal (not StaleHeight), nothing recorded
    #[test]
    fn late_revoke_below_quorum_is_not_final_and_records_nothing() {
        let mut ts = TrustStore::new();
        let (mut c, _) = at_10(&mut ts);
        let accepted = c.accepted.clone();
        for signers in [&[][..], &[3][..], &[1, 3][..]] {
            // at a skipped height and conflicting at an accepted height
            for (h, stamp) in [(4, 1), (3, 77)] {
                let b = b4(h, stamp, vec![revoke("late")], signers);
                assert_eq!(
                    ing(&mut c, &p(&b, 0), &mut ts).0,
                    Err(LightError::NotFinal),
                    "h={h} signers={signers:?}"
                );
            }
        }
        assert_eq!(c.accepted, accepted);
        assert!(!ts.is_revoked("late"));
        assert_eq!(c.processed_height, 10);
    }
}

#[cfg(test)]
mod edge_tests_fw1_12 {
    use super::*;
    use crate::block::sign_vote;
    use crate::chain::propose;
    use crate::testutil::{anchor, pk, revoke, tool};
    use std::collections::BTreeSet;
    use tmcp_core::canon::{id_of, sha256, typed_bytes};
    use tmcp_core::crypto::{self, SigningKey};

    /// Validator i (0-based) has key seed i + 1.
    fn key(i: u32) -> SigningKey {
        SigningKey::from_bytes(&[i as u8 + 1; 32])
    }

    fn vals(n: u32) -> Vec<[u8; 32]> {
        (0..n).map(|i| key(i).verifying_key().to_bytes()).collect()
    }

    fn role_keys() -> KeyLookup {
        let mut k = KeyLookup::new();
        k.issuers.insert("ca".into(), pk(50));
        k.loggers.insert("log".into(), pk(51));
        k.servers.insert(id_of(&pk(52)), pk(52));
        k
    }

    fn client(n: u32) -> LightClient {
        LightClient::new(vals(n), role_keys()).unwrap()
    }

    fn vote(i: u32, h: &Header) -> Vote {
        sign_vote(&key(i), i, h).unwrap()
    }

    /// Block for an `n`-validator set at `height`, voted by `signers` in the given order;
    /// `ts` makes conflicting headers differ.
    fn blk(n: u32, height: u64, ts: u64, txs: Vec<Tx>, signers: &[u32]) -> Block {
        let chain = Chain::new(vals(n), role_keys()).unwrap();
        let mut b = propose(&chain, ts, txs).unwrap();
        b.header.height = height;
        b.votes = signers.iter().map(|&i| vote(i, &b.header)).collect();
        b
    }

    fn proof(b: &Block) -> LightProof {
        LightProof::new(b, 0).unwrap()
    }

    /// Ingest; returns the result and the number of tool_pins calls.
    fn ing(
        c: &mut LightClient,
        p: &LightProof,
        ts: &mut TrustStore,
    ) -> (Result<(), LightError>, usize) {
        let mut calls = 0usize;
        let r = c.ingest(p, ts, &mut |_, _, _| calls += 1);
        (r, calls)
    }

    /// Ingest `a` then `b` into a fresh `n`-validator client; `b` must equivocate.
    fn equivocate(n: u32, a: &Block, b: &Block) -> (LightClient, TrustStore, Box<Evidence>) {
        let mut c = client(n);
        let mut ts = TrustStore::new();
        ing(&mut c, &proof(a), &mut ts).0.unwrap();
        let Err(LightError::Equivocation(e)) = ing(&mut c, &proof(b), &mut ts).0 else {
            panic!("no equivocation");
        };
        (c, ts, e)
    }

    /// A third party's check of `e`, given only the genesis validator keys: core canon and
    /// crypto, no ledger code. Accepts iff both headers are at `e.height` and differ, each
    /// vote list is distinct in-range indices with valid signatures on its own header and
    /// reaches 2f + 1, and `double_signers` is exactly the sorted intersection.
    fn third_party_accepts(keys: &[[u8; 32]], e: &Evidence) -> bool {
        let quorum = 2 * (keys.len().saturating_sub(1) / 3) + 1;
        let (h1, v1) = &e.first;
        let (h2, v2) = &e.second;
        if h1.height != e.height || h2.height != e.height || h1 == h2 {
            return false;
        }
        let signers = |h: &Header, votes: &[Vote]| -> Option<BTreeSet<u32>> {
            let v = serde_json::to_value(h).ok()?;
            let digest = sha256(&typed_bytes(&v, "tmcp1/vote").ok()?);
            let mut seen = BTreeSet::new();
            for (i, sig) in votes {
                let pk = keys.get(*i as usize)?;
                let sig: [u8; 64] = from_hex(sig).ok()?.try_into().ok()?;
                crypto::verify(pk, &digest, &sig).ok()?;
                if !seen.insert(*i) {
                    return None;
                }
            }
            (seen.len() >= quorum).then_some(seen)
        };
        let (Some(s1), Some(s2)) = (signers(h1, v1), signers(h2, v2)) else {
            return false;
        };
        e.double_signers == s1.intersection(&s2).copied().collect::<Vec<_>>()
    }

    fn strictly_ascending(votes: &[Vote]) -> bool {
        votes.windows(2).all(|w| w[0].0 < w[1].0)
    }

    #[test]
    fn third_party_verifier_accepts_produced_evidence() {
        let cases: Vec<(u32, Vec<u32>, Vec<u32>)> = vec![
            (4, vec![0, 1, 2], vec![3, 1, 2]),
            (4, vec![3, 2, 1, 0], vec![0, 1, 2]),
            (7, vec![0, 1, 2, 3, 4], vec![6, 5, 4, 3, 2]),
            (7, (0..7).collect(), (0..7).rev().collect()),
            (1, vec![0], vec![0]),
        ];
        for (n, sa, sb) in cases {
            let a = blk(n, 3, 1, vec![revoke("a")], &sa);
            let b = blk(n, 3, 2, vec![revoke("b")], &sb);
            let (_, _, e) = equivocate(n, &a, &b);
            assert!(third_party_accepts(&vals(n), &e), "n={n} {sa:?} {sb:?}");
            assert!(strictly_ascending(&e.first.1) && strictly_ascending(&e.second.1));
            assert_eq!((&e.first.0, &e.second.0), (&a.header, &b.header));
            // the evidence does not verify against a different validator set
            let other: Vec<[u8; 32]> = (100..100 + n as u8).map(pk).collect();
            assert!(!third_party_accepts(&other, &e), "n={n}");
        }
    }

    #[test]
    fn third_party_verifier_accepts_evidence_from_proofs_with_garbage_votes() {
        let a = blk(4, 3, 1, vec![revoke("a")], &[0, 1, 2]);
        let mut a_noisy = a.clone();
        a_noisy.votes.push((3, "zz".into()));
        let mut b = blk(4, 3, 2, vec![revoke("b")], &[1, 2, 3]);
        // a bad entry first for index 1: must not hide the valid one, nor enter the evidence
        b.votes.insert(0, (1, "00".repeat(64)));
        assert_eq!(b.votes.len(), 4);
        let (_, _, e) = equivocate(4, &a_noisy, &b);
        assert!(third_party_accepts(&vals(4), &e));
        assert_eq!(e.first.1, a.votes);
        assert_eq!(e.second.1, b.votes[1..].to_vec());
        assert_eq!(e.double_signers, vec![1, 2]);
    }

    type Tamper = fn(&mut Evidence);

    #[test]
    fn third_party_verifier_rejects_tampered_evidence() {
        let keys = vals(4);
        let a = blk(4, 3, 1, vec![revoke("a")], &[0, 1, 2]);
        let b = blk(4, 3, 2, vec![revoke("b")], &[1, 2, 3]);
        let (_, _, e) = equivocate(4, &a, &b);
        assert!(third_party_accepts(&keys, &e));
        let tampers: [(&str, Tamper); 14] = [
            ("swap a vote between lists", |e| {
                // index 1 is in both lists: its signatures are on different headers
                let t = e.first.1[1].clone();
                e.first.1[1] = e.second.1[0].clone();
                e.second.1[0] = t;
            }),
            ("move a vote to the other list", |e| {
                let v = e.first.1.remove(0);
                e.second.1.insert(0, v);
            }),
            ("first below quorum", |e| {
                e.first.1.pop();
                e.double_signers = vec![1];
            }),
            ("second below quorum", |e| {
                e.second.1.pop();
                e.double_signers = vec![1, 2];
            }),
            ("quorum padded by a repeated vote", |e| {
                e.first.1[0] = e.first.1[1].clone();
            }),
            ("same header twice", |e| {
                e.second = e.first.clone();
                e.double_signers = vec![0, 1, 2];
            }),
            ("double signer not in both lists", |e| {
                e.double_signers = vec![0, 1, 2];
            }),
            ("double signer missing", |e| e.double_signers = vec![1]),
            ("double signers unsorted", |e| e.double_signers = vec![2, 1]),
            ("double signers empty", |e| e.double_signers.clear()),
            ("height not the headers'", |e| e.height = 4),
            ("second header height changed", |e| e.second.0.height = 4),
            ("vote index out of range", |e| e.second.1[2].0 = 4),
            ("first header altered", |e| e.first.0.ts += 10),
        ];
        for (what, f) in tampers {
            let mut t = (*e).clone();
            f(&mut t);
            assert_ne!(t, *e, "{what}");
            assert!(!third_party_accepts(&keys, &t), "{what}");
        }
    }

    #[test]
    fn double_signers_is_the_sorted_intersection_and_at_least_f_plus_1() {
        // N = 4: every final signer set (the four 3-sets and the 4-set), all pairs
        let n4: Vec<Vec<u32>> = vec![
            vec![0, 1, 2],
            vec![0, 1, 3],
            vec![0, 2, 3],
            vec![1, 2, 3],
            vec![0, 1, 2, 3],
        ];
        // N = 7: quorum 5, f + 1 = 3
        let n7: Vec<Vec<u32>> = vec![
            vec![0, 1, 2, 3, 4],
            vec![2, 3, 4, 5, 6],
            vec![0, 1, 2, 5, 6],
            vec![0, 2, 4, 5, 6],
            (0..7).collect(),
        ];
        for (n, sets) in [(4u32, n4), (7, n7)] {
            let f = (n as usize - 1) / 3;
            for sa in &sets {
                for sb in &sets {
                    // reversed vote order in the proofs: the evidence must still be sorted
                    let ra: Vec<u32> = sa.iter().rev().copied().collect();
                    let rb: Vec<u32> = sb.iter().rev().copied().collect();
                    let a = blk(n, 3, 1, vec![revoke("a")], &ra);
                    let b = blk(n, 3, 2, vec![revoke("b")], &rb);
                    let (_, _, e) = equivocate(n, &a, &b);
                    let want: Vec<u32> = sa.iter().filter(|i| sb.contains(i)).copied().collect();
                    assert_eq!(e.double_signers, want, "n={n} {sa:?} {sb:?}");
                    assert!(e.double_signers.len() > f, "n={n} {sa:?} {sb:?}");
                    assert!(third_party_accepts(&vals(n), &e));
                }
            }
        }
    }

    #[test]
    fn latch_survives_garbage_and_extreme_heights_and_changes_nothing() {
        let n = 4;
        let mut c = client(n);
        let mut ts = TrustStore::new();
        let first_anchor = blk(n, 1, 1, vec![anchor(0, 9, "aa")], &[0, 1, 2]);
        ing(&mut c, &proof(&first_anchor), &mut ts).0.unwrap();
        let (r, calls) = ing(
            &mut c,
            &proof(&blk(n, 2, 1, vec![tool("t0")], &[0, 1, 2])),
            &mut ts,
        );
        r.unwrap();
        assert_eq!(calls, 1);
        let a = blk(n, 3, 1, vec![revoke("x")], &[0, 1, 2]);
        let b = blk(n, 3, 2, vec![revoke("y")], &[1, 2, 3]);
        ing(&mut c, &proof(&a), &mut ts).0.unwrap();
        let Err(LightError::Equivocation(e)) = ing(&mut c, &proof(&b), &mut ts).0 else {
            panic!("no equivocation");
        };
        let snapshot = (c.processed_height, c.accepted.clone(), c.anchors.clone());
        assert_eq!(snapshot.0, 3);

        let good = blk(n, 4, 1, vec![revoke("z"), tool("t1")], &[0, 1, 2]);
        let mut later: Vec<(&str, LightProof)> = vec![
            ("valid revoke", proof(&good)),
            ("valid tool", LightProof::new(&good, 1).unwrap()),
            (
                "valid next anchor",
                proof(&blk(n, 4, 2, vec![anchor(10, 19, "bb")], &[0, 1, 2])),
            ),
            ("first header again", proof(&a)),
            ("second header again", proof(&b)),
            (
                "third final header at the equivocation height",
                proof(&blk(n, 3, 3, vec![revoke("w")], &[0, 2, 3])),
            ),
            (
                "height 0",
                proof(&blk(n, 0, 1, vec![revoke("h0")], &[0, 1, 2])),
            ),
            (
                "height u64::MAX",
                proof(&blk(n, u64::MAX, 1, vec![revoke("hmax")], &[0, 1, 2])),
            ),
        ];
        // bad inclusion: path, index, size, tx
        let mut p = proof(&good);
        p.path[0][0] ^= 1;
        later.push(("bad path", p));
        let mut p = proof(&good);
        p.index = 1;
        later.push(("wrong index", p));
        let mut p = proof(&good);
        p.size = 7;
        later.push(("wrong size", p));
        let mut p = proof(&good);
        p.tx = revoke("forged");
        later.push(("tx not in the block", p));
        // bad votes
        let mut p = proof(&good);
        p.votes = (0..3).map(|i| (i, "00".repeat(64))).collect();
        later.push(("bad signatures", p));
        let mut p = proof(&good);
        p.votes = vec![
            (4, good.votes[0].1.clone()),
            (u32::MAX, good.votes[1].1.clone()),
        ];
        later.push(("out-of-range votes", p));
        let mut p = proof(&good);
        p.votes
            .extend([good.votes[0].clone(), good.votes[1].clone()]);
        later.push(("N + 1 votes", p));
        let mut p = proof(&good);
        p.votes.clear();
        later.push(("no votes", p));

        for (what, p) in &later {
            let (r, calls) = ing(&mut c, p, &mut ts);
            match r {
                Err(LightError::Equivocation(got)) => {
                    assert_eq!(got, e, "{what}");
                    assert_eq!(got.height, 3, "{what}");
                }
                other => panic!("{what}: {other:?}"),
            }
            assert_eq!(calls, 0, "{what}");
            assert_eq!(
                (c.processed_height, c.accepted.clone(), c.anchors.clone()),
                snapshot,
                "{what}"
            );
        }
        for id in ["y", "z", "w", "h0", "hmax", "forged"] {
            assert!(!ts.is_revoked(id), "{id}");
        }
        assert!(ts.is_revoked("x"));
        assert_eq!(
            c.anchors["log"],
            Anchor {
                first_seq: 0,
                last_seq: 9,
                root: "aa".to_string()
            }
        );
        assert_eq!(c.equivocation.as_ref(), Some(&e));
    }

    #[test]
    fn latch_set_by_an_equivocating_proof_with_a_bad_inclusion_path() {
        let a = blk(4, 3, 1, vec![revoke("a")], &[0, 1, 2]);
        let b = blk(4, 3, 2, vec![revoke("b"), revoke("b2")], &[1, 2, 3]);
        let mut c = client(4);
        let mut ts = TrustStore::new();
        ing(&mut c, &proof(&a), &mut ts).0.unwrap();
        let mut p = proof(&b);
        p.path[0][0] ^= 1;
        let Err(LightError::Equivocation(e)) = ing(&mut c, &p, &mut ts).0 else {
            panic!("no equivocation");
        };
        assert!(third_party_accepts(&vals(4), &e));
        let next = blk(4, 9, 1, vec![revoke("n")], &[0, 1, 2]);
        assert_eq!(
            ing(&mut c, &proof(&next), &mut ts).0,
            Err(LightError::Equivocation(e))
        );
        assert!(!ts.is_revoked("n") && !ts.is_revoked("b"));
        assert_eq!(c.processed_height, 3);
    }

    #[test]
    fn non_final_conflicting_header_does_not_latch() {
        let a = blk(4, 3, 1, vec![revoke("a")], &[0, 1, 2]);
        // quorum - 1 valid votes on a different header at the same height
        let b = blk(4, 3, 2, vec![revoke("b")], &[1, 2]);
        let mut c = client(4);
        let mut ts = TrustStore::new();
        ing(&mut c, &proof(&a), &mut ts).0.unwrap();
        assert_eq!(
            ing(&mut c, &proof(&b), &mut ts).0,
            Err(LightError::NotFinal)
        );
        assert!(c.equivocation.is_none());
        let next = blk(4, 4, 1, vec![revoke("n")], &[0, 1, 2]);
        ing(&mut c, &proof(&next), &mut ts).0.unwrap();
        assert!(ts.is_revoked("n") && !ts.is_revoked("b"));
        assert_eq!(c.processed_height, 4);
    }

    #[test]
    fn same_header_proofs_merge_their_valid_votes_into_the_evidence() {
        let a = blk(4, 3, 1, vec![revoke("a")], &[0, 1, 2]);
        let h = a.header.clone();
        let mut c = client(4);
        let mut ts = TrustStore::new();
        ing(&mut c, &proof(&a), &mut ts).0.unwrap();
        let idx = |c: &LightClient| c.accepted[&3].1.keys().copied().collect::<Vec<_>>();
        // not final: nothing is merged
        let mut weak = a.clone();
        weak.votes = vec![vote(3, &h), vote(0, &h)];
        assert_eq!(
            ing(&mut c, &proof(&weak), &mut ts).0,
            Err(LightError::NotFinal)
        );
        assert_eq!(idx(&c), vec![0, 1, 2]);
        // final: index 3 is added, the garbage entry is not
        let mut a2 = a.clone();
        a2.votes = vec![vote(3, &h), vote(1, &h), (0, "zz".into()), vote(2, &h)];
        ing(&mut c, &proof(&a2), &mut ts).0.unwrap();
        assert_eq!(idx(&c), vec![0, 1, 2, 3]);
        let all: Vec<Vote> = (0..4).map(|i| vote(i, &h)).collect();
        let merged: BTreeMap<u32, String> = all.iter().cloned().collect();
        assert_eq!(c.accepted[&3], (h.clone(), merged));
        // the equivocation's first half holds the merged set
        let b = blk(4, 3, 2, vec![revoke("b")], &[0, 1, 3]);
        let Err(LightError::Equivocation(e)) = ing(&mut c, &proof(&b), &mut ts).0 else {
            panic!("no equivocation");
        };
        assert_eq!(e.first, (h.clone(), all));
        assert_eq!(e.second, (b.header.clone(), b.votes.clone()));
        assert_eq!(e.double_signers, vec![0, 1, 3]);
        assert!(third_party_accepts(&vals(4), &e));
    }

    #[test]
    fn evidence_debug_clone_eq_and_display() {
        let a = blk(7, u64::MAX, 1, vec![revoke("a")], &[0, 1, 2, 3, 4]);
        let b = blk(7, u64::MAX, 2, vec![revoke("b")], &[2, 3, 4, 5, 6]);
        let (_, _, e) = equivocate(7, &a, &b);
        assert_eq!(e.clone(), e);
        let mut fewer = (*e).clone();
        fewer.double_signers.pop();
        assert_ne!(fewer, *e);
        let mut swapped = (*e).clone();
        std::mem::swap(&mut swapped.first, &mut swapped.second);
        assert_ne!(swapped, *e);
        assert_ne!(
            LightError::Equivocation(e.clone()),
            LightError::Equivocation(Box::new(swapped))
        );
        let dbg = format!("{e:?}");
        assert!(dbg.starts_with("Evidence {"), "{dbg}");
        for field in ["height", "first", "second", "double_signers"] {
            assert!(dbg.contains(field), "{field}");
        }
        assert_eq!(
            LightError::Equivocation(e.clone()).to_string(),
            format!(
                "two final headers at height {}; double signers [2, 3, 4]",
                u64::MAX
            )
        );
        // Display uses only height and double_signers, also for an empty list
        let mut bare = (*e).clone();
        bare.height = 0;
        bare.double_signers.clear();
        assert_eq!(
            LightError::Equivocation(Box::new(bare)).to_string(),
            "two final headers at height 0; double signers []"
        );
    }
}

/// Tool rollback and revoked-server rules, written once and run against both clients.
#[cfg(test)]
pub(crate) mod rollback_rules {
    use super::*;
    use crate::tx::KeyLookup;
    use tmcp_core::canon::id_of;
    use tmcp_core::cert::{OutputLevel, Risk};

    pub(crate) use crate::testutil::{key, pk, revoke};

    /// Server seeds: two registered servers, "ca" issuer, "log" logger.
    pub(crate) const S1: u8 = 52;
    pub(crate) const S2: u8 = 53;

    pub(crate) fn keys() -> KeyLookup {
        let mut k = KeyLookup::new();
        k.issuers.insert("ca".into(), pk(50));
        k.loggers.insert("log".into(), pk(51));
        for s in [S1, S2] {
            k.servers.insert(id_of(&pk(s)), pk(s));
        }
        k
    }

    pub(crate) fn server_id(seed: u8) -> String {
        id_of(&pk(seed))
    }

    pub(crate) fn record(seed: u8, name: &str, hash: &str) -> ToolRecord {
        let mut r = ToolRecord {
            server_id: server_id(seed),
            name: name.into(),
            version: "1".into(),
            def_hash: hash.repeat(32),
            output_level: OutputLevel::Public,
            risk: Risk::Low,
            sig: String::new(),
        };
        r.sign(&key(seed)).unwrap();
        r
    }

    #[derive(Debug, PartialEq, Eq)]
    pub(crate) enum Outcome {
        Pinned,
        NoPin,
        Rollback,
    }
    use Outcome::*;

    /// A client with a trust store, fed one transaction at a time.
    pub(crate) trait World {
        fn register(&mut self, r: &ToolRecord) -> Outcome;
        fn revoke(&mut self, subject: &str);
    }

    fn run(new: &impl Fn() -> Box<dyn World>, steps: &[(u8, &str, &str)]) -> Vec<Outcome> {
        let mut w = new();
        steps
            .iter()
            .map(|(s, name, h)| w.register(&record(*s, name, h)))
            .collect()
    }

    pub(crate) fn all(new: impl Fn() -> Box<dyn World>) {
        // A -> B -> A is a rollback, which leaves B current
        assert_eq!(
            run(
                &new,
                &[
                    (S1, "t", "a"),
                    (S1, "t", "b"),
                    (S1, "t", "a"),
                    (S1, "t", "b")
                ]
            ),
            [Pinned, Pinned, Rollback, Pinned]
        );
        // the current hash again, a plain update, a chain of updates
        assert_eq!(
            run(&new, &[(S1, "t", "a"), (S1, "t", "a")]),
            [Pinned, Pinned]
        );
        assert_eq!(
            run(&new, &[(S1, "t", "a"), (S1, "t", "b")]),
            [Pinned, Pinned]
        );
        assert_eq!(
            run(&new, &[(S1, "t", "a"), (S1, "t", "b"), (S1, "t", "c")]),
            [Pinned, Pinned, Pinned]
        );
        // C -> A after A -> B -> C is a rollback too
        assert_eq!(
            run(
                &new,
                &[
                    (S1, "t", "a"),
                    (S1, "t", "b"),
                    (S1, "t", "c"),
                    (S1, "t", "a")
                ]
            ),
            [Pinned, Pinned, Pinned, Rollback]
        );
        // tool names are independent, and so are servers; empty names are plain names
        for name in ["u", ""] {
            assert_eq!(
                run(
                    &new,
                    &[
                        (S1, "t", "a"),
                        (S1, "t", "b"),
                        (S1, name, "a"),
                        (S1, "t", "a")
                    ]
                ),
                [Pinned, Pinned, Pinned, Rollback],
                "name {name:?}"
            );
        }
        assert_eq!(
            run(
                &new,
                &[
                    (S1, "t", "a"),
                    (S1, "t", "b"),
                    (S2, "t", "a"),
                    (S1, "t", "a")
                ]
            ),
            [Pinned, Pinned, Pinned, Rollback]
        );
        // a revoked server gets no pin, whatever it registers, and others are unaffected
        let mut w = new();
        assert_eq!(w.register(&record(S1, "t", "a")), Pinned);
        w.revoke(&server_id(S1));
        assert_eq!(w.register(&record(S1, "t", "b")), NoPin);
        assert_eq!(w.register(&record(S1, "t", "a")), NoPin);
        assert_eq!(w.register(&record(S1, "other", "a")), NoPin);
        assert_eq!(w.register(&record(S2, "t", "a")), Pinned);
        // a revocation before any registration blocks it as well
        let mut w = new();
        w.revoke(&server_id(S2));
        assert_eq!(w.register(&record(S2, "t", "a")), NoPin);
    }
}

#[cfg(test)]
mod rollback_tests {
    use super::rollback_rules::*;
    use super::*;
    use crate::block::sign_vote;
    use crate::chain::propose;

    pub(super) struct Light {
        pub(super) c: LightClient,
        pub(super) ts: TrustStore,
        pub(super) height: u64,
    }

    impl Light {
        pub(super) fn new() -> Self {
            Self {
                c: LightClient::new((1..=4).map(pk).collect(), keys()).unwrap(),
                ts: TrustStore::new(),
                height: 10,
            }
        }

        /// Ingest `tx` in a final block at `height`; returns the result and the pin count.
        pub(super) fn ingest(&mut self, height: u64, tx: Tx) -> (Result<(), LightError>, usize) {
            let chain = Chain::new((1..=4).map(pk).collect(), keys()).unwrap();
            let mut b = propose(&chain, 1, vec![tx]).unwrap();
            b.header.height = height;
            b.votes = (0..3)
                .map(|i| sign_vote(&key(i as u8 + 1), i, &b.header).unwrap())
                .collect();
            let mut pins = 0;
            let r = self.c.ingest(
                &LightProof::new(&b, 0).unwrap(),
                &mut self.ts,
                &mut |_, _, _| pins += 1,
            );
            (r, pins)
        }

        pub(super) fn next(&mut self) -> u64 {
            self.height += 1;
            self.height
        }
    }

    impl World for Light {
        fn register(&mut self, r: &ToolRecord) -> Outcome {
            let h = self.next();
            match self.ingest(h, Tx::RegisterTool(r.clone())) {
                (Ok(()), 1) => Outcome::Pinned,
                (Ok(()), 0) => Outcome::NoPin,
                (Err(LightError::Rollback { .. }), 0) => Outcome::Rollback,
                other => panic!("{other:?}"),
            }
        }

        fn revoke(&mut self, subject: &str) {
            let h = self.next();
            assert_eq!(self.ingest(h, revoke(subject)), (Ok(()), 0));
        }
    }

    #[test]
    fn rollback_and_revoked_server_rules() {
        all(|| Box::new(Light::new()));
    }

    #[test]
    fn a_late_revoke_blocks_later_pins_and_a_rollback_changes_no_state() {
        let mut w = Light::new();
        assert_eq!(w.register(&record(S1, "t", "a")), Outcome::Pinned);
        assert_eq!(w.register(&record(S1, "t", "b")), Outcome::Pinned);
        let height = w.height;
        assert_eq!(w.register(&record(S1, "t", "a")), Outcome::Rollback);
        // the rollback did not advance the processed height
        assert_eq!(w.c.processed_height, height);
        // a Revoke below the processed height is applied and blocks the next pin
        assert_eq!(w.ingest(3, revoke(&server_id(S1))), (Ok(()), 0));
        assert_eq!(w.c.processed_height, height);
        assert_eq!(w.register(&record(S1, "t", "c")), Outcome::NoPin);
    }

    #[test]
    fn an_empty_server_id_is_a_plain_key() {
        let mut tools = ToolHistory::default();
        let trust = TrustStore::new();
        let mut r = record(S1, "t", "a");
        r.server_id = String::new();
        assert!(matches!(tools.admit(&trust, &r), Admit::Pin));
        r.def_hash = "b".repeat(32);
        assert!(matches!(tools.admit(&trust, &r), Admit::Pin));
        r.def_hash = "a".repeat(32);
        assert!(matches!(tools.admit(&trust, &r), Admit::Rollback));
        // a different server id with the same name is independent
        r.server_id = "x".into();
        assert!(matches!(tools.admit(&trust, &r), Admit::Pin));
    }
}

/// FW1-13 probes: both clients against one model of the rollback rule, long histories,
/// revocation as a dead end, and the order of the latch / stale / rollback checks.
#[cfg(test)]
pub(crate) mod edge_rules_fw1_13 {
    use super::rollback_rules::{record, server_id, Outcome, World, S1, S2};
    use std::collections::{HashMap, HashSet};

    #[derive(Debug, Clone, Copy)]
    pub(crate) enum Event {
        Register(u8, &'static str, &'static str),
        Revoke(u8),
    }

    /// A client whose trust store can be asked about a server.
    pub(crate) trait Revoked: World {
        fn is_revoked(&self, seed: u8) -> bool;
    }

    /// Deterministic event sequence (xorshift64): two servers, names "t", "u" and "",
    /// hashes "a", "b", "c" and the empty hash, about one Revoke in 25 events.
    pub(crate) fn events(seed: u64, n: usize) -> Vec<Event> {
        let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
        let mut next = move || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        (0..n)
            .map(|_| {
                let r = next();
                let server = [S1, S2][(r % 2) as usize];
                if r % 25 == 0 {
                    Event::Revoke(server)
                } else {
                    Event::Register(
                        server,
                        ["t", "u", ""][((r >> 8) % 3) as usize],
                        ["a", "b", "c", ""][((r >> 16) % 4) as usize],
                    )
                }
            })
            .collect()
    }

    /// The AC as a model: outcome per event (None for a Revoke) and the final revoked set.
    pub(crate) fn model(evs: &[Event]) -> (Vec<Option<Outcome>>, HashSet<u8>) {
        let mut revoked = HashSet::new();
        let mut seen: HashMap<(u8, &str), Vec<&str>> = HashMap::new();
        let out = evs
            .iter()
            .map(|e| match *e {
                Event::Revoke(s) => {
                    revoked.insert(s);
                    None
                }
                Event::Register(s, _, _) if revoked.contains(&s) => Some(Outcome::NoPin),
                Event::Register(s, name, h) => {
                    let v = seen.entry((s, name)).or_default();
                    Some(if v.last() == Some(&h) {
                        Outcome::Pinned
                    } else if v.contains(&h) {
                        Outcome::Rollback
                    } else {
                        v.push(h);
                        Outcome::Pinned
                    })
                }
            })
            .collect();
        (out, revoked)
    }

    /// Drive `w` through `evs`. Ok-without-pin must always coincide with a revoked server
    /// in the caller's trust store: that is how a caller tells the silent no-pin apart.
    pub(crate) fn drive(w: &mut impl Revoked, evs: &[Event]) -> Vec<Option<Outcome>> {
        evs.iter()
            .map(|e| match *e {
                Event::Revoke(s) => {
                    w.revoke(&server_id(s));
                    assert!(w.is_revoked(s));
                    None
                }
                Event::Register(s, name, h) => {
                    let o = w.register(&record(s, name, h));
                    assert_eq!(o == Outcome::NoPin, w.is_revoked(s), "{e:?}");
                    Some(o)
                }
            })
            .collect()
    }

    /// Every client agrees with the model on every sequence, so the two clients agree.
    pub(crate) fn agree_with_model<W: Revoked>(new: impl Fn() -> W, seeds: u64, len: usize) {
        let (mut rollbacks, mut nopins) = (0, 0);
        for seed in 1..=seeds {
            let evs = events(seed, len);
            let (want, revoked) = model(&evs);
            let mut w = new();
            assert_eq!(drive(&mut w, &evs), want, "seed {seed}");
            for s in [S1, S2] {
                assert_eq!(w.is_revoked(s), revoked.contains(&s), "seed {seed}");
            }
            rollbacks += want
                .iter()
                .filter(|o| **o == Some(Outcome::Rollback))
                .count();
            nopins += want.iter().filter(|o| **o == Some(Outcome::NoPin)).count();
        }
        // the sequences really exercise both rules
        assert!(rollbacks > 10 && nopins > 10, "{rollbacks} {nopins}");
    }

    fn version(i: usize) -> String {
        format!("{i:04}")
    }

    /// `n` distinct versions all pin; any replaced one is a rollback, from the first
    /// (A -> ... -> A) to the one right before the current; the current one is idempotent.
    pub(crate) fn long_history(w: &mut impl World, n: usize) {
        for i in 0..n {
            assert_eq!(
                w.register(&record(S1, "t", &version(i))),
                Outcome::Pinned,
                "{i}"
            );
        }
        for i in [0, 1, n / 2, n - 2] {
            assert_eq!(
                w.register(&record(S1, "t", &version(i))),
                Outcome::Rollback,
                "{i}"
            );
        }
        assert_eq!(
            w.register(&record(S1, "t", &version(n - 1))),
            Outcome::Pinned
        );
        assert_eq!(w.register(&record(S1, "t", &version(n))), Outcome::Pinned);
        assert_eq!(
            w.register(&record(S1, "t", &version(n - 1))),
            Outcome::Rollback
        );
    }

    /// Pin A, then B, revoke the server: from then on nothing pins and nothing errors, and
    /// there is no way back (TrustStore has no un-revoke), so revocation cannot reset history.
    pub(crate) fn revocation_is_a_dead_end(w: &mut impl Revoked) {
        assert_eq!(w.register(&record(S1, "t", "a")), Outcome::Pinned);
        assert_eq!(w.register(&record(S1, "t", "b")), Outcome::Pinned);
        w.revoke(&server_id(S1));
        // revoking twice is harmless
        w.revoke(&server_id(S1));
        for h in ["a", "b", "c", "a", ""] {
            assert_eq!(w.register(&record(S1, "t", h)), Outcome::NoPin, "{h}");
            assert!(w.is_revoked(S1));
        }
        // the other server's history is its own
        assert_eq!(w.register(&record(S2, "t", "a")), Outcome::Pinned);
        assert_eq!(w.register(&record(S2, "t", "b")), Outcome::Pinned);
        assert_eq!(w.register(&record(S2, "t", "a")), Outcome::Rollback);
    }
}

#[cfg(test)]
mod edge_tests_fw1_13 {
    use super::edge_rules_fw1_13::*;
    use super::rollback_rules::{key, keys, pk, record, server_id, Outcome, World, S1};
    use super::rollback_tests::Light;
    use super::*;

    impl Revoked for Light {
        fn is_revoked(&self, seed: u8) -> bool {
            self.ts.is_revoked(&server_id(seed))
        }
    }

    fn register(seed: u8, name: &str, hash: &str) -> Tx {
        Tx::RegisterTool(record(seed, name, hash))
    }

    #[test]
    fn light_client_agrees_with_the_model_on_random_sequences() {
        agree_with_model(Light::new, 4, 30);
    }

    #[test]
    fn light_client_long_history() {
        long_history(&mut Light::new(), 60);
    }

    #[test]
    fn tool_history_thousand_versions_then_back_to_the_first() {
        let trust = TrustStore::new();
        let mut tools = ToolHistory::default();
        let mut r = record(S1, "t", "a");
        for i in 0..1000 {
            r.def_hash = format!("{i:04}");
            assert!(matches!(tools.admit(&trust, &r), Admit::Pin), "{i}");
            // the current one again adds nothing
            assert!(matches!(tools.admit(&trust, &r), Admit::Pin), "{i}");
        }
        r.def_hash = "0000".into();
        assert!(matches!(tools.admit(&trust, &r), Admit::Rollback));
        r.def_hash = "0998".into();
        assert!(matches!(tools.admit(&trust, &r), Admit::Rollback));
        r.def_hash = "0999".into();
        assert!(matches!(tools.admit(&trust, &r), Admit::Pin));
        assert_eq!(tools.0[&(r.server_id.clone(), "t".to_string())].len(), 1000);
    }

    #[test]
    fn empty_def_hash_is_a_plain_hash() {
        let trust = TrustStore::new();
        let mut tools = ToolHistory::default();
        let r = |h: &str| record(S1, "t", h);
        assert!(matches!(tools.admit(&trust, &r("")), Admit::Pin));
        assert!(matches!(tools.admit(&trust, &r("")), Admit::Pin));
        assert!(matches!(tools.admit(&trust, &r("a")), Admit::Pin));
        assert!(matches!(tools.admit(&trust, &r("")), Admit::Rollback));
        // and through the light client, signature and all
        let mut w = Light::new();
        assert_eq!(w.register(&r("")), Outcome::Pinned);
        assert_eq!(w.register(&r("a")), Outcome::Pinned);
        assert_eq!(w.register(&r("")), Outcome::Rollback);
    }

    #[test]
    fn light_client_revocation_is_a_dead_end() {
        revocation_is_a_dead_end(&mut Light::new());
    }

    #[test]
    fn a_revoked_registration_records_nothing() {
        // one history seen with a revoked and then with a clean trust store: the
        // registrations under revocation left no trace (else "b" would now be a rollback)
        let mut revoked = TrustStore::new();
        revoked.revoke(&server_id(S1));
        let clean = TrustStore::new();
        let mut tools = ToolHistory::default();
        let admit = |tools: &mut ToolHistory, trust: &TrustStore, h: &str| {
            tools.admit(trust, &record(S1, "t", h))
        };
        assert!(matches!(admit(&mut tools, &clean, "a"), Admit::Pin));
        assert!(matches!(admit(&mut tools, &clean, "b"), Admit::Pin));
        assert!(matches!(admit(&mut tools, &revoked, "c"), Admit::Revoked));
        assert!(matches!(admit(&mut tools, &revoked, "a"), Admit::Revoked));
        assert!(matches!(admit(&mut tools, &clean, "b"), Admit::Pin));
        assert!(matches!(admit(&mut tools, &clean, "a"), Admit::Rollback));
        assert!(matches!(admit(&mut tools, &clean, "c"), Admit::Pin));
    }

    #[test]
    fn pin_receives_the_registered_triple() {
        let mut w = Light::new();
        let r = record(S1, "t", "a");
        let chain = Chain::new((1..=4).map(pk).collect(), keys()).unwrap();
        let mut b = crate::chain::propose(&chain, 1, vec![Tx::RegisterTool(r.clone())]).unwrap();
        b.header.height = 5;
        b.votes = (0..3)
            .map(|i| crate::block::sign_vote(&key(i as u8 + 1), i, &b.header).unwrap())
            .collect();
        let mut pins = Vec::new();
        w.c.ingest(
            &LightProof::new(&b, 0).unwrap(),
            &mut w.ts,
            &mut |s, n, h| pins.push((s.to_string(), n.to_string(), h.to_string())),
        )
        .unwrap();
        assert_eq!(pins, [(r.server_id, r.name, r.def_hash)]);
    }

    #[test]
    fn equivocation_latch_wins_over_rollback() {
        let mut w = Light::new();
        assert_eq!(w.ingest(11, register(S1, "t", "a")), (Ok(()), 1));
        assert_eq!(w.ingest(12, register(S1, "t", "b")), (Ok(()), 1));
        // a different final header at height 12 latches the client
        let (latched, pins) = w.ingest(12, register(S1, "u", "x"));
        assert_eq!(pins, 0);
        let Err(LightError::Equivocation(evidence)) = latched else {
            panic!("{latched:?}")
        };
        // a rollback proof at a fresh height returns the latched evidence, not Rollback
        assert_eq!(
            w.ingest(13, register(S1, "t", "a")),
            (Err(LightError::Equivocation(evidence)), 0)
        );
        assert_eq!(w.c.processed_height, 12);
    }

    #[test]
    fn rollback_at_a_height_with_another_final_header_is_equivocation() {
        // the rollback tx in a different block at the current height: two final headers
        // at one height is the stronger finding, and the client latches on it
        let mut w = Light::new();
        assert_eq!(w.ingest(11, register(S1, "t", "a")), (Ok(()), 1));
        assert_eq!(w.ingest(12, register(S1, "t", "b")), (Ok(()), 1));
        let (r, pins) = w.ingest(12, register(S1, "t", "a"));
        assert!(matches!(r, Err(LightError::Equivocation(_))), "{r:?}");
        assert_eq!(pins, 0);
    }

    #[test]
    fn rollback_at_a_stale_height_is_stale_height() {
        // StaleHeight is checked first; that is safe because it applies nothing either,
        // and the replaced definition gets no pin in both cases
        let mut w = Light::new();
        assert_eq!(w.ingest(11, register(S1, "t", "a")), (Ok(()), 1));
        assert_eq!(w.ingest(12, register(S1, "t", "b")), (Ok(()), 1));
        for h in [3, 10, 11] {
            let stale = LightError::StaleHeight {
                height: h,
                processed: 12,
            };
            assert_eq!(w.ingest(h, register(S1, "t", "a")), (Err(stale), 0), "{h}");
        }
        // one above the processed height the rule itself answers
        assert_eq!(
            w.ingest(13, register(S1, "t", "a")).0,
            Err(LightError::Rollback {
                server_id: server_id(S1),
                name: "t".into()
            })
        );
        // and B is still current
        assert_eq!(w.ingest(14, register(S1, "t", "b")), (Ok(()), 1));
    }

    #[test]
    fn rollback_changes_no_client_state() {
        let mut w = Light::new();
        let anchor = Tx::new_anchor("log", 0, 4, "ab", &key(51)).unwrap();
        assert_eq!(w.ingest(10, anchor), (Ok(()), 0));
        assert_eq!(w.ingest(11, register(S1, "t", "a")), (Ok(()), 1));
        assert_eq!(w.ingest(12, register(S1, "t", "b")), (Ok(()), 1));
        let processed = w.c.processed_height;
        let anchors = w.c.anchors.clone();
        let accepted = w.c.accepted.clone();
        let tools = format!("{:?}", w.c.tools);

        let (r, pins) = w.ingest(20, register(S1, "t", "a"));
        assert!(matches!(r, Err(LightError::Rollback { .. })), "{r:?}");
        assert_eq!(pins, 0);
        assert_eq!(w.c.processed_height, processed);
        assert_eq!(w.c.anchors, anchors);
        assert_eq!(format!("{:?}", w.c.tools), tools);
        assert!(!w.ts.is_revoked(&server_id(S1)));
        assert!(w.c.equivocation.is_none());
        // `accepted` keeps the final header at 20, as for every other post-finality check
        // failure (NotIncluded, BadTx, AnchorGap): it feeds equivocation detection only
        let mut grown = accepted.clone();
        grown.insert(20, w.c.accepted[&20].clone());
        assert_eq!(w.c.accepted, grown);
        // heights between the processed one and 20 are still open, B is still current
        assert_eq!(w.ingest(13, register(S1, "t", "b")), (Ok(()), 1));
    }
}

#[cfg(test)]
mod anchor_tests {
    use super::rollback_rules::*;
    use super::*;

    fn anchor(first_seq: u64, last_seq: u64, root: &str) -> Anchor {
        Anchor {
            first_seq,
            last_seq,
            root: root.into(),
        }
    }

    #[test]
    fn from_tx_reads_only_anchor_audit() {
        let tx = Tx::new_anchor("log", 3, 9, "cd", &key(51)).unwrap();
        assert_eq!(
            Anchor::from_tx(&tx),
            Some(("log".to_string(), anchor(3, 9, "cd")))
        );
        assert_eq!(Anchor::from_tx(&revoke("x")), None);
    }

    #[test]
    fn check_anchor_returns_the_typed_gap() {
        let mut anchors = HashMap::new();
        assert_eq!(check_anchor(&anchors, "log", &anchor(7, 8, "a")), Ok(()));
        anchors.insert("log".to_string(), anchor(0, 4, "a"));
        // an exact repeat and the next range pass
        assert_eq!(check_anchor(&anchors, "log", &anchor(0, 4, "a")), Ok(()));
        assert_eq!(check_anchor(&anchors, "log", &anchor(5, 9, "b")), Ok(()));
        // a different root for the same range, and a gap, name the expected start
        for new in [anchor(0, 4, "b"), anchor(6, 9, "b")] {
            assert_eq!(
                check_anchor(&anchors, "log", &new),
                Err(AnchorGap {
                    log_id: "log".into(),
                    first_seq: new.first_seq,
                    expected: 5
                })
            );
        }
        // another log is independent
        assert_eq!(check_anchor(&anchors, "other", &anchor(9, 9, "a")), Ok(()));
        // after u64::MAX nothing can follow: expected saturates
        anchors.insert("log".to_string(), anchor(0, u64::MAX, "a"));
        assert_eq!(
            check_anchor(&anchors, "log", &anchor(0, 0, "b")),
            Err(AnchorGap {
                log_id: "log".into(),
                first_seq: 0,
                expected: u64::MAX
            })
        );
    }
}
