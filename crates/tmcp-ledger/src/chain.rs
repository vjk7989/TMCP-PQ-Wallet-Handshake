//! Hash chain with a fixed validator set (ADR-008): safety only, no view change.

use crate::block::{sign_vote, tx_root, verify_vote, Block, Header, Vote};
use crate::tx::KeyLookup;
use std::collections::{BTreeMap, HashSet};
use thiserror::Error;
use tmcp_core::canon::{canon, sha256, to_hex};
use tmcp_core::crypto::SigningKey;

/// Why a block or a validator set is refused.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ChainError {
    /// `prev` is not the hash of the last block (or the genesis id).
    #[error("prev does not match the last block")]
    BadPrev,
    /// The height is not the last height + 1.
    #[error("height is not last + 1")]
    BadHeight,
    /// The proposer is not `height % N`.
    #[error("wrong proposer for this height")]
    BadProposer,
    /// `tx_root` does not match the transactions.
    #[error("tx_root does not match the transactions")]
    BadTxRoot,
    /// A transaction is invalid (or cannot be hashed).
    #[error("invalid transaction: {0}")]
    BadTx(tmcp_core::error::Error),
    /// The header cannot be hashed.
    #[error("header cannot be hashed")]
    BadHeader,
    /// N is not 3f + 1 or the keys are not distinct.
    #[error("validator set must be non-empty, of size 3f+1, with distinct keys")]
    BadValidatorSet,
    /// Fewer than a quorum of valid votes.
    #[error("not enough valid votes")]
    NotFinal,
}

/// The genesis validator set: N = 3f + 1 distinct public keys, indexed by position.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatorSet(Vec<[u8; 32]>);

impl ValidatorSet {
    /// N must be 3f + 1 (f >= 0) with distinct keys: only then do two quorums of
    /// 2f + 1 share at least f + 1 validators, so one honest validator.
    pub fn new(keys: Vec<[u8; 32]>) -> Result<Self, ChainError> {
        let distinct: HashSet<&[u8; 32]> = keys.iter().collect();
        if keys.is_empty() || !(keys.len() - 1).is_multiple_of(3) || distinct.len() != keys.len() {
            return Err(ChainError::BadValidatorSet);
        }
        Ok(Self(keys))
    }

    /// The public keys in index order.
    pub fn keys(&self) -> &[[u8; 32]] {
        &self.0
    }

    /// Number of validators N.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// True for the (unconstructible by `new`) empty set.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Votes needed: 2f + 1 where N = 3f + 1.
    pub fn quorum(&self) -> usize {
        2 * (self.0.len().saturating_sub(1) / 3) + 1
    }

    /// `prev` of the height-1 header: hex(H(canon([hex pk in index order]))), so a
    /// chain is bound to its validator set (ADR-008).
    pub fn genesis_prev(&self) -> Result<String, ChainError> {
        let pks: Vec<String> = self.0.iter().map(|pk| to_hex(pk)).collect();
        let v = serde_json::to_value(pks).map_err(|_| ChainError::BadHeader)?;
        let bytes = canon(&v).map_err(|_| ChainError::BadHeader)?;
        Ok(to_hex(&sha256(&bytes)))
    }

    /// The valid votes on `h`, one per distinct validator index (first valid one wins):
    /// index -> hex signature. A list longer than N cannot be an honest one (one vote
    /// per validator) and yields none, which bounds the signature checks per header at N.
    pub fn valid_votes(&self, h: &Header, votes: &[Vote]) -> BTreeMap<u32, String> {
        let mut valid = BTreeMap::new();
        if votes.len() > self.0.len() {
            return valid;
        }
        for (idx, sig) in votes {
            if let Some(pk) = self.0.get(*idx as usize) {
                if !valid.contains_key(idx) && verify_vote(pk, h, sig).is_ok() {
                    valid.insert(*idx, sig.clone());
                }
            }
        }
        valid
    }
}

/// The chain of final blocks over a fixed validator set (ADR-008).
#[derive(Debug)]
pub struct Chain {
    /// Genesis validator set.
    validators: ValidatorSet,
    /// Keys of tx signers (servers, issuers, loggers), fixed at genesis.
    keys: KeyLookup,
    blocks: Vec<Block>,
}

impl Chain {
    /// An empty chain over `validators` (see [`ValidatorSet::new`]) and the tx signer keys.
    ///
    /// # Errors
    /// [`ChainError::BadValidatorSet`] unless N is 3f + 1 with distinct keys.
    pub fn new(validators: Vec<[u8; 32]>, keys: KeyLookup) -> Result<Self, ChainError> {
        Ok(Self {
            validators: ValidatorSet::new(validators)?,
            keys,
            blocks: Vec::new(),
        })
    }

    /// The genesis validator set.
    pub fn validators(&self) -> &ValidatorSet {
        &self.validators
    }

    /// The tx signer keys fixed at genesis.
    pub fn keys(&self) -> &KeyLookup {
        &self.keys
    }

    /// The final blocks, oldest first.
    pub fn blocks(&self) -> &[Block] {
        &self.blocks
    }

    /// Height of the last final block (0 before the first).
    pub fn height(&self) -> u64 {
        self.blocks.last().map_or(0, |b| b.header.height)
    }

    fn tip_hash(&self) -> Result<String, ChainError> {
        match self.blocks.last() {
            None => self.validators.genesis_prev(),
            Some(b) => b.header.hash().map_err(|_| ChainError::BadHeader),
        }
    }

    /// Everything an honest validator checks before it votes (votes themselves excluded).
    pub fn check_block(&self, b: &Block) -> Result<(), ChainError> {
        let h = &b.header;
        if h.prev != self.tip_hash()? {
            return Err(ChainError::BadPrev);
        }
        if h.height != self.height() + 1 {
            return Err(ChainError::BadHeight);
        }
        if self.validators.is_empty()
            || u64::from(h.proposer) != h.height % self.validators.len() as u64
        {
            return Err(ChainError::BadProposer);
        }
        if h.tx_root != tx_root(&b.txs).map_err(ChainError::BadTx)? {
            return Err(ChainError::BadTxRoot);
        }
        b.txs
            .iter()
            .try_for_each(|t| t.verify(&self.keys))
            .map_err(ChainError::BadTx)
    }

    /// Final: at least 2f + 1 distinct validators with a valid vote on the header.
    pub fn is_final(&self, b: &Block) -> bool {
        self.validators.valid_votes(&b.header, &b.votes).len() >= self.validators.quorum()
    }

    /// Append a block that passes [`Chain::check_block`] and is final.
    ///
    /// # Errors
    /// The failing check, or [`ChainError::NotFinal`].
    pub fn append(&mut self, b: Block) -> Result<(), ChainError> {
        self.check_block(&b)?;
        if !self.is_final(&b) {
            return Err(ChainError::NotFinal);
        }
        self.blocks.push(b);
        Ok(())
    }
}

/// An honest validator: signs at most one header per height.
pub struct Validator {
    idx: u32,
    key: SigningKey,
    last_signed: u64,
}

impl Validator {
    /// The validator at index `idx` of the genesis set, signing with `key`.
    pub fn new(idx: u32, key: SigningKey) -> Self {
        Self {
            idx,
            key,
            last_signed: 0,
        }
    }

    /// `None` if the block fails any check or this validator already signed at that height.
    pub fn vote(&mut self, b: &Block, chain: &Chain) -> Option<Vote> {
        chain.check_block(b).ok()?;
        if b.header.height <= self.last_signed {
            return None;
        }
        let v = sign_vote(&self.key, self.idx, &b.header).ok()?;
        self.last_signed = b.header.height;
        Some(v)
    }
}

/// Build the next block on `chain` for its proposer (test and harness helper).
pub fn propose(chain: &Chain, ts: u64, txs: Vec<crate::tx::Tx>) -> Result<Block, ChainError> {
    let height = chain.height() + 1;
    Ok(Block {
        header: Header {
            height,
            prev: chain.tip_hash()?,
            ts,
            proposer: (height % chain.validators.len() as u64) as u32,
            tx_root: tx_root(&txs).map_err(ChainError::BadTx)?,
        },
        txs,
        votes: Vec::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tx::Tx;
    use tmcp_core::canon::id_of;
    use tmcp_core::cert::{OutputLevel, Risk, ToolRecord};

    fn setup(n: u8) -> (Chain, Vec<Validator>) {
        let vals: Vec<Validator> = (0..n)
            .map(|i| Validator::new(u32::from(i), SigningKey::from_bytes(&[i + 10; 32])))
            .collect();
        let pks = vals
            .iter()
            .map(|v| v.key.verifying_key().to_bytes())
            .collect();
        let mut keys = KeyLookup::new();
        keys.issuers.insert(
            "ca".into(),
            SigningKey::from_bytes(&[1; 32]).verifying_key().to_bytes(),
        );
        let srv = SigningKey::from_bytes(&[3; 32]).verifying_key().to_bytes();
        keys.servers.insert(id_of(&srv), srv);
        (Chain::new(pks, keys).unwrap(), vals)
    }

    fn revoke(subject: &str) -> Tx {
        Tx::new_revoke(subject, "ca", "r", &SigningKey::from_bytes(&[1; 32])).unwrap()
    }

    fn f_of(n: u8) -> usize {
        usize::from(n - 1) / 3
    }

    fn votes_from(chain: &Chain, vals: &mut [Validator], b: &Block, count: usize) -> Vec<Vote> {
        vals.iter_mut()
            .take(count)
            .filter_map(|v| v.vote(b, chain))
            .collect()
    }

    #[test]
    fn quorum_is_2f_plus_1() {
        for n in [4u8, 7] {
            let (c, _) = setup(n);
            assert_eq!(c.validators.quorum(), 2 * f_of(n) + 1);
        }
    }

    #[test]
    fn two_f_not_final_two_f_plus_one_final() {
        for n in [4u8, 7] {
            let (mut chain, mut vals) = setup(n);
            let mut b = propose(&chain, 1, vec![revoke("s")]).unwrap();
            let all = votes_from(&chain, &mut vals, &b, usize::from(n));
            b.votes = all[..2 * f_of(n)].to_vec();
            assert!(!chain.is_final(&b));
            assert_eq!(chain.append(b.clone()), Err(ChainError::NotFinal));
            b.votes = all[..2 * f_of(n) + 1].to_vec();
            assert!(chain.is_final(&b));
            chain.append(b).unwrap();
            assert_eq!(chain.height(), 1);
        }
    }

    #[test]
    fn duplicates_count_once_and_outsiders_and_bad_sigs_ignored() {
        let (chain, mut vals) = setup(4);
        let mut b = propose(&chain, 1, vec![]).unwrap();
        let v0 = vals[0].vote(&b, &chain).unwrap();
        let v1 = vals[1].vote(&b, &chain).unwrap();
        // 2 distinct + duplicates of v0 (a list never exceeds N = 4 entries)
        b.votes = vec![v0.clone(), v0.clone(), v0.clone(), v1.clone()];
        assert!(!chain.is_final(&b));
        let not_final = |extra: Vec<Vote>| {
            let mut c = b.clone();
            c.votes = vec![v0.clone(), v1.clone()];
            c.votes.extend(extra);
            assert!(!chain.is_final(&c));
        };
        // non-validator (index 9) with a valid signature by an unknown key, and the
        // rogue claiming a validator's index with its own key
        let rogue = SigningKey::from_bytes(&[99; 32]);
        not_final(vec![
            sign_vote(&rogue, 9, &b.header).unwrap(),
            sign_vote(&rogue, 2, &b.header).unwrap(),
        ]);
        // garbage signatures
        not_final(vec![(3, "00".repeat(64)), (3, "zz".into())]);
        // third honest vote makes it final, garbage beside it is ignored
        let v2 = vals[2].vote(&b, &chain).unwrap();
        b.votes = vec![v0, v1, v2, (3, "zz".into())];
        assert!(chain.is_final(&b));
    }

    #[test]
    fn vote_for_a_different_header_does_not_count() {
        let (chain, mut vals) = setup(4);
        let a = propose(&chain, 1, vec![]).unwrap();
        let mut other = a.clone();
        other.header.ts = 2;
        let mut b = a.clone();
        b.votes = votes_from(&chain, &mut vals, &other, 4);
        assert!(!chain.is_final(&b));
    }

    #[test]
    fn honest_validator_signs_one_header_per_height() {
        let (chain, mut vals) = setup(4);
        let a = propose(&chain, 1, vec![]).unwrap();
        let b = propose(&chain, 2, vec![]).unwrap();
        assert!(vals[0].vote(&a, &chain).is_some());
        assert!(vals[0].vote(&b, &chain).is_none());
        assert!(vals[0].vote(&a, &chain).is_none());
        assert!(vals[1].vote(&b, &chain).is_some());
    }

    #[test]
    fn byzantine_double_signers_cannot_finalise_two_blocks() {
        for n in [4u8, 7] {
            let f = f_of(n);
            let honest = usize::from(n) - f;
            let (chain, vals) = setup(n);
            let a = propose(&chain, 1, vec![]).unwrap();
            let b = propose(&chain, 2, vec![]).unwrap();
            // every way the honest validators can split their first-seen block
            for mask in 0u32..(1 << honest) {
                let (mut va, mut vb) = (a.clone(), b.clone());
                for (k, i) in (f..usize::from(n)).enumerate() {
                    let mut v = Validator::new(vals[i].idx, vals[i].key.clone());
                    let (first, second) = if mask >> k & 1 == 0 {
                        (&a, &b)
                    } else {
                        (&b, &a)
                    };
                    let got = v.vote(first, &chain).unwrap();
                    assert!(v.vote(second, &chain).is_none());
                    if mask >> k & 1 == 0 {
                        va.votes.push(got);
                    } else {
                        vb.votes.push(got);
                    }
                }
                for v in &vals[..f] {
                    va.votes.push(sign_vote(&v.key, v.idx, &a.header).unwrap());
                    vb.votes.push(sign_vote(&v.key, v.idx, &b.header).unwrap());
                }
                assert!(
                    !(chain.is_final(&va) && chain.is_final(&vb)),
                    "n={n} mask={mask}"
                );
            }
        }
    }

    #[test]
    fn invalid_tx_is_refused_and_not_appendable() {
        let (mut chain, mut vals) = setup(4);
        // signed by the wrong key
        let bad = Tx::new_revoke("s", "ca", "r", &SigningKey::from_bytes(&[2; 32])).unwrap();
        let mut b = propose(&chain, 1, vec![revoke("ok"), bad]).unwrap();
        for v in vals.iter_mut() {
            assert!(v.vote(&b, &chain).is_none());
        }
        // byzantine quorum signs it anyway: append still refuses
        b.votes = (0..4)
            .map(|i| sign_vote(&vals[i].key, i as u32, &b.header).unwrap())
            .collect();
        assert!(matches!(chain.append(b), Err(ChainError::BadTx(_))));
        // unknown signer
        let unknown =
            Tx::new_revoke("s", "nobody", "r", &SigningKey::from_bytes(&[1; 32])).unwrap();
        let b2 = propose(&chain, 1, vec![unknown]).unwrap();
        assert!(vals[0].vote(&b2, &chain).is_none());
    }

    #[test]
    fn tool_registration_needs_server_key() {
        let (chain, mut vals) = setup(4);
        let sk = SigningKey::from_bytes(&[3; 32]);
        let mut r = ToolRecord {
            server_id: id_of(&sk.verifying_key().to_bytes()),
            name: "t".into(),
            version: "1".into(),
            def_hash: "00".repeat(32),
            output_level: OutputLevel::Secret,
            risk: Risk::High,
            sig: String::new(),
        };
        r.sign(&sk).unwrap();
        let b = propose(&chain, 1, vec![Tx::RegisterTool(r.clone())]).unwrap();
        assert!(vals[0].vote(&b, &chain).is_some());
        r.risk = Risk::Low;
        let b = propose(&chain, 1, vec![Tx::RegisterTool(r)]).unwrap();
        assert!(vals[1].vote(&b, &chain).is_none());
    }

    #[test]
    fn wrong_proposer_prev_height_txroot_refused() {
        let (chain, mut vals) = setup(4);
        let good = propose(&chain, 1, vec![revoke("s")]).unwrap();
        assert!(chain.check_block(&good).is_ok());
        let mut b = good.clone();
        b.header.proposer = 0;
        assert_eq!(chain.check_block(&b), Err(ChainError::BadProposer));
        let mut b = good.clone();
        b.header.prev = "11".repeat(32);
        assert_eq!(chain.check_block(&b), Err(ChainError::BadPrev));
        let mut b = good.clone();
        b.header.height = 2;
        b.header.proposer = 2;
        assert_eq!(chain.check_block(&b), Err(ChainError::BadHeight));
        let mut b = good.clone();
        b.header.tx_root = "22".repeat(32);
        assert_eq!(chain.check_block(&b), Err(ChainError::BadTxRoot));
        let mut b = good.clone();
        b.txs.push(revoke("extra"));
        assert_eq!(chain.check_block(&b), Err(ChainError::BadTxRoot));
        let mut b = good;
        b.header.proposer = 0;
        assert!(vals[0].vote(&b, &chain).is_none());
    }

    #[test]
    fn empty_blocks_chain_up() {
        let (mut chain, mut vals) = setup(4);
        for h in 1..=5u64 {
            let mut b = propose(&chain, h, vec![]).unwrap();
            b.votes = votes_from(&chain, &mut vals, &b, 4);
            chain.append(b).unwrap();
            assert_eq!(chain.height(), h);
        }
        // a block that skips back to an old prev is refused
        let mut stale = propose(&chain, 9, vec![]).unwrap();
        stale.header.prev = chain.blocks[2].header.hash().unwrap();
        assert_eq!(chain.check_block(&stale), Err(ChainError::BadPrev));
    }

    #[test]
    fn genesis_validator_set_checks() {
        let pk = |i: u8| {
            SigningKey::from_bytes(&[i + 10; 32])
                .verifying_key()
                .to_bytes()
        };
        for n in [0u8, 2, 3, 5, 6, 8] {
            let pks: Vec<[u8; 32]> = (0..n).map(pk).collect();
            assert_eq!(
                Chain::new(pks, KeyLookup::new()).unwrap_err(),
                ChainError::BadValidatorSet,
                "n={n}"
            );
        }
        for n in [1u8, 4, 7] {
            let pks: Vec<[u8; 32]> = (0..n).map(pk).collect();
            assert!(Chain::new(pks, KeyLookup::new()).is_ok(), "n={n}");
        }
        // duplicate key: four slots but three distinct keys
        let dup = vec![pk(0), pk(1), pk(2), pk(2)];
        assert_eq!(
            Chain::new(dup, KeyLookup::new()).unwrap_err(),
            ChainError::BadValidatorSet
        );
    }

    #[test]
    fn empty_validator_set_refuses() {
        // Chain::new rejects N = 0, so build the degenerate chain directly
        let chain = Chain {
            validators: ValidatorSet(vec![]),
            keys: KeyLookup::new(),
            blocks: vec![],
        };
        let b = Block {
            header: Header {
                height: 1,
                prev: chain.validators.genesis_prev().unwrap(),
                ts: 0,
                proposer: 0,
                tx_root: tx_root(&[]).unwrap(),
            },
            txs: vec![],
            votes: vec![],
        };
        assert_eq!(chain.check_block(&b), Err(ChainError::BadProposer));
    }
}

#[cfg(test)]
mod edge_tests {
    use super::*;
    use crate::tx::Tx;

    fn setup(n: u8) -> (Chain, Vec<Validator>) {
        let vals: Vec<Validator> = (0..n)
            .map(|i| Validator::new(u32::from(i), SigningKey::from_bytes(&[i + 10; 32])))
            .collect();
        let pks = vals
            .iter()
            .map(|v| v.key.verifying_key().to_bytes())
            .collect();
        let mut keys = KeyLookup::new();
        keys.issuers.insert(
            "ca".into(),
            SigningKey::from_bytes(&[1; 32]).verifying_key().to_bytes(),
        );
        (Chain::new(pks, keys).unwrap(), vals)
    }

    fn revoke(subject: &str) -> Tx {
        Tx::new_revoke(subject, "ca", "r", &SigningKey::from_bytes(&[1; 32])).unwrap()
    }

    fn all_votes(chain: &Chain, vals: &mut [Validator], b: &Block) -> Vec<Vote> {
        vals.iter_mut().filter_map(|v| v.vote(b, chain)).collect()
    }

    fn sign_all(vals: &[Validator], h: &Header) -> Vec<Vote> {
        vals.iter()
            .map(|v| sign_vote(&v.key, v.idx, h).unwrap())
            .collect()
    }

    fn finalise(chain: &mut Chain, vals: &mut [Validator], ts: u64, txs: Vec<Tx>) -> Block {
        let mut b = propose(chain, ts, txs).unwrap();
        b.votes = all_votes(chain, vals, &b);
        chain.append(b.clone()).unwrap();
        b
    }

    /// f = floor((n-1)/3) Byzantine validators (indices 0..f) sign both headers at
    /// height 1; every honest validator signs only the first header it sees.
    /// Validators are symmetric, so only how many honest ones see A first matters.
    /// Returns that count when both blocks end up final, if any.
    fn double_final_split(n: u8) -> Option<usize> {
        let f = usize::from(n - 1) / 3;
        let honest = usize::from(n) - f;
        let (chain, vals) = setup(n);
        let a = propose(&chain, 1, vec![]).unwrap();
        let b = propose(&chain, 2, vec![]).unwrap();
        assert_ne!(a.header, b.header);
        for to_a_count in 0..=honest {
            let (mut va, mut vb) = (a.clone(), b.clone());
            for (k, i) in (f..usize::from(n)).enumerate() {
                let mut v = Validator::new(vals[i].idx, vals[i].key.clone());
                let to_a = k < to_a_count;
                let (first, second) = if to_a { (&a, &b) } else { (&b, &a) };
                let got = v
                    .vote(first, &chain)
                    .expect("honest votes for a valid block");
                assert!(v.vote(second, &chain).is_none());
                if to_a {
                    va.votes.push(got);
                } else {
                    vb.votes.push(got);
                }
            }
            for v in &vals[..f] {
                // Byzantine: really sign both conflicting headers
                let sa = sign_vote(&v.key, v.idx, &a.header).unwrap();
                let sb = sign_vote(&v.key, v.idx, &b.header).unwrap();
                let pk = &chain.validators.keys()[v.idx as usize];
                assert!(verify_vote(pk, &a.header, &sa.1).is_ok());
                assert!(verify_vote(pk, &b.header, &sb.1).is_ok());
                va.votes.push(sa);
                vb.votes.push(sb);
            }
            if chain.is_final(&va) && chain.is_final(&vb) {
                return Some(to_a_count);
            }
        }
        None
    }

    #[test]
    fn quorum_values_for_3f_plus_1() {
        for (n, q) in [(1u8, 1usize), (4, 3), (7, 5), (10, 7), (13, 9)] {
            assert_eq!(setup(n).0.validators.quorum(), q, "n={n}");
        }
        let empty = Chain {
            validators: ValidatorSet(vec![]),
            keys: KeyLookup::new(),
            blocks: vec![],
        };
        assert_eq!(empty.validators.quorum(), 1);
    }

    #[test]
    fn single_validator_chain_finalises_with_one_vote() {
        let (mut chain, mut vals) = setup(1);
        for h in 1..=3u64 {
            let mut b = propose(&chain, h, vec![]).unwrap();
            assert_eq!(b.header.proposer, 0);
            assert!(!chain.is_final(&b));
            assert_eq!(chain.append(b.clone()), Err(ChainError::NotFinal));
            b.votes = all_votes(&chain, &mut vals, &b);
            assert_eq!(b.votes.len(), 1);
            chain.append(b).unwrap();
            assert_eq!(chain.height(), h);
        }
    }

    #[test]
    fn exactly_2f_vs_2f_plus_1_for_n10() {
        let (mut chain, mut vals) = setup(10);
        let mut b = propose(&chain, 1, vec![revoke("s")]).unwrap();
        let all = all_votes(&chain, &mut vals, &b);
        assert_eq!(all.len(), 10);
        b.votes = all[..6].to_vec();
        assert!(!chain.is_final(&b));
        b.votes = all[..7].to_vec();
        assert!(chain.is_final(&b));
        // vote order does not matter
        b.votes = all[3..].iter().rev().cloned().collect();
        assert!(chain.is_final(&b));
        chain.append(b).unwrap();
    }

    #[test]
    fn byzantine_safety_for_valid_3f_plus_1_sets() {
        for n in [1u8, 4, 7, 10] {
            assert_eq!(double_final_split(n), None, "n={n}");
        }
    }

    /// Spec 8 fixes N = 3f+1. For N = 2, 3, 5, 6 two quorums would not intersect in
    /// f+1 validators and two blocks could both become final, so `Chain::new`
    /// rejects such sets at genesis (G1-f1).
    #[test]
    fn byzantine_safety_for_non_3f_plus_1_sets() {
        for n in [2u8, 3, 5, 6] {
            let pks: Vec<[u8; 32]> = (0..n)
                .map(|i| {
                    SigningKey::from_bytes(&[i + 10; 32])
                        .verifying_key()
                        .to_bytes()
                })
                .collect();
            assert_eq!(
                Chain::new(pks, KeyLookup::new()).unwrap_err(),
                ChainError::BadValidatorSet,
                "n={n}"
            );
        }
    }

    #[test]
    fn vote_with_index_i_and_signature_of_j_is_ignored() {
        let (chain, vals) = setup(4);
        let mut b = propose(&chain, 1, vec![]).unwrap();
        b.votes = vec![
            sign_vote(&vals[1].key, 0, &b.header).unwrap(),
            sign_vote(&vals[2].key, 3, &b.header).unwrap(),
            sign_vote(&vals[3].key, 2, &b.header).unwrap(),
        ];
        assert!(!chain.is_final(&b));
        b.votes = vec![
            sign_vote(&vals[1].key, 1, &b.header).unwrap(),
            sign_vote(&vals[2].key, 2, &b.header).unwrap(),
            sign_vote(&vals[3].key, 3, &b.header).unwrap(),
        ];
        assert!(chain.is_final(&b));
    }

    #[test]
    fn vote_index_out_of_range_is_ignored_without_panic() {
        let (chain, vals) = setup(4);
        let mut b = propose(&chain, 1, vec![]).unwrap();
        b.votes = vec![
            sign_vote(&vals[0].key, 4, &b.header).unwrap(),
            sign_vote(&vals[1].key, u32::MAX, &b.header).unwrap(),
            sign_vote(&vals[2].key, 2, &b.header).unwrap(),
            sign_vote(&vals[3].key, 3, &b.header).unwrap(),
        ];
        assert!(!chain.is_final(&b));
        b.votes[0] = sign_vote(&vals[0].key, 0, &b.header).unwrap();
        b.votes[1] = sign_vote(&vals[1].key, 1, &b.header).unwrap();
        assert!(chain.is_final(&b));
    }

    #[test]
    fn no_votes_and_empty_signature_strings_not_final() {
        let (chain, _) = setup(4);
        let mut b = propose(&chain, 1, vec![]).unwrap();
        assert!(!chain.is_final(&b));
        b.votes = vec![(0, String::new()), (1, String::new()), (2, String::new())];
        assert!(!chain.is_final(&b));
    }

    #[test]
    fn vote_over_header_differing_only_in_ts_does_not_count() {
        let (chain, mut vals) = setup(4);
        let a = propose(&chain, 1, vec![]).unwrap();
        let other = propose(&chain, 2, vec![]).unwrap();
        let mut b = a.clone();
        b.votes = all_votes(&chain, &mut vals, &other);
        assert_eq!(b.votes.len(), 4);
        assert!(!chain.is_final(&b));
    }

    #[test]
    fn tx_order_changes_tx_root_and_votes_do_not_transfer() {
        let (chain, mut vals) = setup(4);
        let (x, y) = (revoke("x"), revoke("y"));
        assert_ne!(
            tx_root(&[x.clone(), y.clone()]).unwrap(),
            tx_root(&[y.clone(), x.clone()]).unwrap()
        );
        let a = propose(&chain, 1, vec![x.clone(), y.clone()]).unwrap();
        // reorder the body under the same header: refused
        let mut swapped = a.clone();
        swapped.txs = vec![y.clone(), x.clone()];
        assert_eq!(chain.check_block(&swapped), Err(ChainError::BadTxRoot));
        // a properly built reordered block: votes for `a` do not count for it
        let mut b = propose(&chain, 1, vec![y, x]).unwrap();
        b.votes = all_votes(&chain, &mut vals, &a);
        assert!(!chain.is_final(&b));
    }

    #[test]
    fn duplicate_tx_in_one_block_is_accepted() {
        // documents current behaviour: no per-block dedup of identical txs
        let (mut chain, mut vals) = setup(4);
        let t = revoke("s");
        assert_ne!(
            tx_root(std::slice::from_ref(&t)).unwrap(),
            tx_root(&[t.clone(), t.clone()]).unwrap()
        );
        let b = finalise(&mut chain, &mut vals, 1, vec![t.clone(), t]);
        assert_eq!(b.txs.len(), 2);
        assert_eq!(chain.height(), 1);
    }

    #[test]
    fn appending_the_same_final_block_twice_is_refused() {
        let (mut chain, mut vals) = setup(4);
        let b = finalise(&mut chain, &mut vals, 1, vec![]);
        assert_eq!(chain.append(b), Err(ChainError::BadPrev));
        assert_eq!(chain.height(), 1);
        assert_eq!(chain.blocks.len(), 1);
    }

    #[test]
    fn block_h_plus_2_before_h_plus_1_is_refused() {
        let (mut chain, vals) = setup(4);
        let b1 = propose(&chain, 1, vec![]).unwrap();
        // b2 chains on the not-yet-final b1
        let mut b2 = Block {
            header: Header {
                height: 2,
                prev: b1.header.hash().unwrap(),
                ts: 2,
                proposer: 2,
                tx_root: tx_root(&[]).unwrap(),
            },
            txs: vec![],
            votes: vec![],
        };
        b2.votes = sign_all(&vals, &b2.header);
        assert!(chain.is_final(&b2));
        assert_eq!(chain.append(b2.clone()), Err(ChainError::BadPrev));
        // right prev for an empty chain but height 2: BadHeight
        b2.header.prev = chain.validators.genesis_prev().unwrap();
        assert_eq!(chain.check_block(&b2), Err(ChainError::BadHeight));
        assert_eq!(chain.height(), 0);
    }

    #[test]
    fn prev_pointing_at_a_non_final_sibling_is_refused() {
        let (mut chain, mut vals) = setup(4);
        finalise(&mut chain, &mut vals, 1, vec![]);
        // a competing height-2 block that never got final
        let side = propose(&chain, 99, vec![]).unwrap();
        let mut b = propose(&chain, 3, vec![]).unwrap();
        b.header.height = 3;
        b.header.proposer = 3;
        b.header.prev = side.header.hash().unwrap();
        assert_eq!(chain.check_block(&b), Err(ChainError::BadPrev));
    }

    #[test]
    fn honest_validator_refuses_lower_height_after_signing_higher() {
        let (mut chain, mut vals) = setup(4);
        let fresh = Chain::new(chain.validators.keys().to_vec(), chain.keys.clone()).unwrap();
        finalise(&mut chain, &mut vals[1..], 1, vec![]);
        assert_eq!(chain.height(), 1);
        // validator 0 signs height 2
        let b2 = propose(&chain, 2, vec![]).unwrap();
        assert!(vals[0].vote(&b2, &chain).is_some());
        // then is shown a height-1 block that is valid on a fresh view
        let b1 = propose(&fresh, 7, vec![]).unwrap();
        assert!(fresh.check_block(&b1).is_ok());
        assert!(vals[0].vote(&b1, &fresh).is_none());
        // and the same height-2 header again
        assert!(vals[0].vote(&b2, &chain).is_none());
    }

    #[test]
    fn validator_refused_block_does_not_consume_its_height() {
        let (chain, mut vals) = setup(4);
        let mut bad = propose(&chain, 1, vec![]).unwrap();
        bad.header.proposer = 3;
        assert!(vals[0].vote(&bad, &chain).is_none());
        let good = propose(&chain, 1, vec![]).unwrap();
        assert!(vals[0].vote(&good, &chain).is_some());
    }

    #[test]
    fn height_zero_and_extreme_values_do_not_panic() {
        let (chain, vals) = setup(4);
        let mk = |height: u64, proposer: u32, ts: u64| Block {
            header: Header {
                height,
                prev: chain.validators.genesis_prev().unwrap(),
                ts,
                proposer,
                tx_root: tx_root(&[]).unwrap(),
            },
            txs: vec![],
            votes: vec![],
        };
        assert_eq!(chain.check_block(&mk(0, 0, 0)), Err(ChainError::BadHeight));
        assert_eq!(
            chain.check_block(&mk(u64::MAX, (u64::MAX % 4) as u32, u64::MAX)),
            Err(ChainError::BadHeight)
        );
        let mut b = mk(1, u32::MAX, u64::MAX);
        assert_eq!(chain.check_block(&b), Err(ChainError::BadProposer));
        b.header.proposer = 1;
        assert!(chain.check_block(&b).is_ok());
        assert_eq!(b.header.hash().unwrap().len(), 64);
        b.votes = sign_all(&vals, &b.header);
        assert!(chain.is_final(&b));
        let mut v = Validator::new(0, vals[0].key.clone());
        assert!(v.vote(&mk(u64::MAX, 3, 0), &chain).is_none());
        assert!(v.vote(&b, &chain).is_some());
    }

    #[test]
    fn empty_key_lookup_allows_only_empty_blocks() {
        let (c, mut vals) = setup(4);
        let mut chain = Chain::new(c.validators.keys().to_vec(), KeyLookup::new()).unwrap();
        let b = propose(&chain, 1, vec![revoke("s")]).unwrap();
        assert!(matches!(chain.check_block(&b), Err(ChainError::BadTx(_))));
        assert!(vals[0].vote(&b, &chain).is_none());
        finalise(&mut chain, &mut vals, 1, vec![]);
        assert_eq!(chain.height(), 1);
    }

    #[test]
    fn vote_list_of_n_entries_counts_but_n_plus_1_yields_no_voters() {
        let (chain, vals) = setup(4);
        let h = propose(&chain, 0, vec![]).unwrap().header;
        let mut votes = sign_all(&vals, &h);
        assert_eq!(chain.validators.valid_votes(&h, &votes).len(), 4);
        votes.push(votes[0].clone());
        assert!(chain.validators.valid_votes(&h, &votes).is_empty());
        let b = Block {
            header: h,
            txs: vec![],
            votes,
        };
        assert!(!chain.is_final(&b));
    }

    #[test]
    fn genesis_prev_depends_on_the_validator_set() {
        let pk = |i: u8| SigningKey::from_bytes(&[i; 32]).verifying_key().to_bytes();
        let prev = |pks: Vec<[u8; 32]>| ValidatorSet::new(pks).unwrap().genesis_prev().unwrap();
        let base = prev(vec![pk(1), pk(2), pk(3), pk(4)]);
        assert_eq!(base.len(), 64);
        assert_eq!(base, prev(vec![pk(1), pk(2), pk(3), pk(4)]));
        assert_ne!(base, prev(vec![pk(1), pk(2), pk(3), pk(5)]));
        assert_ne!(base, prev(vec![pk(2), pk(1), pk(3), pk(4)]));
    }

    #[test]
    fn genesis_height_and_first_prev() {
        let (chain, _) = setup(4);
        assert_eq!(chain.height(), 0);
        let b = propose(&chain, 0, vec![]).unwrap();
        assert_eq!(b.header.height, 1);
        assert_eq!(b.header.prev, chain.validators.genesis_prev().unwrap());
        assert_eq!(b.header.proposer, 1);
    }

    #[test]
    fn proposer_rotates_height_mod_n() {
        let (mut chain, mut vals) = setup(7);
        for h in 1..=8u64 {
            let b = finalise(&mut chain, &mut vals, h, vec![]);
            assert_eq!(u64::from(b.header.proposer), h % 7);
        }
    }

    #[test]
    fn invalid_block_with_full_votes_is_not_appended() {
        let (mut chain, vals) = setup(4);
        let good = propose(&chain, 1, vec![revoke("s")]).unwrap();
        let mut wrong_prop = good.clone();
        wrong_prop.header.proposer = 2;
        wrong_prop.votes = sign_all(&vals, &wrong_prop.header);
        assert_eq!(chain.append(wrong_prop), Err(ChainError::BadProposer));
        let mut wrong_root = good;
        wrong_root.txs.clear();
        wrong_root.votes = sign_all(&vals, &wrong_root.header);
        assert_eq!(chain.append(wrong_root), Err(ChainError::BadTxRoot));
        assert_eq!(chain.height(), 0);
    }
}

#[cfg(test)]
mod fw1_10_tests {
    use super::*;
    use std::collections::BTreeSet;

    /// Validator i (0-based) has key seed i + 10.
    fn key(i: u32) -> SigningKey {
        SigningKey::from_bytes(&[i as u8 + 10; 32])
    }

    fn pks(n: u32) -> Vec<[u8; 32]> {
        (0..n).map(|i| key(i).verifying_key().to_bytes()).collect()
    }

    fn set(n: u32) -> ValidatorSet {
        ValidatorSet::new(pks(n)).unwrap()
    }

    fn chain(n: u32) -> Chain {
        Chain::new(pks(n), KeyLookup::new()).unwrap()
    }

    fn header(n: u32) -> Header {
        propose(&chain(n), 1, vec![]).unwrap().header
    }

    /// Vote by validator `signer` placed at index `idx`.
    fn sv(signer: u32, idx: u32, h: &Header) -> Vote {
        sign_vote(&key(signer), idx, h).unwrap()
    }

    fn ids(v: &[u32]) -> BTreeSet<u32> {
        v.iter().copied().collect()
    }

    /// Indices of the valid votes on `h`.
    fn voters(s: &ValidatorSet, h: &Header, votes: &[Vote]) -> BTreeSet<u32> {
        s.valid_votes(h, votes).into_keys().collect()
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn validator_set_new_accepts_only_non_empty_3f_plus_1_distinct() {
        assert_eq!(ValidatorSet::new(vec![]), Err(ChainError::BadValidatorSet));
        for n in [2u32, 3, 5, 6, 8, 9, 11] {
            assert_eq!(
                ValidatorSet::new(pks(n)),
                Err(ChainError::BadValidatorSet),
                "n={n}"
            );
        }
        for (n, q) in [(1u32, 1usize), (4, 3), (7, 5), (10, 7), (13, 9)] {
            let s = set(n);
            assert_eq!(s.len(), n as usize);
            assert_eq!(s.quorum(), q, "n={n}");
            assert_eq!(s.keys(), pks(n).as_slice());
        }
        // duplicate key in a set of valid size, at the ends and in the middle
        let mut v = pks(4);
        v[3] = v[0];
        assert_eq!(ValidatorSet::new(v), Err(ChainError::BadValidatorSet));
        let mut v = pks(4);
        v[2] = v[1];
        assert_eq!(ValidatorSet::new(v), Err(ChainError::BadValidatorSet));
        // Chain::new goes through the same check
        assert_eq!(
            Chain::new(pks(5), KeyLookup::new()).unwrap_err(),
            ChainError::BadValidatorSet
        );
    }

    #[test]
    fn valid_votes_vote_count_boundaries() {
        let s = set(4);
        let h = header(4);
        let all: Vec<Vote> = (0..4).map(|i| sv(i, i, &h)).collect();
        // 0 votes
        assert!(voters(&s, &h, &[]).is_empty());
        // quorum - 1, quorum, N
        assert_eq!(voters(&s, &h, &all[..2]), ids(&[0, 1]));
        assert_eq!(voters(&s, &h, &all[..3]), ids(&[0, 1, 2]));
        assert_eq!(voters(&s, &h, &all), ids(&[0, 1, 2, 3]));
        // N + 1 entries: no voters, even though every entry is valid or a duplicate
        let mut over = all.clone();
        over.push(all[0].clone());
        assert!(voters(&s, &h, &over).is_empty());
        // N + 1 with a garbage extra
        let mut over = all.clone();
        over.push((3, "zz".into()));
        assert!(voters(&s, &h, &over).is_empty());
        // quorum - 1 valid + garbage up to N entries
        let v = vec![
            all[0].clone(),
            all[1].clone(),
            (2, String::new()),
            (3, "00".repeat(64)),
        ];
        assert_eq!(voters(&s, &h, &v), ids(&[0, 1]));
    }

    #[test]
    fn valid_votes_index_at_and_past_n_ignored() {
        let s = set(4);
        let h = header(4);
        // index == N signed with a validator key and with a key outside the set
        let v = vec![
            sv(0, 4, &h),
            sv(9, 4, &h),
            sv(1, u32::MAX, &h),
            sv(3, 3, &h),
        ];
        assert_eq!(voters(&s, &h, &v), ids(&[3]));
        // index N - 1 is the last accepted
        assert_eq!(voters(&s, &h, &[sv(3, 3, &h)]), ids(&[3]));
    }

    #[test]
    fn valid_votes_bad_first_entry_does_not_hide_a_later_valid_vote_for_that_index() {
        let s = set(4);
        let h = header(4);
        let mut other = h.clone();
        other.ts += 1;
        let firsts: Vec<(&str, Vote)> = vec![
            ("garbage", (0, "zz".into())),
            ("empty", (0, String::new())),
            ("zero sig", (0, "00".repeat(64))),
            ("other header", sv(0, 0, &other)),
            ("other key", sv(1, 0, &h)),
        ];
        for (what, first) in firsts {
            let v = vec![first, sv(0, 0, &h), sv(1, 1, &h), sv(2, 2, &h)];
            assert_eq!(voters(&s, &h, &v), ids(&[0, 1, 2]), "first entry: {what}");
            let b = Block {
                header: h.clone(),
                txs: vec![],
                votes: v,
            };
            assert!(chain(4).is_final(&b), "first entry: {what}");
        }
    }

    #[test]
    fn valid_votes_repeated_valid_index_counts_once() {
        let s = set(4);
        let h = header(4);
        let v = vec![sv(0, 0, &h), sv(0, 0, &h), sv(0, 0, &h), sv(1, 1, &h)];
        assert_eq!(voters(&s, &h, &v), ids(&[0, 1]));
        let b = Block {
            header: h,
            txs: vec![],
            votes: v,
        };
        assert!(!chain(4).is_final(&b));
    }

    #[test]
    fn valid_votes_f0_single_validator_set() {
        let s = set(1);
        assert_eq!(s.quorum(), 1);
        let h = header(1);
        assert!(voters(&s, &h, &[]).is_empty());
        assert_eq!(voters(&s, &h, &[sv(0, 0, &h)]), ids(&[0]));
        // two entries > N = 1
        assert!(voters(&s, &h, &[sv(0, 0, &h), sv(0, 0, &h)]).is_empty());
        // index == N
        assert!(voters(&s, &h, &[sv(0, 1, &h)]).is_empty());
        // wrong key at index 0
        assert!(voters(&s, &h, &[sv(1, 0, &h)]).is_empty());
    }

    #[test]
    fn out_of_range_votes_beside_a_quorum_do_not_block_finality() {
        let c = chain(4);
        let h = header(4);
        let b = Block {
            header: h.clone(),
            txs: vec![],
            votes: vec![sv(0, 4, &h), sv(1, 1, &h), sv(2, 2, &h), sv(3, 3, &h)],
        };
        assert!(c.is_final(&b));
    }

    #[test]
    fn genesis_prev_equals_independent_golden() {
        for n in [1u32, 4, 7] {
            // canon of an array of lowercase hex strings is `["..",".."]`, no spaces
            let body: Vec<String> = pks(n).iter().map(|pk| format!("\"{}\"", hex(pk))).collect();
            let text = format!("[{}]", body.join(","));
            let golden = hex(&sha256(text.as_bytes()));
            assert_eq!(set(n).genesis_prev().unwrap(), golden, "n={n}");
            assert_eq!(propose(&chain(n), 0, vec![]).unwrap().header.prev, golden);
            assert_ne!(golden, "0".repeat(64));
        }
    }

    #[test]
    fn genesis_prev_of_empty_set_is_hash_of_empty_array() {
        let empty = ValidatorSet(vec![]);
        assert_eq!(empty.genesis_prev().unwrap(), hex(&sha256(b"[]")));
    }

    #[test]
    fn height_1_with_all_zero_prev_rejected_bad_prev() {
        let mut c = chain(4);
        let mut b = propose(&c, 1, vec![]).unwrap();
        b.header.prev = "0".repeat(64);
        b.votes = (0..4).map(|i| sv(i, i, &b.header)).collect();
        assert!(c.is_final(&b));
        assert_eq!(c.check_block(&b), Err(ChainError::BadPrev));
        // honest validators refuse to sign it
        for i in 0..4 {
            assert!(Validator::new(i, key(i)).vote(&b, &c).is_none());
        }
        assert_eq!(c.append(b), Err(ChainError::BadPrev));
        assert_eq!(c.height(), 0);
        // the genesis prev of a different set is also BadPrev
        let mut b = propose(&c, 1, vec![]).unwrap();
        b.header.prev = set(7).genesis_prev().unwrap();
        b.votes = (0..4).map(|i| sv(i, i, &b.header)).collect();
        assert_eq!(c.append(b), Err(ChainError::BadPrev));
        // the right genesis prev is accepted
        let mut b = propose(&c, 1, vec![]).unwrap();
        b.votes = (0..4).map(|i| sv(i, i, &b.header)).collect();
        assert_eq!(c.append(b), Ok(()));
    }
}

#[cfg(test)]
mod fw1_12_tests {
    use super::*;

    /// Validator i (0-based) has key seed i + 10.
    fn key(i: u32) -> SigningKey {
        SigningKey::from_bytes(&[i as u8 + 10; 32])
    }

    fn pks(n: u32) -> Vec<[u8; 32]> {
        (0..n).map(|i| key(i).verifying_key().to_bytes()).collect()
    }

    fn chain(n: u32) -> Chain {
        Chain::new(pks(n), KeyLookup::new()).unwrap()
    }

    /// Vote by validator `signer` placed at index `idx`.
    fn sv(signer: u32, idx: u32, h: &Header) -> Vote {
        sign_vote(&key(signer), idx, h).unwrap()
    }

    fn block(h: &Header, votes: Vec<Vote>) -> Block {
        Block {
            header: h.clone(),
            txs: vec![],
            votes,
        }
    }

    /// The map must be exactly `idx -> sig of validator idx on h`, and is_final must agree
    /// with its size against the quorum.
    fn check(c: &Chain, h: &Header, votes: Vec<Vote>, want: &[u32]) {
        let got = c.validators.valid_votes(h, &votes);
        let expected: BTreeMap<u32, String> = want.iter().map(|&i| (i, sv(i, i, h).1)).collect();
        assert_eq!(got, expected, "votes {votes:?}");
        assert_eq!(
            c.is_final(&block(h, votes)),
            want.len() >= c.validators.quorum()
        );
    }

    #[test]
    fn valid_votes_map_n_and_n_plus_one_entries() {
        for n in [1u32, 4, 7] {
            let c = chain(n);
            let h = propose(&c, 1, vec![]).unwrap().header;
            let all: Vec<u32> = (0..n).collect();
            // unsorted input: the map is keyed ascending
            let rev: Vec<Vote> = all.iter().rev().map(|&i| sv(i, i, &h)).collect();
            check(&c, &h, rev.clone(), &all);
            // N + 1 entries, the extra a duplicate: none
            let mut over = rev.clone();
            over.push(rev[0].clone());
            check(&c, &h, over, &[]);
            // empty
            check(&c, &h, vec![], &[]);
            // quorum - 1 and quorum
            let q = c.validators.quorum() as u32;
            let sub = |k: u32| (0..k).map(|i| sv(i, i, &h)).collect::<Vec<_>>();
            check(&c, &h, sub(q - 1), &all[..q as usize - 1]);
            check(&c, &h, sub(q), &all[..q as usize]);
        }
    }

    #[test]
    fn valid_votes_map_repeated_index_kept_once_with_its_signature() {
        let c = chain(4);
        let h = propose(&c, 1, vec![]).unwrap().header;
        check(
            &c,
            &h,
            vec![sv(2, 2, &h), sv(2, 2, &h), sv(2, 2, &h), sv(0, 0, &h)],
            &[0, 2],
        );
        // a repeated index whose second entry is garbage keeps the valid first one
        check(
            &c,
            &h,
            vec![sv(1, 1, &h), (1, "zz".into()), sv(0, 0, &h), sv(2, 2, &h)],
            &[0, 1, 2],
        );
    }

    #[test]
    fn valid_votes_map_bad_first_entry_stores_the_later_valid_signature() {
        let c = chain(4);
        let h = propose(&c, 1, vec![]).unwrap().header;
        let mut other = h.clone();
        other.ts += 1;
        for first in [
            (0, "zz".to_string()),
            (0, String::new()),
            (0, "00".repeat(64)),
            sv(0, 0, &other),
            sv(3, 0, &h),
        ] {
            let votes = vec![first.clone(), sv(1, 1, &h), sv(0, 0, &h), sv(2, 2, &h)];
            let got = c.validators.valid_votes(&h, &votes);
            assert_ne!(got.get(&0), Some(&first.1));
            check(&c, &h, votes, &[0, 1, 2]);
        }
    }
}

#[cfg(test)]
mod fw1_14_tests {
    use super::*;
    use tmcp_core::canon::{typed_bytes, TAG_HEADER};

    fn vals() -> Vec<Validator> {
        (0..4u8)
            .map(|i| Validator::new(u32::from(i), SigningKey::from_bytes(&[i + 10; 32])))
            .collect()
    }

    fn chain(vals: &[Validator]) -> Chain {
        let pks = vals
            .iter()
            .map(|v| v.key.verifying_key().to_bytes())
            .collect();
        Chain::new(pks, KeyLookup::new()).unwrap()
    }

    /// Votes from every validator, signed directly (no once-per-height state).
    fn signed(vals: &[Validator], mut b: Block) -> Block {
        b.votes = vals
            .iter()
            .map(|v| sign_vote(&v.key, v.idx, &b.header).unwrap())
            .collect();
        b
    }

    fn old_hash(h: &Header) -> String {
        to_hex(&sha256(&canon(&serde_json::to_value(h).unwrap()).unwrap()))
    }

    #[test]
    fn three_blocks_link_by_tagged_hash_and_old_untagged_prev_is_bad_prev() {
        let vals = vals();
        let mut c = chain(&vals);
        for ts in 1..=3 {
            let b = signed(&vals, propose(&c, ts, vec![]).unwrap());
            let want = match c.blocks.last() {
                None => c.validators.genesis_prev().unwrap(),
                Some(p) => {
                    let v = serde_json::to_value(&p.header).unwrap();
                    to_hex(&sha256(&typed_bytes(&v, TAG_HEADER).unwrap()))
                }
            };
            assert_eq!(b.header.prev, want);
            assert_eq!(c.append(b), Ok(()), "height {ts}");
        }
        assert_eq!(c.height(), 3);
        for w in c.blocks.windows(2) {
            assert_eq!(w[1].header.prev, w[0].header.hash().unwrap());
        }
        // a 4th block that links with the pre-change untagged hash is rejected
        let tip = c.blocks.last().unwrap().header.clone();
        let mut b = propose(&c, 4, vec![]).unwrap();
        b.header.prev = old_hash(&tip);
        assert_ne!(b.header.prev, tip.hash().unwrap());
        let b = signed(&vals, b);
        assert!(c.is_final(&b));
        assert_eq!(c.check_block(&b), Err(ChainError::BadPrev));
        let mut v = Validator::new(0, vals[0].key.clone());
        assert!(v.vote(&b, &c).is_none());
        assert_eq!(c.append(b), Err(ChainError::BadPrev));
        assert_eq!(c.height(), 3);
        // the correctly linked 4th block appends
        let b = signed(&vals, propose(&c, 4, vec![]).unwrap());
        assert_eq!(c.append(b), Ok(()));
        assert_eq!(c.height(), 4);
    }
}

#[cfg(test)]
mod fw1_16_tests {
    use super::*;
    use crate::testutil::{key, vals};
    use proptest::prelude::*;

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(32))]

        /// Whatever subsets of validators vote, two headers at one height never both
        /// finalise as long as at most f validators sign both (N = 3f + 1): two quorums of
        /// 2f + 1 share f + 1 validators, one of them honest.
        #[test]
        fn random_vote_subsets_never_finalise_two_headers_at_a_height(
            f in 0u8..4,
            // per validator: 0 none, 1 first header, 2 second header, 3 both
            choices in proptest::collection::vec(0u8..4, 10),
        ) {
            let n = 3 * f + 1;
            let choices = &choices[..usize::from(n)];
            prop_assume!(choices.iter().filter(|c| **c == 3).count() <= usize::from(f));
            let chain = Chain::new(vals(n), KeyLookup::new()).unwrap();
            let first = propose(&chain, 1, vec![]).unwrap();
            let mut second = first.clone();
            second.header.ts += 1;
            let mut blocks = [first, second];
            for (i, c) in choices.iter().enumerate() {
                for (which, block) in blocks.iter_mut().enumerate() {
                    if *c == 3 || usize::from(*c) == which + 1 {
                        let vote = sign_vote(&key(i as u8 + 1), i as u32, &block.header).unwrap();
                        block.votes.push(vote);
                    }
                }
            }
            prop_assert!(!(chain.is_final(&blocks[0]) && chain.is_final(&blocks[1])));
        }
    }
}

#[cfg(test)]
mod fw1_16_edge_tests {
    use super::*;
    use crate::testutil::{key, vals};
    use proptest::collection::vec;
    use proptest::prop_assert;
    use proptest::test_runner::{Config, TestRunner};
    use std::cell::Cell;

    /// Two conflicting height-1 blocks for N = 3f + 1; validator i votes per `choice(i)`:
    /// 0 none, 1 first, 2 second, 3 both. Returns (first final, second final).
    fn finality(f: u8, choice: impl Fn(usize) -> u8) -> (bool, bool) {
        let n = 3 * f + 1;
        let chain = Chain::new(vals(n), KeyLookup::new()).unwrap();
        let first = propose(&chain, 1, vec![]).unwrap();
        let mut second = first.clone();
        second.header.ts += 1;
        let mut blocks = [first, second];
        for i in 0..usize::from(n) {
            let c = choice(i);
            for (which, block) in blocks.iter_mut().enumerate() {
                if c == 3 || usize::from(c) == which + 1 {
                    let vote = sign_vote(&key(i as u8 + 1), i as u32, &block.header).unwrap();
                    block.votes.push(vote);
                }
            }
        }
        (chain.is_final(&blocks[0]), chain.is_final(&blocks[1]))
    }

    /// Boundary: exactly f double signers, the 2f + 1 honest votes split every way.
    /// Never both final; exactly one is final when one side gets f + 1 honest votes.
    #[test]
    fn f_double_signers_with_every_honest_split_finalise_at_most_one() {
        for f in 0u8..=3 {
            let honest = 2 * usize::from(f) + 1;
            for k in 0..=honest {
                // validators 0..f sign both; the next k vote first, the rest second
                let (a, b) = finality(f, |i| {
                    if i < usize::from(f) {
                        3
                    } else if i < usize::from(f) + k {
                        1
                    } else {
                        2
                    }
                });
                assert!(!(a && b), "f={f} k={k}");
                assert_eq!(a, k > usize::from(f), "f={f} k={k} first");
                assert_eq!(b, honest - k > usize::from(f), "f={f} k={k} second");
            }
        }
    }

    /// The bound is tight: f + 1 double signers and an f / f honest split finalise both, so
    /// the property checked above is not vacuous.
    #[test]
    fn f_plus_one_double_signers_can_finalise_two_headers() {
        for f in 0u8..=3 {
            let f1 = usize::from(f) + 1;
            let (a, b) = finality(f, |i| {
                if i < f1 {
                    3
                } else if i < f1 + usize::from(f) {
                    1
                } else {
                    2
                }
            });
            assert!(a && b, "f={f}");
        }
    }

    /// The random-subset property with run-level non-vacuity: over the run some cases
    /// finalise exactly one header and some hit the boundary of exactly f double signers.
    /// 64 cases; PROPTEST_CASES overrides.
    #[test]
    fn random_vote_subsets_cover_one_final_and_the_f_boundary() {
        let one_final = Cell::new(0usize);
        let at_boundary = Cell::new(0usize);
        let mut runner = TestRunner::new(Config::with_cases(64));
        runner
            .run(&(0u8..4, vec(0u8..4, 10)), |(f, choices)| {
                let n = usize::from(3 * f + 1);
                let doubles = choices[..n].iter().filter(|c| **c == 3).count();
                if doubles > usize::from(f) {
                    return Ok(());
                }
                let (a, b) = finality(f, |i| choices[i]);
                prop_assert!(!(a && b), "f={} choices={:?}", f, &choices[..n]);
                if a != b {
                    one_final.set(one_final.get() + 1);
                }
                if f > 0 && doubles == usize::from(f) {
                    at_boundary.set(at_boundary.get() + 1);
                }
                Ok(())
            })
            .unwrap();
        assert!(one_final.get() > 0, "no case finalised exactly one header");
        assert!(
            at_boundary.get() > 0,
            "no case had exactly f > 0 double signers"
        );
    }
}
