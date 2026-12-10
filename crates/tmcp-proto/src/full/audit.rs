//! FULL signed audit entries: hash-chained, signed by the logger key, batchable into Merkle roots.

use serde_json::json;
use tmcp_core::canon::{from_hex, sha256, to_hex, typed_bytes, TAG_AUDIT};
use tmcp_core::crypto::{self, SigningKey};
use tmcp_core::merkle::{self, Hash};

/// What an audit entry records. The signed body holds the lowercase name.
///
/// `Allow` and `Deny` are policy (PDP) outcomes. `Reject` is a `tools/call` refused before
/// the tool ran (no tool name, unknown tool, malformed labels). `Error` is a reply that
/// the server could not seal, whether or not a tool ran.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// The policy allowed the call.
    Allow,
    /// The call was refused by scope or policy, or needs a confirmation the server cannot ask.
    Deny,
    /// A `tools/call` refused before the tool ran.
    Reject,
    /// A reply the server could not seal.
    Error,
}

impl Decision {
    /// The string in the signed audit body: "allow", "deny", "reject" or "error".
    pub fn as_str(self) -> &'static str {
        match self {
            Decision::Allow => "allow",
            Decision::Deny => "deny",
            Decision::Reject => "reject",
            Decision::Error => "error",
        }
    }
}

/// One signed entry of the hash chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEntry {
    /// Position in the log, from 0.
    pub seq: u64,
    /// Timestamp given by the caller.
    pub ts: u64,
    /// Id of the session the entry is about.
    pub sid: String,
    /// The user the session acts for.
    pub user_id: String,
    /// Who acted; the server records the session's agent id.
    pub actor: String,
    /// What happened, free text from the caller (the server writes `tools/call`,
    /// `tools/call <name>` or `seal reply`).
    pub action: String,
    /// The outcome.
    pub decision: Decision,
    /// Hex hash of the previous entry (all zero for seq 0).
    pub prev: String,
    /// Hex SHA-256 of canon(entry without hash, sig, plus "t":"tmcp1/audit").
    pub hash: String,
    /// Hex Ed25519 signature over the 32 hash bytes.
    pub sig: String,
}

/// Why an audit entry failed verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditErrorKind {
    /// `hash` is malformed or is not the hash of the entry body.
    BadHash,
    /// `prev` is not the hash of the previous entry (all zero for the first).
    BadPrev,
    /// `seq` is not the entry's position.
    BadSeq,
    /// `sig` is malformed or is not the logger's signature over `hash`.
    BadSig,
}

/// A failed verification: which entry and why.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("audit entry {index}: {kind:?}")]
pub struct AuditError {
    /// Index of the failing entry.
    pub index: usize,
    /// What failed.
    pub kind: AuditErrorKind,
}

/// Hex of 32 zero bytes: the `prev` of entry 0.
fn zero_prev() -> String {
    to_hex(&[0u8; 32])
}

/// canon(entry without `hash` and `sig`, plus "t":"tmcp1/audit").
fn entry_body(e: &AuditEntry) -> Vec<u8> {
    let v = json!({
        "seq": e.seq, "ts": e.ts, "sid": e.sid, "user_id": e.user_id, "actor": e.actor,
        "action": e.action, "decision": e.decision.as_str(), "prev": e.prev,
    });
    typed_bytes(&v, TAG_AUDIT).expect("an audit body is a float-free object without a tag")
}

/// SHA-256 of the canonical entry body: the value stored in `hash` and signed by the logger key.
pub fn entry_hash(e: &AuditEntry) -> [u8; 32] {
    sha256(&entry_body(e))
}

/// An append-only log of hash-chained entries signed with one logger key.
pub struct AuditLog {
    entries: Vec<AuditEntry>,
    key: SigningKey,
}

impl AuditLog {
    /// An empty log that signs with `key`.
    pub fn new(key: SigningKey) -> Self {
        Self {
            entries: Vec::new(),
            key,
        }
    }

    /// The entries so far, oldest first.
    pub fn entries(&self) -> &[AuditEntry] {
        &self.entries
    }

    /// Append an entry for the given event, chained to the last one and signed; returns it.
    pub fn append(
        &mut self,
        ts: u64,
        sid: &str,
        user_id: &str,
        actor: &str,
        action: &str,
        decision: Decision,
    ) -> &AuditEntry {
        let mut e = AuditEntry {
            seq: self.entries.len() as u64,
            ts,
            sid: sid.into(),
            user_id: user_id.into(),
            actor: actor.into(),
            action: action.into(),
            decision,
            prev: self
                .entries
                .last()
                .map_or_else(zero_prev, |p| p.hash.clone()),
            hash: String::new(),
            sig: String::new(),
        };
        let h = entry_hash(&e);
        e.hash = to_hex(&h);
        e.sig = to_hex(&crypto::sign(&self.key, &h));
        self.entries.push(e);
        self.entries.last().expect("just pushed")
    }
}

/// Checks seq, prev link, hash and signature of every entry. A dropped tail is not detectable
/// here; anchoring the batch root externally covers that.
///
/// # Errors
/// [`AuditError`] naming the first failing entry: [`AuditErrorKind::BadSeq`],
/// [`AuditErrorKind::BadPrev`], [`AuditErrorKind::BadHash`] or [`AuditErrorKind::BadSig`]
/// (checked in that order for each entry).
pub fn verify(entries: &[AuditEntry], logger_pk: &[u8; 32]) -> Result<(), AuditError> {
    for (i, e) in entries.iter().enumerate() {
        let err = |kind| AuditError { index: i, kind };
        if e.seq != i as u64 {
            return Err(err(AuditErrorKind::BadSeq));
        }
        let want_prev = if i == 0 {
            zero_prev()
        } else {
            entries[i - 1].hash.clone()
        };
        if e.prev != want_prev {
            return Err(err(AuditErrorKind::BadPrev));
        }
        let h = entry_hash(e);
        if e.hash != to_hex(&h) {
            return Err(err(AuditErrorKind::BadHash));
        }
        let sig: [u8; 64] = from_hex(&e.sig)
            .ok()
            .and_then(|s| s.try_into().ok())
            .ok_or(err(AuditErrorKind::BadSig))?;
        crypto::verify(logger_pk, &h, &sig).map_err(|_| err(AuditErrorKind::BadSig))?;
    }
    Ok(())
}

/// Merkle root over the raw 32-byte entry hashes. A malformed hash is an error at its index.
///
/// # Errors
/// [`AuditErrorKind::BadHash`] at the first entry whose `hash` is not lowercase hex of
/// exactly 32 bytes (64 digits).
pub fn batch_root(entries: &[AuditEntry]) -> Result<Hash, AuditError> {
    let leaves = entries
        .iter()
        .enumerate()
        .map(|(index, e)| {
            from_hex(&e.hash)
                .ok()
                .filter(|h| h.len() == 32)
                .ok_or(AuditError {
                    index,
                    kind: AuditErrorKind::BadHash,
                })
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(merkle::root(&leaves))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::OsRng;

    fn log(n: usize) -> AuditLog {
        let mut l = AuditLog::new(SigningKey::generate(&mut OsRng));
        for i in 0..n {
            l.append(
                i as u64,
                "sid",
                "user",
                "actor",
                &format!("act-{i}"),
                Decision::Allow,
            );
        }
        l
    }

    fn pk(l: &AuditLog) -> [u8; 32] {
        l.key.verifying_key().to_bytes()
    }

    fn kind(r: Result<(), AuditError>) -> (usize, AuditErrorKind) {
        let e = r.unwrap_err();
        (e.index, e.kind)
    }

    #[test]
    fn append_and_verify() {
        let l = log(5);
        assert_eq!(l.entries[0].prev, zero_prev());
        assert_eq!(l.entries[3].prev, l.entries[2].hash);
        verify(&l.entries, &pk(&l)).unwrap();
    }

    #[test]
    fn empty_log_verifies() {
        let l = log(0);
        verify(&l.entries, &pk(&l)).unwrap();
        assert_eq!(batch_root(&[]).unwrap(), merkle::root(&[]));
    }

    #[test]
    fn changed_field_detected() {
        let l = log(4);
        let mut e = l.entries.clone();
        e[2].decision = Decision::Deny;
        assert_eq!(kind(verify(&e, &pk(&l))), (2, AuditErrorKind::BadHash));
        let mut e = l.entries.clone();
        e[0].ts += 1;
        assert_eq!(kind(verify(&e, &pk(&l))), (0, AuditErrorKind::BadHash));
    }

    /// FW1-37 doc pin: `verify` checks the hash before the signature, so an entry with both
    /// a wrong `hash` and a garbage `sig` reports BadHash; a garbage `sig` alone is BadSig.
    #[test]
    fn bad_hash_is_reported_before_bad_sig() {
        let l = log(3);
        let mut e = l.entries.clone();
        e[1].hash = zero_prev();
        e[1].sig = "zz".into();
        assert_eq!(kind(verify(&e, &pk(&l))), (1, AuditErrorKind::BadHash));
        let mut e = l.entries.clone();
        e[2].sig = String::new();
        assert_eq!(kind(verify(&e, &pk(&l))), (2, AuditErrorKind::BadSig));
    }

    #[test]
    fn removed_entry_detected() {
        let l = log(4);
        let mut e = l.entries.clone();
        e.remove(1);
        assert_eq!(kind(verify(&e, &pk(&l))), (1, AuditErrorKind::BadSeq));
        let mut e = l.entries.clone();
        e.remove(0);
        assert_eq!(kind(verify(&e, &pk(&l))), (0, AuditErrorKind::BadSeq));
    }

    #[test]
    fn reorder_detected() {
        let l = log(4);
        let mut e = l.entries.clone();
        e.swap(1, 2);
        assert_eq!(kind(verify(&e, &pk(&l))), (1, AuditErrorKind::BadSeq));
    }

    #[test]
    fn broken_prev_detected() {
        let l = log(3);
        let mut e = l.entries.clone();
        e[1].prev = zero_prev();
        assert_eq!(kind(verify(&e, &pk(&l))), (1, AuditErrorKind::BadPrev));
    }

    #[test]
    fn bad_signature_detected() {
        let l = log(3);
        let mut e = l.entries.clone();
        let mut sig = from_hex(&e[1].sig).unwrap();
        sig[0] ^= 1;
        e[1].sig = to_hex(&sig);
        assert_eq!(kind(verify(&e, &pk(&l))), (1, AuditErrorKind::BadSig));
        e[1].sig = "zz".into();
        assert_eq!(kind(verify(&e, &pk(&l))), (1, AuditErrorKind::BadSig));
        // wrong logger key
        assert_eq!(
            kind(verify(&l.entries, &[9u8; 32])),
            (0, AuditErrorKind::BadSig)
        );
        // forged entry re-hashed but signed by another key
        let other = SigningKey::generate(&mut OsRng);
        let mut e = l.entries.clone();
        e[2].action = "evil".into();
        let h = entry_hash(&e[2]);
        e[2].hash = to_hex(&h);
        e[2].sig = to_hex(&crypto::sign(&other, &h));
        assert_eq!(kind(verify(&e, &pk(&l))), (2, AuditErrorKind::BadSig));
    }

    #[test]
    fn batch_root_is_merkle_of_hashes() {
        let l = log(5);
        let leaves: Vec<Vec<u8>> = l
            .entries
            .iter()
            .map(|e| from_hex(&e.hash).unwrap())
            .collect();
        assert_eq!(batch_root(&l.entries).unwrap(), merkle::root(&leaves));
        assert_ne!(
            batch_root(&l.entries[..4]).unwrap(),
            batch_root(&l.entries).unwrap()
        );
    }
}

#[cfg(test)]
mod edge_tests {
    use super::*;
    use rand::rngs::OsRng;
    use tmcp_core::canon::canon;
    use AuditErrorKind::*;

    fn log(n: usize) -> AuditLog {
        let mut l = AuditLog::new(SigningKey::generate(&mut OsRng));
        for i in 0..n {
            l.append(
                1000 + i as u64,
                "sid-1",
                "user-1",
                "agent",
                &format!("act-{i}"),
                Decision::Allow,
            );
        }
        l
    }

    fn pk(l: &AuditLog) -> [u8; 32] {
        l.key.verifying_key().to_bytes()
    }

    fn err(entries: &[AuditEntry], pk: &[u8; 32]) -> (usize, AuditErrorKind) {
        let e = verify(entries, pk).unwrap_err();
        (e.index, e.kind)
    }

    fn leaves(entries: &[AuditEntry]) -> Vec<Vec<u8>> {
        entries.iter().map(|e| from_hex(&e.hash).unwrap()).collect()
    }

    #[test]
    fn hash_is_sha256_of_independent_canonical_json_and_sig_covers_hash() {
        let l = log(2);
        let e = &l.entries[1];
        let text = format!(
            "{{\"action\":\"{}\",\"actor\":\"{}\",\"decision\":\"{}\",\"prev\":\"{}\",\"seq\":{},\"sid\":\"{}\",\"t\":\"tmcp1/audit\",\"ts\":{},\"user_id\":\"{}\"}}",
            e.action, e.actor, e.decision.as_str(), e.prev, e.seq, e.sid, e.ts, e.user_id
        );
        let h = sha256(text.as_bytes());
        assert_eq!(e.hash, to_hex(&h));
        assert_eq!(e.hash.len(), 64);
        let sig: [u8; 64] = from_hex(&e.sig).unwrap().try_into().unwrap();
        crypto::verify(&pk(&l), &h, &sig).unwrap();
        assert_eq!(e.prev, l.entries[0].hash);
        assert_eq!(l.entries[0].prev, zero_prev());
        assert_eq!(l.entries[0].seq, 0);
        assert_eq!(e.seq, 1);
    }

    #[test]
    fn each_hashed_field_change_is_bad_hash_at_its_index() {
        let l = log(4);
        let pk = pk(&l);
        let muts: [fn(&mut AuditEntry); 5] = [
            |e| e.ts += 1,
            |e| e.sid.push('x'),
            |e| e.actor = "root".into(),
            |e| e.action = "other".into(),
            |e| e.decision = Decision::Deny,
        ];
        for idx in [0usize, 2, 3] {
            for (m, f) in muts.iter().enumerate() {
                let mut e = l.entries.clone();
                f(&mut e[idx]);
                assert_eq!(err(&e, &pk), (idx, BadHash), "field {m} at {idx}");
            }
        }
    }

    #[test]
    fn seq_prev_hash_sig_change_reported_with_kind_and_index() {
        let l = log(4);
        let pk = pk(&l);

        let mut e = l.entries.clone();
        e[2].seq += 1;
        assert_eq!(err(&e, &pk), (2, BadSeq));

        let mut e = l.entries.clone();
        e[0].prev = l.entries[0].hash.clone();
        assert_eq!(err(&e, &pk), (0, BadPrev));
        let mut e = l.entries.clone();
        e[3].prev = l.entries[1].hash.clone();
        assert_eq!(err(&e, &pk), (3, BadPrev));

        // a changed hash fails at its own entry before the next entry's link
        let mut e = l.entries.clone();
        e[1].hash = l.entries[2].hash.clone();
        assert_eq!(err(&e, &pk), (1, BadHash));
        // last entry: no successor to catch it, own check must
        let mut e = l.entries.clone();
        e[3].hash = zero_prev();
        assert_eq!(err(&e, &pk), (3, BadHash));

        let mut e = l.entries.clone();
        e[3].sig = l.entries[2].sig.clone();
        assert_eq!(err(&e, &pk), (3, BadSig));
    }

    #[test]
    fn removing_first_middle_last() {
        let l = log(5);
        let pk = pk(&l);
        let mut e = l.entries.clone();
        e.remove(0);
        assert_eq!(err(&e, &pk), (0, BadSeq));
        let mut e = l.entries.clone();
        e.remove(2);
        assert_eq!(err(&e, &pk), (2, BadSeq));
        // Dropping the tail leaves a valid prefix: verify alone cannot detect it (by design,
        // see the verify doc). Only the externally anchored batch root changes.
        let mut e = l.entries.clone();
        e.pop();
        verify(&e, &pk).unwrap();
        assert_ne!(batch_root(&e).unwrap(), batch_root(&l.entries).unwrap());
        // Truncating to nothing is also a "valid" log.
        verify(&[], &pk).unwrap();
    }

    #[test]
    fn duplicated_and_swapped_entries() {
        let l = log(4);
        let pk = pk(&l);
        let mut e = l.entries.clone();
        e.insert(2, l.entries[1].clone());
        assert_eq!(err(&e, &pk), (2, BadSeq));
        let mut e = l.entries.clone();
        e.push(l.entries[3].clone());
        assert_eq!(err(&e, &pk), (4, BadSeq));
        let mut e = l.entries.clone();
        e.swap(0, 3);
        assert_eq!(err(&e, &pk), (0, BadSeq));
        let mut e = l.entries.clone();
        e.swap(2, 3);
        assert_eq!(err(&e, &pk), (2, BadSeq));
        // swapped and renumbered: the prev link breaks
        let mut e = l.entries.clone();
        e.swap(1, 2);
        e[1].seq = 1;
        e[2].seq = 2;
        assert_eq!(err(&e, &pk), (1, BadPrev));
    }

    #[test]
    fn log_starting_at_seq_one_rejected() {
        let l = log(3);
        let e = &l.entries[1..];
        assert_eq!(err(e, &pk(&l)), (0, BadSeq));
        // renumbered and re-linked to zero but not re-hashed
        let mut e = l.entries[1..].to_vec();
        e[0].seq = 0;
        e[0].prev = zero_prev();
        assert_eq!(err(&e, &pk(&l)), (0, BadHash));
    }

    #[test]
    fn forgeries_with_other_key() {
        let l = log(3);
        let pk = pk(&l);
        // whole log rebuilt and signed by a different key
        let mut forged = AuditLog::new(SigningKey::generate(&mut OsRng));
        for e in &l.entries {
            forged.append(e.ts, &e.sid, &e.user_id, &e.actor, &e.action, e.decision);
        }
        assert_eq!(forged.entries[2].hash, l.entries[2].hash);
        verify(&forged.entries, &super::edge_tests::pk(&forged)).unwrap();
        assert_eq!(err(&forged.entries, &pk), (0, BadSig));
        // one entry correctly re-hashed, signed by a wrong key
        let other = SigningKey::generate(&mut OsRng);
        let mut e = l.entries.clone();
        e[0].decision = Decision::Deny;
        let h = entry_hash(&e[0]);
        e[0].hash = to_hex(&h);
        e[0].sig = to_hex(&crypto::sign(&other, &h));
        assert_eq!(err(&e, &pk), (0, BadSig));
        // the genuine original signature does not cover the new hash
        e[0].sig = l.entries[0].sig.clone();
        assert_eq!(err(&e, &pk), (0, BadSig));
        // invalid / weak logger key
        assert_eq!(err(&l.entries, &[0u8; 32]), (0, BadSig));
    }

    #[test]
    fn empty_and_unicode_fields_and_huge_ts() {
        let mut l = AuditLog::new(SigningKey::generate(&mut OsRng));
        l.append(0, "", "", "", "", Decision::Allow);
        l.append(
            u64::MAX,
            "\u{30BB}\u{30C3}\u{30B7}\u{30E7}\u{30F3}",
            "user\u{0}",
            "agent-\u{1F600}",
            "tool\"call\\\n",
            Decision::Allow,
        );
        l.append(
            u64::MAX,
            "\u{202E}rtl",
            "u",
            "\u{E9}",
            "e\u{301}",
            Decision::Deny,
        );
        verify(&l.entries, &pk(&l)).unwrap();
        assert_eq!(l.entries[1].ts, u64::MAX);
        // NFC vs NFD differ: no normalisation, so the change is detected
        let mut e = l.entries.clone();
        e[2].actor = "e\u{301}".into();
        assert_eq!(err(&e, &pk(&l)), (2, BadHash));
        // field-boundary injection does not collide
        let mut a = AuditLog::new(SigningKey::generate(&mut OsRng));
        a.append(1, "x\",\"actor\":\"y", "u", "z", "a", Decision::Deny);
        let mut b = AuditLog::new(SigningKey::generate(&mut OsRng));
        b.append(1, "x", "u", "y\",\"sid\":\"x", "a", Decision::Deny);
        assert_ne!(a.entries[0].hash, b.entries[0].hash);
    }

    #[test]
    fn malformed_hex_is_error_not_panic() {
        let l = log(2);
        let pk = pk(&l);
        let short = "00".repeat(63);
        let long = "00".repeat(65);
        for bad in ["", "zz", "0", "ab", short.as_str(), long.as_str()] {
            let mut e = l.entries.clone();
            e[1].sig = bad.to_string();
            assert_eq!(err(&e, &pk), (1, BadSig), "sig {bad:?}");
            let mut e = l.entries.clone();
            e[1].hash = bad.to_string();
            assert_eq!(err(&e, &pk), (1, BadHash), "hash {bad:?}");
            assert_eq!(batch_root(&e).unwrap_err().index, 1, "hash {bad:?}");
            let mut e = l.entries.clone();
            e[1].prev = bad.to_string();
            assert_eq!(err(&e, &pk), (1, BadPrev), "prev {bad:?}");
        }
        // uppercase hex of the right hash is still rejected (exact lower-hex match)
        let mut e = l.entries.clone();
        e[0].hash = e[0].hash.to_uppercase();
        assert_eq!(err(&e, &pk), (0, BadHash));
        // all-zero signature
        let mut e = l.entries.clone();
        e[0].sig = "00".repeat(64);
        assert_eq!(err(&e, &pk), (0, BadSig));
    }

    #[test]
    fn batch_root_sizes_match_rfc6962_root() {
        let l = log(17);
        for n in [1usize, 2, 3, 4, 5, 7, 8, 9, 15, 16, 17] {
            let s = &l.entries[..n];
            assert_eq!(batch_root(s).unwrap(), merkle::root(&leaves(s)), "n={n}");
        }
        // one entry: RFC 6962 leaf hash = SHA-256(0x00 || hash bytes)
        let h = from_hex(&l.entries[0].hash).unwrap();
        let mut pre = vec![0u8];
        pre.extend(&h);
        assert_eq!(
            batch_root(&l.entries[..1]).unwrap().to_vec(),
            sha256(&pre).to_vec()
        );
        // two entries: SHA-256(0x01 || leaf0 || leaf1)
        let mut pre = vec![1u8];
        pre.extend(merkle::leaf_hash(&h));
        pre.extend(merkle::leaf_hash(&from_hex(&l.entries[1].hash).unwrap()));
        assert_eq!(
            batch_root(&l.entries[..2]).unwrap().to_vec(),
            sha256(&pre).to_vec()
        );
        // empty: SHA-256 of the empty string
        assert_eq!(batch_root(&[]).unwrap().to_vec(), sha256(b"").to_vec());
    }

    #[test]
    fn batch_root_is_order_sensitive() {
        let l = log(4);
        let mut e = l.entries.clone();
        e.swap(1, 2);
        assert_ne!(batch_root(&e).unwrap(), batch_root(&l.entries).unwrap());
        let mut e = l.entries.clone();
        e.reverse();
        assert_ne!(batch_root(&e).unwrap(), batch_root(&l.entries).unwrap());
        // a duplicated entry is not the same tree as the single entry
        let d = vec![l.entries[0].clone(), l.entries[0].clone()];
        assert_ne!(
            batch_root(&d).unwrap(),
            batch_root(&l.entries[..1]).unwrap()
        );
    }

    #[test]
    fn untagged_old_format_entry_rejected() {
        let l = log(2);
        let mut e = l.entries.clone();
        let old = canon(&json!({
            "seq": e[1].seq, "ts": e[1].ts, "sid": e[1].sid, "actor": e[1].actor,
            "user_id": e[1].user_id, "action": e[1].action,
            "decision": e[1].decision.as_str(), "prev": e[1].prev,
        }))
        .unwrap();
        let h = sha256(&old);
        e[1].hash = to_hex(&h);
        e[1].sig = to_hex(&crypto::sign(&l.key, &h));
        assert_eq!(err(&e, &pk(&l)), (1, BadHash));
    }

    #[test]
    fn batch_root_rejects_malformed_hash() {
        let l = log(3);
        for bad in ["", "zz", "ab", &"00".repeat(31), &"00".repeat(33)] {
            let mut e = l.entries.clone();
            e[2].hash = bad.to_string();
            assert_eq!(batch_root(&e).unwrap_err().index, 2);
            assert_eq!(batch_root(&e).unwrap_err().kind, BadHash);
        }
    }

    fn sign_with_tag(l: &AuditLog, e: &mut AuditEntry, tag: &str) {
        let body = canon(&json!({
            "seq": e.seq, "ts": e.ts, "sid": e.sid, "actor": e.actor,
            "user_id": e.user_id, "action": e.action, "decision": e.decision.as_str(),
            "prev": e.prev, "t": tag,
        }))
        .unwrap();
        let h = sha256(&body);
        e.hash = to_hex(&h);
        e.sig = to_hex(&crypto::sign(&l.key, &h));
    }

    // AC (ADR-020): an entry hashed under another type's tag (or a near-miss / empty tag) and
    // validly signed by the logger is rejected, at index 0 and in the middle.
    #[test]
    fn entry_hashed_with_foreign_tag_rejected() {
        let l = log(3);
        for tag in [
            "tmcp1/sth",
            "tmcp1/cap",
            "",
            "tmcp1/Audit",
            "tmcp1/audit ",
            "tmcp2/audit",
        ] {
            for i in [0usize, 1] {
                let mut e = l.entries[..=i].to_vec();
                sign_with_tag(&l, &mut e[i], tag);
                assert_eq!(err(&e, &pk(&l)), (i, BadHash), "tag {tag:?} at {i}");
            }
        }
        // control: the same helper with the right tag reproduces the real entry
        let mut e = l.entries.clone();
        sign_with_tag(&l, &mut e[1], "tmcp1/audit");
        assert_eq!(e[1].hash, l.entries[1].hash);
    }

    // `AuditEntry` has no "t" field; the tag cannot be set through the struct. Field contents
    // that spell `","t":"tmcp1/sth` stay escaped strings, the body keeps "t":"tmcp1/audit".
    #[test]
    fn injected_tag_in_fields_cannot_change_hashed_body() {
        let evil = "x\",\"t\":\"tmcp1/sth";
        let mut l = AuditLog::new(SigningKey::generate(&mut OsRng));
        l.append(1, evil, evil, evil, evil, Decision::Allow);
        let e = l.entries[0].clone();
        verify(&l.entries, &pk(&l)).unwrap();
        let body = canon(&json!({
            "seq": e.seq, "ts": e.ts, "sid": e.sid, "actor": e.actor,
            "user_id": e.user_id, "action": e.action, "decision": e.decision.as_str(),
            "prev": e.prev, "t": "tmcp1/audit",
        }))
        .unwrap();
        assert_eq!(e.hash, to_hex(&sha256(&body)));
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v.as_object().unwrap().len(), 9);
        assert_eq!(v["t"], "tmcp1/audit");
        assert_eq!(v["sid"], evil);
    }

    // AC: batch_root errors at the FIRST malformed entry when several are bad.
    #[test]
    fn batch_root_error_points_at_first_bad_entry() {
        let l = log(5);
        for (bad, first) in [
            (vec![1usize, 3], 1usize),
            (vec![0, 4], 0),
            (vec![4], 4),
            (vec![2, 3, 4], 2),
            (vec![0, 1, 2, 3, 4], 0),
        ] {
            let mut e = l.entries.clone();
            for &i in &bad {
                e[i].hash = "zz".into();
            }
            let got = batch_root(&e).unwrap_err();
            assert_eq!((got.index, got.kind), (first, BadHash), "bad {bad:?}");
        }
    }

    // Boundaries: empty log is Ok; a 64-char hash passes, 63 and 65 chars do not.
    #[test]
    fn batch_root_empty_ok_and_hex_length_boundary() {
        assert_eq!(batch_root(&[]).unwrap(), merkle::root(&[]));
        let l = log(1);
        batch_root(&l.entries).unwrap();
        for bad in [
            l.entries[0].hash[..63].to_string(),
            format!("{}0", l.entries[0].hash),
        ] {
            let mut e = l.entries.clone();
            e[0].hash = bad.clone();
            assert_eq!(batch_root(&e).unwrap_err().index, 0, "len {}", bad.len());
        }
    }

    #[test]
    fn decision_strings_and_zero_prev_are_fixed() {
        assert_eq!(Decision::Allow.as_str(), "allow");
        assert_eq!(Decision::Deny.as_str(), "deny");
        assert_eq!(Decision::Reject.as_str(), "reject");
        assert_eq!(Decision::Error.as_str(), "error");
        assert_eq!(zero_prev(), "0".repeat(64));
        assert_eq!(zero_prev(), to_hex(&[0u8; 32]));
    }

    // Golden: the signed body of one entry, byte for byte. `user_id` is new in the body.
    #[test]
    fn entry_body_is_golden_and_covers_user_id_and_decision() {
        let mut l = AuditLog::new(SigningKey::generate(&mut OsRng));
        l.append(7, "s", "u", "ag", "tools/call echo", Decision::Reject);
        let e = &l.entries()[0];
        let want = format!(
            r#"{{"action":"tools/call echo","actor":"ag","decision":"reject","prev":"{}","seq":0,"sid":"s","t":"tmcp1/audit","ts":7,"user_id":"u"}}"#,
            "0".repeat(64)
        );
        assert_eq!(entry_body(e), want.as_bytes());
        assert_eq!(entry_hash(e).to_vec(), sha256(want.as_bytes()).to_vec());
        for decision in [Decision::Allow, Decision::Deny] {
            let mut x = e.clone();
            x.decision = decision;
            assert_ne!(entry_hash(&x), entry_hash(e));
        }
        let mut x = e.clone();
        x.user_id = "u2".into();
        assert_ne!(entry_hash(&x), entry_hash(e));
        // a tampered user_id fails the chain check
        let mut chain = l.entries().to_vec();
        chain[0].user_id = "mallory".into();
        assert_eq!(err(&chain, &pk(&l)), (0, BadHash));
    }

    // FW1-22: logs of 0, 1, 2 and 100 entries verify; each prev links to the previous hash and
    // the first prev is 32 zero bytes in lower hex.
    #[test]
    fn chains_of_0_1_2_100_entries_verify_and_link() {
        for n in [0usize, 1, 2, 100] {
            let l = log(n);
            assert_eq!(l.entries().len(), n);
            verify(l.entries(), &pk(&l)).unwrap_or_else(|e| panic!("n={n}: {e}"));
            for (i, e) in l.entries().iter().enumerate() {
                assert_eq!(e.seq, i as u64, "n={n}");
                let want = if i == 0 {
                    "0".repeat(64)
                } else {
                    l.entries()[i - 1].hash.clone()
                };
                assert_eq!(e.prev, want, "n={n} i={i}");
            }
        }
    }

    // FW1-22: changing any one field of the middle or the last entry fails with its own kind
    // at that index (user_id included).
    #[test]
    fn every_field_change_fails_with_its_kind_middle_and_last() {
        let l = log(3);
        let pk = pk(&l);
        let other_sig = l.entries[0].sig.clone();
        type Case = (&'static str, fn(&mut AuditEntry), AuditErrorKind);
        let cases: [Case; 10] = [
            ("ts", |e| e.ts ^= 1, BadHash),
            ("sid", |e| e.sid = "sid-2".into(), BadHash),
            ("user_id", |e| e.user_id = "user-2".into(), BadHash),
            ("user_id empty", |e| e.user_id.clear(), BadHash),
            ("actor", |e| e.actor = "other".into(), BadHash),
            ("action", |e| e.action.push('!'), BadHash),
            ("decision", |e| e.decision = Decision::Reject, BadHash),
            ("prev", |e| e.prev = "f".repeat(64), BadPrev),
            ("seq", |e| e.seq = 7, BadSeq),
            ("hash", |e| e.hash = "a".repeat(64), BadHash),
        ];
        for idx in [1usize, 2] {
            for (name, f, want) in &cases {
                let mut e = l.entries.clone();
                f(&mut e[idx]);
                assert_eq!(err(&e, &pk), (idx, *want), "{name} at {idx}");
            }
            let mut e = l.entries.clone();
            e[idx].sig = other_sig.clone();
            assert_eq!(err(&e, &pk), (idx, BadSig), "sig at {idx}");
        }
    }

    // FW1-22: a whole entry signed by another key (correct hash, chain intact) fails BadSig.
    #[test]
    fn entry_appended_by_another_key_fails() {
        let l = log(2);
        let mut rogue = AuditLog::new(SigningKey::generate(&mut OsRng));
        rogue.entries = l.entries.clone();
        rogue.append(5, "sid-1", "user-1", "agent", "act-2", Decision::Allow);
        assert_eq!(err(rogue.entries(), &pk(&l)), (2, BadSig));
    }

    // FW1-22: truncating and appending. Without the key the new tail fails BadSig; the original
    // tail spliced after a rewritten entry fails BadPrev. The key holder can rewrite a tail
    // (verify alone cannot see it, by design); only the anchored batch root changes.
    #[test]
    fn truncate_then_append() {
        let l = log(4);
        let pk = pk(&l);
        // attacker without the key
        let mut a = AuditLog::new(SigningKey::generate(&mut OsRng));
        a.entries = l.entries[..2].to_vec();
        a.append(
            1002,
            "sid-1",
            "user-1",
            "agent",
            "act-2-forged",
            Decision::Allow,
        );
        assert_eq!(err(a.entries(), &pk), (2, BadSig));
        // key holder rewrites entry 2, then re-attaches the original entry 3
        let mut k = AuditLog::new(l.key.clone());
        k.entries = l.entries[..2].to_vec();
        k.append(
            1002,
            "sid-1",
            "user-1",
            "agent",
            "act-2-forged",
            Decision::Allow,
        );
        let mut spliced = k.entries.clone();
        spliced.push(l.entries[3].clone());
        assert_eq!(err(&spliced, &pk), (3, BadPrev));
        // key holder rewrites the whole tail: valid chain, different root
        k.append(1003, "sid-1", "user-1", "agent", "act-3", Decision::Allow);
        verify(k.entries(), &pk).unwrap();
        assert_ne!(
            batch_root(k.entries()).unwrap(),
            batch_root(&l.entries).unwrap()
        );
    }

    // FW1-22 user_id edge values: "", unicode, 10 kB, JSON, quotes, the literal tag. Canon
    // quotes the value: the body keeps 9 keys, its own "t", and the value round-trips; the
    // hash differs per value.
    #[test]
    fn user_id_edge_values_are_quoted_and_hash_distinct() {
        let big = "u".repeat(10 * 1024);
        let values = [
            "",
            " ",
            "\u{30E6}\u{30FC}\u{30B6}\u{30FC}\u{1F600}",
            big.as_str(),
            r#"{"user_id":"admin"}"#,
            r#""quoted""#,
            r#""t":"tmcp1/audit""#,
            r#"x","t":"tmcp1/sth","decision":"allow"#,
            "a\\\"b\n\u{0}",
        ];
        let mut hashes = std::collections::HashSet::new();
        for v in values {
            let mut l = AuditLog::new(SigningKey::generate(&mut OsRng));
            l.append(1, "s", v, "a", "act", Decision::Deny);
            let e = &l.entries()[0];
            verify(l.entries(), &pk(&l)).unwrap();
            assert_eq!(e.user_id, v);
            let body: serde_json::Value = serde_json::from_slice(&entry_body(e)).unwrap();
            let o = body.as_object().unwrap();
            assert_eq!(o.len(), 9, "{v:?}");
            assert_eq!(o["user_id"], v);
            assert_eq!(o["t"], TAG_AUDIT);
            assert_eq!(o["decision"], "deny");
            assert!(hashes.insert(e.hash.clone()), "hash collision for {v:?}");
        }
        assert_eq!(hashes.len(), values.len());
        // a 10 kB user_id changed in its last byte is still detected
        let mut l = AuditLog::new(SigningKey::generate(&mut OsRng));
        l.append(1, "s", &big, "a", "act", Decision::Allow);
        let mut e = l.entries().to_vec();
        e[0].user_id.pop();
        e[0].user_id.push('v');
        assert_eq!(err(&e, &pk(&l)), (0, BadHash));
    }

    // FW1-22: user_id and sid are separate keys; moving a value between them changes the hash.
    #[test]
    fn user_id_and_sid_swap_changes_hash() {
        let mut l = AuditLog::new(SigningKey::generate(&mut OsRng));
        l.append(1, "alice", "bob", "a", "act", Decision::Allow);
        let mut x = l.entries()[0].clone();
        std::mem::swap(&mut x.sid, &mut x.user_id);
        assert_ne!(entry_hash(&x), entry_hash(&l.entries()[0]));
        let mut y = l.entries()[0].clone();
        std::mem::swap(&mut y.actor, &mut y.user_id);
        assert_ne!(entry_hash(&y), entry_hash(&l.entries()[0]));
    }

    // FW1-22: the four decisions give four distinct bodies with the exact lowercase strings.
    #[test]
    fn decision_body_strings_are_exact_and_distinct() {
        let mut l = AuditLog::new(SigningKey::generate(&mut OsRng));
        for d in [
            Decision::Allow,
            Decision::Deny,
            Decision::Reject,
            Decision::Error,
        ] {
            l.append(1, "s", "u", "a", "act", d);
        }
        let got: Vec<String> = l
            .entries()
            .iter()
            .map(|e| {
                let v: serde_json::Value = serde_json::from_slice(&entry_body(e)).unwrap();
                v["decision"].as_str().unwrap().to_string()
            })
            .collect();
        assert_eq!(got, ["allow", "deny", "reject", "error"]);
        verify(l.entries(), &pk(&l)).unwrap();
    }
}
