//! E4 ledger benchmark: in-process finality and light-client ingest times (no network).
//! Usage: `ledger_bench <out.csv>`. Keys are derived from fixed seeds: nothing random is measured.

use std::hint::black_box;
use std::time::Instant;
use tmcp_core::canon::sha256;
use tmcp_core::cert::TrustStore;
use tmcp_core::crypto::SigningKey;
use tmcp_core::merkle::Hash;
use tmcp_ledger::chain::{propose, Chain, Validator};
use tmcp_ledger::proof::{LightClient, LightProof};
use tmcp_ledger::translog::{Sth, TransLog, TransLogClient};
use tmcp_ledger::tx::{KeyLookup, Tx};

const RUNS: usize = 50;
const VALIDATORS: [usize; 4] = [4, 7, 10, 13];
const BATCHES: [usize; 4] = [1, 10, 100, 1000];
const HEADER: &str = "system,n,batch,p50_us,p95_us,tx_per_s,ingest_p50_us";

/// Ed25519 key from sha256(seed || i).
fn key(seed: &[u8], i: u32) -> SigningKey {
    let mut m = seed.to_vec();
    m.extend_from_slice(&i.to_be_bytes());
    SigningKey::from_bytes(&sha256(&m))
}

/// Nearest-rank percentile of an ascending slice; 0 for an empty slice.
fn percentile(sorted: &[u64], p: usize) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let rank = (p * sorted.len()).div_ceil(100).max(1);
    sorted[rank - 1]
}

fn row(system: &str, n: usize, batch: usize, mut t: Vec<u64>, mut ingest: Vec<u64>) -> String {
    t.sort_unstable();
    ingest.sort_unstable();
    let p50 = percentile(&t, 50);
    let tps = batch as f64 / (p50.max(1) as f64 / 1e6);
    let ingest_p50 = percentile(&ingest, 50);
    format!(
        "{system},{n},{batch},{p50},{},{tps:.1},{ingest_p50}",
        percentile(&t, 95)
    )
}

fn csv(rows: &[String]) -> String {
    let mut s = String::from(HEADER);
    s.push('\n');
    for r in rows {
        s.push_str(r);
        s.push('\n');
    }
    s
}

fn us(t: Instant) -> u64 {
    t.elapsed().as_micros() as u64
}

fn ledger_row(n: usize, batch: usize) -> String {
    let issuer = key(b"issuer", 0);
    let mut keys = KeyLookup::new();
    keys.issuers
        .insert("iss".into(), issuer.verifying_key().to_bytes());
    let sks: Vec<SigningKey> = (0..n as u32).map(|i| key(b"val", i)).collect();
    let pks: Vec<[u8; 32]> = sks.iter().map(|k| k.verifying_key().to_bytes()).collect();
    let txs: Vec<Tx> = (0..batch)
        .map(|i| Tx::new_revoke(&format!("subj-{i}"), "iss", "bench", &issuer).expect("sign"))
        .collect();
    let (mut times, mut ingests) = (Vec::new(), Vec::new());
    // Run 0 is an untimed warm-up.
    for run in 0..=RUNS {
        let mut chain = Chain::new(pks.clone(), keys.clone()).expect("chain");
        let mut vals: Vec<Validator> = sks
            .iter()
            .enumerate()
            .map(|(i, k)| Validator::new(i as u32, k.clone()))
            .collect();
        let batch_txs = txs.clone();
        let t = Instant::now();
        let mut block = propose(&chain, 1, batch_txs).expect("propose");
        let votes: Vec<_> = vals
            .iter_mut()
            .filter_map(|v| v.vote(&block, &chain))
            .collect();
        block.votes = votes;
        assert!(black_box(chain.is_final(&block)));
        chain.append(block).expect("append");
        black_box(&chain);
        let elapsed = us(t);

        let proof = LightProof::new(&chain.blocks()[0], 0).expect("proof");
        let mut lc = LightClient::new(pks.clone(), keys.clone()).expect("light client");
        let mut ts = TrustStore::new();
        let t = Instant::now();
        black_box(lc.ingest(&proof, &mut ts, &mut |_, _, _| {})).expect("ingest");
        let ingest = us(t);
        if run > 0 {
            times.push(elapsed);
            ingests.push(ingest);
        }
    }
    row("ledger", n, batch, times, ingests)
}

/// The log client's ingest setup: the client holds the head of size B, the operator then
/// appended B more entries, and one entry is ingested under the 2B head with the B -> 2B
/// consistency proof. Everything here is built once, outside the timer.
struct LogIngest {
    pk: [u8; 32],
    keys: KeyLookup,
    sth_b: Sth,
    leaf0: Vec<u8>,
    path0: Vec<Hash>,
    sth_2b: Sth,
    cons: Vec<Hash>,
    leaf: Vec<u8>,
    index: usize,
    path: Vec<Hash>,
}

impl LogIngest {
    /// `txs` holds 2B transactions; the log takes the first B, signs a head, takes the rest.
    fn new(op: &SigningKey, keys: &KeyLookup, txs: &[Tx]) -> Self {
        debug_assert!(txs.len() >= 2 && txs.len().is_multiple_of(2));
        let b = txs.len() / 2;
        let leaves: Vec<Vec<u8>> = txs.iter().map(|t| t.leaf().expect("leaf")).collect();
        let mut log = TransLog::new(op.clone());
        for l in &leaves[..b] {
            log.append(l);
        }
        let sth_b = log.sth(1).expect("sth");
        let path0 = log.prove(0, b).expect("path");
        for l in &leaves[b..] {
            log.append(l);
        }
        Self {
            pk: log.op_pk(),
            keys: keys.clone(),
            sth_b,
            leaf0: leaves[0].clone(),
            path0,
            sth_2b: log.sth(2).expect("sth"),
            cons: log.consistency(b, 2 * b).expect("consistency"),
            leaf: leaves[b].clone(),
            index: b,
            path: log.prove(b, 2 * b).expect("path"),
        }
    }

    /// A fresh client that holds the head of size B (untimed), then the timed ingest of one
    /// entry under the 2B head. Returns the microseconds and the client.
    fn run(&self) -> (u64, TransLogClient) {
        let mut client = TransLogClient::new(self.pk, self.keys.clone());
        let mut ts = TrustStore::new();
        client
            .ingest(
                &self.sth_b,
                &[],
                &self.leaf0,
                0,
                &self.path0,
                &mut ts,
                &mut |_, _, _| {},
            )
            .expect("prime");
        let t = Instant::now();
        black_box(client.ingest(
            &self.sth_2b,
            &self.cons,
            &self.leaf,
            self.index,
            &self.path,
            &mut ts,
            &mut |_, _, _| {},
        ))
        .expect("ingest");
        (us(t), client)
    }
}

/// The log operator checks each submitted tx once, appends its canonical leaf bytes, then
/// signs the head. `ingest_p50_us` is one `TransLogClient::ingest` (see `LogIngest`).
fn translog_row(batch: usize) -> String {
    let issuer = key(b"issuer", 0);
    let mut keys = KeyLookup::new();
    keys.issuers
        .insert("iss".into(), issuer.verifying_key().to_bytes());
    // 2B txs: the first B are the timed batch, all 2B feed the ingest setup
    let txs: Vec<Tx> = (0..2 * batch)
        .map(|i| Tx::new_revoke(&format!("subj-{i}"), "iss", "bench", &issuer).expect("sign"))
        .collect();
    let op = key(b"operator", 0);
    let fixture = LogIngest::new(&op, &keys, &txs);
    let (mut times, mut ingests) = (Vec::new(), Vec::new());
    // Run 0 is an untimed warm-up.
    for run in 0..=RUNS {
        let mut log = TransLog::new(op.clone());
        let t = Instant::now();
        for tx in &txs[..batch] {
            black_box(tx.verify(&keys)).expect("tx sig");
            log.append(&tx.leaf().expect("leaf"));
        }
        black_box(log.sth(1)).expect("sth");
        black_box(&log);
        let elapsed = us(t);
        let (ingest, _) = fixture.run();
        if run > 0 {
            times.push(elapsed);
            ingests.push(ingest);
        }
    }
    row("translog", 1, batch, times, ingests)
}

fn main() {
    let out = std::env::args()
        .nth(1)
        .expect("usage: ledger_bench <out.csv>");
    let mut rows = Vec::new();
    for n in VALIDATORS {
        for b in BATCHES {
            rows.push(ledger_row(n, b));
        }
    }
    for b in BATCHES {
        rows.push(translog_row(b));
    }
    std::fs::write(out, csv(&rows)).expect("write csv");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percentile_edges() {
        assert_eq!(percentile(&[], 95), 0);
        assert_eq!(percentile(&[7], 50), 7);
        assert_eq!(percentile(&[7], 95), 7);
        let v: Vec<u64> = (1..=50).collect();
        assert_eq!(percentile(&v, 50), 25);
        assert_eq!(percentile(&v, 95), 48);
        let w: Vec<u64> = (1..=20).collect();
        assert_eq!(percentile(&w, 95), 19);
    }

    #[test]
    fn csv_has_header_and_rows() {
        let r = row("ledger", 4, 10, vec![200, 100], vec![5]);
        assert_eq!(r, "ledger,4,10,100,200,100000.0,5");
        let s = csv(&[r]);
        assert_eq!(s.lines().count(), 2);
        assert!(s.starts_with(HEADER) && s.ends_with('\n'));
    }

    #[test]
    fn log_ingest_setup_holds_b_then_ingests_under_2b() {
        let issuer = key(b"issuer", 0);
        let mut keys = KeyLookup::new();
        keys.issuers
            .insert("iss".into(), issuer.verifying_key().to_bytes());
        let txs: Vec<Tx> = (0..6)
            .map(|i| Tx::new_revoke(&format!("subj-{i}"), "iss", "bench", &issuer).expect("sign"))
            .collect();
        let f = LogIngest::new(&key(b"operator", 0), &keys, &txs);
        assert_eq!((f.sth_b.size, f.sth_2b.size), (3, 6));
        assert_eq!(f.index, 3);
        assert!(!f.cons.is_empty());
        let (_, client) = f.run();
        assert_eq!(client.head().expect("head").size, 6);
    }

    #[test]
    fn log_ingest_setup_batch_of_one() {
        let issuer = key(b"issuer", 0);
        let mut keys = KeyLookup::new();
        keys.issuers
            .insert("iss".into(), issuer.verifying_key().to_bytes());
        let txs: Vec<Tx> = (0..2)
            .map(|i| Tx::new_revoke(&format!("subj-{i}"), "iss", "bench", &issuer).expect("sign"))
            .collect();
        let f = LogIngest::new(&key(b"operator", 0), &keys, &txs);
        assert_eq!(f.run().1.head().expect("head").size, 2);
    }

    #[test]
    fn translog_row_has_a_number_in_the_ingest_column() {
        let r = translog_row(1);
        let last = r.rsplit(',').next().expect("column");
        assert!(last.parse::<u64>().is_ok(), "{r}");
    }

    /// The bench's log fixture for batch `b` (2b pre-signed Revoke txs).
    fn log_fixture(b: usize) -> LogIngest {
        let issuer = key(b"issuer", 0);
        let mut keys = KeyLookup::new();
        keys.issuers
            .insert("iss".into(), issuer.verifying_key().to_bytes());
        let txs: Vec<Tx> = (0..2 * b)
            .map(|i| Tx::new_revoke(&format!("subj-{i}"), "iss", "bench", &issuer).expect("sign"))
            .collect();
        LogIngest::new(&key(b"operator", 0), &keys, &txs)
    }

    fn hash_of(root: &str) -> Hash {
        Hash::try_from(tmcp_core::canon::from_hex(root).expect("hex")).expect("32 bytes")
    }

    /// A client primed exactly as `LogIngest::run` primes it: it holds the head of size B.
    fn primed(f: &LogIngest) -> (TransLogClient, TrustStore) {
        let mut client = TransLogClient::new(f.pk, f.keys.clone());
        let mut ts = TrustStore::new();
        client
            .ingest(
                &f.sth_b,
                &[],
                &f.leaf0,
                0,
                &f.path0,
                &mut ts,
                &mut |_, _, _| {},
            )
            .expect("prime");
        (client, ts)
    }

    // B at and around powers of two (the B -> 2B proof shape changes there) and the bench's
    // non-power-of-two batches up to 100.
    const BS: [usize; 9] = [1, 2, 3, 4, 5, 7, 8, 10, 100];

    #[test]
    fn log_ingest_timed_call_is_ok_for_every_b() {
        for b in BS {
            let f = log_fixture(b);
            assert_eq!((f.sth_b.size, f.sth_2b.size), (b as u64, 2 * b as u64));
            assert_eq!(f.index, b);
            let (_, client) = f.run();
            assert_eq!(client.head().expect("head"), &f.sth_2b, "b = {b}");
        }
    }

    #[test]
    fn log_fixture_proofs_verify_on_their_own() {
        use tmcp_ledger::translog::{verify_inclusion, verify_sth};
        for b in BS {
            let f = log_fixture(b);
            verify_sth(&f.sth_b, &f.pk).expect("sth B");
            verify_sth(&f.sth_2b, &f.pk).expect("sth 2B");
            assert!(tmcp_core::merkle::verify_consistency(
                b,
                2 * b,
                &hash_of(&f.sth_b.root),
                &hash_of(&f.sth_2b.root),
                &f.cons
            ));
            assert!(verify_inclusion(&f.sth_b, &f.leaf0, 0, &f.path0), "b = {b}");
            assert!(verify_inclusion(&f.sth_2b, &f.leaf, f.index, &f.path));
            // the timed leaf is a new entry, not the primed one
            assert_ne!(f.leaf, f.leaf0);
        }
    }

    #[test]
    fn log_fixture_consistency_proof_is_bound_to_b() {
        // B -> 2B proof does not verify as (B - 1) -> 2B or with the roots swapped. (The new
        // size is bound by the signed head, not by the proof: (5, 10) also verifies as (5, 9).)
        let b = 5;
        let f = log_fixture(b);
        let (old, new) = (hash_of(&f.sth_b.root), hash_of(&f.sth_2b.root));
        let v = tmcp_core::merkle::verify_consistency;
        assert!(v(b, 2 * b, &old, &new, &f.cons));
        assert!(!v(b - 1, 2 * b, &old, &new, &f.cons));
        assert!(!v(b, 2 * b, &new, &old, &f.cons));
    }

    #[test]
    fn primed_client_checks_the_consistency_proof_in_the_timed_call() {
        use tmcp_ledger::translog::TransLogError;
        for b in [1, 3, 8] {
            let f = log_fixture(b);
            let (mut client, mut ts) = primed(&f);
            assert_eq!(client.head().expect("head").size, b as u64);
            // empty proof: refused, head stays at B
            let r = client.ingest(
                &f.sth_2b,
                &[],
                &f.leaf,
                f.index,
                &f.path,
                &mut ts,
                &mut |_, _, _| {},
            );
            assert_eq!(r, Err(TransLogError::BadConsistency), "b = {b}");
            // one flipped byte in the proof: refused
            let mut bad = f.cons.clone();
            bad[0][0] ^= 1;
            let r = client.ingest(
                &f.sth_2b,
                &bad,
                &f.leaf,
                f.index,
                &f.path,
                &mut ts,
                &mut |_, _, _| {},
            );
            assert_eq!(r, Err(TransLogError::BadConsistency));
            assert_eq!(client.head().expect("head").size, b as u64);
            // the fixture's proof: accepted
            client
                .ingest(
                    &f.sth_2b,
                    &f.cons,
                    &f.leaf,
                    f.index,
                    &f.path,
                    &mut ts,
                    &mut |_, _, _| {},
                )
                .expect("ingest");
            assert!(ts.is_revoked(&format!("subj-{b}")));
        }
    }

    #[test]
    fn primed_client_checks_inclusion_and_sth_sig_in_the_timed_call() {
        use tmcp_ledger::translog::TransLogError;
        let f = log_fixture(4);
        let (mut client, mut ts) = primed(&f);
        let mut path = f.path.clone();
        path[0][0] ^= 1;
        let r = client.ingest(
            &f.sth_2b,
            &f.cons,
            &f.leaf,
            f.index,
            &path,
            &mut ts,
            &mut |_, _, _| {},
        );
        assert_eq!(r, Err(TransLogError::NotIncluded));
        let mut sth = f.sth_2b.clone();
        sth.ts += 1;
        let r = client.ingest(
            &sth,
            &f.cons,
            &f.leaf,
            f.index,
            &f.path,
            &mut ts,
            &mut |_, _, _| {},
        );
        assert!(matches!(r, Err(TransLogError::BadSth(_))), "{r:?}");
    }

    #[test]
    fn log_ingest_run_starts_from_a_fresh_client_each_time() {
        // a reused client would hold 2B and refuse the B prime as a stale head
        let f = log_fixture(3);
        for _ in 0..3 {
            assert_eq!(f.run().1.head().expect("head").size, 6);
        }
    }

    #[test]
    fn translog_row_batch_two_has_numeric_columns() {
        let r = translog_row(2);
        let cols: Vec<&str> = r.split(',').collect();
        assert_eq!(cols.len(), HEADER.split(',').count(), "{r}");
        assert_eq!(&cols[..3], ["translog", "1", "2"]);
        cols[6].parse::<u64>().expect("ingest number");
        let p50: u64 = cols[3].parse().expect("p50");
        let p95: u64 = cols[4].parse().expect("p95");
        assert!(p95 >= p50, "{r}");
    }

    #[test]
    fn csv_empty_is_header_only() {
        assert_eq!(csv(&[]), format!("{HEADER}\n"));
    }
}
