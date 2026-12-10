//! E4: cost of the post-quantum primitives and of the wallet step-up checks (in-process).
//!
//! Group `pq_cost`, one bench per row of `paper/data/pq_cost.csv`:
//! - `stepup_eip712`, `stepup_sol-ocm1`, `stepup_sol-raw`: `wallet::verify_stepup` of a good
//!   signature (`now` fixed). EIP-1271 is not measured (ADR-017: no EVM in this crate).
//! - `delegation_eip191`: `wallet::verify_delegation_message`, `eip191`, over a 256-byte message.
//! - `composite_verify`, `ed25519_verify`: verify of a good signature over the same 256-byte
//!   message with `composite::verify` and `crypto::verify`.
//! - `composite_sign`: `composite::SigningKey::sign` of that message.
//! - `kem_encaps`: `kem::encaps` to a fixed ek; `kem_decaps`: `KemSeed::decaps` of its
//!   ciphertext (this includes deriving the ML-KEM key pair from the seed, as the API does).
//!
//! Keys and randomness are derived from fixed seeds (`StdRng::seed_from_u64`), so nothing
//! depends on the OS. Inputs and outputs go through `black_box`.
use criterion::{criterion_group, criterion_main, Criterion};
use k256::ecdsa::SigningKey as K1Key;
use rand::rngs::StdRng;
use rand::SeedableRng;
use serde_json::json;
use sha3::{Digest, Keccak256};
use std::hint::black_box;
use tmcp_core::canon::to_hex;
use tmcp_core::composite;
use tmcp_core::crypto::{self, SigningKey};
use tmcp_core::kem::{self, KemSeed};
use tmcp_core::wallet::{
    eip191_hash, eip712_digest, sol_ocm1_bytes, sol_raw_bytes, verify_delegation_message,
    verify_stepup, Account, StepUp,
};

/// Inside the 300 s step-up window before `exp`.
const NOW: u64 = 1_000_000;
const SOLANA_REF: &str = "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp";

fn eth_sign(k: &K1Key, digest: &[u8; 32]) -> Vec<u8> {
    let (s, r) = k.sign_prehash_recoverable(digest);
    let mut v = s.to_bytes().to_vec();
    v.push(27 + r.to_byte());
    v
}

fn stepup(account: Account) -> StepUp {
    StepUp::new(
        account,
        "sid1",
        [1; 32],
        "00112233445566778899aabbccddeeff",
        "read_file",
        &json!({"p": "/x", "n": 1}),
        [9; 16],
        NOW + 100,
    )
    .unwrap()
}

/// Solana content: `text` || `\n` || `canon_body`.
fn content(b: &StepUp) -> Vec<u8> {
    let mut c = b.text().into_bytes();
    c.push(b'\n');
    c.extend_from_slice(&b.canon_body().unwrap());
    c
}

fn bench_pq_cost(c: &mut Criterion) {
    let mut g = c.benchmark_group("pq_cost");

    // Wallet step-up and delegation: one Ethereum key, one Solana key.
    let k1 = K1Key::from_slice(&[0x42; 32]).unwrap();
    let pt = k1.verifying_key().to_sec1_point(false);
    let addr = Keccak256::digest(&pt.as_bytes()[1..]);
    let eth = Account::parse(&format!("eip155:1:0x{}", to_hex(&addr[12..]))).unwrap();
    let sol_key = SigningKey::from_bytes(&[7; 32]);
    let sol_pk = sol_key.verifying_key().to_bytes();
    let sol = Account::parse(&format!(
        "solana:{SOLANA_REF}:{}",
        bs58::encode(sol_pk).into_string()
    ))
    .unwrap();

    let eth_body = stepup(eth.clone());
    let eth_sig = eth_sign(&k1, &eip712_digest(&eth_body).unwrap());
    let sol_body = stepup(sol);
    let ocm = crypto::sign(
        &sol_key,
        &sol_ocm1_bytes(&sol_pk, &content(&sol_body)).unwrap(),
    );
    let raw = crypto::sign(&sol_key, &sol_raw_bytes(&content(&sol_body)).unwrap());
    for (name, enc, body, sig) in [
        ("stepup_eip712", "eip712", &eth_body, &eth_sig[..]),
        ("stepup_sol-ocm1", "sol-ocm1", &sol_body, &ocm[..]),
        ("stepup_sol-raw", "sol-raw", &sol_body, &raw[..]),
    ] {
        g.bench_function(name, |b| {
            b.iter(|| {
                verify_stepup(black_box(body), enc, black_box(sig), NOW, None).unwrap();
            })
        });
    }

    let msg = vec![b'm'; 256];
    let deleg_sig = eth_sign(&k1, &eip191_hash(&msg));
    g.bench_function("delegation_eip191", |b| {
        b.iter(|| {
            verify_delegation_message(
                black_box(&eth),
                black_box(&msg),
                "eip191",
                black_box(&deleg_sig),
                None,
            )
            .unwrap();
        })
    });

    // Signatures of the cert keys.
    let csk = composite::SigningKey::from_bytes(&[3; composite::PRIVATE_KEY_LEN]);
    let cpk = csk.public_key();
    let mut rng = StdRng::seed_from_u64(1);
    let csig = csk.sign(&msg, &mut rng).unwrap();
    g.bench_function("composite_verify", |b| {
        b.iter(|| composite::verify(black_box(&cpk), black_box(&msg), black_box(&csig)).unwrap())
    });
    let esk = SigningKey::from_bytes(&[4; 32]);
    let epk = esk.verifying_key().to_bytes();
    let esig = crypto::sign(&esk, &msg);
    g.bench_function("ed25519_verify", |b| {
        b.iter(|| crypto::verify(black_box(&epk), black_box(&msg), black_box(&esig)).unwrap())
    });
    g.bench_function("composite_sign", |b| {
        b.iter(|| black_box(csk.sign(black_box(&msg), &mut rng).unwrap()))
    });

    // KEM.
    let seed = KemSeed::from_seed([5; kem::SEED_LEN]);
    let ek = seed.ek();
    let mut rng = StdRng::seed_from_u64(2);
    let (ct, _) = kem::encaps(&ek, &mut rng).unwrap();
    g.bench_function("kem_encaps", |b| {
        b.iter(|| black_box(kem::encaps(black_box(&ek), &mut rng).unwrap()))
    });
    g.bench_function("kem_decaps", |b| {
        b.iter(|| black_box(seed.decaps(black_box(&ct)).unwrap()))
    });
    g.finish();
}

criterion_group!(benches, bench_pq_cost);
criterion_main!(benches);
