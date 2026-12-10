//! After a final Revoke(S) is ingested by the light client, no LITE handshake with S succeeds.

use proptest::prelude::*;
use rand::rngs::OsRng;
use tmcp_core::canon::{id_of, to_hex};
use tmcp_core::cert::{CapabilityCert, OutputLevel, Risk, ToolRecord, TrustStore};
use tmcp_core::crypto::SigningKey;
use tmcp_core::error::Error;
use tmcp_ledger::block::sign_vote;
use tmcp_ledger::chain::{propose, Chain};
use tmcp_ledger::proof::{LightClient, LightProof};
use tmcp_ledger::tx::{KeyLookup, Tx};
use tmcp_proto::lite::handshake::{client_hello, finish, respond, Tier};
use tmcp_proto::lite::session::LiteError;

const NOW: u64 = 150;

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn pk(seed: u8) -> [u8; 32] {
    key(seed).verifying_key().to_bytes()
}

struct World {
    trust: TrustStore,
    cert: CapabilityCert,
    records: Vec<ToolRecord>,
}

fn world(srv_seed: u8) -> World {
    let (ca, srv) = (key(1), key(srv_seed));
    let spk = pk(srv_seed);
    let mut trust = TrustStore::new();
    trust.add_issuer("ca", pk(1));
    let mut cert = CapabilityCert {
        server_id: id_of(&spk),
        pk: to_hex(&spk),
        capabilities: vec!["tools".into()],
        issuer: "ca".into(),
        issued_at: 100,
        expires_at: 200,
        alg: None,
        sig: String::new(),
    };
    cert.sign(&ca).unwrap();
    let mut rec = ToolRecord {
        server_id: cert.server_id.clone(),
        name: "echo".into(),
        version: "1".into(),
        def_hash: "00".into(),
        output_level: OutputLevel::Public,
        risk: Risk::Low,
        sig: String::new(),
    };
    rec.sign(&srv).unwrap();
    World {
        trust,
        cert,
        records: vec![rec],
    }
}

fn handshake(w: &World, srv_seed: u8) -> Result<(), LiteError> {
    let (hello, secret) = client_hello(vec![Tier::Lite], &mut OsRng);
    let (sh, _server) = respond(
        &hello,
        &w.cert,
        &key(srv_seed),
        w.records.clone(),
        &[Tier::Lite],
        &mut OsRng,
    )
    .unwrap();
    finish(
        &hello,
        &secret,
        &sh,
        &w.trust,
        &w.cert.server_id,
        &["tools".into()],
        NOW,
    )
    .map(|_| ())
}

/// A final block (validators 10..13, quorum 3) with `n_pad` anchors and the Revoke at `pos`.
fn revoke_block(subject: &str, n_pad: usize, pos: usize) -> (Block, usize) {
    let mut keys = KeyLookup::new();
    keys.issuers.insert("ca".into(), pk(1));
    keys.loggers.insert("log".into(), pk(60));
    let validators: Vec<[u8; 32]> = (10..14).map(pk).collect();
    let chain = Chain::new(validators, keys).unwrap();
    let mut txs: Vec<Tx> = (0..n_pad)
        .map(|i| Tx::new_anchor("log", i as u64, i as u64, "ab", &key(60)).unwrap())
        .collect();
    let pos = pos.min(txs.len());
    txs.insert(
        pos,
        Tx::new_revoke(subject, "ca", "compromised", &key(1)).unwrap(),
    );
    let mut b = propose(&chain, 1, txs).unwrap();
    b.votes = (0..3)
        .map(|i| sign_vote(&key(10 + i as u8), i, &b.header).unwrap())
        .collect();
    (b, pos)
}

use tmcp_ledger::block::Block;

fn light_client() -> LightClient {
    let mut keys = KeyLookup::new();
    keys.issuers.insert("ca".into(), pk(1));
    keys.loggers.insert("log".into(), pk(60));
    LightClient::new((10..14).map(pk).collect(), keys).unwrap()
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(24))]

    #[test]
    fn final_revoke_blocks_every_lite_handshake(srv in 2u8..40, n_pad in 0usize..6, pos in 0usize..6) {
        let mut w = world(srv);
        // before the Revoke, the handshake works
        prop_assert!(handshake(&w, srv).is_ok());
        let (block, idx) = revoke_block(&w.cert.server_id, n_pad, pos);
        let proof = LightProof::new(&block, idx).unwrap();
        light_client().ingest(&proof, &mut w.trust, &mut |_, _, _| {}).unwrap();
        for _ in 0..3 {
            prop_assert!(matches!(handshake(&w, srv), Err(LiteError::Core(Error::Revoked))));
        }
        // another server is unaffected
        let other = world(srv + 50);
        prop_assert!(handshake(&other, srv + 50).is_ok());
    }
}

#[test]
fn rejected_revoke_proof_leaves_the_handshake_working() {
    let srv = 7;
    let mut w = world(srv);
    let (block, idx) = revoke_block(&w.cert.server_id, 2, 1);
    let mut lc = light_client();
    // only 2 of 3 required votes: not final, nothing applied
    let mut weak = LightProof::new(&block, idx).unwrap();
    weak.votes.truncate(2);
    assert!(lc.ingest(&weak, &mut w.trust, &mut |_, _, _| {}).is_err());
    // wrong path: not included
    let mut bad_path = LightProof::new(&block, idx).unwrap();
    bad_path.path[0][0] ^= 1;
    assert!(lc
        .ingest(&bad_path, &mut w.trust, &mut |_, _, _| {})
        .is_err());
    assert!(handshake(&w, srv).is_ok());
    // the genuine proof, ingested twice (replay), revokes for good
    let proof = LightProof::new(&block, idx).unwrap();
    lc.ingest(&proof, &mut w.trust, &mut |_, _, _| {}).unwrap();
    lc.ingest(&proof, &mut w.trust, &mut |_, _, _| {}).unwrap();
    assert!(matches!(
        handshake(&w, srv),
        Err(LiteError::Core(Error::Revoked))
    ));
}

#[test]
fn revoke_of_an_unrelated_id_does_not_block_the_server() {
    let srv = 9;
    let mut w = world(srv);
    let (block, idx) = revoke_block("not-this-server", 0, 0);
    light_client()
        .ingest(
            &LightProof::new(&block, idx).unwrap(),
            &mut w.trust,
            &mut |_, _, _| {},
        )
        .unwrap();
    assert!(handshake(&w, srv).is_ok());
}
