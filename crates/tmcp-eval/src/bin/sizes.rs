//! E1 bytes and E3 sizes: deterministic sizes of the handshake messages and of the signed
//! records, no timing. Usage: `sizes` (run from the repository root); writes
//! `paper/data/handshake_bytes.csv` and `paper/data/records.csv`.
//!
//! Every size is measured on a real object: handshake messages are `serde_json::to_vec` of the
//! wire types of a completed handshake (JSON writes bytes as hex, so one key or signature byte
//! is two wire bytes); a record is the canonical JSON (`canon`) of the signed record, `sig`
//! included. Ledger sizes are computed from the measured signature sizes; the ledger is not
//! implemented with composite signatures.

use rand::rngs::StdRng;
use rand::SeedableRng;
use serde::Serialize;
use std::process::ExitCode;
use tmcp_core::canon::{canon, id_of_bytes, sha256, to_hex};
use tmcp_core::cert::{
    CapabilityCert, CertSigner, DelegationToken, IdentityCert, IdentityKind, OutputLevel, Risk,
    ToolRecord, TrustStore, ALG_COMPOSITE,
};
use tmcp_core::composite;
use tmcp_core::crypto::SigningKey;
use tmcp_ledger::block::{sign_vote, Header, Vote};
use tmcp_ledger::chain::ValidatorSet;
use tmcp_proto::full::handshake::{
    full_accept_finish, full_client_hello, full_client_hello_hybrid, full_finish_with_signer,
    full_respond_with_signer,
};
use tmcp_proto::lite::handshake::{
    client_hello, client_hello_hybrid, finish_with_kem, respond_with_signer, Tier,
};

const OUT_HANDSHAKE: &str = "paper/data/handshake_bytes.csv";
const OUT_RECORDS: &str = "paper/data/records.csv";
const HANDSHAKE_HEADER: &str = "tier,config,message,bytes";
const RECORDS_HEADER: &str = "record,alg,n,quorum,bytes";
/// Inside the certificates' validity window (100..200).
const NOW: u64 = 150;
const ALG_ED25519: &str = "ed25519";
/// Validator counts of the ledger rows (N = 3f + 1).
const VALIDATORS: [u8; 3] = [4, 7, 10];

/// A handshake configuration: key exchange and certificate-key algorithm.
#[derive(Clone, Copy)]
struct Config {
    name: &'static str,
    hybrid: bool,
    composite: bool,
}

const CONFIGS: [Config; 3] = [
    Config {
        name: "classical",
        hybrid: false,
        composite: false,
    },
    Config {
        name: "hybrid_kem",
        hybrid: true,
        composite: false,
    },
    Config {
        name: "hybrid_kem_composite",
        hybrid: true,
        composite: true,
    },
];

/// Key of the given algorithm from `sha256(label)` (the composite uses it and its hash as seeds).
fn signer(label: &str, composite: bool) -> CertSigner {
    let a = sha256(label.as_bytes());
    if composite {
        let mut sk = [0u8; composite::PRIVATE_KEY_LEN];
        sk[..32].copy_from_slice(&a);
        sk[32..].copy_from_slice(&sha256(&a));
        CertSigner::Composite(Box::new(composite::SigningKey::from_bytes(&sk)))
    } else {
        CertSigner::Ed25519(Box::new(SigningKey::from_bytes(&a)))
    }
}

/// Every key, certificate, tool record and the delegation of one configuration. Keys of all
/// parties (and the CA and the registry) have the same algorithm.
struct World {
    srv: CertSigner,
    agent: CertSigner,
    trust: TrustStore,
    cert: CapabilityCert,
    record: ToolRecord,
    user_cert: IdentityCert,
    agent_cert: IdentityCert,
    server_identity: IdentityCert,
    token: DelegationToken,
}

fn world(composite: bool) -> World {
    let mut rng = StdRng::seed_from_u64(1);
    let alg = composite.then(|| ALG_COMPOSITE.to_string());
    let (ca, srv, reg) = (
        signer("ca", composite),
        signer("server", composite),
        signer("registry", composite),
    );
    let (user, agent) = (signer("user", composite), signer("agent", composite));
    let mut trust = TrustStore::new();
    trust.add_issuer_key("ca", ca.verifying_key());
    trust.add_registry_key("reg", reg.verifying_key());
    let spk = srv.public_key_bytes();
    let mut cert = CapabilityCert {
        server_id: id_of_bytes(&spk),
        pk: to_hex(&spk),
        capabilities: vec!["tools".into(), "sampling".into()],
        issuer: "ca".into(),
        issued_at: 100,
        expires_at: 200,
        alg: alg.clone(),
        sig: String::new(),
    };
    cert.sign_with(&ca, &mut rng).expect("sign cert");
    let mut record = ToolRecord {
        server_id: cert.server_id.clone(),
        name: "echo".into(),
        version: "1".into(),
        def_hash: "00".into(),
        output_level: OutputLevel::Public,
        risk: Risk::Low,
        sig: String::new(),
    };
    record.sign_with(&srv, &mut rng).expect("sign record");
    let mut id_cert = |s: &CertSigner, kind| {
        let pk = s.public_key_bytes();
        let mut c = IdentityCert {
            id: id_of_bytes(&pk),
            kind,
            pk: to_hex(&pk),
            registry: "reg".into(),
            issued_at: 100,
            expires_at: 200,
            alg: alg.clone(),
            wallet: None,
            sig: String::new(),
        };
        c.sign_with(&reg, &mut rng).expect("sign identity");
        c
    };
    let user_cert = id_cert(&user, IdentityKind::User);
    let agent_cert = id_cert(&agent, IdentityKind::Agent);
    let server_identity = id_cert(&srv, IdentityKind::Server);
    let mut token = DelegationToken {
        from: user_cert.id.clone(),
        to: agent_cert.id.clone(),
        scope: vec!["echo".into()],
        exp: 200,
        sig: String::new(),
    };
    token.sign_with(&user, &mut rng).expect("sign token");
    World {
        srv,
        agent,
        trust,
        cert,
        record,
        user_cert,
        agent_cert,
        server_identity,
        token,
    }
}

fn wire<T: Serialize>(t: &T) -> usize {
    serde_json::to_vec(t).expect("serialize").len()
}

/// (tier, message, bytes) of one completed handshake of `cfg`: LITE hello and server hello; FULL
/// hello, server hello and finish (LITE has no finish message). The tool records are the one
/// record of `world`.
fn handshake(cfg: Config) -> Vec<(&'static str, &'static str, usize)> {
    let w = world(cfg.composite);
    let mut rng = StdRng::seed_from_u64(2);
    let caps = ["tools".to_string()];
    let mut rows = Vec::new();

    let (hello, secret, seed) = if cfg.hybrid {
        let (h, s, k) = client_hello_hybrid(vec![Tier::Lite], &mut rng);
        (h, s, Some(k))
    } else {
        let (h, s) = client_hello(vec![Tier::Lite], &mut rng);
        (h, s, None)
    };
    let (sh, _) = respond_with_signer(
        &hello,
        &w.cert,
        &w.srv,
        vec![w.record.clone()],
        &[Tier::Lite],
        &mut rng,
    )
    .expect("lite respond");
    finish_with_kem(
        &hello,
        &secret,
        seed.as_ref(),
        &sh,
        &w.trust,
        &w.cert.server_id,
        &caps,
        NOW,
    )
    .expect("lite finish");
    rows.push(("lite", "hello", wire(&hello)));
    rows.push(("lite", "server_hello", wire(&sh)));

    let (agent, user, deleg) = (
        w.agent_cert.clone(),
        w.user_cert.clone(),
        vec![w.token.clone()],
    );
    let (fh, secret, seed) = if cfg.hybrid {
        let (f, s, k) = full_client_hello_hybrid(agent, user, deleg, &mut rng);
        (f, s, Some(k))
    } else {
        let (f, s) = full_client_hello(agent, user, deleg, &mut rng);
        (f, s, None)
    };
    let (fsh, pending) = full_respond_with_signer(
        &fh,
        &w.cert,
        &w.srv,
        vec![w.record.clone()],
        &w.server_identity,
        &w.trust,
        NOW,
        false,
        None,
        &mut rng,
    )
    .expect("full respond");
    let (fin, _) = full_finish_with_signer(
        &fh,
        &secret,
        seed.as_ref(),
        &fsh,
        &w.trust,
        &w.cert.server_id,
        &caps,
        &w.agent,
        Risk::Low,
        NOW,
        &mut rng,
    )
    .expect("full finish");
    full_accept_finish(pending, &fin).expect("full accept");
    rows.push(("full", "hello", wire(&fh)));
    rows.push(("full", "server_hello", wire(&fsh)));
    rows.push(("full", "finish", wire(&fin)));
    rows
}

fn handshake_csv() -> String {
    let mut s = format!("{HANDSHAKE_HEADER}\n");
    for cfg in CONFIGS {
        for (tier, message, bytes) in handshake(cfg) {
            s.push_str(&format!("{tier},{},{message},{bytes}\n", cfg.name));
        }
    }
    s
}

/// Canonical JSON length of a signed record.
fn canon_len<T: Serialize>(t: &T) -> usize {
    canon(&serde_json::to_value(t).expect("to value"))
        .expect("canon")
        .len()
}

/// A block of one validator-key algorithm: (measured signature bytes, one row per N of
/// [`VALIDATORS`] as (N, quorum 2f+1, signature bytes of the quorum, JSON bytes of the votes list)).
type Ledger = (usize, Vec<(usize, usize, usize, usize)>);

/// Votes on one header signed with a key of the given algorithm. The composite vote signs the
/// canonical header (size only: the ledger has no composite vote).
fn ledger(composite: bool) -> Ledger {
    let header = Header {
        height: 1,
        prev: to_hex(&sha256(b"prev")),
        ts: NOW,
        proposer: 0,
        tx_root: to_hex(&sha256(b"root")),
    };
    let body = canon(&serde_json::to_value(&header).expect("to value")).expect("canon");
    let key = signer("validator", composite);
    let vote = |idx: u32| -> Vote {
        if composite {
            let sig = key.sign(&body, &mut StdRng::seed_from_u64(4));
            (idx, to_hex(&sig.expect("sign vote")))
        } else {
            let sk = SigningKey::from_bytes(&sha256(b"validator"));
            sign_vote(&sk, idx, &header).expect("sign vote")
        }
    };
    let sig_len = vote(0).1.len() / 2;
    let rows = VALIDATORS
        .map(|n| {
            let keys = (1..=n).map(|i| [i; 32]).collect();
            let q = ValidatorSet::new(keys).expect("3f+1").quorum();
            let votes: Vec<Vote> = (0..q as u32).map(vote).collect();
            (usize::from(n), q, q * sig_len, wire(&votes))
        })
        .to_vec();
    (sig_len, rows)
}

fn records_csv() -> String {
    let mut s = format!("{RECORDS_HEADER}\n");
    for (composite, alg) in [(false, ALG_ED25519), (true, ALG_COMPOSITE)] {
        let w = world(composite);
        for (name, bytes) in [
            ("capability_cert", canon_len(&w.cert)),
            ("identity_cert", canon_len(&w.agent_cert)),
            ("tool_record", canon_len(&w.record)),
            ("delegation_token", canon_len(&w.token)),
        ] {
            s.push_str(&format!("{name},{alg},-,-,{bytes}\n"));
        }
        let (sig_len, blocks) = ledger(composite);
        s.push_str(&format!("vote_signature,{alg},-,-,{sig_len}\n"));
        for (n, q, raw, json) in blocks {
            s.push_str(&format!(
                "block_votes_signature_bytes,{alg},{n},{q},{raw}\n"
            ));
            s.push_str(&format!("block_votes_json_bytes,{alg},{n},{q},{json}\n"));
        }
    }
    s
}

fn main() -> ExitCode {
    for (path, text) in [
        (OUT_HANDSHAKE, handshake_csv()),
        (OUT_RECORDS, records_csv()),
    ] {
        if let Err(e) = std::fs::write(path, text) {
            eprintln!("sizes: cannot write {path}: {e}");
            return ExitCode::FAILURE;
        }
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;
    use tmcp_core::kem::{CT_LEN, EK_LEN};

    /// Composite minus Ed25519: public key 1984 - 32, signature 3373 - 64 (FIPS 204 ML-DSA-65:
    /// 1952-byte key, 3309-byte signature).
    const PK_DELTA: usize = composite::PUBLIC_KEY_LEN - 32;
    const SIG_DELTA: usize = composite::SIGNATURE_LEN - 64;

    fn bytes(cfg: usize, tier: &str, message: &str) -> usize {
        handshake(CONFIGS[cfg])
            .into_iter()
            .find(|r| r.0 == tier && r.1 == message)
            .expect("row")
            .2
    }

    #[test]
    fn constants_match_fips_203_204() {
        assert_eq!((EK_LEN, CT_LEN), (1184, 1088));
        assert_eq!((PK_DELTA, SIG_DELTA), (1952, 3309));
    }

    /// The hybrid KEM adds the hex of `ek` to the hello and of `ct` to the server hello (JSON hex
    /// doubles the bytes) plus the member names; the finish does not change.
    #[test]
    fn hybrid_kem_deltas_are_the_fips_203_sizes_as_hex() {
        let hello_names = r#","kem":["x25519-mlkem768","x25519"],"ek_c":"""#.len();
        let reply_names = r#","kem":"x25519-mlkem768","ct":"""#.len();
        for tier in ["lite", "full"] {
            assert_eq!(
                bytes(1, tier, "hello") - bytes(0, tier, "hello"),
                2 * EK_LEN + hello_names,
                "{tier} hello"
            );
            assert_eq!(
                bytes(1, tier, "server_hello") - bytes(0, tier, "server_hello"),
                2 * CT_LEN + reply_names,
                "{tier} server_hello"
            );
        }
        assert_eq!(bytes(1, "full", "finish"), bytes(0, "full", "finish"));
    }

    /// Composite keys replace each Ed25519 public key and signature in the message (hex again)
    /// and add an `alg` member to each certificate. Counts per message, from the wire types:
    /// (public keys, signatures, certificates with `alg`).
    #[test]
    fn composite_deltas_are_the_fips_204_sizes_as_hex() {
        let alg = format!(r#","alg":"{ALG_COMPOSITE}""#).len();
        for (tier, message, pks, sigs, algs) in [
            // cert + record + sig_s
            ("lite", "server_hello", 1, 3, 1),
            // agent cert, user cert, delegation token
            ("full", "hello", 2, 3, 2),
            // cert + record + sig_s, server identity
            ("full", "server_hello", 2, 4, 2),
            // sig_c
            ("full", "finish", 0, 1, 0),
            // no key or signature
            ("lite", "hello", 0, 0, 0),
        ] {
            assert_eq!(
                bytes(2, tier, message) - bytes(1, tier, message),
                2 * (pks * PK_DELTA + sigs * SIG_DELTA) + algs * alg,
                "{tier} {message}"
            );
        }
    }

    #[test]
    fn handshake_csv_has_five_messages_per_config() {
        let csv = handshake_csv();
        let lines: Vec<&str> = csv.lines().collect();
        assert_eq!(lines.len(), 1 + 3 * 5);
        assert_eq!(lines[0], HANDSHAKE_HEADER);
        assert!(lines[1].starts_with("lite,classical,hello,"));
        assert!(lines[5].starts_with("full,classical,finish,"));
    }

    /// Ledger sizes follow from the measured signature size: quorum 3, 5, 7 for N = 4, 7, 10; the
    /// block grows by 3309 signature bytes per vote (2 x that in hex JSON).
    #[test]
    fn ledger_arithmetic_from_measured_sizes() {
        let (ed_len, ed) = ledger(false);
        let (comp_len, comp) = ledger(true);
        assert_eq!((ed_len, comp_len), (64, composite::SIGNATURE_LEN));
        let q: Vec<usize> = ed.iter().map(|r| r.1).collect();
        assert_eq!(q, [3, 5, 7]);
        for (e, c) in ed.iter().zip(&comp) {
            assert_eq!((e.0, e.1), (c.0, c.1));
            assert_eq!(e.2, e.1 * 64);
            assert_eq!(c.2, c.1 * composite::SIGNATURE_LEN);
            assert_eq!(c.2 - e.2, SIG_DELTA * e.1);
            assert_eq!(c.3 - e.3, 2 * SIG_DELTA * e.1);
        }
    }

    #[test]
    fn records_csv_rows() {
        let csv = records_csv();
        let lines: Vec<&str> = csv.lines().collect();
        assert_eq!(lines[0], RECORDS_HEADER);
        // 4 records + vote signature + 3 N x 2 sizes, for 2 algorithms
        assert_eq!(lines.len(), 1 + 2 * (4 + 1 + 6));
        let get = |rec: &str, alg: &str| -> usize {
            let l = lines
                .iter()
                .find(|l| l.starts_with(&format!("{rec},{alg},")))
                .expect("row");
            l.rsplit(',').next().unwrap().parse().unwrap()
        };
        // a tool record has one signature and no key: it grows by the signature delta in hex
        assert_eq!(
            get("tool_record", ALG_COMPOSITE) - get("tool_record", ALG_ED25519),
            2 * SIG_DELTA
        );
        assert_eq!(get("vote_signature", ALG_ED25519), 64);
        assert_eq!(get("vote_signature", ALG_COMPOSITE), 3373);
    }

    // ---- test-writer edge cases (E1-E4) ----

    use tmcp_proto::full::handshake::{FullHello, FullServerHello};
    use tmcp_proto::lite::handshake::{Hello, ServerHello};
    use tmcp_proto::lite::session::VERSION;

    /// Hex placeholder of `n` bytes (JSON writes one byte as two characters).
    fn hex(n: usize) -> String {
        "0".repeat(2 * n)
    }

    /// The repository root (the binary is run from there, see the module docs).
    fn repo_root() -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
    }

    /// (record, alg, n) -> bytes of `records_csv()`.
    fn record_rows() -> Vec<(String, String, String, String, usize)> {
        records_csv()
            .lines()
            .skip(1)
            .map(|l| {
                let f: Vec<&str> = l.split(',').collect();
                assert_eq!(f.len(), 5, "{l}");
                (
                    f[0].to_string(),
                    f[1].to_string(),
                    f[2].to_string(),
                    f[3].to_string(),
                    f[4].parse().expect("bytes"),
                )
            })
            .collect()
    }

    fn record_bytes(rec: &str, alg: &str, n: &str) -> usize {
        let rows = record_rows();
        let hits: Vec<_> = rows
            .iter()
            .filter(|r| r.0 == rec && r.1 == alg && r.2 == n)
            .collect();
        assert_eq!(hits.len(), 1, "{rec} {alg} {n}: exactly one row");
        hits[0].4
    }

    /// AC1/AC2 determinism: two runs give byte-identical CSVs.
    #[test]
    fn csvs_are_byte_identical_across_two_runs() {
        assert_eq!(handshake_csv().as_bytes(), handshake_csv().as_bytes());
        assert_eq!(records_csv().as_bytes(), records_csv().as_bytes());
    }

    /// AC1/AC2 provenance: the committed CSVs are exactly what the README command produces, and
    /// each README names that command and the output file.
    #[test]
    fn committed_csvs_are_reproduced_by_the_readme_command() {
        for (out, text) in [
            (OUT_HANDSHAKE, handshake_csv()),
            (OUT_RECORDS, records_csv()),
        ] {
            let csv = repo_root().join(out);
            let committed = std::fs::read(&csv).expect("committed csv");
            assert_eq!(committed, text.as_bytes(), "{out} differs from a fresh run");
            let readme = repo_root().join(out.replace(".csv", ".README.md"));
            let doc = std::fs::read_to_string(&readme).expect("README next to the csv");
            let file = out.rsplit('/').next().unwrap();
            assert!(doc.starts_with(&format!("# {file}")), "{readme:?}");
            assert!(
                doc.contains("`cargo run -p tmcp-eval --bin sizes`"),
                "{readme:?} names the command"
            );
            assert!(doc.contains("repository root"), "{readme:?} names the cwd");
            assert!(doc.contains("crates/tmcp-eval/src/bin/sizes.rs"));
        }
    }

    /// AC1: every handshake row equals the wire length of a message rebuilt in the test with the
    /// spec sizes as hex placeholders (nonce 16, X25519 32, signature 64 / 3373, `ek` 1184,
    /// `ct` 1088) around the same certificates and records. The finish is covered by the
    /// classical/composite delta test (its context is not exposed).
    #[test]
    fn handshake_rows_equal_messages_rebuilt_from_spec_sizes() {
        for (i, cfg) in CONFIGS.iter().enumerate() {
            let w = world(cfg.composite);
            let sig = if cfg.composite {
                composite::SIGNATURE_LEN
            } else {
                64
            };
            let hello = |tier: Tier| Hello {
                v: VERSION,
                tiers_offered: vec![tier],
                nc: hex(16),
                epk_c: hex(32),
                kem: cfg
                    .hybrid
                    .then(|| vec!["x25519-mlkem768".into(), "x25519".into()]),
                ek_c: cfg.hybrid.then(|| hex(EK_LEN)),
            };
            let server_hello = |tier: Tier| ServerHello {
                cert: w.cert.clone(),
                tool_records: vec![w.record.clone()],
                tier,
                ns: hex(16),
                epk_s: hex(32),
                sig_s: hex(sig),
                kem: cfg.hybrid.then(|| "x25519-mlkem768".into()),
                ct: cfg.hybrid.then(|| hex(CT_LEN)),
            };
            let full_hello = FullHello {
                lite: hello(Tier::Full),
                agent_cert: w.agent_cert.clone(),
                user_cert: w.user_cert.clone(),
                delegation: vec![w.token.clone()],
                deleg_stepup: None,
            };
            let full_server_hello = FullServerHello {
                lite: server_hello(Tier::Full),
                server_identity: w.server_identity.clone(),
            };
            for (tier, message, want) in [
                ("lite", "hello", wire(&hello(Tier::Lite))),
                ("lite", "server_hello", wire(&server_hello(Tier::Lite))),
                ("full", "hello", wire(&full_hello)),
                ("full", "server_hello", wire(&full_server_hello)),
            ] {
                assert_eq!(
                    bytes(i, tier, message),
                    want,
                    "{} {tier} {message}",
                    cfg.name
                );
            }
        }
    }

    /// AC1: the CSV text carries exactly the measured rows, in order, under each config name.
    #[test]
    fn handshake_csv_rows_are_the_measured_rows() {
        let csv = handshake_csv();
        let mut lines = csv.lines().skip(1);
        for cfg in CONFIGS {
            for (tier, message, n) in handshake(cfg) {
                assert_eq!(
                    lines.next(),
                    Some(format!("{tier},{},{message},{n}", cfg.name).as_str())
                );
            }
        }
        assert_eq!(lines.next(), None);
        assert!(csv.ends_with('\n') && !csv.contains('\r'));
    }

    /// AC2: records are real signatures (they verify with the signer's key) of the spec sizes,
    /// and each CSV row equals the canonical JSON length recomputed here.
    #[test]
    fn records_are_verifiable_signatures_of_spec_sizes() {
        for (comp, alg) in [(false, ALG_ED25519), (true, ALG_COMPOSITE)] {
            let w = world(comp);
            let (pk, sig) = if comp {
                (composite::PUBLIC_KEY_LEN, composite::SIGNATURE_LEN)
            } else {
                (32, 64)
            };
            let key = |l: &str| signer(l, comp).verifying_key();
            w.cert.verify_with(&key("ca")).expect("cert verifies");
            w.agent_cert
                .verify_with(&key("registry"))
                .expect("id verifies");
            w.record
                .verify_with(&key("server"))
                .expect("record verifies");
            w.token.verify_with(&key("user")).expect("token verifies");
            for (name, v, has_pk) in [
                (
                    "capability_cert",
                    serde_json::to_value(&w.cert).unwrap(),
                    true,
                ),
                (
                    "identity_cert",
                    serde_json::to_value(&w.agent_cert).unwrap(),
                    true,
                ),
                (
                    "tool_record",
                    serde_json::to_value(&w.record).unwrap(),
                    false,
                ),
                (
                    "delegation_token",
                    serde_json::to_value(&w.token).unwrap(),
                    false,
                ),
            ] {
                assert_eq!(
                    v["sig"].as_str().unwrap().len(),
                    2 * sig,
                    "{name} {alg} sig"
                );
                if has_pk {
                    assert_eq!(v["pk"].as_str().unwrap().len(), 2 * pk, "{name} {alg} pk");
                }
                let len = canon(&v).unwrap().len();
                assert_eq!(record_bytes(name, alg, "-"), len, "{name} {alg}");
            }
        }
    }

    /// AC1/AC2 per record type, composite minus Ed25519:
    /// - capability_cert, identity_cert: hex(1952+32) + hex(3309+64) - hex(32) - hex(64) plus the
    ///   canonical `"alg":"mldsa65-ed25519",` member (absent for Ed25519) = 2*1952 + 2*3309 + 24;
    /// - tool_record, delegation_token (signature, no key, no `alg`): hex(3309+64) - hex(64);
    /// - vote_signature (raw bytes): 3309;
    /// - block_votes_signature_bytes: quorum * 3309; block_votes_json_bytes: quorum * 2 * 3309.
    #[test]
    fn composite_record_deltas_per_record_type() {
        let hx = |n: usize| 2 * n;
        let alg_member = format!(r#""alg":"{ALG_COMPOSITE}","#).len();
        assert_eq!(alg_member, 24);
        let cert_delta = hx(1952 + 32) + hx(3309 + 64) - hx(32) - hx(64) + alg_member;
        let sig_only = hx(3309 + 64) - hx(64);
        for (rec, want) in [
            ("capability_cert", cert_delta),
            ("identity_cert", cert_delta),
            ("tool_record", sig_only),
            ("delegation_token", sig_only),
            ("vote_signature", 3309),
        ] {
            assert_eq!(
                record_bytes(rec, ALG_COMPOSITE, "-") - record_bytes(rec, ALG_ED25519, "-"),
                want,
                "{rec}"
            );
        }
        for (n, q) in [("4", 3), ("7", 5), ("10", 7)] {
            let d = |rec| record_bytes(rec, ALG_COMPOSITE, n) - record_bytes(rec, ALG_ED25519, n);
            assert_eq!(d("block_votes_signature_bytes"), q * 3309, "N={n}");
            assert_eq!(d("block_votes_json_bytes"), q * 2 * 3309, "N={n}");
        }
    }

    /// AC2: the votes list JSON counted by hand: `[` + q x `[i,"<2s hex>"]` + (q-1) commas +
    /// `]`, with i < 10 one digit, so 2 + q*(2s + 6) + (q - 1); raw bytes = q*s.
    #[test]
    fn block_votes_bytes_match_a_hand_counted_vote_list() {
        for alg in [ALG_ED25519, ALG_COMPOSITE] {
            let s = record_bytes("vote_signature", alg, "-");
            for r in record_rows().iter().filter(|r| r.1 == alg && r.2 != "-") {
                let q: usize = r.3.parse().unwrap();
                let want = if r.0 == "block_votes_json_bytes" {
                    2 + q * (2 * s + 6) + (q - 1)
                } else {
                    assert_eq!(r.0, "block_votes_signature_bytes");
                    q * s
                };
                assert_eq!(r.4, want, "{} {alg} N={}", r.0, r.2);
            }
        }
    }

    /// AC2 boundary: only N = 3f + 1 is offered, quorum is 2f + 1 (and > 2N/3); the validator
    /// set refuses every N of another form (both sides of 4, 7, 10) and the empty set; N = 1
    /// (f = 0) is the smallest accepted set, with quorum 1.
    #[test]
    fn ledger_rows_offer_only_n_of_form_3f_plus_1() {
        let mut ns: Vec<(usize, usize)> = record_rows()
            .iter()
            .filter(|r| r.2 != "-")
            .map(|r| (r.2.parse().unwrap(), r.3.parse().unwrap()))
            .collect();
        ns.sort_unstable();
        ns.dedup();
        assert_eq!(ns, [(4, 3), (7, 5), (10, 7)]);
        for (n, q) in ns {
            assert_eq!((n - 1) % 3, 0, "N={n}");
            let f = (n - 1) / 3;
            assert_eq!(q, 2 * f + 1);
            assert!(3 * q > 2 * n && q <= n, "N={n} q={q}");
        }
        assert!(VALIDATORS.iter().all(|n| (n - 1) % 3 == 0));
        let set = |n: u8| ValidatorSet::new((1..=n).map(|i| [i; 32]).collect());
        assert!(ValidatorSet::new(Vec::new()).is_err(), "empty set");
        for n in [2u8, 3, 5, 6, 8, 9, 11] {
            assert!(set(n).is_err(), "N={n} must be refused");
        }
        assert_eq!(set(1).expect("N=1").quorum(), 1);
        // duplicate keys are not N distinct validators
        assert!(ValidatorSet::new(vec![[1; 32]; 4]).is_err());
    }
}
