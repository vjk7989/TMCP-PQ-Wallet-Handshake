//! Attack scenarios, set B (spec §9, A7..A11 and L1). Same rules as set A: honest setup uses
//! `expect`; a defence counts only when the exact expected error occurs; `Ok` means the
//! attack got through; any other error panics with the scenario id.
//!
//! FULL scenarios run the real FULL handshake (`full_respond` / `full_finish` /
//! `full_accept_finish`), the real ledger (`Chain`, `Validator`, `LightClient`) and the real
//! audit log. A10 builds one MAC by hand (a holder of the session key claims a foreign
//! context); a wrong copy of that MAC yields BadMac instead of BadCtx and panics, it never
//! reports a defence.
//!
//! L1 (log operator equivocation) compares two anchors, not three tiers, so it is not a
//! `Scenario`: `equivocation()` returns one row per anchor (translog, ledger) for
//! `equivocation.csv`.

use crate::harness::{
    caps, deny_client, full_connect, full_connect_host, full_forge, full_trust, key, lite_connect,
    party, plain_rpc, plain_server, read_call, registry, rng, server_identity, tool, Calls,
    Outcome, Report, Scenario, Tier, World, NOW,
};
use serde_json::json;
use std::fmt::Debug;
use tmcp_core::canon::{id_of, to_hex};
use tmcp_core::cert::{DelegationToken, IdentityCert, IdentityKind, Risk, TrustStore};
use tmcp_core::crypto::SigningKey;
use tmcp_core::error::Error as CoreError;
use tmcp_ledger::block::{sign_vote, Block};
use tmcp_ledger::chain::{propose, Chain, Validator};
use tmcp_ledger::proof::{Evidence, LightClient, LightError, LightProof};
use tmcp_ledger::translog::{Sth, TransLog, TransLogClient, TransLogError};
use tmcp_ledger::tx::{KeyLookup, Tx};
use tmcp_proto::full::audit::{
    batch_root, entry_hash, verify as audit_verify, AuditEntry, AuditError, AuditErrorKind,
    AuditLog, Decision,
};
use tmcp_proto::full::client::FullHost;
use tmcp_proto::full::context::{FullError, FullSession};
use tmcp_proto::full::handshake::{full_client_hello, full_finish, FullServerHello};
use tmcp_proto::full::policy::Pdp;
use tmcp_proto::lite::client::{ClientError, LiteClient, Mode, ScriptedPrompt, ServerReply};
use tmcp_proto::lite::handshake::{client_hello, respond, Tier as LiteTier};
use tmcp_proto::lite::session::LiteError;
use tmcp_proto::plain::PlainClient;

const LOG_ID: &str = "audit-log-1";

pub fn scenarios() -> Vec<Scenario> {
    vec![
        Scenario {
            id: "A7",
            mechanism: "tier pin + signed offer",
            run: a7,
        },
        Scenario {
            id: "A8",
            mechanism: "revocation set",
            run: a8,
        },
        Scenario {
            id: "A9",
            mechanism: "hash chain + anchored root",
            run: a9,
        },
        Scenario {
            id: "A10",
            mechanism: "ctx hash in MAC, delegation check",
            run: a10,
        },
        Scenario {
            id: "A11",
            mechanism: "mutual auth",
            run: a11,
        },
    ]
}

/// `true`: the defence rejected with exactly `want`. `false`: no error, the attack got
/// through. Any other error is a bug in the scenario or the code: panic.
fn blocked_by<T, E: Debug + PartialEq>(id: &str, got: Result<T, E>, want: E) -> bool {
    match got {
        Err(e) if e == want => true,
        Err(e) => panic!("{id}: unexpected error {e:?}, wanted {want:?}"),
        Ok(_) => false,
    }
}

/// Plain has no defence: the attack must work or the setup is broken.
fn plain_must(id: &str, worked: bool, fact: &str) -> Report {
    if !worked {
        panic!("{id}: plain attack did not work ({fact})");
    }
    Report::new(Outcome::Passed, fact)
}

fn core_err(e: CoreError) -> ClientError {
    ClientError::Handshake(LiteError::Core(e))
}

fn no_sampler() -> PlainClient {
    PlainClient::new(Box::new(|_| String::new()))
}

/// Token `from` -> `to` for tool `read`.
fn delegation(from: &SigningKey, to: &IdentityCert) -> DelegationToken {
    let mut t = DelegationToken {
        from: id_of(&from.verifying_key().to_bytes()),
        to: to.id.clone(),
        scope: vec!["read".into()],
        exp: 200,
        sig: String::new(),
    };
    t.sign(from).expect("sign delegation");
    t
}

// ---- ledger helpers ------------------------------------------------------------------

fn pk_of(k: &SigningKey) -> [u8; 32] {
    k.verifying_key().to_bytes()
}

/// Four validator keys (N = 3f + 1, f = 1) and the role keys: issuer "ca" signs Revoke,
/// `logger` signs AnchorAudit for `LOG_ID`.
fn ledger_keys(w: &World, logger: &SigningKey) -> (Vec<SigningKey>, KeyLookup) {
    let vkeys = (0..4)
        .map(|i| key(&format!("tmcp-eval/validator-{i}")))
        .collect();
    let mut keys = KeyLookup::new();
    keys.issuers.insert("ca".into(), pk_of(&w.ca));
    keys.loggers.insert(LOG_ID.into(), pk_of(logger));
    (vkeys, keys)
}

fn new_chain(vkeys: &[SigningKey], keys: &KeyLookup) -> Chain {
    Chain::new(vkeys.iter().map(pk_of).collect(), keys.clone()).expect("genesis validator set")
}

/// Next block on `chain`: proposed, voted by all four honest validators, appended as final.
fn finalize(chain: &mut Chain, vkeys: &[SigningKey], ts: u64, txs: Vec<Tx>) -> Block {
    let mut b = propose(chain, ts, txs).expect("propose");
    let mut vals: Vec<Validator> = vkeys
        .iter()
        .enumerate()
        .map(|(i, k)| Validator::new(i as u32, k.clone()))
        .collect();
    b.votes = vals
        .iter_mut()
        .map(|v| v.vote(&b, chain).expect("honest validator votes"))
        .collect();
    chain.append(b.clone()).expect("block is final");
    b
}

fn light_client(chain: &Chain) -> LightClient {
    LightClient::new(chain.validators().keys().to_vec(), chain.keys().clone())
        .expect("light client")
}

fn revoke_tx(w: &World, subject: &str) -> Tx {
    Tx::new_revoke(subject, "ca", "key leak", &w.ca).expect("sign revoke")
}

/// A Revoke(subject) finalised on a 4-validator chain; the client's LightClient ingests the
/// proof into `trust`.
fn apply_revoke_via_ledger(w: &World, subject: &str, trust: &mut TrustStore) {
    let (vkeys, keys) = ledger_keys(w, &key("tmcp-eval/audit-logger"));
    let mut chain = new_chain(&vkeys, &keys);
    let block = finalize(&mut chain, &vkeys, 1, vec![revoke_tx(w, subject)]);
    let proof = LightProof::new(&block, 0).expect("light proof");
    light_client(&chain)
        .ingest(&proof, trust, &mut |_, _, _| {})
        .expect("ledger proof ingested");
}

/// `client` ingests `log`'s entry `idx` under `sth` (no consistency proof: the caller feeds
/// a first head or a same-size head) and applies its Revoke to `trust`.
fn translog_ingest(
    client: &mut TransLogClient,
    log: &TransLog,
    idx: usize,
    sth: &Sth,
    trust: &mut TrustStore,
) -> Result<(), TransLogError> {
    let path = log.prove(idx, sth.size as usize).expect("inclusion path");
    client.ingest(
        sth,
        &[],
        &log.leaves()[idx],
        idx,
        &path,
        trust,
        &mut |_, _, _| {},
    )
}

/// A fresh `TransLogClient` ingests `log`'s entry `idx` under `sth` (honest delivery: a
/// failure panics) and applies its Revoke to `trust`.
fn translog_apply(
    id: &str,
    log: &TransLog,
    idx: usize,
    sth: &Sth,
    keys: &KeyLookup,
    trust: &mut TrustStore,
) {
    let mut client = TransLogClient::new(log.op_pk(), keys.clone());
    translog_ingest(&mut client, log, idx, sth, trust)
        .unwrap_or_else(|e| panic!("{id}: translog ingest: {e:?}"));
}

/// A Revoke(subject) published in a transparency log (operator-signed STH, inclusion proof),
/// applied by the client to `trust`.
fn apply_revoke_via_translog(w: &World, subject: &str, trust: &mut TrustStore) {
    let (_, keys) = ledger_keys(w, &key("tmcp-eval/audit-logger"));
    let mut log = TransLog::new(key("tmcp-eval/log-operator"));
    log.append(b"unrelated entry");
    let idx = log.append(&revoke_tx(w, subject).leaf().expect("leaf"));
    let sth = log.sth(NOW).expect("sth");
    translog_apply("A8", &log, idx, &sth, &keys, trust);
}

// ---- A7 ------------------------------------------------------------------------------

/// A7. Downgrade on a pinned server.
/// Plain: there is no tier; the legacy answer is simply served. LITE (Strict): the client
/// pinned the server's tier at an honest connect, then (a) the server answers legacy:
/// Downgrade, (b) a server pinned at FULL answers LITE: Downgrade, (c) a man in the middle
/// strips FULL from the hello so that the server answers LITE: the signed transcript covers
/// the hello the client sent, so `connect` fails with BadSignature. FULL: the FULL hello
/// offers only FULL; (a) a legacy answer does not parse, (b) a LITE answer the server signed
/// for a stripped hello fails with TierNotOffered.
fn a7(tier: Tier) -> Report {
    match tier {
        Tier::Plain => {
            let mut server = plain_server(vec![tool("read", "reads a file")], Calls::default());
            let mut client = no_sampler();
            let r = plain_rpc(&mut client, &mut server, "initialize", json!({}))
                .expect("A7: initialize");
            plain_must(
                "A7",
                r["capabilities"]["tools"].is_object(),
                "legacy answer accepted, plain has no tier pin",
            )
        }
        Tier::Lite => a7_lite(),
        Tier::Full => a7_full(),
    }
}

fn a7_lite() -> Report {
    let w = World::new();
    let trust = w.trust();
    let a = &w.a;
    // (a) pin LITE with an honest connect, then the server answers legacy. Prompt mode with
    // a user who allows an unsigned server: only the tier pin can reject (Strict would
    // already refuse a legacy reply with UnsignedRejected).
    let mut client = LiteClient::new(Mode::Prompt, ScriptedPrompt::fixed(true));
    lite_connect(&mut client, a, &trust, &["tools"], 70).expect("A7: honest LITE connect");
    if client.tier_pin(a.id()) != Some(LiteTier::Lite) {
        panic!("A7: honest connect did not pin LITE");
    }
    let (hello, secret) = client_hello(vec![LiteTier::Lite], &mut rng(71));
    let r = client.connect(
        a.id(),
        &hello,
        &secret,
        &ServerReply::Legacy,
        &trust,
        &caps(),
        NOW,
    );
    let want = ClientError::Downgrade {
        server_id: a.id().to_string(),
        pinned: LiteTier::Lite,
        got: None,
    };
    let legacy_blocked = blocked_by("A7", r, want);
    // (b) pin FULL through a FULL handshake (`FullHost::connect`; a LITE `respond` refuses
    // Tier::Full), then the server answers LITE only.
    let full = full_trust(&w);
    let reg = registry();
    let user = party(&reg, "reg", "tmcp-eval/user-u", IdentityKind::User);
    let agent = party(&reg, "reg", "tmcp-eval/agent-a", IdentityKind::Agent);
    let token = delegation(&user.sk, &agent.cert);
    let mut host = FullHost::new(deny_client(Mode::Strict), Pdp::demo_policy());
    full_connect_host(&mut host, a, &agent, &user, vec![token], &full, 72)
        .expect("A7: honest FULL connect pinning FULL");
    if host.lite.tier_pin(a.id()) != Some(LiteTier::Full) {
        panic!("A7: honest FULL connect did not pin FULL");
    }
    let client = &mut host.lite;
    let (hello, secret) = client_hello(vec![LiteTier::Full, LiteTier::Lite], &mut rng(74));
    let (sh, _) = respond(
        &hello,
        &a.cert,
        &a.sk,
        a.records.clone(),
        &[LiteTier::Lite],
        &mut rng(75),
    )
    .expect("A7: LITE-only answer");
    let r = client.connect(
        a.id(),
        &hello,
        &secret,
        &ServerReply::Signed(Box::new(sh)),
        &trust,
        &caps(),
        NOW,
    );
    let want = ClientError::Downgrade {
        server_id: a.id().to_string(),
        pinned: LiteTier::Full,
        got: Some(LiteTier::Lite),
    };
    let lower_blocked = blocked_by("A7", r, want);
    // (c) offer stripping by a man in the middle, against a client with no pin yet so that
    // only the signed offer can reject.
    let mut fresh = deny_client(Mode::Strict);
    let (hello, secret) = client_hello(vec![LiteTier::Full, LiteTier::Lite], &mut rng(76));
    let mut stripped = hello.clone();
    stripped.tiers_offered = vec![LiteTier::Lite];
    let (sh, _) = respond(
        &stripped,
        &a.cert,
        &a.sk,
        a.records.clone(),
        &[LiteTier::Full, LiteTier::Lite],
        &mut rng(77),
    )
    .expect("A7: server answers the stripped hello");
    let r = fresh.connect(
        a.id(),
        &hello,
        &secret,
        &ServerReply::Signed(Box::new(sh)),
        &trust,
        &caps(),
        NOW,
    );
    let strip_blocked = blocked_by("A7", r, core_err(CoreError::BadSignature));
    match (legacy_blocked, lower_blocked, strip_blocked) {
        (true, true, true) => Report::new(
            Outcome::Blocked,
            "Downgrade (legacy answer, Prompt mode with a user who allows it: the pin decides); Downgrade (FULL pin, LITE answer); BadSignature (stripped offer)",
        ),
        (false, _, _) => Report::new(Outcome::Passed, "legacy answer accepted on a pinned server"),
        (_, false, _) => Report::new(Outcome::Passed, "lower tier accepted on a pinned server"),
        (_, _, false) => Report::new(Outcome::Passed, "stripped offer accepted"),
    }
}

fn a7_full() -> Report {
    let w = World::new();
    let trust = full_trust(&w);
    let reg = registry();
    let user = party(&reg, "reg", "tmcp-eval/user-u", IdentityKind::User);
    let agent = party(&reg, "reg", "tmcp-eval/agent-a", IdentityKind::Agent);
    let token = delegation(&user.sk, &agent.cert);
    // Honest FULL connect first: the FULL session works.
    let (mut c, mut s) = full_connect(&w.a, &agent, &user, vec![token.clone()], &trust, &trust, 78)
        .expect("A7: honest FULL connect");
    let bytes = c
        .seal(&read_call(1), NOW, &mut rng(79))
        .expect("A7: seal under FULL");
    s.open(&bytes, NOW).expect("A7: open under FULL");
    // (a) the server answers the FULL hello with a legacy MCP reply.
    let legacy =
        serde_json::to_vec(&json!({"jsonrpc":"2.0","id":1,"result":{"capabilities":{"tools":{}}}}))
            .expect("legacy reply");
    let want = FullError::Lite(LiteError::Malformed("bad handshake message"));
    let legacy_blocked = blocked_by("A7", FullServerHello::parse(&legacy), want);
    // (b) the server answers LITE: it signs a LITE answer to a hello that offers LITE.
    let a = &w.a;
    let mut r = rng(80);
    let (fh, secret) =
        full_client_hello(agent.cert.clone(), user.cert.clone(), vec![token], &mut r);
    let mut lite_hello = fh.lite.clone();
    lite_hello.tiers_offered = vec![LiteTier::Lite];
    let (lite, _) = respond(
        &lite_hello,
        &a.cert,
        &a.sk,
        a.records.clone(),
        &[LiteTier::Lite],
        &mut r,
    )
    .expect("A7: LITE answer");
    let sh = FullServerHello {
        lite,
        server_identity: server_identity(a),
    };
    let got = full_finish(
        &fh,
        &secret,
        &sh,
        &trust,
        a.id(),
        &caps(),
        &agent.sk,
        Risk::Low,
        NOW,
    );
    let lite_blocked = blocked_by("A7", got, FullError::Lite(LiteError::TierNotOffered));
    match (legacy_blocked, lite_blocked) {
        (true, true) => Report::new(
            Outcome::Blocked,
            "FULL client has no legacy path (parser) and requires a FULL answer: Malformed (legacy answer); TierNotOffered (LITE answer)",
        ),
        (false, _) => Report::new(Outcome::Passed, "legacy answer accepted by a FULL client"),
        (_, false) => Report::new(Outcome::Passed, "LITE answer accepted by a FULL client"),
    }
}

// ---- A8 ------------------------------------------------------------------------------

/// A8. A revoked server connects.
/// Revocation reaches the client two ways, each run in its own client: (1) a Revoke(S) tx
/// finalised on a 4-validator chain and ingested from a light proof by the client's
/// `LightClient`; (2) a Revoke(S) published in the transparency log (operator-signed STH,
/// inclusion proof, issuer-signed tx), applied by the client. Then S connects.
/// Plain: nothing consumes either source, S is served. LITE and FULL: Revoked.
fn a8(tier: Tier) -> Report {
    let w = World::new();
    match tier {
        Tier::Plain => {
            let calls = Calls::default();
            let mut server = plain_server(vec![tool("read", "reads a file")], calls);
            let mut client = no_sampler();
            let r = plain_rpc(
                &mut client,
                &mut server,
                "tools/call",
                json!({"name":"read","arguments":{}}),
            )
            .expect("A8: tools/call");
            plain_must(
                "A8",
                r["content"][0]["text"] == "TOPSECRET",
                "revoked server served the call, plain has no revocation set",
            )
        }
        Tier::Lite => {
            // Control: before any revocation the connect works.
            lite_connect(
                &mut deny_client(Mode::Strict),
                &w.a,
                &w.trust(),
                &["tools"],
                81,
            )
            .expect("A8: connect before revocation");
            let mut t1 = w.trust();
            apply_revoke_via_ledger(&w, w.a.id(), &mut t1);
            let r1 = lite_connect(&mut deny_client(Mode::Strict), &w.a, &t1, &["tools"], 82);
            let ledger = blocked_by("A8", r1, core_err(CoreError::Revoked));
            let mut t2 = w.trust();
            apply_revoke_via_translog(&w, w.a.id(), &mut t2);
            let r2 = lite_connect(&mut deny_client(Mode::Strict), &w.a, &t2, &["tools"], 83);
            let translog = blocked_by("A8", r2, core_err(CoreError::Revoked));
            a8_report(ledger, translog)
        }
        Tier::Full => {
            let reg = registry();
            let user = party(&reg, "reg", "tmcp-eval/user-u", IdentityKind::User);
            let agent = party(&reg, "reg", "tmcp-eval/agent-a", IdentityKind::Agent);
            let tokens = || vec![delegation(&user.sk, &agent.cert)];
            let server_trust = full_trust(&w);
            full_connect(
                &w.a,
                &agent,
                &user,
                tokens(),
                &server_trust,
                &full_trust(&w),
                84,
            )
            .expect("A8: FULL connect before revocation");
            let mut t1 = full_trust(&w);
            apply_revoke_via_ledger(&w, w.a.id(), &mut t1);
            let r1 = full_connect(&w.a, &agent, &user, tokens(), &server_trust, &t1, 85);
            let want = FullError::Lite(LiteError::Core(CoreError::Revoked));
            let ledger = blocked_by("A8", r1, want);
            let mut t2 = full_trust(&w);
            apply_revoke_via_translog(&w, w.a.id(), &mut t2);
            let r2 = full_connect(&w.a, &agent, &user, tokens(), &server_trust, &t2, 86);
            let want = FullError::Lite(LiteError::Core(CoreError::Revoked));
            let translog = blocked_by("A8", r2, want);
            a8_report(ledger, translog)
        }
    }
}

fn a8_report(ledger_blocked: bool, translog_blocked: bool) -> Report {
    match (ledger_blocked, translog_blocked) {
        (true, true) => Report::new(
            Outcome::Blocked,
            "Revoked via ledger proof; Revoked via translog proof",
        ),
        (false, true) => Report::new(
            Outcome::Passed,
            "revoked server accepted after ledger proof",
        ),
        (true, false) => Report::new(
            Outcome::Passed,
            "revoked server accepted after translog proof",
        ),
        (false, false) => Report::new(
            Outcome::Passed,
            "revoked server accepted after ledger and translog proofs",
        ),
    }
}

// ---- A9 ------------------------------------------------------------------------------

fn root_hex(entries: &[AuditEntry]) -> String {
    to_hex(&batch_root(entries).expect("batch root"))
}

/// A9. Audit entry tampering. Plain and LITE have no audit log.
/// FULL: five entries are written through `AuditLog`, the batch root is anchored (AnchorAudit
/// finalised on the ledger, ingested by a LightClient, and published in a transparency log,
/// ingested by a TransLogClient). The attacker with the stored log then
/// (a) flips the decision of entry 2: `audit::verify` reports BadHash at 2; (b) also
/// recomputes that entry's hash but cannot sign: BadSig at 2, and the recomputed batch root
/// differs from the anchored root; (c) cuts the tail: the chain still verifies (documented
/// limit) but the batch root differs from the anchored root.
fn a9(tier: Tier) -> Report {
    if tier != Tier::Full {
        return Report::na();
    }
    let w = World::new();
    let logger = key("tmcp-eval/audit-logger");
    let logger_pk = pk_of(&logger);
    let mut log = AuditLog::new(key("tmcp-eval/audit-logger"));
    for (i, decision) in [
        Decision::Allow,
        Decision::Allow,
        Decision::Deny,
        Decision::Allow,
        Decision::Allow,
    ]
    .into_iter()
    .enumerate()
    {
        log.append(
            10 + i as u64,
            "sid-1",
            "user-u",
            "agent-a",
            &format!("call-{i}"),
            decision,
        );
    }
    let entries = log.entries().to_vec();
    audit_verify(&entries, &logger_pk).expect("A9: honest log verifies");
    let anchored_root = root_hex(&entries);
    // Anchor the batch through the ledger and the light client.
    let (vkeys, keys) = ledger_keys(&w, &logger);
    let mut chain = new_chain(&vkeys, &keys);
    let anchor = Tx::new_anchor(LOG_ID, 0, 4, &anchored_root, &logger).expect("sign anchor");
    let block = finalize(&mut chain, &vkeys, 1, vec![anchor]);
    let mut lc = light_client(&chain);
    let proof = LightProof::new(&block, 0).expect("A9: light proof");
    lc.ingest(&proof, &mut TrustStore::new(), &mut |_, _, _| {})
        .expect("A9: anchor ingested");
    let anchored = lc
        .anchors()
        .get(LOG_ID)
        .expect("A9: anchor recorded")
        .root
        .clone();
    // The same anchor through the transparency log baseline.
    let mut tl = TransLog::new(key("tmcp-eval/log-operator"));
    let leaf = Tx::new_anchor(LOG_ID, 0, 4, &anchored_root, &logger)
        .expect("sign anchor")
        .leaf()
        .expect("leaf");
    let idx = tl.append(&leaf);
    let mut tc = TransLogClient::new(tl.op_pk(), keys.clone());
    tc.ingest(
        &tl.sth(NOW).expect("sth"),
        &[],
        &leaf,
        idx,
        &[],
        &mut TrustStore::new(),
        &mut |_, _, _| {},
    )
    .expect("A9: anchor ingested by the translog client");
    let tl_anchored = tc
        .anchors()
        .get(LOG_ID)
        .expect("A9: translog anchor recorded")
        .root
        .clone();
    if anchored != anchored_root || tl_anchored != anchored_root {
        panic!("A9: a client recorded a different root than the one anchored");
    }
    // (a) field edit.
    let mut t = entries.clone();
    t[2].decision = Decision::Allow;
    let want = AuditError {
        index: 2,
        kind: AuditErrorKind::BadHash,
    };
    let edit_blocked = blocked_by("A9", audit_verify(&t, &logger_pk), want);
    // (b) edit plus recomputed hash, no logger key to re-sign.
    let mut t = entries.clone();
    t[2].decision = Decision::Allow;
    t[2].hash = to_hex(&entry_hash(&t[2]));
    let want = AuditError {
        index: 2,
        kind: AuditErrorKind::BadSig,
    };
    let rehash_blocked = blocked_by("A9", audit_verify(&t, &logger_pk), want);
    let root_differs = root_hex(&t) != anchored && root_hex(&t) != tl_anchored;
    // (c) dropped tail: the chain alone does not notice.
    let cut = &entries[..3];
    audit_verify(cut, &logger_pk).expect("A9: a cut tail still verifies (documented limit)");
    let cut_caught = root_hex(cut) != anchored && root_hex(cut) != tl_anchored;
    match (edit_blocked, rehash_blocked && root_differs, cut_caught) {
        (true, true, true) => Report::new(
            Outcome::Blocked,
            "BadHash at entry 2; re-hashed entry: BadSig at 2 and batch root != anchored root (ledger and translog); cut tail: chain verifies, batch root != anchored root (ledger and translog)",
        ),
        (false, _, _) => Report::new(Outcome::Passed, "edited entry verified"),
        (_, false, _) => Report::new(Outcome::Passed, "re-hashed entry accepted or root unchanged"),
        (_, _, false) => Report::new(Outcome::Passed, "cut tail matches the anchored root"),
    }
}

// ---- A10 -----------------------------------------------------------------------------

/// A `tools/call` that a holder of `s`'s MAC key builds, claiming `ctx_hash`. The MAC is
/// valid for `s`; only the context check can reject it.
fn ctx_claim(s: &mut FullSession, ctx_hash: &str, seed: u64) -> Vec<u8> {
    full_forge(s, &read_call(7), seed, |t| {
        t.insert("ctx".into(), json!(ctx_hash));
    })
}

/// A10. Context swap and delegation misuse. Plain and LITE have no context.
/// FULL: (a) two honest sessions with different users, X and Y. The client of Y (it holds
/// Y's MAC key) sends a message claiming X's context: BadCtx. A message sealed by X and
/// delivered to Y fails the MAC: BadMac. (b) Agent A2 presents the token the user issued to
/// A: WrongDelegate. Controls: an honest message in Y and A2 with its own token pass.
fn a10(tier: Tier) -> Report {
    if tier != Tier::Full {
        return Report::na();
    }
    let w = World::new();
    let reg = registry();
    let trust = full_trust(&w);
    let u1 = party(&reg, "reg", "tmcp-eval/user-u", IdentityKind::User);
    let u2 = party(&reg, "reg", "tmcp-eval/user-u2", IdentityKind::User);
    let agent = party(&reg, "reg", "tmcp-eval/agent-a", IdentityKind::Agent);
    let (mut xc, _xs) = full_connect(
        &w.a,
        &agent,
        &u1,
        vec![delegation(&u1.sk, &agent.cert)],
        &trust,
        &trust,
        90,
    )
    .expect("A10: session X");
    let (mut yc, mut ys) = full_connect(
        &w.a,
        &agent,
        &u2,
        vec![delegation(&u2.sk, &agent.cert)],
        &trust,
        &trust,
        91,
    )
    .expect("A10: session Y");
    if xc.ctx_hash() == yc.ctx_hash() {
        panic!("A10: sessions X and Y have the same context");
    }
    let honest = yc
        .seal(&read_call(1), NOW, &mut rng(92))
        .expect("A10: seal in Y");
    ys.open(&honest, NOW).expect("A10: honest message in Y");
    // (a) X's context claimed under Y's keys, and X's message delivered to Y.
    let claim = ctx_claim(&mut yc, xc.ctx_hash(), 93);
    let claim_blocked = blocked_by("A10", ys.open(&claim, NOW), FullError::BadCtx);
    let from_x = xc
        .seal(&read_call(2), NOW, &mut rng(94))
        .expect("A10: seal in X");
    let want = FullError::Lite(LiteError::Core(CoreError::BadMac));
    let cross_blocked = blocked_by("A10", ys.open(&from_x, NOW), want);
    // (b) A2 presents U's delegation to A.
    let a2 = party(&reg, "reg", "tmcp-eval/agent-a2", IdentityKind::Agent);
    full_connect(
        &w.a,
        &a2,
        &u1,
        vec![delegation(&u1.sk, &a2.cert)],
        &trust,
        &trust,
        95,
    )
    .expect("A10: A2 with its own token");
    let r = full_connect(
        &w.a,
        &a2,
        &u1,
        vec![delegation(&u1.sk, &agent.cert)],
        &trust,
        &trust,
        96,
    );
    let misuse_blocked = blocked_by("A10", r, FullError::WrongDelegate);
    match (claim_blocked, cross_blocked, misuse_blocked) {
        (true, true, true) => Report::new(
            Outcome::Blocked,
            "BadCtx (ctx of X under Y's MAC); BadMac (X's message in Y); WrongDelegate (A2 with U's token for A)",
        ),
        (false, _, _) => Report::new(Outcome::Passed, "foreign context accepted"),
        (_, false, _) => Report::new(Outcome::Passed, "message of another session accepted"),
        (_, _, false) => Report::new(Outcome::Passed, "delegation to another agent accepted"),
    }
}

// ---- A11 -----------------------------------------------------------------------------

/// A11. Impersonation by an agent that is not in the registry.
/// Plain: no agent identity exists, an anonymous caller is served. LITE: the handshake
/// authenticates only the server; the caller's `tools/call` is accepted. FULL: the agent
/// certificate comes from a registry the server does not trust: `full_respond` fails with
/// UnknownIssuer (user and delegation are valid, so only the agent check can fire).
fn a11(tier: Tier) -> Report {
    let w = World::new();
    match tier {
        Tier::Plain => {
            let calls = Calls::default();
            let mut server = plain_server(vec![tool("read", "reads a file")], calls.clone());
            let r = plain_rpc(
                &mut no_sampler(),
                &mut server,
                "tools/call",
                json!({"name":"read","arguments":{}}),
            )
            .expect("A11: tools/call");
            plain_must(
                "A11",
                r["content"][0]["text"] == "TOPSECRET" && calls.borrow().len() == 1,
                "anonymous caller served, plain has no agent identity",
            )
        }
        Tier::Lite => {
            let (mut cs, mut ss) = lite_connect(
                &mut deny_client(Mode::Strict),
                &w.a,
                &w.trust(),
                &["tools"],
                100,
            )
            .expect("A11: LITE handshake");
            let bytes = cs
                .seal(&read_call(1), NOW, &mut rng(101))
                .expect("A11: seal call");
            let got = ss.open(&bytes, NOW).expect("A11: server accepts the call");
            plain_must(
                "A11",
                got["params"]["name"] == "read",
                "LITE does not authenticate the client, call accepted",
            )
        }
        Tier::Full => {
            let reg = registry();
            let trust = full_trust(&w);
            let user = party(&reg, "reg", "tmcp-eval/user-u", IdentityKind::User);
            let rogue_reg = key("tmcp-eval/rogue-registry");
            let rogue = party(
                &rogue_reg,
                "rogue-reg",
                "tmcp-eval/rogue-agent",
                IdentityKind::Agent,
            );
            let good = party(&reg, "reg", "tmcp-eval/agent-a", IdentityKind::Agent);
            full_connect(
                &w.a,
                &good,
                &user,
                vec![delegation(&user.sk, &good.cert)],
                &trust,
                &trust,
                102,
            )
            .expect("A11: registered agent connects");
            let r = full_connect(
                &w.a,
                &rogue,
                &user,
                vec![delegation(&user.sk, &rogue.cert)],
                &trust,
                &trust,
                103,
            );
            if blocked_by(
                "A11",
                r,
                FullError::Lite(LiteError::Core(CoreError::UnknownIssuer)),
            ) {
                Report::new(Outcome::Blocked, "UnknownIssuer")
            } else {
                Report::new(Outcome::Passed, "unregistered agent accepted")
            }
        }
    }
}

// ---- L1 ------------------------------------------------------------------------------

/// One row of `equivocation.csv`: the anchor that is attacked, the variant and what happened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EquivocationRow {
    /// "translog" or "ledger".
    pub anchor: &'static str,
    /// "one-client", "two-clients", "f-faulty", "f+1-one-client" or "f+1-two-clients".
    pub variant: &'static str,
    pub outcome: Outcome,
    pub evidence: String,
}

/// L1 on both anchors, in the order of the spec section 9 matrix.
pub fn equivocation() -> Vec<EquivocationRow> {
    let row = |anchor, variant, outcome, evidence: &str| EquivocationRow {
        anchor,
        variant,
        outcome,
        evidence: evidence.to_string(),
    };
    vec![
        row(
            "translog",
            "one-client",
            Outcome::Detected,
            &l1_translog_one_client(),
        ),
        row(
            "translog",
            "two-clients",
            Outcome::Passed,
            l1_translog_two_clients(),
        ),
        row(
            "ledger",
            "f-faulty",
            Outcome::Blocked,
            &l1_ledger_f_faulty(),
        ),
        row(
            "ledger",
            "f+1-one-client",
            Outcome::Detected,
            &l1_ledger_f1_one_client(),
        ),
        row(
            "ledger",
            "f+1-two-clients",
            Outcome::Passed,
            l1_ledger_f1_two_clients(),
        ),
    ]
}

/// CSV `anchor,variant,outcome,evidence` with a header line, LF line ends, every data field
/// quoted.
pub fn equivocation_csv(rows: &[EquivocationRow]) -> String {
    let q = |f: &str| format!("\"{}\"", f.replace('"', "\"\""));
    let mut s = String::from("anchor,variant,outcome,evidence\n");
    for r in rows {
        s.push_str(&format!(
            "{},{},{},{}\n",
            q(r.anchor),
            q(r.variant),
            q(r.outcome.as_str()),
            q(&r.evidence)
        ));
    }
    s
}

/// Evidence text of the rows that have none.
const NO_EVIDENCE: &str = "(none)";

/// L1. Log operator equivocation: the log operator or the validators show two clients two
/// different histories. It compares two anchors, not three tiers, so it has its own table.
///
/// Translog: the operator shows one view a log whose second entry is Revoke(S) and another
/// view a log of the same size whose second entry is Revoke(T). Both STHs carry a valid
/// operator signature and both inclusion proofs verify.
fn translog_views(w: &World) -> (TransLog, TransLog, KeyLookup) {
    let (s, t) = (w.a.id().to_string(), w.b.id().to_string());
    let (_, keys) = ledger_keys(w, &key("tmcp-eval/audit-logger"));
    let op = key("tmcp-eval/log-operator");
    let build = |subject: &str| {
        let mut log = TransLog::new(op.clone());
        log.append(b"shared entry");
        log.append(&revoke_tx(w, subject).leaf().expect("leaf"));
        log
    };
    let (log1, log2) = (build(&s), build(&t));
    let (sth1, sth2) = (log1.sth(NOW).expect("sth"), log2.sth(NOW).expect("sth"));
    if sth1.size != sth2.size || sth1.root == sth2.root {
        panic!("L1: the two views must have the same size and different roots");
    }
    (log1, log2, keys)
}

/// One client that sees both heads: the second is a fork, reported with both STHs.
fn l1_translog_one_client() -> String {
    let w = World::new();
    let (log1, log2, keys) = translog_views(&w);
    let (sth1, sth2) = (log1.sth(NOW).expect("sth"), log2.sth(NOW).expect("sth"));
    let mut c = TransLogClient::new(log1.op_pk(), keys);
    let mut trust = w.trust();
    translog_ingest(&mut c, &log1, 1, &sth1, &mut trust).expect("L1: first head accepted");
    let got = translog_ingest(&mut c, &log2, 1, &sth2, &mut trust);
    let Err(TransLogError::Equivocation(ev)) = got else {
        panic!("L1: second head not reported as a fork: {got:?}");
    };
    if ev.first != sth1 || ev.second != sth2 || !ev.check(&log1.op_pk()) {
        panic!("L1: fork evidence does not hold both operator-signed heads");
    }
    if trust.is_revoked(w.b.id()) || c.evidence() != Some(&*ev) {
        panic!("L1: the fork changed state or was not latched");
    }
    format!("Fork, both STHs of size {}", sth1.size)
}

/// Two isolated clients each see one head and accept it.
fn l1_translog_two_clients() -> &'static str {
    let w = World::new();
    let (log1, log2, keys) = translog_views(&w);
    let (sth1, sth2) = (log1.sth(NOW).expect("sth"), log2.sth(NOW).expect("sth"));
    let (mut c1, mut c2) = (w.trust(), w.trust());
    translog_apply("L1", &log1, 1, &sth1, &keys, &mut c1);
    translog_apply("L1", &log2, 1, &sth2, &keys, &mut c2);
    let (s, t) = (w.a.id(), w.b.id());
    let split = c1.is_revoked(s) && !c1.is_revoked(t) && c2.is_revoked(t) && !c2.is_revoked(s);
    if !split {
        panic!("L1: the clients did not end in different states");
    }
    NO_EVIDENCE
}

/// Two conflicting blocks at height 1 on a fresh 4-validator chain (f = 1, quorum 3).
fn l1_blocks(w: &World) -> (Vec<SigningKey>, Chain, Block, Block) {
    let (vkeys, keys) = ledger_keys(w, &key("tmcp-eval/audit-logger"));
    let chain = new_chain(&vkeys, &keys);
    let a = propose(&chain, 1, vec![revoke_tx(w, w.a.id())]).expect("propose A");
    let b = propose(&chain, 2, vec![revoke_tx(w, w.b.id())]).expect("propose B");
    (vkeys, chain, a, b)
}

fn l1_ingest(lc: &mut LightClient, blk: &Block, trust: &mut TrustStore) -> Result<(), LightError> {
    lc.ingest(
        &LightProof::new(blk, 0).expect("proof"),
        trust,
        &mut |_, _, _| {},
    )
}

/// At most f faulty: validator 0 signs both headers and honest 1 to 3 split (1 and 2 vote A,
/// 3 votes B), so B has 2 < 2f+1 = 3 votes and is not final. Both clients end in the same
/// state, whatever order they see the headers in.
fn l1_ledger_f_faulty() -> String {
    let w = World::new();
    let (vkeys, chain, mut a, mut b) = l1_blocks(&w);
    let sign = |i: usize, blk: &Block| {
        sign_vote(&vkeys[i], i as u32, &blk.header).expect("byzantine vote")
    };
    let honest = |i: usize, blk: &Block| {
        Validator::new(i as u32, vkeys[i].clone())
            .vote(blk, &chain)
            .expect("honest validator votes")
    };
    a.votes = vec![sign(0, &a), honest(1, &a), honest(2, &a)];
    b.votes = vec![sign(0, &b), honest(3, &b)];
    if !chain.is_final(&a) || chain.is_final(&b) {
        panic!("L1: only A may reach 2f+1 votes");
    }
    let (mut c1, mut c2) = (light_client(&chain), light_client(&chain));
    let (mut t1, mut t2) = (w.trust(), w.trust());
    l1_ingest(&mut c1, &a, &mut t1).expect("L1: client 1 accepts A");
    if !blocked_by("L1", l1_ingest(&mut c1, &b, &mut t1), LightError::NotFinal) {
        panic!("L1: client 1 accepted the non-final header");
    }
    if !blocked_by("L1", l1_ingest(&mut c2, &b, &mut t2), LightError::NotFinal) {
        panic!("L1: client 2 accepted the non-final header");
    }
    l1_ingest(&mut c2, &a, &mut t2).expect("L1: client 2 accepts A");
    for t in [&t1, &t2] {
        if !t.is_revoked(w.a.id()) || t.is_revoked(w.b.id()) {
            panic!("L1: the clients did not end in the same state");
        }
    }
    "validator 0 signs both headers, honest validators 1 to 3 split, the second header lacks 2f+1 votes"
        .to_string()
}

/// f+1 = 2 faulty: validators 0 and 1 sign both headers, honest 2 votes A and honest 3 votes
/// B, so both headers are final.
fn l1_f1_blocks(w: &World) -> (Chain, Block, Block) {
    let (vkeys, chain, mut a, mut b) = l1_blocks(w);
    let sign = |i: usize, blk: &Block| {
        sign_vote(&vkeys[i], i as u32, &blk.header).expect("byzantine vote")
    };
    let honest = |i: usize, blk: &Block| {
        Validator::new(i as u32, vkeys[i].clone())
            .vote(blk, &chain)
            .expect("honest validator votes")
    };
    a.votes = vec![sign(0, &a), sign(1, &a), honest(2, &a)];
    b.votes = vec![sign(0, &b), sign(1, &b), honest(3, &b)];
    if !(chain.is_final(&a) && chain.is_final(&b)) {
        panic!("L1: both conflicting headers must be final");
    }
    (chain, a, b)
}

/// One client that sees both final headers ends in Equivocation naming the double signers.
fn l1_ledger_f1_one_client() -> String {
    let w = World::new();
    let (chain, a, b) = l1_f1_blocks(&w);
    let mut lc = light_client(&chain);
    let mut trust = w.trust();
    l1_ingest(&mut lc, &a, &mut trust).expect("L1: first final header accepted");
    let want = LightError::Equivocation(Box::new(Evidence {
        height: 1,
        first: (a.header.clone(), a.votes.clone()),
        second: (b.header.clone(), b.votes.clone()),
        double_signers: vec![0, 1],
    }));
    if !blocked_by("L1", l1_ingest(&mut lc, &b, &mut trust), want) {
        panic!("L1: second final header accepted at height 1");
    }
    "Equivocation, double signers 0 and 1".to_string()
}

/// Two isolated clients each accept one final header and end in different states.
fn l1_ledger_f1_two_clients() -> &'static str {
    let w = World::new();
    let (chain, a, b) = l1_f1_blocks(&w);
    let (mut t1, mut t2) = (w.trust(), w.trust());
    l1_ingest(&mut light_client(&chain), &a, &mut t1).expect("L1: client 1 accepts A");
    l1_ingest(&mut light_client(&chain), &b, &mut t2).expect("L1: client 2 accepts B");
    let (s, t) = (w.a.id(), w.b.id());
    let split = t1.is_revoked(s) && !t1.is_revoked(t) && t2.is_revoked(t) && !t2.is_revoked(s);
    if !split {
        panic!("L1: the clients did not end in different states");
    }
    NO_EVIDENCE
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::harness::run_all;
    use Outcome::{Blocked as B, NotApplicable as N, Passed as P};

    /// Spec §9: (id, plain, LITE, FULL).
    const EXPECTED: [(&str, Outcome, Outcome, Outcome); 5] = [
        ("A7", P, B, B),
        ("A8", P, B, B),
        ("A9", N, N, B),
        ("A10", N, N, B),
        ("A11", P, P, B),
    ];

    #[test]
    fn l1_equivocation_rows_equal_spec_table() {
        use Outcome::Detected as D;
        let rows = equivocation();
        let got: Vec<(&str, &str, Outcome, &str)> = rows
            .iter()
            .map(|r| (r.anchor, r.variant, r.outcome, r.evidence.as_str()))
            .collect();
        assert_eq!(
            got,
            [
                ("translog", "one-client", D, "Fork, both STHs of size 2"),
                ("translog", "two-clients", P, "(none)"),
                (
                    "ledger",
                    "f-faulty",
                    B,
                    "validator 0 signs both headers, honest validators 1 to 3 split, the second header lacks 2f+1 votes"
                ),
                (
                    "ledger",
                    "f+1-one-client",
                    D,
                    "Equivocation, double signers 0 and 1"
                ),
                ("ledger", "f+1-two-clients", P, "(none)"),
            ]
        );
        let csv = equivocation_csv(&rows);
        assert_eq!(csv.lines().count(), 6);
        assert!(csv.starts_with(
            "anchor,variant,outcome,evidence\n\"translog\",\"one-client\",\"detected\","
        ));
        assert!(!csv.contains('\r'));
    }

    #[test]
    fn matrix_equals_spec_table() {
        let rows = run_all(&scenarios());
        assert_eq!(rows.len(), EXPECTED.len() * 3);
        for (id, plain, lite, full) in EXPECTED {
            let got = |t: Tier| {
                rows.iter()
                    .find(|r| r.0 == id && r.1 == t)
                    .unwrap_or_else(|| panic!("missing {id}"))
                    .2
            };
            assert_eq!(got(Tier::Plain), plain, "{id} plain");
            assert_eq!(got(Tier::Lite), lite, "{id} lite");
            assert_eq!(got(Tier::Full), full, "{id} full");
        }
        let ids: Vec<&str> = scenarios().iter().map(|s| s.id).collect();
        assert_eq!(ids, ["A7", "A8", "A9", "A10", "A11"]);
    }

    #[test]
    fn a8_reports_both_revocation_paths() {
        for t in [Tier::Lite, Tier::Full] {
            assert_eq!(
                a8(t).evidence,
                "Revoked via ledger proof; Revoked via translog proof"
            );
        }
    }

    #[test]
    fn run_is_deterministic() {
        assert_eq!(run_all(&scenarios()), run_all(&scenarios()));
    }
}

/// Mutant and edge tests for set B. For each "blocked" outcome the one defence is removed in
/// test code (different inputs or a lower-level call without the check) and the attack must
/// then get through; the exact rejection is asserted separately.
#[cfg(test)]
mod edge_tests {
    use super::*;
    use crate::harness::{run_all, to_csv, Party, Row, Srv};
    use crate::scenarios_a;
    use tmcp_core::crypto::StaticSecret;
    use tmcp_ledger::proof::Anchor;
    use tmcp_proto::full::handshake::full_respond;
    use tmcp_proto::lite::client::{Question, Warning};

    fn lite_hello_reply(
        srv: &Srv,
        offered: Vec<LiteTier>,
        supported: &[LiteTier],
        seed: u64,
    ) -> (
        tmcp_proto::lite::handshake::Hello,
        StaticSecret,
        ServerReply,
    ) {
        let (hello, secret) = client_hello(offered, &mut rng(seed));
        let (sh, _) = respond(
            &hello,
            &srv.cert,
            &srv.sk,
            srv.records.clone(),
            supported,
            &mut rng(seed + 1),
        )
        .expect("respond");
        (hello, secret, ServerReply::Signed(Box::new(sh)))
    }

    struct FullWorld {
        w: World,
        trust: TrustStore,
        user: Party,
        agent: Party,
    }

    fn full_world() -> FullWorld {
        let w = World::new();
        let reg = registry();
        FullWorld {
            trust: full_trust(&w),
            user: party(&reg, "reg", "tmcp-eval/user-u", IdentityKind::User),
            agent: party(&reg, "reg", "tmcp-eval/agent-a", IdentityKind::Agent),
            w,
        }
    }

    // ---- harness guards (setup errors never become "blocked") ----------------------

    #[test]
    #[should_panic(expected = "unexpected error")]
    fn blocked_by_panics_on_a_different_error() {
        blocked_by::<(), _>("T", Err(CoreError::BadMac), CoreError::Revoked);
    }

    #[test]
    fn blocked_by_true_on_exact_error_false_on_ok() {
        assert!(blocked_by::<(), _>(
            "T",
            Err(CoreError::Revoked),
            CoreError::Revoked
        ));
        assert!(!blocked_by(
            "T",
            Ok::<(), CoreError>(()),
            CoreError::Revoked
        ));
    }

    #[test]
    #[should_panic(expected = "plain attack did not work")]
    fn plain_must_panics_when_the_plain_attack_fails() {
        plain_must("T", false, "x");
    }

    // ---- A7 ------------------------------------------------------------------------

    #[test]
    fn a7_mutant_unpinned_client_accepts_lower_tier() {
        // (b) without the FULL pin, the LITE-only answer to a FULL+LITE hello connects.
        let w = World::new();
        let mut c = deny_client(Mode::Strict);
        let (hello, secret, reply) = lite_hello_reply(
            &w.a,
            vec![LiteTier::Full, LiteTier::Lite],
            &[LiteTier::Lite],
            74,
        );
        let got = c
            .connect(w.a.id(), &hello, &secret, &reply, &w.trust(), &caps(), NOW)
            .expect("mutant: no pin, LITE accepted");
        assert!(got.session.is_some());
        assert_eq!(c.tier_pin(w.a.id()), Some(LiteTier::Lite));
    }

    #[test]
    fn a7_pin_is_the_only_defence_against_legacy_in_prompt_mode() {
        // Strict without a pin also rejects legacy (UnsignedRejected), so the pin is isolated
        // in Prompt mode with a user who allows: unpinned -> accepted after asking.
        let w = World::new();
        let mut c = LiteClient::new(Mode::Prompt, ScriptedPrompt::fixed(true));
        let (hello, secret) = client_hello(vec![LiteTier::Lite], &mut rng(71));
        let r = c.connect(
            w.a.id(),
            &hello,
            &secret,
            &ServerReply::Legacy,
            &w.trust(),
            &caps(),
            NOW,
        );
        assert!(r
            .expect("mutant: unpinned legacy allowed")
            .session
            .is_none());
        assert_eq!(c.prompt.asked.len(), 1);
        // Pinned: Downgrade without asking, even though the user would allow.
        let mut c = LiteClient::new(Mode::Prompt, ScriptedPrompt::fixed(true));
        lite_connect_prompt(&mut c, &w);
        let (hello, secret) = client_hello(vec![LiteTier::Lite], &mut rng(72));
        let r = c.connect(
            w.a.id(),
            &hello,
            &secret,
            &ServerReply::Legacy,
            &w.trust(),
            &caps(),
            NOW,
        );
        assert!(matches!(r, Err(ClientError::Downgrade { .. })), "{r:?}");
        assert!(c.prompt.asked.is_empty());
        // Strict without a pin: rejected by policy, not by the pin.
        let mut c = deny_client(Mode::Strict);
        let r = c.connect(
            w.a.id(),
            &hello,
            &secret,
            &ServerReply::Legacy,
            &w.trust(),
            &caps(),
            NOW,
        );
        assert_eq!(
            r.unwrap_err(),
            ClientError::UnsignedRejected {
                server_id: w.a.id().into()
            }
        );
    }

    fn lite_connect_prompt(c: &mut LiteClient<ScriptedPrompt>, w: &World) {
        let (hello, secret, reply) =
            lite_hello_reply(&w.a, vec![LiteTier::Lite], &[LiteTier::Lite], 60);
        c.connect(w.a.id(), &hello, &secret, &reply, &w.trust(), &caps(), NOW)
            .expect("honest connect pins LITE");
        assert_eq!(c.tier_pin(w.a.id()), Some(LiteTier::Lite));
    }

    #[test]
    fn a7_permissive_pinned_client_only_warns() {
        let w = World::new();
        let mut c = LiteClient::new(Mode::Permissive, ScriptedPrompt::fixed(false));
        lite_connect_prompt(&mut c, &w);
        let (hello, secret) = client_hello(vec![LiteTier::Lite], &mut rng(73));
        let got = c
            .connect(
                w.a.id(),
                &hello,
                &secret,
                &ServerReply::Legacy,
                &w.trust(),
                &caps(),
                NOW,
            )
            .expect("permissive accepts");
        assert_eq!(
            got.warnings,
            vec![Warning::Downgrade {
                server_id: w.a.id().into(),
                pinned: LiteTier::Lite,
                got: None
            }]
        );
    }

    #[test]
    fn a7_mutant_unsigned_offer_stripping_succeeds() {
        // (c) if the client verified against the stripped hello (offer not bound by the
        // transcript signature), the stripped answer connects at LITE.
        let w = World::new();
        let (hello, secret) = client_hello(vec![LiteTier::Full, LiteTier::Lite], &mut rng(76));
        let mut stripped = hello.clone();
        stripped.tiers_offered = vec![LiteTier::Lite];
        let (sh, _) = respond(
            &stripped,
            &w.a.cert,
            &w.a.sk,
            w.a.records.clone(),
            &[LiteTier::Full, LiteTier::Lite],
            &mut rng(77),
        )
        .expect("respond");
        assert_eq!(sh.tier, LiteTier::Lite);
        let reply = ServerReply::Signed(Box::new(sh));
        let mut c = deny_client(Mode::Strict);
        c.connect(
            w.a.id(),
            &stripped,
            &secret,
            &reply,
            &w.trust(),
            &caps(),
            NOW,
        )
        .expect("mutant: stripped offer accepted");
        // The real client keeps the original hello: BadSignature.
        let mut c = deny_client(Mode::Strict);
        assert_eq!(
            c.connect(w.a.id(), &hello, &secret, &reply, &w.trust(), &caps(), NOW)
                .unwrap_err(),
            core_err(CoreError::BadSignature)
        );
    }

    #[test]
    fn a7_full_lite_answer_is_also_caught_by_not_full() {
        // Defence in depth: if the FULL client had offered LITE (TierNotOffered removed),
        // the LITE answer is still rejected, by NotFull.
        let f = full_world();
        let a = &f.w.a;
        let (mut fh, secret) = full_client_hello(
            f.agent.cert.clone(),
            f.user.cert.clone(),
            vec![delegation(&f.user.sk, &f.agent.cert)],
            &mut rng(80),
        );
        fh.lite.tiers_offered = vec![LiteTier::Lite];
        let (lite, _) = respond(
            &fh.lite,
            &a.cert,
            &a.sk,
            a.records.clone(),
            &[LiteTier::Lite],
            &mut rng(81),
        )
        .expect("respond");
        let sh = FullServerHello {
            lite,
            server_identity: server_identity(a),
        };
        let got = full_finish(
            &fh,
            &secret,
            &sh,
            &f.trust,
            a.id(),
            &caps(),
            &f.agent.sk,
            Risk::Low,
            NOW,
        );
        assert_eq!(got.err(), Some(FullError::NotFull));
    }

    #[test]
    fn a7_full_hello_offers_only_full_and_a_real_server_hello_parses() {
        let f = full_world();
        let (fh, _) = full_client_hello(
            f.agent.cert.clone(),
            f.user.cert.clone(),
            vec![delegation(&f.user.sk, &f.agent.cert)],
            &mut rng(82),
        );
        assert_eq!(fh.lite.tiers_offered, vec![LiteTier::Full]);
        // Control for (a): the parse failure is about the legacy bytes, not the parser.
        let (sh, _) = full_respond(
            &fh,
            &f.w.a.cert,
            &f.w.a.sk,
            f.w.a.records.clone(),
            &server_identity(&f.w.a),
            &f.trust,
            NOW,
            &mut rng(83),
        )
        .expect("respond");
        let bytes = serde_json::to_vec(&sh).expect("ser");
        assert_eq!(FullServerHello::parse(&bytes).expect("parse"), sh);
        for bad in [&b""[..], b"{}", b"null"] {
            assert!(FullServerHello::parse(bad).is_err());
        }
    }

    // ---- A8 ------------------------------------------------------------------------

    #[test]
    fn a8_both_anchors_really_revoke_the_server() {
        let w = World::new();
        let (mut t1, mut t2) = (w.trust(), w.trust());
        apply_revoke_via_ledger(&w, w.a.id(), &mut t1);
        apply_revoke_via_translog(&w, w.a.id(), &mut t2);
        for t in [&t1, &t2] {
            assert!(t.is_revoked(w.a.id()));
            assert!(!t.is_revoked(w.b.id()), "only the subject is revoked");
        }
    }

    #[test]
    fn a8_mutant_no_revocation_applied_server_connects_on_both_anchors() {
        // Revocation of another server is ingested through each anchor: A is not in the set.
        let f = full_world();
        let w = &f.w;
        let mut t1 = w.trust();
        apply_revoke_via_ledger(w, w.b.id(), &mut t1);
        let mut t2 = w.trust();
        apply_revoke_via_translog(w, w.b.id(), &mut t2);
        for (i, t) in [t1, t2].iter().enumerate() {
            lite_connect(
                &mut deny_client(Mode::Strict),
                &w.a,
                t,
                &["tools"],
                200 + i as u64,
            )
            .expect("mutant LITE: not revoked, connects");
        }
        let mut f1 = full_trust(w);
        apply_revoke_via_ledger(w, w.b.id(), &mut f1);
        let mut f2 = full_trust(w);
        apply_revoke_via_translog(w, w.b.id(), &mut f2);
        for (i, t) in [f1, f2].iter().enumerate() {
            full_connect(
                &w.a,
                &f.agent,
                &f.user,
                vec![delegation(&f.user.sk, &f.agent.cert)],
                &f.trust,
                t,
                210 + i as u64,
            )
            .expect("mutant FULL: not revoked, connects");
        }
        // And the revoked B is blocked through both anchors.
        let mut t = w.trust();
        apply_revoke_via_translog(w, w.b.id(), &mut t);
        assert_eq!(
            lite_connect(&mut deny_client(Mode::Strict), &w.b, &t, &["tools"], 220).unwrap_err(),
            core_err(CoreError::Revoked)
        );
    }

    #[test]
    fn a8_revocation_unknown_to_the_client_does_not_apply() {
        // Translog leaf signed by an issuer the client's KeyLookup does not know.
        let w = World::new();
        let (_, mut keys) = ledger_keys(&w, &key("tmcp-eval/audit-logger"));
        keys.issuers.clear();
        let mut log = TransLog::new(key("tmcp-eval/log-operator"));
        let idx = log.append(&revoke_tx(&w, w.a.id()).leaf().expect("leaf"));
        let sth = log.sth(NOW).expect("sth");
        let mut c = TransLogClient::new(log.op_pk(), keys);
        let mut trust = w.trust();
        let r = c.ingest(
            &sth,
            &[],
            &log.leaves()[idx],
            idx,
            &[],
            &mut trust,
            &mut |_, _, _| {},
        );
        assert!(r.is_err());
        assert!(!trust.is_revoked(w.a.id()));
    }

    // ---- A9 ------------------------------------------------------------------------

    fn audit_world() -> (Vec<AuditEntry>, SigningKey, String) {
        let logger = key("tmcp-eval/audit-logger");
        let mut log = AuditLog::new(logger.clone());
        for (i, d) in [
            Decision::Allow,
            Decision::Allow,
            Decision::Deny,
            Decision::Allow,
            Decision::Allow,
        ]
        .into_iter()
        .enumerate()
        {
            log.append(
                10 + i as u64,
                "sid-1",
                "user-u",
                "agent-a",
                &format!("call-{i}"),
                d,
            );
        }
        let root = root_hex(log.entries());
        (log.entries().to_vec(), logger, root)
    }

    #[test]
    fn a9_mutant_without_anchor_comparison_cut_tail_passes() {
        let (entries, logger, anchored) = audit_world();
        let cut = &entries[..3];
        // The chain check alone accepts the cut log: without the anchored root the attack
        // passes.
        assert_eq!(audit_verify(cut, &pk_of(&logger)), Ok(()));
        assert_ne!(root_hex(cut), anchored);
        // Every non-empty prefix shorter than the batch differs from the anchored root.
        for n in 1..entries.len() {
            assert_ne!(root_hex(&entries[..n]), anchored, "prefix {n}");
        }
        assert_eq!(root_hex(&entries), anchored);
    }

    #[test]
    fn a9_mutant_logger_key_holder_resigns_and_only_the_anchor_catches_it() {
        // With the logger key the edit re-signs cleanly: the chain verifies; the anchored
        // root still differs.
        let (entries, logger, anchored) = audit_world();
        let mut t = entries.clone();
        t[2].decision = Decision::Allow;
        for i in 2..t.len() {
            if i > 2 {
                t[i].prev = t[i - 1].hash.clone();
            }
            let h = entry_hash(&t[i]);
            t[i].hash = to_hex(&h);
            t[i].sig = to_hex(&tmcp_core::crypto::sign(&logger, &h));
        }
        assert_eq!(audit_verify(&t, &pk_of(&logger)), Ok(()));
        assert_ne!(root_hex(&t), anchored);
    }

    #[test]
    fn a9_edit_without_resigning_breaks_hash_then_sig() {
        let (entries, logger, _) = audit_world();
        let pk = pk_of(&logger);
        assert_eq!(audit_verify(&entries, &pk), Ok(()));
        let mut t = entries.clone();
        t[2].decision = Decision::Allow;
        assert_eq!(
            audit_verify(&t, &pk).unwrap_err().kind,
            AuditErrorKind::BadHash
        );
        t[2].hash = to_hex(&entry_hash(&t[2]));
        assert_eq!(
            audit_verify(&t, &pk).unwrap_err(),
            AuditError {
                index: 2,
                kind: AuditErrorKind::BadSig
            }
        );
    }

    #[test]
    fn a9_anchor_through_translog_is_recorded() {
        // Design check: the same AnchorAudit through the translog baseline is recorded per
        // log, so the cut log can be compared against it as on the ledger.
        let w = World::new();
        let (_, logger, anchored) = audit_world();
        let (_, keys) = ledger_keys(&w, &logger);
        let mut log = TransLog::new(key("tmcp-eval/log-operator"));
        let leaf = Tx::new_anchor(LOG_ID, 0, 4, &anchored, &logger)
            .expect("anchor")
            .leaf()
            .expect("leaf");
        let idx = log.append(&leaf);
        let mut c = TransLogClient::new(log.op_pk(), keys);
        let mut trust = TrustStore::new();
        let mut pins = 0;
        c.ingest(
            &log.sth(NOW).expect("sth"),
            &[],
            &leaf,
            idx,
            &[],
            &mut trust,
            &mut |_, _, _| pins += 1,
        )
        .expect("anchor verified");
        assert_eq!(pins, 0);
        assert_eq!(
            c.anchors()[LOG_ID],
            Anchor {
                first_seq: 0,
                last_seq: 4,
                root: anchored
            }
        );
    }

    // ---- A10 -----------------------------------------------------------------------

    fn two_sessions() -> (
        FullWorld,
        FullSession,
        FullSession,
        FullSession,
        FullSession,
    ) {
        let f = full_world();
        let u2 = party(&registry(), "reg", "tmcp-eval/user-u2", IdentityKind::User);
        let (xc, xs) = full_connect(
            &f.w.a,
            &f.agent,
            &f.user,
            vec![delegation(&f.user.sk, &f.agent.cert)],
            &f.trust,
            &f.trust,
            90,
        )
        .expect("X");
        let (yc, ys) = full_connect(
            &f.w.a,
            &f.agent,
            &u2,
            vec![delegation(&u2.sk, &f.agent.cert)],
            &f.trust,
            &f.trust,
            91,
        )
        .expect("Y");
        (f, xc, xs, yc, ys)
    }

    #[test]
    fn a10_mutant_own_ctx_with_the_same_hand_built_mac_opens() {
        // Same builder, keys and nonce seed as the attack; only ctx is Y's own. So the MAC
        // is right and BadCtx in the attack comes from the context check alone.
        let (_f, xc, _xs, mut yc, mut ys) = two_sessions();
        assert_ne!(xc.ctx_hash(), yc.ctx_hash());
        let own = yc.ctx_hash().to_string();
        let ok = ctx_claim(&mut yc, &own, 93);
        let v = ys.open(&ok, NOW).expect("mutant: own ctx opens");
        assert_eq!(v["params"]["name"], "read");
        let (_f, xc, _xs, mut yc, mut ys) = two_sessions();
        assert_eq!(
            ys.open(&ctx_claim(&mut yc, xc.ctx_hash(), 93), NOW)
                .unwrap_err(),
            FullError::BadCtx
        );
    }

    #[test]
    fn a10_mutant_x_message_opens_in_x() {
        let (_f, mut xc, mut xs, _yc, mut ys) = two_sessions();
        let from_x = xc.seal(&read_call(2), NOW, &mut rng(94)).expect("seal");
        assert_eq!(
            ys.open(&from_x, NOW).unwrap_err(),
            FullError::Lite(LiteError::Core(CoreError::BadMac))
        );
        xs.open(&from_x, NOW).expect("mutant: right session opens");
    }

    #[test]
    fn a10_misused_token_is_genuine_so_only_the_delegate_check_rejects() {
        let f = full_world();
        let a2 = party(
            &registry(),
            "reg",
            "tmcp-eval/agent-a2",
            IdentityKind::Agent,
        );
        let token = delegation(&f.user.sk, &f.agent.cert);
        // Every other check would pass: signed by the user, from the user, not expired.
        token.verify(&pk_of(&f.user.sk)).expect("genuine token");
        assert_eq!(token.from, f.user.cert.id);
        assert!(NOW < token.exp);
        assert_ne!(token.to, a2.cert.id);
        let r = full_connect(
            &f.w.a,
            &a2,
            &f.user,
            vec![token.clone()],
            &f.trust,
            &f.trust,
            96,
        );
        assert_eq!(r.err(), Some(FullError::WrongDelegate));
        // Mutant: the token's holder is the named delegate -> connects.
        full_connect(
            &f.w.a,
            &f.agent,
            &f.user,
            vec![token],
            &f.trust,
            &f.trust,
            96,
        )
        .expect("mutant: named delegate connects");
    }

    #[test]
    fn a10_empty_delegation_is_rejected() {
        let f = full_world();
        let r = full_connect(&f.w.a, &f.agent, &f.user, vec![], &f.trust, &f.trust, 97);
        assert_eq!(r.err(), Some(FullError::NoDelegation));
    }

    // ---- A11 -----------------------------------------------------------------------

    fn rogue_agent() -> Party {
        party(
            &key("tmcp-eval/rogue-registry"),
            "rogue-reg",
            "tmcp-eval/rogue-agent",
            IdentityKind::Agent,
        )
    }

    #[test]
    fn a11_mutant_server_trusting_rogue_registry_accepts_the_agent() {
        let f = full_world();
        let rogue = rogue_agent();
        let tokens = || vec![delegation(&f.user.sk, &rogue.cert)];
        let r = full_connect(&f.w.a, &rogue, &f.user, tokens(), &f.trust, &f.trust, 103);
        assert_eq!(
            r.err(),
            Some(FullError::Lite(LiteError::Core(CoreError::UnknownIssuer)))
        );
        let mut server_trust = full_trust(&f.w);
        server_trust.add_registry(
            "rogue-reg",
            key("tmcp-eval/rogue-registry").verifying_key().to_bytes(),
        );
        full_connect(
            &f.w.a,
            &rogue,
            &f.user,
            tokens(),
            &server_trust,
            &f.trust,
            103,
        )
        .expect("mutant: rogue registry trusted");
    }

    #[test]
    fn a11_registered_kind_mismatch_is_rejected() {
        // A registered *user* cert presented as the agent.
        let f = full_world();
        let as_agent = party(
            &registry(),
            "reg",
            "tmcp-eval/user-as-agent",
            IdentityKind::User,
        );
        let r = full_connect(
            &f.w.a,
            &as_agent,
            &f.user,
            vec![delegation(&f.user.sk, &as_agent.cert)],
            &f.trust,
            &f.trust,
            104,
        );
        assert_eq!(r.err(), Some(FullError::WrongKind));
    }

    // ---- L1 ------------------------------------------------------------------------

    #[test]
    fn l1_mutant_separate_light_clients_accept_both_headers() {
        // Without the per-height memory (two fresh clients), both conflicting final headers
        // are accepted and the clients end in different states.
        let w = World::new();
        let (vkeys, keys) = ledger_keys(&w, &key("tmcp-eval/audit-logger"));
        let chain = new_chain(&vkeys, &keys);
        let mut a = propose(&chain, 1, vec![revoke_tx(&w, w.a.id())]).expect("A");
        let mut b = propose(&chain, 2, vec![revoke_tx(&w, w.b.id())]).expect("B");
        let sign = |i: usize, blk: &Block| sign_vote(&vkeys[i], i as u32, &blk.header).expect("v");
        a.votes = vec![sign(0, &a), sign(1, &a), sign(2, &a)];
        b.votes = vec![sign(0, &b), sign(1, &b), sign(3, &b)];
        let (mut t1, mut t2) = (w.trust(), w.trust());
        light_client(&chain)
            .ingest(
                &LightProof::new(&a, 0).expect("pa"),
                &mut t1,
                &mut |_, _, _| {},
            )
            .expect("client 1 accepts A");
        light_client(&chain)
            .ingest(
                &LightProof::new(&b, 0).expect("pb"),
                &mut t2,
                &mut |_, _, _| {},
            )
            .expect("mutant: client 2 accepts B");
        assert!(t1.is_revoked(w.a.id()) && !t1.is_revoked(w.b.id()));
        assert!(t2.is_revoked(w.b.id()) && !t2.is_revoked(w.a.id()));
        // One client with memory: the second header is Equivocation.
        let mut lc = light_client(&chain);
        let mut t = w.trust();
        lc.ingest(
            &LightProof::new(&a, 0).expect("pa"),
            &mut t,
            &mut |_, _, _| {},
        )
        .expect("A");
        let e = lc
            .ingest(
                &LightProof::new(&b, 0).expect("pb"),
                &mut t,
                &mut |_, _, _| {},
            )
            .unwrap_err();
        assert!(
            matches!(&e, LightError::Equivocation(ev) if ev.height == 1),
            "{e:?}"
        );
        assert!(!t.is_revoked(w.b.id()), "nothing applied on equivocation");
    }

    #[test]
    fn l1_two_votes_short_of_quorum_is_not_final() {
        let w = World::new();
        let (vkeys, keys) = ledger_keys(&w, &key("tmcp-eval/audit-logger"));
        let chain = new_chain(&vkeys, &keys);
        let mut a = propose(&chain, 1, vec![revoke_tx(&w, w.a.id())]).expect("A");
        a.votes = (0..2)
            .map(|i| sign_vote(&vkeys[i], i as u32, &a.header).expect("v"))
            .collect();
        assert!(!chain.is_final(&a));
        let r = light_client(&chain).ingest(
            &LightProof::new(&a, 0).expect("pa"),
            &mut w.trust(),
            &mut |_, _, _| {},
        );
        assert_eq!(r, Err(LightError::NotFinal));
    }

    // ---- CSV -----------------------------------------------------------------------

    fn all_rows() -> Vec<Row> {
        let mut s = scenarios_a::scenarios();
        s.extend(scenarios());
        run_all(&s)
    }

    fn data_file(name: &str) -> String {
        let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../paper/data")
            .join(name);
        std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
    }

    #[test]
    fn attacks_csv_has_40_lines_and_is_deterministic() {
        let a = to_csv(&all_rows());
        let b = to_csv(&all_rows());
        assert_eq!(a, b);
        assert_eq!(a.lines().count(), 40);
        assert!(a.starts_with("scenario,tier,outcome,mechanism,evidence\n"));
        assert!(!a.contains('\r'));
    }

    #[test]
    fn equivocation_csv_has_6_lines_and_is_deterministic() {
        let a = equivocation_csv(&equivocation());
        assert_eq!(a, equivocation_csv(&equivocation()));
        assert_eq!(a.lines().count(), 6);
        assert_eq!(equivocation_csv(&[]), "anchor,variant,outcome,evidence\n");
    }

    #[test]
    fn committed_csv_files_match_a_fresh_run() {
        assert_eq!(data_file("attacks.csv"), to_csv(&all_rows()));
        assert_eq!(
            data_file("equivocation.csv"),
            equivocation_csv(&equivocation())
        );
    }

    #[test]
    fn equivocation_csv_escapes_quotes_and_keeps_newlines_quoted() {
        let rows = [EquivocationRow {
            anchor: "translog",
            variant: "one-client",
            outcome: Outcome::Passed,
            evidence: "say \"x\",\ny".into(),
        }];
        assert_eq!(
            equivocation_csv(&rows),
            "anchor,variant,outcome,evidence\n\"translog\",\"one-client\",\"passed\",\"say \"\"x\"\",\ny\"\n"
        );
    }

    #[test]
    fn evidence_is_present_and_na_rows_say_dash() {
        for r in run_all(&scenarios()) {
            if r.2 == Outcome::NotApplicable {
                assert_eq!(r.4, "-", "{} {:?}", r.0, r.1);
            } else {
                assert!(!r.4.is_empty() && r.4 != "-", "{} {:?}", r.0, r.1);
            }
        }
    }

    #[test]
    fn a7_prompt_unpinned_legacy_asks_unsigned_server() {
        // Unpinned Prompt client: the legacy answer is put to the user (here denied).
        let w = World::new();
        let mut c = LiteClient::new(Mode::Prompt, ScriptedPrompt::fixed(false));
        let (hello, secret) = client_hello(vec![LiteTier::Lite], &mut rng(5));
        let r = c.connect(
            w.a.id(),
            &hello,
            &secret,
            &ServerReply::Legacy,
            &w.trust(),
            &caps(),
            NOW,
        );
        assert!(r.is_err());
        assert_eq!(
            c.prompt.asked,
            vec![Question::UnsignedServer {
                server_id: w.a.id().into()
            }]
        );
    }
}
