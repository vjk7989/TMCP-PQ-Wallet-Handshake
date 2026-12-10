//! E3 per-message overhead and handshake cost (in-process, no network).
//!
//! Every `msg/*` bench times ONE request-reply round trip: a `tools/call` request whose `args`
//! string has `size` bytes (256, 4096, 65536), and a small reply (`content: [{text: "ok"}]`).
//! - `plain`: `PlainClient::request` (`to_bytes`) + `PlainServer::exchange` (`parse`, no-op handler,
//!   reply `to_bytes`) + `PlainClient::read_response` (`parse`).
//! - `lite`: client `Session::seal` + server `Session::open` of the request, server `seal` +
//!   client `open` of the reply.
//! - `full`: `FullHost::call` (host PEP, `seal_with` with the labels) + `FullServer::handle` with
//!   a no-op handler (`open_with_tmcp`, label decode, `check_scope`, `server_pep`, audit append
//!   for the Audit obligation, reply `seal` with the result label) + `FullHost::read_result`.
//! - `lite-fullwin`, `full-fullwin`: the same, with both replay windows near full (see below).
//! - `lite-pq`, `full-pq`: the same sessions, from a handshake with the hybrid KEM (E2: the per-message
//!   path is the same HMAC path, so the cost should equal `lite` and `full`).
//! - `handshake/{lite,full}`: the whole handshake, both sides, signatures included.
//! - `handshake/{lite_pq,full_pq}`: the same with the hybrid KEM (X25519 + ML-KEM-768);
//!   `handshake/{lite_pq_composite,full_pq_composite}`: hybrid KEM and composite (ML-DSA-65 +
//!   Ed25519) keys for the server (and, in FULL, agent and user), the CA and the registry (E1).
//!
//! Replay window: `open` keeps every nonce for 30 s and refuses after 1000 (ADR-023). The message
//! benches use `iter_custom`: the iteration count is split into chunks of `CHUNK` (128) round
//! trips; for each chunk fresh sessions (and for FULL a fresh host and server) are built OUTSIDE
//! the timer, and only the `CHUNK` round trips are timed. `now` is fixed, so no nonce expires
//! inside a chunk. Each session opens one message per round trip, so a window holds at most
//! `CHUNK` nonces at the end: the plain benches run with the window 0..127 full. The `*-fullwin`
//! benches first deliver `FILL = 1000 - 2 * CHUNK` (744) real notifications (ts = `NOW`) in each
//! direction, so both sessions' windows hold 744 nonces (`prefill_*`, outside the timer, through
//! the public `seal` and `open` only), so every timed `open` scans 744..871 held nonces and the
//! window never overflows.
//! Keys come from `sha256(label)`, randomness from `StdRng::seed_from_u64`, so nothing depends
//! on the OS. Inputs and outputs go through `black_box`.
use criterion::{criterion_group, criterion_main, BatchSize, BenchmarkId, Criterion};
use rand::rngs::StdRng;
use rand::SeedableRng;
use serde_json::{json, Value};
use std::hint::black_box;
use std::time::{Duration, Instant};
use tmcp_core::canon::id_of_bytes;
use tmcp_core::canon::{id_of, sha256, to_hex};
use tmcp_core::cert::{
    CapabilityCert, DelegationToken, IdentityCert, IdentityKind, OutputLevel, Risk, ToolRecord,
    TrustStore,
};
use tmcp_core::cert::{CertSigner, ALG_COMPOSITE};
use tmcp_core::composite;
use tmcp_core::crypto::SigningKey;
use tmcp_proto::full::audit::AuditLog;
use tmcp_proto::full::client::FullHost;
use tmcp_proto::full::context::FullSession;
use tmcp_proto::full::handshake::{
    full_accept_finish, full_client_hello, full_client_hello_hybrid, full_finish,
    full_finish_with_kem, full_finish_with_signer, full_respond, full_respond_with_signer,
};
use tmcp_proto::full::policy::Pdp;
use tmcp_proto::full::server::FullServer;
use tmcp_proto::full::taint::Label;
use tmcp_proto::lite::client::{LiteClient, Mode, ScriptedPrompt};
use tmcp_proto::lite::handshake::{
    client_hello, client_hello_hybrid, finish, finish_with_kem, respond, respond_with_signer, Tier,
};
use tmcp_proto::lite::session::Session;
use tmcp_proto::plain::{PlainClient, PlainServer, ToolDef};

const SIZES: [usize; 3] = [256, 4096, 65536];
/// Messages per fresh session pair; below the 1000-nonce replay limit.
const CHUNK: u64 = 128;
/// Inside the certificates' validity window (100..200).
const NOW: u64 = 150;

fn key(label: &str) -> SigningKey {
    SigningKey::from_bytes(&sha256(label.as_bytes()))
}

fn id_cert(reg: &SigningKey, sk: &SigningKey, kind: IdentityKind) -> IdentityCert {
    let pk = sk.verifying_key().to_bytes();
    let mut c = IdentityCert {
        id: id_of(&pk),
        kind,
        pk: to_hex(&pk),
        registry: "reg".into(),
        issued_at: 100,
        expires_at: 200,
        alg: None,
        wallet: None,
        sig: String::new(),
    };
    c.sign(reg).unwrap();
    c
}

/// Every long-lived input of both handshakes, built once outside any timer.
struct World {
    srv: SigningKey,
    agent: SigningKey,
    trust: TrustStore,
    cert: CapabilityCert,
    records: Vec<ToolRecord>,
    user_cert: IdentityCert,
    agent_cert: IdentityCert,
    server_identity: IdentityCert,
    token: DelegationToken,
}

fn world() -> World {
    let (ca, srv, reg) = (
        key("tmcp/e3/ca"),
        key("tmcp/e3/server"),
        key("tmcp/e3/registry"),
    );
    let (user, agent) = (key("tmcp/e3/user"), key("tmcp/e3/agent"));
    let spk = srv.verifying_key().to_bytes();
    let mut trust = TrustStore::new();
    trust.add_issuer("ca", ca.verifying_key().to_bytes());
    trust.add_registry("reg", reg.verifying_key().to_bytes());
    let mut cert = CapabilityCert {
        server_id: id_of(&spk),
        pk: to_hex(&spk),
        capabilities: vec!["tools".into(), "sampling".into()],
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
    let user_cert = id_cert(&reg, &user, IdentityKind::User);
    let agent_cert = id_cert(&reg, &agent, IdentityKind::Agent);
    let server_identity = id_cert(&reg, &srv, IdentityKind::Server);
    let mut token = DelegationToken {
        from: user_cert.id.clone(),
        to: agent_cert.id.clone(),
        scope: vec!["echo".into()],
        exp: 200,
        sig: String::new(),
    };
    token.sign(&user).unwrap();
    World {
        srv,
        agent,
        trust,
        cert,
        records: vec![rec],
        user_cert,
        agent_cert,
        server_identity,
        token,
    }
}

/// Composite key for `label`: the ML-DSA and Ed25519 seeds are `sha256(label)` and its hash.
fn comp(label: &str) -> CertSigner {
    let (a, b) = (sha256(label.as_bytes()), sha256(&sha256(label.as_bytes())));
    let mut sk = [0u8; composite::PRIVATE_KEY_LEN];
    sk[..32].copy_from_slice(&a);
    sk[32..].copy_from_slice(&b);
    CertSigner::Composite(Box::new(composite::SigningKey::from_bytes(&sk)))
}

fn pq_id_cert(
    reg: &CertSigner,
    s: &CertSigner,
    kind: IdentityKind,
    rng: &mut StdRng,
) -> IdentityCert {
    let pk = s.public_key_bytes();
    let mut c = IdentityCert {
        id: id_of_bytes(&pk),
        kind,
        pk: to_hex(&pk),
        registry: "reg".into(),
        issued_at: 100,
        expires_at: 200,
        alg: Some(ALG_COMPOSITE.into()),
        wallet: None,
        sig: String::new(),
    };
    c.sign_with(reg, rng).unwrap();
    c
}

/// `World` with composite keys everywhere: the server, agent and user keys, the CA and the
/// registry; the certificates, tool record and delegation are signed with them.
struct PqWorld {
    srv: CertSigner,
    agent: CertSigner,
    trust: TrustStore,
    cert: CapabilityCert,
    records: Vec<ToolRecord>,
    user_cert: IdentityCert,
    agent_cert: IdentityCert,
    server_identity: IdentityCert,
    token: DelegationToken,
}

fn pq_world() -> PqWorld {
    let mut rng = StdRng::seed_from_u64(5);
    let (ca, srv, reg) = (
        comp("tmcp/pq/ca"),
        comp("tmcp/pq/server"),
        comp("tmcp/pq/registry"),
    );
    let (user, agent) = (comp("tmcp/pq/user"), comp("tmcp/pq/agent"));
    let spk = srv.public_key_bytes();
    let mut trust = TrustStore::new();
    trust.add_issuer_key("ca", ca.verifying_key());
    trust.add_registry_key("reg", reg.verifying_key());
    let mut cert = CapabilityCert {
        server_id: id_of_bytes(&spk),
        pk: to_hex(&spk),
        capabilities: vec!["tools".into(), "sampling".into()],
        issuer: "ca".into(),
        issued_at: 100,
        expires_at: 200,
        alg: Some(ALG_COMPOSITE.into()),
        sig: String::new(),
    };
    cert.sign_with(&ca, &mut rng).unwrap();
    let mut rec = ToolRecord {
        server_id: cert.server_id.clone(),
        name: "echo".into(),
        version: "1".into(),
        def_hash: "00".into(),
        output_level: OutputLevel::Public,
        risk: Risk::Low,
        sig: String::new(),
    };
    rec.sign_with(&srv, &mut rng).unwrap();
    let user_cert = pq_id_cert(&reg, &user, IdentityKind::User, &mut rng);
    let agent_cert = pq_id_cert(&reg, &agent, IdentityKind::Agent, &mut rng);
    let server_identity = pq_id_cert(&reg, &srv, IdentityKind::Server, &mut rng);
    let mut token = DelegationToken {
        from: user_cert.id.clone(),
        to: agent_cert.id.clone(),
        scope: vec!["echo".into()],
        exp: 200,
        sig: String::new(),
    };
    token.sign_with(&user, &mut rng).unwrap();
    PqWorld {
        srv,
        agent,
        trust,
        cert,
        records: vec![rec],
        user_cert,
        agent_cert,
        server_identity,
        token,
    }
}

/// (client, server) LITE sessions from a full handshake, hybrid KEM when `hybrid`.
fn lite_pair(w: &World, rng: &mut StdRng, hybrid: bool) -> (Session, Session) {
    let (hello, secret, seed) = if hybrid {
        let (h, s, k) = client_hello_hybrid(vec![Tier::Lite], rng);
        (h, s, Some(k))
    } else {
        let (h, s) = client_hello(vec![Tier::Lite], rng);
        (h, s, None)
    };
    let (sh, server) = respond(
        &hello,
        &w.cert,
        &w.srv,
        w.records.clone(),
        &[Tier::Lite],
        rng,
    )
    .expect("lite respond");
    let client = finish_with_kem(
        &hello,
        &secret,
        seed.as_ref(),
        &sh,
        &w.trust,
        &w.cert.server_id,
        &["tools".into()],
        NOW,
    )
    .expect("lite finish");
    (client, server)
}

/// (client, server) FULL sessions from a full handshake; the client side is `host.connect`,
/// which also registers the signed tool records and the FULL pin in the host; hybrid KEM when
/// `hybrid`.
fn full_pair(
    w: &World,
    host: &mut FullHost<ScriptedPrompt>,
    rng: &mut StdRng,
    hybrid: bool,
) -> (FullSession, FullSession) {
    let (agent, user, deleg) = (
        w.agent_cert.clone(),
        w.user_cert.clone(),
        vec![w.token.clone()],
    );
    let (fh, secret, seed) = if hybrid {
        let (f, s, k) = full_client_hello_hybrid(agent, user, deleg, rng);
        (f, s, Some(k))
    } else {
        let (f, s) = full_client_hello(agent, user, deleg, rng);
        (f, s, None)
    };
    let (sh, pending) = full_respond(
        &fh,
        &w.cert,
        &w.srv,
        w.records.clone(),
        &w.server_identity,
        &w.trust,
        NOW,
        rng,
    )
    .expect("full respond");
    let (fin, client, _) = host
        .connect_with_kem(
            &fh,
            &secret,
            seed.as_ref(),
            &sh,
            &w.trust,
            &w.cert.server_id,
            &["tools".into()],
            &w.agent,
            Risk::Low,
            NOW,
        )
        .expect("full connect");
    let server = full_accept_finish(pending, &fin).expect("full accept");
    (client, server)
}

/// `args` payload of a `tools/call`: a string of `size` bytes.
fn args(size: usize) -> Value {
    json!({"args": "a".repeat(size)})
}

/// Real notifications delivered in each direction before a `*-fullwin` bench: 1000 minus the
/// nonces one chunk adds to a window (the replay limit, ADR-023, is 1000 per window).
const FILL: usize = 1000 - 2 * CHUNK as usize;

fn fill_message() -> Value {
    json!({"jsonrpc": "2.0", "method": "notifications/fill"})
}

/// Fill both LITE windows by delivering `FILL` real messages each way.
fn prefill_lite(c: &mut Session, s: &mut Session, rng: &mut StdRng) {
    for _ in 0..FILL {
        let up = c.seal(&fill_message(), NOW, rng).expect("seal fill");
        s.open(&up, NOW).expect("open fill");
        let down = s.seal(&fill_message(), NOW, rng).expect("seal fill");
        c.open(&down, NOW).expect("open fill");
    }
}

/// `prefill_lite` for FULL sessions.
fn prefill_full(c: &mut FullSession, s: &mut FullSession, rng: &mut StdRng) {
    for _ in 0..FILL {
        let up = c.seal(&fill_message(), NOW, rng).expect("seal fill");
        s.open(&up, NOW).expect("open fill");
        let down = s.seal(&fill_message(), NOW, rng).expect("seal fill");
        c.open(&down, NOW).expect("open fill");
    }
}

/// Time `iters` rounds in chunks of `CHUNK`; `build` (fresh state) runs outside the timer.
fn chunked<S>(iters: u64, mut build: impl FnMut() -> S, mut round: impl FnMut(&mut S)) -> Duration {
    let (mut left, mut total) = (iters, Duration::ZERO);
    while left > 0 {
        let n = left.min(CHUNK);
        let mut state = build();
        let start = Instant::now();
        for _ in 0..n {
            round(&mut state);
        }
        total += start.elapsed();
        left -= n;
    }
    total
}

/// Fresh LITE state: (client, server, rng), windows pre-filled when `fill`.
fn lite_state(w: &World, fill: bool, hybrid: bool) -> (Session, Session, StdRng) {
    let mut rng = StdRng::seed_from_u64(1);
    let (mut c, mut s) = lite_pair(w, &mut rng, hybrid);
    if fill {
        prefill_lite(&mut c, &mut s, &mut rng);
    }
    (c, s, rng)
}

/// Fresh FULL state: host (records registered, one foreign label collected), server with a no-op
/// handler and the default policy on both sides, both sessions, rng.
struct FullState {
    host: FullHost<ScriptedPrompt>,
    c: FullSession,
    srv: FullServer,
    s: FullSession,
    rng: StdRng,
}

fn full_state(w: &World, fill: bool, hybrid: bool) -> FullState {
    let mut rng = StdRng::seed_from_u64(2);
    let mut host = FullHost::new(
        LiteClient::new(Mode::Strict, ScriptedPrompt::fixed(false)),
        Pdp::demo_policy(),
    );
    let (mut c, mut s) = full_pair(w, &mut host, &mut rng, hybrid);
    if fill {
        prefill_full(&mut c, &mut s, &mut rng);
    }
    let def = ToolDef {
        name: "echo".into(),
        description: String::new(),
        input_schema: json!({}),
    };
    host.results.push(Label {
        o: "other-server".into(),
        l: OutputLevel::Public,
    });
    let srv = FullServer::new(
        vec![(def, w.records[0].clone())],
        Box::new(|_, _| Ok("ok".to_string())),
        Pdp::demo_policy(),
        AuditLog::new(key("tmcp/e3/audit")),
    );
    FullState {
        host,
        c,
        srv,
        s,
        rng,
    }
}

fn bench_msg(c: &mut Criterion) {
    let w = world();
    let reply = json!({"jsonrpc": "2.0", "id": 1,
        "result": {"content": [{"type": "text", "text": "ok"}], "isError": false}});
    let mut g = c.benchmark_group("msg");
    for size in SIZES {
        if size == 65536 {
            // Slow benches: longer measurement (a group setting overrides the command line).
            g.measurement_time(Duration::from_secs(10));
        }
        let params = json!({"name": "echo", "arguments": args(size)});
        let msg = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params});

        let mut client = PlainClient::new(Box::new(|_| String::new()));
        let tool = ToolDef {
            name: "echo".into(),
            description: String::new(),
            input_schema: json!({}),
        };
        let mut server = PlainServer::new(vec![tool], Box::new(|_, _| Ok("ok".to_string())));
        g.bench_with_input(BenchmarkId::new("plain", size), &params, |b, params| {
            b.iter(|| {
                let req = client.request("tools/call", black_box(params).clone());
                let rep = server.exchange(black_box(&req));
                black_box(PlainClient::read_response(black_box(&rep)).unwrap())
            })
        });

        for (name, fill, hybrid) in [
            ("lite", false, false),
            ("lite-fullwin", true, false),
            ("lite-pq", false, true),
        ] {
            g.bench_with_input(BenchmarkId::new(name, size), &msg, |b, msg| {
                b.iter_custom(|iters| {
                    chunked(
                        iters,
                        || lite_state(&w, fill, hybrid),
                        |(c, s, rng)| {
                            let req = c.seal(black_box(msg), NOW, rng).unwrap();
                            black_box(s.open(black_box(&req), NOW).unwrap());
                            let rep = s.seal(black_box(&reply), NOW, rng).unwrap();
                            black_box(c.open(black_box(&rep), NOW).unwrap());
                        },
                    )
                })
            });
        }

        let call_args = args(size);
        for (name, fill, hybrid) in [
            ("full", false, false),
            ("full-fullwin", true, false),
            ("full-pq", false, true),
        ] {
            g.bench_with_input(BenchmarkId::new(name, size), &call_args, |b, call_args| {
                b.iter_custom(|iters| {
                    chunked(
                        iters,
                        || full_state(&w, fill, hybrid),
                        |st| {
                            let req = st
                                .host
                                .call(&mut st.c, "echo", black_box(call_args), NOW, &mut st.rng)
                                .unwrap();
                            let rep = st
                                .srv
                                .handle(&mut st.s, black_box(&req), NOW, &mut st.rng)
                                .unwrap();
                            black_box(
                                st.host
                                    .read_result(&mut st.c, black_box(&rep), NOW)
                                    .unwrap(),
                            );
                        },
                    )
                })
            });
        }
    }
    g.finish();
}

fn bench_handshake(c: &mut Criterion) {
    let w = world();
    let mut g = c.benchmark_group("handshake");

    // Setup (clones of the long-lived inputs the API takes by value) is outside the timer.
    let mut rng = StdRng::seed_from_u64(3);
    g.bench_function("lite", |b| {
        b.iter_batched(
            || w.records.clone(),
            |records| {
                let (hello, secret) = client_hello(vec![Tier::Lite], &mut rng);
                let (sh, server) =
                    respond(&hello, &w.cert, &w.srv, records, &[Tier::Lite], &mut rng).unwrap();
                let client = finish(
                    &hello,
                    &secret,
                    &sh,
                    &w.trust,
                    &w.cert.server_id,
                    &["tools".into()],
                    NOW,
                )
                .unwrap();
                black_box((client, server))
            },
            BatchSize::SmallInput,
        )
    });

    let mut rng = StdRng::seed_from_u64(4);
    g.bench_function("full", |b| {
        b.iter_batched(
            || {
                (
                    w.agent_cert.clone(),
                    w.user_cert.clone(),
                    vec![w.token.clone()],
                    w.records.clone(),
                )
            },
            |(agent_cert, user_cert, delegation, records)| {
                let (fh, secret) = full_client_hello(agent_cert, user_cert, delegation, &mut rng);
                let (sh, pending) = full_respond(
                    &fh,
                    &w.cert,
                    &w.srv,
                    records,
                    &w.server_identity,
                    &w.trust,
                    NOW,
                    &mut rng,
                )
                .unwrap();
                let (fin, client) = full_finish(
                    &fh,
                    &secret,
                    &sh,
                    &w.trust,
                    &w.cert.server_id,
                    &["tools".into()],
                    &w.agent,
                    Risk::Low,
                    NOW,
                )
                .unwrap();
                let server = full_accept_finish(pending, &fin).unwrap();
                black_box((client, server))
            },
            BatchSize::SmallInput,
        )
    });

    // E1: the hybrid KEM (`*_pq`), and the hybrid KEM with composite keys (`*_pq_composite`).
    let mut rng = StdRng::seed_from_u64(6);
    g.bench_function("lite_pq", |b| {
        b.iter_batched(
            || w.records.clone(),
            |records| {
                let (hello, secret, seed) = client_hello_hybrid(vec![Tier::Lite], &mut rng);
                let (sh, server) =
                    respond(&hello, &w.cert, &w.srv, records, &[Tier::Lite], &mut rng).unwrap();
                let client = finish_with_kem(
                    &hello,
                    &secret,
                    Some(&seed),
                    &sh,
                    &w.trust,
                    &w.cert.server_id,
                    &["tools".into()],
                    NOW,
                )
                .unwrap();
                black_box((client, server))
            },
            BatchSize::SmallInput,
        )
    });

    let mut rng = StdRng::seed_from_u64(7);
    g.bench_function("full_pq", |b| {
        b.iter_batched(
            || {
                (
                    w.agent_cert.clone(),
                    w.user_cert.clone(),
                    vec![w.token.clone()],
                    w.records.clone(),
                )
            },
            |(agent_cert, user_cert, delegation, records)| {
                let (fh, secret, seed) =
                    full_client_hello_hybrid(agent_cert, user_cert, delegation, &mut rng);
                let (sh, pending) = full_respond(
                    &fh,
                    &w.cert,
                    &w.srv,
                    records,
                    &w.server_identity,
                    &w.trust,
                    NOW,
                    &mut rng,
                )
                .unwrap();
                let (fin, client) = full_finish_with_kem(
                    &fh,
                    &secret,
                    Some(&seed),
                    &sh,
                    &w.trust,
                    &w.cert.server_id,
                    &["tools".into()],
                    &w.agent,
                    Risk::Low,
                    NOW,
                )
                .unwrap();
                let server = full_accept_finish(pending, &fin).unwrap();
                black_box((client, server))
            },
            BatchSize::SmallInput,
        )
    });

    let pw = pq_world();
    let mut rng = StdRng::seed_from_u64(8);
    g.bench_function("lite_pq_composite", |b| {
        b.iter_batched(
            || pw.records.clone(),
            |records| {
                let (hello, secret, seed) = client_hello_hybrid(vec![Tier::Lite], &mut rng);
                let (sh, server) = respond_with_signer(
                    &hello,
                    &pw.cert,
                    &pw.srv,
                    records,
                    &[Tier::Lite],
                    &mut rng,
                )
                .unwrap();
                let client = finish_with_kem(
                    &hello,
                    &secret,
                    Some(&seed),
                    &sh,
                    &pw.trust,
                    &pw.cert.server_id,
                    &["tools".into()],
                    NOW,
                )
                .unwrap();
                black_box((client, server))
            },
            BatchSize::SmallInput,
        )
    });

    let mut rng = StdRng::seed_from_u64(9);
    g.bench_function("full_pq_composite", |b| {
        b.iter_batched(
            || {
                (
                    pw.agent_cert.clone(),
                    pw.user_cert.clone(),
                    vec![pw.token.clone()],
                    pw.records.clone(),
                )
            },
            |(agent_cert, user_cert, delegation, records)| {
                let (fh, secret, seed) =
                    full_client_hello_hybrid(agent_cert, user_cert, delegation, &mut rng);
                let (sh, pending) = full_respond_with_signer(
                    &fh,
                    &pw.cert,
                    &pw.srv,
                    records,
                    &pw.server_identity,
                    &pw.trust,
                    NOW,
                    false,
                    None,
                    &mut rng,
                )
                .unwrap();
                let (fin, client) = full_finish_with_signer(
                    &fh,
                    &secret,
                    Some(&seed),
                    &sh,
                    &pw.trust,
                    &pw.cert.server_id,
                    &["tools".into()],
                    &pw.agent,
                    Risk::Low,
                    NOW,
                    &mut rng,
                )
                .unwrap();
                let server = full_accept_finish(pending, &fin).unwrap();
                black_box((client, server))
            },
            BatchSize::SmallInput,
        )
    });
    g.finish();
}

criterion_group!(benches, bench_msg, bench_handshake);
criterion_main!(benches);
