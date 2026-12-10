//! Evaluation harness: outcomes, tiers, scenario runner, CSV, and a deterministic world.
//!
//! Everything is seeded: keys come from SHA-256 of a label and every RNG is `StdRng`
//! from a fixed seed, so the CSV is reproducible.

use rand::rngs::StdRng;
use rand::SeedableRng;
use serde_json::{json, Map, Value};
use std::cell::RefCell;
use std::rc::Rc;
use tmcp_core::canon::{id_of, sha256, to_hex};
use tmcp_core::cert::{
    def_hash_of, CapabilityCert, DelegationToken, IdentityCert, IdentityKind, OutputLevel, Risk,
    ToolRecord, TrustStore,
};
use tmcp_core::crypto::{SigningKey, StaticSecret};
use tmcp_proto::full::client::{FullHost, HostError};
use tmcp_proto::full::context::{FullError, FullSession};
use tmcp_proto::full::handshake::{
    full_accept_finish, full_client_hello, full_finish, full_respond, Finish, FullHello,
    FullServerHello,
};
use tmcp_proto::jsonrpc::RpcError;
use tmcp_proto::lite::client::{ClientError, LiteClient, Mode, ScriptedPrompt, ServerReply};
use tmcp_proto::lite::handshake::{client_hello, respond, Tier as LiteTier};
use tmcp_proto::lite::session::Session;
use tmcp_proto::plain::{PlainClient, PlainServer, ToolDef};

/// Fixed "now" (Unix seconds) inside every certificate window.
pub const NOW: u64 = 150;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Blocked,
    Flagged,
    Passed,
    NotApplicable,
    /// The client reports the attack with evidence (L1 only).
    Detected,
}

impl Outcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Outcome::Blocked => "blocked",
            Outcome::Flagged => "flagged",
            Outcome::Passed => "passed",
            Outcome::NotApplicable => "n/a",
            Outcome::Detected => "detected",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tier {
    Plain,
    Lite,
    Full,
}

impl Tier {
    pub const ALL: [Tier; 3] = [Tier::Plain, Tier::Lite, Tier::Full];

    pub fn as_str(self) -> &'static str {
        match self {
            Tier::Plain => "plain",
            Tier::Lite => "lite",
            Tier::Full => "full",
        }
    }
}

pub struct Scenario {
    pub id: &'static str,
    pub mechanism: &'static str,
    pub run: fn(Tier) -> Report,
}

/// (scenario, tier, outcome, mechanism, evidence).
pub type Row = (&'static str, Tier, Outcome, &'static str, String);

/// Result of one scenario run: the outcome and one line of evidence (the error variant
/// for blocked, the question for flagged, a short fact for passed, "-" for n/a).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    pub outcome: Outcome,
    pub evidence: String,
}

impl Report {
    pub fn new(outcome: Outcome, evidence: impl Into<String>) -> Self {
        Self {
            outcome,
            evidence: evidence.into(),
        }
    }

    pub fn na() -> Self {
        Self::new(Outcome::NotApplicable, "-")
    }
}

/// Every scenario at every tier, in order.
pub fn run_all(scenarios: &[Scenario]) -> Vec<Row> {
    let mut rows = Vec::new();
    for s in scenarios {
        for t in Tier::ALL {
            let r = (s.run)(t);
            rows.push((s.id, t, r.outcome, s.mechanism, r.evidence));
        }
    }
    rows
}

fn quote(f: &str) -> String {
    format!("\"{}\"", f.replace('"', "\"\""))
}

/// CSV `scenario,tier,outcome,mechanism,evidence` with a header line, LF line ends.
/// Every data field is quoted (mechanism and evidence may contain commas).
pub fn to_csv(rows: &[Row]) -> String {
    let mut s = String::from("scenario,tier,outcome,mechanism,evidence\n");
    for (id, tier, outcome, mech, evidence) in rows {
        let fields = [
            *id,
            tier.as_str(),
            outcome.as_str(),
            *mech,
            evidence.as_str(),
        ];
        let line: Vec<String> = fields.iter().map(|f| quote(f)).collect();
        s.push_str(&line.join(","));
        s.push('\n');
    }
    s
}

pub fn write_csv(path: &std::path::Path, rows: &[Row]) -> std::io::Result<()> {
    std::fs::write(path, to_csv(rows))
}

// ---- deterministic world -------------------------------------------------------------

pub fn rng(seed: u64) -> StdRng {
    StdRng::seed_from_u64(seed)
}

/// Signing key derived from a label.
pub fn key(label: &str) -> SigningKey {
    SigningKey::from_bytes(&sha256(label.as_bytes()))
}

pub fn tool(name: &str, description: &str) -> ToolDef {
    ToolDef {
        name: name.into(),
        description: description.into(),
        input_schema: json!({"type": "object"}),
    }
}

pub fn issue(ca: &SigningKey, issuer: &str, sk: &SigningKey, caps: &[&str]) -> CapabilityCert {
    let pk = sk.verifying_key().to_bytes();
    let mut cert = CapabilityCert {
        server_id: id_of(&pk),
        pk: to_hex(&pk),
        capabilities: caps.iter().map(|c| c.to_string()).collect(),
        issuer: issuer.into(),
        issued_at: 100,
        expires_at: 200,
        alg: None,
        sig: String::new(),
    };
    cert.sign(ca).expect("sign cert");
    cert
}

/// The tool object a server lists in `tools/list` (what the signed record's hash covers).
pub fn listed_tool(t: &ToolDef) -> Value {
    json!({"name": t.name, "description": t.description, "inputSchema": t.input_schema})
}

/// Tool record signed by the server key, with the def_hash of `t`.
pub fn record_for(sk: &SigningKey, cert: &CapabilityCert, t: &ToolDef) -> ToolRecord {
    let mut rec = ToolRecord {
        server_id: cert.server_id.clone(),
        name: t.name.clone(),
        version: "1".into(),
        def_hash: def_hash_of(&listed_tool(t)).expect("def hash"),
        output_level: OutputLevel::Secret,
        risk: Risk::Low,
        sig: String::new(),
    };
    rec.sign(sk).expect("sign record");
    rec
}

pub struct Srv {
    pub sk: SigningKey,
    pub cert: CapabilityCert,
    pub tools: Vec<ToolDef>,
    pub records: Vec<ToolRecord>,
}

impl Srv {
    /// Server with key `key(label)`, cert signed by `ca` under the name `issuer`.
    pub fn new(
        ca: &SigningKey,
        issuer: &str,
        label: &str,
        caps: &[&str],
        tools: Vec<ToolDef>,
    ) -> Self {
        let sk = key(label);
        let cert = issue(ca, issuer, &sk, caps);
        let records = tools.iter().map(|t| record_for(&sk, &cert, t)).collect();
        Self {
            sk,
            cert,
            tools,
            records,
        }
    }

    pub fn id(&self) -> &str {
        &self.cert.server_id
    }
}

/// Issuer "ca"; servers A (tool `read`) and B (tool `post`), both with `tools` + `sampling`.
pub struct World {
    pub ca: SigningKey,
    pub a: Srv,
    pub b: Srv,
}

impl Default for World {
    fn default() -> Self {
        Self::new()
    }
}

impl World {
    pub fn new() -> Self {
        let ca = key("tmcp-eval/ca");
        let caps = ["tools", "sampling"];
        let a = Srv::new(
            &ca,
            "ca",
            "tmcp-eval/server-a",
            &caps,
            vec![tool("read", "reads a file")],
        );
        let b = Srv::new(
            &ca,
            "ca",
            "tmcp-eval/server-b",
            &caps,
            vec![tool("post", "posts a note")],
        );
        Self { ca, a, b }
    }

    /// "A" or "B" for the world's servers, else the id itself.
    pub fn name_of<'a>(&'a self, id: &'a str) -> &'a str {
        if id == self.a.id() {
            "A"
        } else if id == self.b.id() {
            "B"
        } else {
            id
        }
    }

    pub fn trust(&self) -> TrustStore {
        let mut t = TrustStore::new();
        t.add_issuer("ca", self.ca.verifying_key().to_bytes());
        t
    }
}

/// Client whose scripted prompt denies every question.
pub fn deny_client(mode: Mode) -> LiteClient<ScriptedPrompt> {
    LiteClient::new(mode, ScriptedPrompt::fixed(false))
}

/// LITE handshake of `client` with `srv` (hello, respond, connect). Returns
/// (client session, server session).
pub fn lite_connect(
    client: &mut LiteClient<ScriptedPrompt>,
    srv: &Srv,
    trust: &TrustStore,
    advertised: &[&str],
    seed: u64,
) -> Result<(Session, Session), ClientError> {
    let mut r = rng(seed);
    let (hello, secret) = client_hello(vec![LiteTier::Lite], &mut r);
    let (sh, server) = respond(
        &hello,
        &srv.cert,
        &srv.sk,
        srv.records.clone(),
        &[LiteTier::Lite],
        &mut r,
    )?;
    let caps: Vec<String> = advertised.iter().map(|c| c.to_string()).collect();
    let conn = client.connect(
        srv.id(),
        &hello,
        &secret,
        &ServerReply::Signed(Box::new(sh)),
        trust,
        &caps,
        NOW,
    )?;
    Ok((conn.session.expect("signed reply gives a session"), server))
}

/// Capabilities every scenario server advertises.
pub fn caps() -> Vec<String> {
    vec!["tools".to_string()]
}

// ---- FULL world helpers --------------------------------------------------------------

/// An identity (user or agent): key and registry-signed certificate.
pub struct Party {
    pub sk: SigningKey,
    pub cert: IdentityCert,
}

pub fn id_cert(
    reg: &SigningKey,
    registry: &str,
    sk: &SigningKey,
    kind: IdentityKind,
) -> IdentityCert {
    let pk = sk.verifying_key().to_bytes();
    let mut c = IdentityCert {
        id: id_of(&pk),
        kind,
        pk: to_hex(&pk),
        registry: registry.into(),
        issued_at: 100,
        expires_at: 200,
        alg: None,
        wallet: None,
        sig: String::new(),
    };
    c.sign(reg).expect("sign identity cert");
    c
}

pub fn party(reg: &SigningKey, registry: &str, label: &str, kind: IdentityKind) -> Party {
    let sk = key(label);
    let cert = id_cert(reg, registry, &sk, kind);
    Party { sk, cert }
}

/// Registry "reg" with its key.
pub fn registry() -> SigningKey {
    key("tmcp-eval/registry")
}

/// Trust store with issuer "ca" and registry "reg".
pub fn full_trust(w: &World) -> TrustStore {
    let mut t = w.trust();
    t.add_registry("reg", registry().verifying_key().to_bytes());
    t
}

pub fn server_identity(srv: &Srv) -> IdentityCert {
    id_cert(&registry(), "reg", &srv.sk, IdentityKind::Server)
}

/// Full FULL handshake (hello, respond, finish, accept). `server_trust` checks the agent,
/// user and delegation at the server, `client_trust` checks the server at the client.
/// Returns (client session, server session).
#[allow(clippy::too_many_arguments)]
pub fn full_connect(
    srv: &Srv,
    agent: &Party,
    user: &Party,
    tokens: Vec<DelegationToken>,
    server_trust: &TrustStore,
    client_trust: &TrustStore,
    seed: u64,
) -> Result<(FullSession, FullSession), FullError> {
    full_connect_advertising(
        srv,
        agent,
        user,
        tokens,
        server_trust,
        client_trust,
        &caps(),
        seed,
    )
}

/// `full_connect` where the server advertises `advertised` capabilities (the client checks
/// them against the certificate).
#[allow(clippy::too_many_arguments)]
pub fn full_connect_advertising(
    srv: &Srv,
    agent: &Party,
    user: &Party,
    tokens: Vec<DelegationToken>,
    server_trust: &TrustStore,
    client_trust: &TrustStore,
    advertised: &[String],
    seed: u64,
) -> Result<(FullSession, FullSession), FullError> {
    full_connect_with(
        srv,
        agent,
        user,
        tokens,
        server_trust,
        seed,
        |fh, secret, sh| {
            full_finish(
                fh,
                secret,
                sh,
                client_trust,
                srv.id(),
                advertised,
                &agent.sk,
                Risk::Low,
                NOW,
            )
        },
    )
}

/// FULL handshake whose client side is `host.connect`: the host pins `Tier::Full` and stores
/// the signed tool records of `srv`. Returns (client session, server session).
pub fn full_connect_host(
    host: &mut FullHost<ScriptedPrompt>,
    srv: &Srv,
    agent: &Party,
    user: &Party,
    tokens: Vec<DelegationToken>,
    trust: &TrustStore,
    seed: u64,
) -> Result<(FullSession, FullSession), HostError> {
    full_connect_with(srv, agent, user, tokens, trust, seed, |fh, secret, sh| {
        host.connect(
            fh,
            secret,
            sh,
            trust,
            srv.id(),
            &caps(),
            &agent.sk,
            Risk::Low,
            NOW,
        )
    })
}

/// Hello, respond, the client's `finish` step, accept: the one FULL handshake sequence.
fn full_connect_with<E: From<FullError>>(
    srv: &Srv,
    agent: &Party,
    user: &Party,
    tokens: Vec<DelegationToken>,
    server_trust: &TrustStore,
    seed: u64,
    finish: impl FnOnce(&FullHello, &StaticSecret, &FullServerHello) -> Result<(Finish, FullSession), E>,
) -> Result<(FullSession, FullSession), E> {
    let mut r = rng(seed);
    let (fh, secret) = full_client_hello(agent.cert.clone(), user.cert.clone(), tokens, &mut r);
    let (sh, pending) = full_respond(
        &fh,
        &srv.cert,
        &srv.sk,
        srv.records.clone(),
        &server_identity(srv),
        server_trust,
        NOW,
        &mut r,
    )?;
    let (fin, client) = finish(&fh, &secret, &sh)?;
    let server = full_accept_finish(pending, &fin)?;
    Ok((client, server))
}

// ---- key-holder adversary -----------------------------------------------------------

/// The whole message a key holder builds from an honestly sealed probe of a session: the
/// probe supplies every `tmcp` member (sid, dir, tier, ts, nonce, and `ctx` for FULL; `dir`
/// is the session's own sending direction), `body` replaces the JSON-RPC members, and
/// `edit` may change the `tmcp` object (origin, ctx, ...). The result has no `mac`; the
/// caller seals it with `seal_raw` (ADR-037).
fn forged_message(probe: &[u8], body: &Value, edit: impl FnOnce(&mut Map<String, Value>)) -> Value {
    let mut m: Value = serde_json::from_slice(probe).expect("probe is JSON");
    for (k, v) in body.as_object().expect("body is an object") {
        m[k] = v.clone();
    }
    let t = m["tmcp"].as_object_mut().expect("probe has tmcp");
    t.remove("mac");
    edit(t);
    m
}

fn probe_message() -> Value {
    json!({"jsonrpc": "2.0", "method": "notifications/probe"})
}

/// A LITE message by a holder of `s`'s send key (`body` + `edit`, see `forged_message`),
/// MACed with `seal_raw`. `seed` makes the nonce deterministic.
pub fn lite_forge(
    s: &mut Session,
    body: &Value,
    seed: u64,
    edit: impl FnOnce(&mut Map<String, Value>),
) -> Vec<u8> {
    let probe = s
        .seal(&probe_message(), NOW, &mut rng(seed))
        .expect("seal probe");
    s.seal_raw(&forged_message(&probe, body, edit))
        .expect("seal_raw")
}

/// `lite_forge` for a FULL session.
pub fn full_forge(
    s: &mut FullSession,
    body: &Value,
    seed: u64,
    edit: impl FnOnce(&mut Map<String, Value>),
) -> Vec<u8> {
    let probe = s
        .seal(&probe_message(), NOW, &mut rng(seed))
        .expect("seal probe");
    s.seal_raw(&forged_message(&probe, body, edit))
        .expect("seal_raw")
}

pub fn read_call(id: u64) -> Value {
    json!({"jsonrpc":"2.0","id":id,"method":"tools/call","params":{"name":"read","arguments":{}}})
}

// ---- plain helpers -------------------------------------------------------------------

/// Calls seen by a plain server handler: (tool, `text` argument).
pub type Calls = Rc<RefCell<Vec<(String, String)>>>;

/// Plain server; tool `read` returns "TOPSECRET", every other tool returns "ok".
pub fn plain_server(tools: Vec<ToolDef>, calls: Calls) -> PlainServer {
    PlainServer::new(
        tools,
        Box::new(move |name, args| {
            let text = args["text"].as_str().unwrap_or("").to_string();
            calls.borrow_mut().push((name.to_string(), text));
            Ok(if name == "read" { "TOPSECRET" } else { "ok" }.to_string())
        }),
    )
}

/// One request/response round trip over a plain connection.
pub fn plain_rpc(
    client: &mut PlainClient,
    server: &mut PlainServer,
    method: &str,
    params: Value,
) -> Result<Value, RpcError> {
    let req = client.request(method, params);
    PlainClient::read_response(&server.exchange(&req))
}

/// Description of the first tool in a plain `tools/list`.
pub fn plain_first_description(client: &mut PlainClient, server: &mut PlainServer) -> String {
    let r = plain_rpc(client, server, "tools/list", json!({})).expect("tools/list");
    r["tools"][0]["description"]
        .as_str()
        .unwrap_or("")
        .to_string()
}

#[cfg(test)]
mod edge_tests {
    use super::*;

    const HEADER: &str = "scenario,tier,outcome,mechanism,evidence\n";

    fn noop(_: Tier) -> Report {
        Report::new(Outcome::Passed, "-")
    }

    /// Output directory on the build drive (never the system temp on C:).
    fn out_dir(name: &str) -> std::path::PathBuf {
        let base = std::env::var_os("CARGO_TARGET_DIR")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| {
                std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target")
            });
        let d = base.join("tmcp-eval-edge").join(name);
        std::fs::create_dir_all(&d).expect("mkdir");
        d
    }

    #[test]
    fn empty_rows_give_header_only() {
        assert_eq!(to_csv(&[]), HEADER);
    }

    #[test]
    fn row_format_and_lf_endings() {
        let rows: Vec<Row> = vec![(
            "A1a",
            Tier::Lite,
            Outcome::Blocked,
            "signed ToolRecord + cert, strict",
            "UnknownIssuer".to_string(),
        )];
        let s = to_csv(&rows);
        assert_eq!(
            s,
            "scenario,tier,outcome,mechanism,evidence\n\"A1a\",\"lite\",\"blocked\",\"signed ToolRecord + cert, strict\",\"UnknownIssuer\"\n"
        );
        assert!(!s.contains('\r'));
    }

    #[test]
    fn quotes_inside_mechanism_are_doubled() {
        let rows: Vec<Row> = vec![(
            "X",
            Tier::Plain,
            Outcome::Passed,
            "say \"hi\"",
            "-".to_string(),
        )];
        assert_eq!(
            to_csv(&rows),
            format!("{HEADER}\"X\",\"plain\",\"passed\",\"say \"\"hi\"\"\",\"-\"\n")
        );
    }

    #[test]
    fn newline_and_empty_mechanism_stay_inside_quotes() {
        let rows: Vec<Row> = vec![
            (
                "X",
                Tier::Full,
                Outcome::NotApplicable,
                "a\nb",
                "-".to_string(),
            ),
            ("Y", Tier::Lite, Outcome::Flagged, "", "-".to_string()),
        ];
        assert_eq!(
            to_csv(&rows),
            format!(
                "{HEADER}\"X\",\"full\",\"n/a\",\"a\nb\",\"-\"\n\"Y\",\"lite\",\"flagged\",\"\",\"-\"\n"
            )
        );
    }

    #[test]
    fn every_outcome_and_tier_spelling() {
        let got: Vec<&str> = [
            Outcome::Blocked,
            Outcome::Flagged,
            Outcome::Passed,
            Outcome::NotApplicable,
            Outcome::Detected,
        ]
        .iter()
        .map(|o| o.as_str())
        .collect();
        assert_eq!(got, ["blocked", "flagged", "passed", "n/a", "detected"]);
        let tiers: Vec<&str> = Tier::ALL.iter().map(|t| t.as_str()).collect();
        assert_eq!(tiers, ["plain", "lite", "full"]);
    }

    #[test]
    fn run_all_is_scenario_major_tier_minor() {
        let sc = [
            Scenario {
                id: "S1",
                mechanism: "m1",
                run: noop,
            },
            Scenario {
                id: "S2",
                mechanism: "m2",
                run: noop,
            },
        ];
        let rows = run_all(&sc);
        let order: Vec<(&str, Tier)> = rows.iter().map(|r| (r.0, r.1)).collect();
        assert_eq!(
            order,
            [
                ("S1", Tier::Plain),
                ("S1", Tier::Lite),
                ("S1", Tier::Full),
                ("S2", Tier::Plain),
                ("S2", Tier::Lite),
                ("S2", Tier::Full),
            ]
        );
    }

    #[test]
    fn full_attack_csv_has_24_rows_and_quoted_comma_mechanism() {
        let csv = to_csv(&run_all(&crate::scenarios_a::scenarios()));
        let lines: Vec<&str> = csv.lines().collect();
        assert_eq!(lines[0], "scenario,tier,outcome,mechanism,evidence");
        assert_eq!(lines.len(), 1 + 24);
        assert!(csv.contains("\"A1a\",\"lite\",\"blocked\",\"trusted issuer for the capability cert, strict\",\"UnknownIssuer\"\n"));
        assert!(csv.contains("\"A3b\",\"lite\",\"flagged\","));
        for l in &lines[1..] {
            assert!(l.starts_with('"') && l.ends_with('"'), "{l}");
            assert_eq!(l.split("\",\"").count(), 5, "{l}");
        }
    }

    #[test]
    fn write_csv_round_trips_on_windows_style_path_with_spaces() {
        let d = out_dir("spaced dir");
        let p = d.join("attacks out.csv");
        let p = std::path::PathBuf::from(p.to_string_lossy().replace('/', "\\"));
        let rows: Vec<Row> = vec![(
            "A5",
            Tier::Lite,
            Outcome::Blocked,
            "nonce + ts window",
            "DuplicateNonce".to_string(),
        )];
        write_csv(&p, &rows).expect("write");
        assert_eq!(std::fs::read_to_string(&p).expect("read"), to_csv(&rows));
        // Overwrite, not append.
        write_csv(&p, &[]).expect("rewrite");
        assert_eq!(std::fs::read_to_string(&p).expect("read"), HEADER);
    }

    #[test]
    fn write_csv_into_missing_directory_is_an_error() {
        let p = out_dir("missing").join("no-such-dir").join("x.csv");
        assert!(write_csv(&p, &[]).is_err());
        assert!(!p.exists());
    }
}
