//! FULL server: serves `tools/call` over a FULL session behind the server PEP (spec §4, §6, §7).
//!
//! Wire choices:
//! - Request labels travel in the MACed `tmcp.labels` field (spec §4).
//! - A result carries the label of the tool that produced it, `{o: server, l: output_level}`
//!   from the signed `ToolRecord`, in `result.labels`; the MAC covers it with the message.
//! - Every denial ("deny") and every rejected call ("reject": no tool name, unknown tool,
//!   malformed labels) is audited; an allowed call is audited when the PDP asks for `audit`.
//!   A reply that cannot be sealed is audited as "error" (action "seal reply").
//! - The server cannot ask the user, so a `user_confirm` obligation is a denial with its own code.
//! - A call whose decision carries `wallet_stepup` needs `tmcp.stepup = {enc, nonce, exp, sig}`
//!   (spec-pq §5.3); a failure is a policy denial, audited as "deny", with the reason as message.
//! - A message that fails the session checks (MAC, sid, replay, ctx) gets no reply.

use super::audit::{AuditLog, Decision};
use super::context::{FullError, FullSession};
use super::policy::{server_pep, Obligation, Pdp, Request};
use super::taint::Label;
use crate::jsonrpc::{
    parse_value, to_value, Message, RpcError, ERR_CONFIRMATION_UNAVAILABLE, ERR_POLICY_DENIED,
    ERR_SCOPE_DENIED, INVALID_PARAMS, METHOD_NOT_FOUND,
};
use crate::plain::{ToolDef, ToolHandler};
use rand::{CryptoRng, RngCore};
use serde::Deserialize;
use serde_json::{json, Value};
use tmcp_core::canon::from_hex;
use tmcp_core::cert::ToolRecord;
use tmcp_core::error::Error as CoreError;
use tmcp_core::wallet::{verify_stepup, ContractVerifier, StepUp};

/// A FULL server: signed tools, a handler, a policy and an audit log.
pub struct FullServer {
    tools: Vec<(ToolDef, ToolRecord)>,
    handler: ToolHandler,
    /// The server-side policy.
    pub pdp: Pdp,
    /// The signed audit log of calls.
    pub audit: AuditLog,
    /// The EIP-1271 oracle for `eip1271` step-ups; with `None` such a step-up is refused.
    pub contract: Option<Box<dyn ContractVerifier>>,
}

/// `tmcp.stepup` (spec-pq §5.3).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StepUpMsg {
    enc: String,
    nonce: String,
    exp: u64,
    sig: String,
}

impl FullServer {
    /// A server offering `tools` (definition and signed record) and answering calls with
    /// `handler`, enforcing `pdp` and writing to `audit`.
    pub fn new(
        tools: Vec<(ToolDef, ToolRecord)>,
        handler: ToolHandler,
        pdp: Pdp,
        audit: AuditLog,
    ) -> Self {
        Self {
            tools,
            handler,
            pdp,
            audit,
            contract: None,
        }
    }

    /// Answer one sealed request with a sealed response; empty when there is nothing to answer.
    ///
    /// # Errors
    /// The reply could not be sealed. The failure is audited as an "error" of the action
    /// "seal reply".
    pub fn handle<R: RngCore + CryptoRng>(
        &mut self,
        session: &mut FullSession,
        bytes: &[u8],
        now: u64,
        rng: &mut R,
    ) -> Result<Vec<u8>, FullError> {
        let Ok((msg, labels, stepup)) = open_request(session, bytes, now) else {
            return Ok(Vec::new());
        };
        let reply = match parse_value(&msg) {
            Ok(Message::Request { id, method, params }) => {
                let outcome = match method.as_str() {
                    "tools/call" => self.call_tool(session, &params, &labels, &stepup, now),
                    _ => Err(RpcError::new(METHOD_NOT_FOUND, "method not found")),
                };
                match outcome {
                    Ok(result) => Message::Response { id, result },
                    Err(error) => Message::Error { id, error },
                }
            }
            Ok(_) => return Ok(Vec::new()),
            Err(error) => Message::Error {
                id: Value::Null,
                error,
            },
        };
        self.seal_reply(session, &reply, now, rng)
    }

    /// Seal `reply`; a failure is audited ("error", action "seal reply") and returned.
    fn seal_reply<R: RngCore + CryptoRng>(
        &mut self,
        session: &mut FullSession,
        reply: &Message,
        now: u64,
        rng: &mut R,
    ) -> Result<Vec<u8>, FullError> {
        session.seal(&to_value(reply), now, rng).inspect_err(|_| {
            let ctx = session.ctx();
            let (sid, user, agent) = (&ctx.sid, &ctx.user_id, &ctx.agent_id);
            self.audit
                .append(now, sid, user, agent, "seal reply", Decision::Error);
        })
    }

    fn call_tool(
        &mut self,
        session: &mut FullSession,
        params: &Value,
        labels: &Value,
        stepup: &Value,
        now: u64,
    ) -> Result<Value, RpcError> {
        let name = params.get("name").and_then(Value::as_str);
        let action = name.map_or_else(|| "tools/call".to_string(), |n| format!("tools/call {n}"));
        let ctx = session.ctx().clone();
        let mut audit = |decision: Decision| {
            self.audit.append(
                now,
                &ctx.sid,
                &ctx.user_id,
                &ctx.agent_id,
                &action,
                decision,
            );
        };
        let reject = |audit: &mut dyn FnMut(Decision), message: &str| {
            audit(Decision::Reject);
            RpcError::new(INVALID_PARAMS, message)
        };

        let Some(name) = name else {
            return Err(reject(&mut audit, "missing tool name"));
        };
        let Some((_, record)) = self.tools.iter().find(|(def, _)| def.name == name) else {
            return Err(reject(&mut audit, "unknown tool"));
        };
        let Ok(labels) = serde_json::from_value::<Vec<Label>>(labels.clone()) else {
            return Err(reject(&mut audit, "bad labels"));
        };

        if let Err(e) = session.check_scope(name) {
            audit(Decision::Deny);
            return Err(RpcError::new(ERR_SCOPE_DENIED, &e.to_string()));
        }
        let req = Request {
            ctx: &ctx,
            tool: name,
            tool_risk: record.risk,
            target_server: session.server_id(),
            labels: &labels,
        };
        let Ok(obligations) = server_pep(&self.pdp, &req) else {
            audit(Decision::Deny);
            return Err(RpcError::new(ERR_POLICY_DENIED, "denied by policy"));
        };
        if obligations.contains(&Obligation::UserConfirm) {
            audit(Decision::Deny);
            return Err(RpcError::new(
                ERR_CONFIRMATION_UNAVAILABLE,
                "policy needs user confirmation; the server cannot ask",
            ));
        }
        if obligations.contains(&Obligation::WalletStepup) {
            let contract = self.contract.as_deref();
            if let Err(e) = check_stepup(session, name, params, stepup, now, contract) {
                audit(Decision::Deny);
                return Err(RpcError::new(ERR_POLICY_DENIED, &e.to_string()));
            }
        }
        if obligations.contains(&Obligation::Audit) {
            audit(Decision::Allow);
        }

        let args = params.get("arguments").cloned().unwrap_or(Value::Null);
        let (text, is_error) = match (self.handler)(name, &args) {
            Ok(t) => (t, false),
            Err(t) => (t, true),
        };
        let label = Label {
            o: record.server_id.clone(),
            l: record.output_level,
        };
        Ok(json!({
            "content": [{"type": "text", "text": text}],
            "isError": is_error,
            "labels": [label],
        }))
    }
}

/// Spec-pq §5.3 server PEP step, after the scope and PDP checks: the step-up must be present,
/// the user must have a wallet, and the signature must verify over the body rebuilt from the
/// session and the call. The nonce is burned only after all of that holds.
fn check_stepup(
    session: &mut FullSession,
    name: &str,
    params: &Value,
    stepup: &Value,
    now: u64,
    contract: Option<&dyn ContractVerifier>,
) -> Result<(), FullError> {
    if stepup.is_null() {
        return Err(FullError::StepUpRequired);
    }
    let account = session.wallet().cloned().ok_or(FullError::NoWallet)?;
    let m: StepUpMsg = serde_json::from_value(stepup.clone()).map_err(|_| FullError::BadStepUp)?;
    let nonce: [u8; 16] = from_hex(&m.nonce)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or(FullError::BadStepUp)?;
    let sig = from_hex(&m.sig).map_err(|_| FullError::BadStepUp)?;
    let empty = json!({});
    let arguments = params.get("arguments").unwrap_or(&empty);
    let ctx = session.ctx();
    let body = StepUp::new(
        account,
        &ctx.sid,
        ctx.hash(),
        session.server_id(),
        name,
        arguments,
        nonce,
        m.exp,
    )?;
    verify_stepup(&body, &m.enc, &sig, now, contract).map_err(|e| match e {
        CoreError::Expired => FullError::StepUpExpired,
        _ => FullError::BadStepUp,
    })?;
    session.use_stepup_nonce(nonce, m.exp, now)
}

/// The request, its MACed `labels` (empty when absent) and its `stepup` (null when absent).
fn open_request(
    session: &mut FullSession,
    bytes: &[u8],
    now: u64,
) -> Result<(Value, Value, Value), FullError> {
    let (msg, tmcp) = session.open_with_tmcp(bytes, now)?;
    let labels = tmcp.get("labels").cloned().unwrap_or_else(|| json!([]));
    let stepup = tmcp.get("stepup").cloned().unwrap_or(Value::Null);
    Ok((msg, labels, stepup))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::full::audit::verify;
    use crate::full::client::{FullHost, HostError};
    use crate::full::handshake::fixtures::{
        client, env, hello, key, server as respond, token, Env, NOW,
    };
    use crate::full::handshake::full_accept_finish;
    use crate::full::policy::{Effect, Match, Rule};
    use crate::lite::client::{LiteClient, Mode, Question, ScriptedPrompt};
    use rand::rngs::OsRng;
    use tmcp_core::cert::{OutputLevel, Risk};

    const SCOPE: [&str; 3] = ["echo", "vault", "shell"];

    struct Rig {
        host: FullHost<ScriptedPrompt>,
        c: FullSession,
        srv: FullServer,
        s: FullSession,
        logger_pk: [u8; 32],
    }

    fn tool(e: &Env, name: &str, l: OutputLevel, r: Risk) -> (ToolDef, ToolRecord) {
        let mut rec = e.w.records[0].clone();
        rec.name = name.into();
        rec.output_level = l;
        rec.risk = r;
        rec.sign(&e.w.srv).unwrap();
        let def = ToolDef {
            name: name.into(),
            description: String::new(),
            input_schema: json!({}),
        };
        (def, rec)
    }

    /// Handshake, then a server with tools echo (public), vault (`vault_level`) and shell
    /// (public, high risk).
    fn rig(
        host_pdp: Pdp,
        server_pdp: Pdp,
        prompt: ScriptedPrompt,
        scope: &[&str],
        vault_level: OutputLevel,
    ) -> Rig {
        let mut e = env();
        e.token = token(&e.user, &e.agent_cert, scope, 200);
        let (fh, secret) = hello(&e);
        let (sh, pending) = respond(&e, &fh).unwrap();
        let (fin, c) = client(&e, &fh, &secret, &sh).unwrap();
        let s = full_accept_finish(pending, &fin).unwrap();
        let tools = vec![
            tool(&e, "echo", OutputLevel::Public, Risk::Low),
            tool(&e, "vault", vault_level, Risk::Low),
            tool(&e, "shell", OutputLevel::Public, Risk::High),
        ];
        let logger = key(9);
        let mut host = FullHost::new(LiteClient::new(Mode::Prompt, prompt), host_pdp);
        let records: Vec<ToolRecord> = tools.iter().map(|(_, record)| record.clone()).collect();
        host.lite.set_records(&e.w.cert.server_id, &records);
        Rig {
            host,
            c,
            srv: FullServer::new(
                tools,
                Box::new(|name, _| Ok(format!("ran {name}"))),
                server_pdp,
                AuditLog::new(logger.clone()),
            ),
            s,
            logger_pk: logger.verifying_key().to_bytes(),
        }
    }

    fn default_rig() -> Rig {
        rig(
            Pdp::demo_policy(),
            Pdp::demo_policy(),
            ScriptedPrompt::fixed(false),
            &SCOPE,
            OutputLevel::Secret,
        )
    }

    impl Rig {
        /// One full round trip: host call, server handle, host read.
        fn call(&mut self, tool: &str) -> Result<Value, HostError> {
            let req = self
                .host
                .call(&mut self.c, tool, &json!({}), NOW, &mut OsRng)?;
            let reply = self.srv.handle(&mut self.s, &req, NOW, &mut OsRng).unwrap();
            self.host.read_result(&mut self.c, &reply, NOW)
        }

        fn decisions(&self) -> Vec<&str> {
            let entries = &self.srv.audit.entries();
            entries.iter().map(|e| e.decision.as_str()).collect()
        }

        /// The host now talks to another server that has the same tools.
        fn move_to_srv_b(&mut self) {
            let records: Vec<ToolRecord> = ["echo", "vault", "shell"]
                .into_iter()
                .map(|name| {
                    let mut record = self.host.lite.record(self.c.lite().server_id(), name);
                    let mut record = record.take().expect("rig records").clone();
                    record.server_id = "srvB".into();
                    record
                })
                .collect();
            self.c.lite_mut().set_server_id("srvB".into());
            self.host.lite.set_records("srvB", &records);
        }
    }

    fn rule(effect: Effect, m: Match, obligations: Vec<Obligation>) -> Rule {
        Rule {
            effect,
            r#match: m,
            obligations,
        }
    }

    fn allow_all(obligations: Vec<Obligation>) -> Pdp {
        Pdp::new(vec![rule(Effect::Allow, Match::default(), obligations)])
    }

    fn rpc_code(r: Result<Value, HostError>) -> i64 {
        match r {
            Err(HostError::Rpc(e)) => e.code,
            other => panic!("expected an rpc error, got {other:?}"),
        }
    }

    #[test]
    fn allowed_call_returns_result_label_and_audit_entry() {
        let mut r = default_rig();
        let res = r.call("echo").unwrap();
        assert_eq!(res["content"][0]["text"], "ran echo");
        assert_eq!(res["isError"], false);
        let origin = r.c.lite().server_id().to_owned();
        let label = Label {
            o: origin,
            l: OutputLevel::Public,
        };
        assert_eq!(r.host.results, vec![label]);
        assert_eq!(r.decisions(), ["allow"]);
        let e = &r.srv.audit.entries()[0];
        assert_eq!(e.action, "tools/call echo");
        assert_eq!(e.actor, r.c.ctx().agent_id);
        assert_eq!(verify(r.srv.audit.entries(), &r.logger_pk), Ok(()));
    }

    #[test]
    fn policy_deny_is_an_rpc_error_and_a_deny_entry() {
        let echo = Match {
            tool: Some("echo".into()),
            ..Match::default()
        };
        let server_pdp = Pdp::new(vec![
            rule(Effect::Allow, Match::default(), vec![Obligation::Audit]),
            rule(Effect::Deny, echo, vec![]),
        ]);
        let prompt = ScriptedPrompt::fixed(false);
        let mut r = rig(
            allow_all(vec![]),
            server_pdp,
            prompt,
            &SCOPE,
            OutputLevel::Public,
        );
        assert_eq!(rpc_code(r.call("echo")), ERR_POLICY_DENIED);
        assert!(r.call("vault").is_ok());
        assert_eq!(r.decisions(), ["deny", "allow"]);
        assert_eq!(verify(r.srv.audit.entries(), &r.logger_pk), Ok(()));
    }

    #[test]
    fn tool_outside_the_scope_is_denied_and_audited() {
        let mut r = rig(
            Pdp::demo_policy(),
            Pdp::demo_policy(),
            ScriptedPrompt::fixed(false),
            &["echo"],
            OutputLevel::Public,
        );
        assert_eq!(rpc_code(r.call("shell")), ERR_SCOPE_DENIED);
        assert_eq!(r.decisions(), ["deny"]);
    }

    #[test]
    fn low_declared_risk_does_not_relax_a_high_tool_risk() {
        let low = Match {
            max_risk: Some(Risk::Low),
            ..Match::default()
        };
        let server_pdp = Pdp::new(vec![rule(Effect::Allow, low, vec![Obligation::Audit])]);
        let prompt = ScriptedPrompt::fixed(false);
        let mut r = rig(
            allow_all(vec![]),
            server_pdp,
            prompt,
            &SCOPE,
            OutputLevel::Public,
        );
        assert_eq!(r.c.ctx().risk, Risk::Low);
        assert!(r.call("echo").is_ok());
        assert_eq!(rpc_code(r.call("shell")), ERR_POLICY_DENIED);
        assert_eq!(r.decisions(), ["allow", "deny"]);
    }

    #[test]
    fn server_cannot_confirm_so_user_confirm_is_a_distinct_denial() {
        let server_pdp = allow_all(vec![Obligation::UserConfirm]);
        let prompt = ScriptedPrompt::fixed(true);
        let mut r = rig(
            allow_all(vec![]),
            server_pdp,
            prompt,
            &SCOPE,
            OutputLevel::Public,
        );
        assert_eq!(rpc_code(r.call("echo")), ERR_CONFIRMATION_UNAVAILABLE);
        assert_eq!(r.decisions(), ["deny"]);
    }

    #[test]
    fn allow_without_audit_obligation_writes_no_entry() {
        let prompt = ScriptedPrompt::fixed(false);
        let mut r = rig(
            allow_all(vec![]),
            allow_all(vec![]),
            prompt,
            &SCOPE,
            OutputLevel::Public,
        );
        assert!(r.call("echo").is_ok());
        assert!(r.srv.audit.entries().is_empty());
    }

    #[test]
    fn secret_from_another_server_is_blocked_by_the_host_before_sealing() {
        let mut r = default_rig();
        r.call("vault").unwrap();
        // Same session, but the host now talks to another server.
        r.move_to_srv_b();
        let sent = r.host.call(&mut r.c, "echo", &json!({}), NOW, &mut OsRng);
        assert_eq!(sent, Err(HostError::Blocked));
        assert!(r.host.lite.prompt.asked.is_empty());
        assert_eq!(r.srv.audit.entries().len(), 1);
    }

    #[test]
    fn internal_flow_asks_the_user() {
        for answer in [false, true] {
            let prompt = ScriptedPrompt::fixed(answer);
            let mut r = rig(
                Pdp::demo_policy(),
                allow_all(vec![]),
                prompt,
                &SCOPE,
                OutputLevel::Internal,
            );
            let from = r.c.lite().server_id().to_owned();
            r.call("vault").unwrap();
            r.move_to_srv_b();
            let sent = r.host.call(&mut r.c, "echo", &json!({}), NOW, &mut OsRng);
            assert_eq!(sent.is_ok(), answer);
            let asked = Question::CrossServerFlow {
                from,
                to: "srvB".into(),
            };
            assert_eq!(r.host.lite.prompt.asked, [asked]);
        }
    }

    #[test]
    fn server_pep_checks_the_labels_it_receives() {
        let prompt = ScriptedPrompt::fixed(false);
        let mut r = rig(
            allow_all(vec![]),
            Pdp::demo_policy(),
            prompt,
            &SCOPE,
            OutputLevel::Public,
        );
        r.host.results = vec![Label {
            o: "srvA".into(),
            l: OutputLevel::Secret,
        }];
        assert_eq!(rpc_code(r.call("echo")), ERR_POLICY_DENIED);
        assert_eq!(r.decisions(), ["deny"]);
    }

    #[test]
    fn unauthentic_or_replayed_request_gets_no_reply() {
        let mut r = default_rig();
        let req = r
            .host
            .call(&mut r.c, "echo", &json!({}), NOW, &mut OsRng)
            .unwrap();
        let mut forged = req.clone();
        let at = forged.len() / 2;
        forged[at] ^= 1;
        assert!(r
            .srv
            .handle(&mut r.s, &forged, NOW, &mut OsRng)
            .unwrap()
            .is_empty());
        assert!(!r
            .srv
            .handle(&mut r.s, &req, NOW, &mut OsRng)
            .unwrap()
            .is_empty());
        assert!(r
            .srv
            .handle(&mut r.s, &req, NOW, &mut OsRng)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn result_labelled_with_a_foreign_origin_is_rejected() {
        let mut r = default_rig();
        r.host
            .call(&mut r.c, "echo", &json!({}), NOW, &mut OsRng)
            .unwrap();
        let msg = json!({"jsonrpc":"2.0","id":1,"result":{"labels":[{"o":"srvX","l":"public"}]}});
        let sealed = r.s.seal(&msg, NOW, &mut OsRng).unwrap();
        assert_eq!(
            r.host.read_result(&mut r.c, &sealed, NOW),
            Err(HostError::Malformed("label origin"))
        );
        assert!(r.host.results.is_empty());
    }
}

#[cfg(test)]
mod edge_tests {
    //! Adversarial cases for the FULL server (F4). Trust assumptions stated per test.
    use super::*;
    use crate::full::audit::verify;
    use crate::full::handshake::fixtures::{
        client, env, hello, key, server as respond, token, Env, NOW,
    };
    use crate::full::handshake::full_accept_finish;
    use crate::full::policy::{Effect, Match, Rule};
    use crate::jsonrpc::INVALID_REQUEST;
    use rand::rngs::OsRng;
    use std::cell::Cell;
    use std::rc::Rc;
    use tmcp_core::cert::{OutputLevel, Risk};

    const UNI: &str = "вывод✓";
    const ALL: [&str; 5] = ["echo", "vault", "shell", UNI, "\u{e9}"];

    struct Rig {
        c: FullSession,
        s: FullSession,
        srv: FullServer,
        calls: Rc<Cell<u32>>,
        logger_pk: [u8; 32],
        next_id: u64,
    }

    fn tool(e: &Env, name: &str, l: OutputLevel, r: Risk) -> (ToolDef, ToolRecord) {
        let mut rec = e.w.records[0].clone();
        rec.name = name.into();
        rec.output_level = l;
        rec.risk = r;
        rec.sign(&e.w.srv).unwrap();
        let def = ToolDef {
            name: name.into(),
            description: String::new(),
            input_schema: json!({}),
        };
        (def, rec)
    }

    fn allow_all(obligations: Vec<Obligation>) -> Pdp {
        Pdp::new(vec![Rule {
            effect: Effect::Allow,
            r#match: Match::default(),
            obligations,
        }])
    }

    /// Tools: echo (public), vault (secret), shell (public, high risk), UNI (public), "é".
    /// The handler counts runs; it fails when `arguments.fail` is true and echoes
    /// `arguments.path` or the byte length of `arguments.blob`.
    fn rig(server_pdp: Pdp, scope: &[&str]) -> Rig {
        let mut e = env();
        e.token = token(&e.user, &e.agent_cert, scope, 200);
        rig_in(e, server_pdp)
    }

    /// [`rig`] on a given environment (its user cert and token).
    fn rig_in(e: Env, server_pdp: Pdp) -> Rig {
        let (fh, secret) = hello(&e);
        let (sh, pending) = respond(&e, &fh).unwrap();
        let (fin, c) = client(&e, &fh, &secret, &sh).unwrap();
        let s = full_accept_finish(pending, &fin).unwrap();
        let tools = vec![
            tool(&e, "echo", OutputLevel::Public, Risk::Low),
            tool(&e, "vault", OutputLevel::Secret, Risk::Low),
            tool(&e, "shell", OutputLevel::Public, Risk::High),
            tool(&e, UNI, OutputLevel::Public, Risk::Low),
            tool(&e, "\u{e9}", OutputLevel::Public, Risk::Low),
        ];
        let calls = Rc::new(Cell::new(0));
        let seen = calls.clone();
        let handler: ToolHandler = Box::new(move |name, args| {
            seen.set(seen.get() + 1);
            if args.get("fail") == Some(&json!(true)) {
                return Err(format!("{name} failed"));
            }
            if let Some(p) = args.get("path").and_then(Value::as_str) {
                return Ok(p.to_string());
            }
            if let Some(b) = args.get("blob").and_then(Value::as_str) {
                return Ok(format!("len={}", b.len()));
            }
            Ok(format!("ran {name}"))
        });
        let logger = key(9);
        Rig {
            c,
            s,
            srv: FullServer::new(tools, handler, server_pdp, AuditLog::new(logger.clone())),
            calls,
            logger_pk: logger.verifying_key().to_bytes(),
            next_id: 1,
        }
    }

    impl Rig {
        fn own(&self) -> String {
            self.s.lite().server_id().to_owned()
        }

        /// A sealed request; `labels: None` leaves `tmcp.labels` out entirely.
        fn sealed(&mut self, msg: &Value, labels: Option<Value>) -> Vec<u8> {
            match labels {
                Some(l) => self.c.seal_with(msg, &[("labels", l)], NOW, &mut OsRng),
                None => self.c.seal(msg, NOW, &mut OsRng),
            }
            .unwrap()
        }

        fn call_msg(&mut self, name: &str, args: Value) -> Value {
            let id = self.next_id;
            self.next_id += 1;
            json!({"jsonrpc":"2.0","id":id,"method":"tools/call",
                   "params":{"name":name,"arguments":args}})
        }

        /// Handle and open the reply on the client side.
        fn exchange(&mut self, req: &[u8]) -> Value {
            let reply = self.srv.handle(&mut self.s, req, NOW, &mut OsRng).unwrap();
            assert!(!reply.is_empty(), "expected a reply");
            self.c.open(&reply, NOW).unwrap()
        }

        fn call(&mut self, name: &str, labels: Option<Value>) -> Value {
            let msg = self.call_msg(name, json!({}));
            let req = self.sealed(&msg, labels);
            self.exchange(&req)
        }

        fn decisions(&self) -> Vec<&str> {
            let entries = &self.srv.audit.entries();
            entries.iter().map(|e| e.decision.as_str()).collect()
        }
    }

    fn code(reply: &Value) -> i64 {
        reply["error"]["code"]
            .as_i64()
            .unwrap_or_else(|| panic!("expected an error, got {reply}"))
    }

    fn label(o: &str, l: &str) -> Value {
        json!({"o": o, "l": l})
    }

    #[test]
    fn error_codes_are_exactly_the_spec_values() {
        assert_eq!(ERR_POLICY_DENIED, -32001);
        assert_eq!(ERR_SCOPE_DENIED, -32002);
        assert_eq!(ERR_CONFIRMATION_UNAVAILABLE, -32003);
    }

    #[test]
    fn malformed_or_non_request_messages_are_invalid_request_or_silent() {
        let mut r = rig(Pdp::demo_policy(), &ALL);
        for msg in [
            json!({"id": 1, "method": "tools/call"}),
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "result": {}}),
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                   "error": {"code": 1, "message": "x"}}),
        ] {
            let req = r.sealed(&msg, None);
            let reply = r.exchange(&req);
            assert_eq!(code(&reply), INVALID_REQUEST, "{msg}");
            assert_eq!(reply["id"], Value::Null);
        }
        for msg in [
            json!({"jsonrpc": "2.0", "method": "tools/call"}),
            json!({"jsonrpc": "2.0", "id": 1, "result": {}}),
        ] {
            let req = r.sealed(&msg, None);
            assert!(r
                .srv
                .handle(&mut r.s, &req, NOW, &mut OsRng)
                .unwrap()
                .is_empty());
        }
        assert_eq!(r.calls.get(), 0);
    }

    /// FW1-20 (m21): every message the shared parser rejects gets exactly one sealed
    /// INVALID_REQUEST reply with id null, even when it carries a usable id. The labels are a
    /// foreign secret the PEP would deny and audit, so an empty log shows no PDP/PEP step ran.
    #[test]
    fn every_malformed_message_gets_one_sealed_invalid_request_and_no_audit() {
        let mut r = rig(Pdp::demo_policy(), &["echo"]);
        let p = json!({"name": "echo"});
        let malformed = [
            json!({}),
            json!({"id": 1, "method": "tools/call", "params": p}),
            json!({"jsonrpc": "1.0", "id": 1, "method": "tools/call", "params": p}),
            json!({"jsonrpc": 2, "id": 1, "method": "tools/call", "params": p}),
            json!({"jsonrpc": "2.0", "id": null, "method": "tools/call", "params": p}),
            json!({"jsonrpc": "2.0", "id": true, "method": "tools/call", "params": p}),
            json!({"jsonrpc": "2.0", "id": {}, "method": "tools/call", "params": p}),
            json!({"jsonrpc": "2.0", "id": [1], "method": "tools/call", "params": p}),
            json!({"jsonrpc": "2.0", "id": 1, "method": 5, "params": p}),
            json!({"jsonrpc": "2.0", "id": 1, "method": null, "params": p}),
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": null}),
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": "echo"}),
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": 5}),
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": true}),
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": p, "result": 1}),
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": p,
                   "error": {"code": 1, "message": "x"}}),
            // A notification with bad params fails parse too, so it is answered (id null).
            json!({"jsonrpc": "2.0", "method": "tools/call", "params": null}),
            json!({"jsonrpc": "2.0", "id": 1}),
            json!({"jsonrpc": "2.0", "id": 1, "error": {"code": 1}}),
        ];
        for msg in &malformed {
            let req = r.sealed(msg, Some(json!([label("srvZ", "secret")])));
            let reply = r.exchange(&req);
            assert_eq!(code(&reply), INVALID_REQUEST, "{msg}");
            assert_eq!(reply["id"], Value::Null, "{msg}");
            assert!(reply.get("result").is_none(), "{msg}");
            assert_eq!(reply["jsonrpc"], "2.0", "{msg}");
            // The nonce is spent: the same bytes again get no second reply.
            assert!(
                r.srv
                    .handle(&mut r.s, &req, NOW, &mut OsRng)
                    .unwrap()
                    .is_empty(),
                "{msg}"
            );
        }
        assert_eq!(r.calls.get(), 0);
        assert!(r.srv.audit.entries().is_empty());
        // The valid cases after them are audited exactly as before: one entry each.
        assert_eq!(
            r.call("echo", None)["result"]["content"][0]["text"],
            "ran echo"
        );
        assert_eq!(code(&r.call("vault", None)), ERR_SCOPE_DENIED);
        assert_eq!(r.calls.get(), 1);
        assert_eq!(r.decisions(), ["allow", "deny"]);
    }

    /// FW1-20: well-formed non-requests (responses, errors, notifications) get no reply at
    /// all, run nothing and write nothing, even with labels the PEP would deny.
    #[test]
    fn non_request_messages_get_no_reply_and_no_audit() {
        let mut r = rig(Pdp::demo_policy(), &ALL);
        for msg in [
            json!({"jsonrpc": "2.0", "id": 1, "result": {}}),
            json!({"jsonrpc": "2.0", "id": 1, "result": null}),
            json!({"jsonrpc": "2.0", "id": 1, "error": {"code": ERR_POLICY_DENIED, "message": "x"}}),
            json!({"jsonrpc": "2.0", "id": null, "error": {"code": INVALID_REQUEST, "message": ""}}),
            json!({"jsonrpc": "2.0", "method": "tools/call", "params": {"name": "echo"}}),
            json!({"jsonrpc": "2.0", "method": "tools/list"}),
        ] {
            let req = r.sealed(&msg, Some(json!([label("srvZ", "secret")])));
            assert!(
                r.srv
                    .handle(&mut r.s, &req, NOW, &mut OsRng)
                    .unwrap()
                    .is_empty(),
                "{msg}"
            );
        }
        assert_eq!(r.calls.get(), 0);
        assert!(r.srv.audit.entries().is_empty());
        assert_eq!(r.call("echo", None)["id"], json!(1));
        assert_eq!(r.decisions(), ["allow"]);
    }

    /// State: ids the parser accepts (string, empty string, negative, i64::MAX) are echoed
    /// back unchanged and the call runs; unknown top-level fields are ignored. A float id,
    /// which `jsonrpc::parse` accepts, cannot be sealed at all (canonical JSON has no floats).
    #[test]
    fn accepted_id_kinds_are_echoed_and_the_call_runs() {
        let mut r = rig(Pdp::demo_policy(), &ALL);
        let float = json!({"jsonrpc": "2.0", "id": 1.5, "method": "tools/call",
                           "params": {"name": "echo"}});
        assert!(r.c.seal(&float, NOW, &mut OsRng).is_err());
        let ids = [json!("a"), json!(""), json!(-1), json!(i64::MAX)];
        for id in &ids {
            let msg = json!({"jsonrpc": "2.0", "id": id, "method": "tools/call",
                             "params": {"name": "echo"}, "extra": 1});
            let req = r.sealed(&msg, None);
            let reply = r.exchange(&req);
            assert_eq!(&reply["id"], id);
            assert!(reply.get("error").is_none(), "{reply}");
        }
        assert_eq!(r.calls.get(), ids.len() as u32);
        assert_eq!(r.decisions(), ["allow"; 4]);
    }

    #[test]
    fn every_decision_entry_carries_the_user_id() {
        let mut r = rig(Pdp::demo_policy(), &["echo"]);
        r.call("echo", None);
        r.call("vault", None);
        r.call("nope", None);
        let entries = r.srv.audit.entries();
        let kinds: Vec<Decision> = entries.iter().map(|e| e.decision).collect();
        assert_eq!(kinds, [Decision::Allow, Decision::Deny, Decision::Reject]);
        let user = &r.s.ctx().user_id;
        assert!(!user.is_empty());
        assert!(entries.iter().all(|e| &e.user_id == user));
        assert_eq!(verify(entries, &r.logger_pk), Ok(()));
    }

    #[test]
    fn seal_failure_is_audited_and_returned() {
        let mut r = rig(Pdp::demo_policy(), &ALL);
        // canonical JSON has no floats, so this reply cannot be sealed
        let reply = Message::Response {
            id: json!(1),
            result: json!(1.5),
        };
        assert!(r.srv.seal_reply(&mut r.s, &reply, NOW, &mut OsRng).is_err());
        let entries = r.srv.audit.entries();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].decision, Decision::Error);
        assert_eq!(entries[0].action, "seal reply");
        assert_eq!(&entries[0].user_id, &r.s.ctx().user_id);
        assert_eq!(verify(entries, &r.logger_pk), Ok(()));
        // a normal reply still seals and adds no entry
        let ok = Message::Response {
            id: json!(1),
            result: json!({}),
        };
        assert!(!r
            .srv
            .seal_reply(&mut r.s, &ok, NOW, &mut OsRng)
            .unwrap()
            .is_empty());
        assert_eq!(r.srv.audit.entries().len(), 1);
    }

    // FW1-22: the `handle` steps for one call whose reply cannot be sealed. No public seam makes
    // a real tool reply unsealable (the handler returns text), so the two private steps run in
    // `handle` order: `call_tool` audits "allow", then `seal_reply` fails.
    #[test]
    fn seal_failure_after_allow_is_one_reject_then_chain_continues() {
        let mut r = rig(Pdp::demo_policy(), &ALL);
        let params = json!({"name": "echo", "arguments": {}});
        let mut result = r
            .srv
            .call_tool(&mut r.s, &params, &json!([]), &Value::Null, NOW)
            .unwrap();
        assert_eq!(r.calls.get(), 1);
        result["extra"] = json!(0.5);
        let reply = Message::Response {
            id: json!(7),
            result,
        };
        let e = r.srv.seal_reply(&mut r.s, &reply, NOW, &mut OsRng);
        assert_eq!(
            e,
            Err(FullError::Lite(crate::lite::session::LiteError::Core(
                tmcp_core::error::Error::Float
            )))
        );
        let entries = r.srv.audit.entries();
        assert_eq!(entries.len(), 2);
        assert_eq!(
            (entries[0].decision, entries[0].action.as_str()),
            (Decision::Allow, "tools/call echo")
        );
        assert_eq!(
            (entries[1].decision, entries[1].action.as_str()),
            (Decision::Error, "seal reply")
        );
        for e in entries {
            assert_eq!(e.sid, r.s.ctx().sid);
            assert_eq!(e.user_id, r.s.ctx().user_id);
            assert_eq!(e.actor, r.s.ctx().agent_id);
            assert_eq!(e.ts, NOW);
        }
        assert_eq!(entries[1].prev, entries[0].hash);
        assert_eq!(verify(entries, &r.logger_pk), Ok(()));
        // The failed seal did not break the session: a later call is answered and audited.
        let ok = r.call("echo", None);
        assert_eq!(ok["result"]["content"][0]["text"], "ran echo");
        assert_eq!(r.decisions(), ["allow", "error", "allow"]);
        let entries = r.srv.audit.entries();
        assert_eq!(entries[2].seq, 2);
        assert_eq!(entries[2].prev, entries[1].hash);
        assert_eq!(verify(entries, &r.logger_pk), Ok(()));
    }

    // FW1-22: two seal failures in a row add one entry each; nothing is sealed or returned.
    #[test]
    fn repeated_seal_failures_each_add_one_error() {
        let mut r = rig(Pdp::demo_policy(), &ALL);
        let bad = Message::Error {
            id: json!(1e300),
            error: RpcError::new(INVALID_PARAMS, "x"),
        };
        for n in 1..=2 {
            assert!(r.srv.seal_reply(&mut r.s, &bad, NOW, &mut OsRng).is_err());
            assert_eq!(r.decisions(), vec!["error"; n]);
        }
        assert!(r
            .srv
            .audit
            .entries()
            .iter()
            .all(|e| e.action == "seal reply"));
        assert_eq!(verify(r.srv.audit.entries(), &r.logger_pk), Ok(()));
    }

    #[test]
    fn labels_absent_and_empty_array_both_mean_no_taint() {
        let mut r = rig(Pdp::demo_policy(), &ALL);
        let a = r.call("echo", None);
        assert_eq!(a["result"]["content"][0]["text"], "ran echo");
        let b = r.call("echo", Some(json!([])));
        assert_eq!(b["result"]["isError"], false);
        assert_eq!(r.calls.get(), 2);
        assert_eq!(r.decisions(), ["allow", "allow"]);
    }

    #[test]
    fn malformed_labels_are_invalid_params_and_run_nothing() {
        let bad = [
            json!("x"),
            Value::Null,
            json!({}),
            json!(7),
            json!([{"o": "srvZ"}]),
            json!([{"l": "public"}]),
            json!([{"o": "srvZ", "l": "topsecret"}]),
            json!([{"o": "srvZ", "l": "Public"}]),
            json!([{"o": 1, "l": "public"}]),
            json!([{"o": "srvZ", "l": "public", "extra": 1}]),
        ];
        for l in bad {
            let mut r = rig(Pdp::demo_policy(), &ALL);
            let reply = r.call("echo", Some(l.clone()));
            assert_eq!(code(&reply), INVALID_PARAMS, "labels {l}");
            assert_eq!(r.calls.get(), 0, "labels {l}");
            assert_eq!(r.decisions(), ["reject"], "labels {l}");
        }
    }

    /// Spec §4 labels are `{o, l}` objects; a positional array is rejected (as in `Pdp::from_json`).
    #[test]
    fn positional_array_label_is_rejected() {
        let mut r = rig(Pdp::demo_policy(), &ALL);
        let reply = r.call("echo", Some(json!([["srvZ", "public"]])));
        assert_eq!(reply["error"]["code"], INVALID_PARAMS, "reply {reply}");
        assert_eq!(r.calls.get(), 0);
    }

    /// Finding: labels are parsed before the scope check, so an out-of-scope call with
    /// malformed labels is answered INVALID_PARAMS and audited as "reject".
    #[test]
    fn out_of_scope_call_with_malformed_labels_is_audited_as_reject() {
        let mut r = rig(Pdp::demo_policy(), &["echo"]);
        let reply = r.call("vault", Some(json!("x")));
        assert_eq!(code(&reply), INVALID_PARAMS);
        assert_eq!(r.decisions(), ["reject"]);
    }

    #[test]
    fn duplicate_json_key_on_the_wire_gets_no_reply_and_keeps_the_nonce_free() {
        let mut r = rig(Pdp::demo_policy(), &ALL);
        let msg = r.call_msg("echo", json!({}));
        let req = r.sealed(&msg, Some(json!([])));
        assert!(
            req.starts_with(b"{\"id\":1,"),
            "canonical form starts with id"
        );
        let mut dup = b"{\"id\":2,".to_vec();
        dup.extend_from_slice(&req[1..]);
        assert!(r
            .srv
            .handle(&mut r.s, &dup, NOW, &mut OsRng)
            .unwrap()
            .is_empty());
        assert_eq!(r.calls.get(), 0);
        // The rejected copy did not burn the nonce: the original is still served.
        let reply = r.exchange(&req);
        assert_eq!(reply["id"], 1);
        assert_eq!(r.calls.get(), 1);
    }

    /// Trust assumption: the server cannot tell real labels from forged ones; it trusts the
    /// MACed labels the host sends. A forged label can only make the call stricter.
    #[test]
    fn forged_secret_label_from_an_unknown_origin_is_denied_and_audited() {
        let mut r = rig(Pdp::demo_policy(), &ALL);
        let reply = r.call("echo", Some(json!([label("srvZ", "secret")])));
        assert_eq!(code(&reply), ERR_POLICY_DENIED);
        assert_eq!(r.calls.get(), 0);
        assert_eq!(r.decisions(), ["deny"]);
        assert!(reply.get("result").is_none());
    }

    #[test]
    fn foreign_internal_label_needs_confirmation_the_server_cannot_give() {
        let mut r = rig(Pdp::demo_policy(), &ALL);
        let reply = r.call("echo", Some(json!([label("srvZ", "internal")])));
        assert_eq!(code(&reply), ERR_CONFIRMATION_UNAVAILABLE);
        assert_eq!(r.calls.get(), 0);
        assert_eq!(r.decisions(), ["deny"]);
    }

    #[test]
    fn own_origin_secret_label_is_allowed() {
        let mut r = rig(Pdp::demo_policy(), &ALL);
        let own = r.own();
        let reply = r.call("echo", Some(json!([label(&own, "secret")])));
        assert_eq!(reply["result"]["content"][0]["text"], "ran echo");
        assert_eq!(r.decisions(), ["allow"]);
    }

    #[test]
    fn duplicate_origins_in_request_labels_use_the_highest_level() {
        let mut r = rig(Pdp::demo_policy(), &ALL);
        let ls = json!([label("srvZ", "public"), label("srvZ", "secret")]);
        assert_eq!(code(&r.call("echo", Some(ls))), ERR_POLICY_DENIED);
        let own = r.own();
        let ls = json!([label(&own, "secret"), label(&own, "secret")]);
        assert!(r.call("echo", Some(ls)).get("result").is_some());
        assert_eq!(r.decisions(), ["deny", "allow"]);
    }

    #[test]
    fn scope_deny_is_audited_even_when_the_pdp_would_allow_without_audit() {
        let mut r = rig(allow_all(vec![]), &["echo"]);
        let reply = r.call("vault", None);
        assert_eq!(code(&reply), ERR_SCOPE_DENIED);
        assert_eq!(r.calls.get(), 0);
        assert_eq!(r.decisions(), ["deny"]);
        assert_eq!(r.srv.audit.entries()[0].action, "tools/call vault");
        // An allowed call under an obligation-free policy adds nothing.
        assert!(r.call("echo", None).get("result").is_some());
        assert_eq!(r.srv.audit.entries().len(), 1);
    }

    #[test]
    fn scope_is_checked_before_the_pdp() {
        // The PDP denies everything; the out-of-scope call still reports the scope code.
        let mut r = rig(Pdp::new(vec![]), &["echo"]);
        assert_eq!(code(&r.call("vault", None)), ERR_SCOPE_DENIED);
        assert_eq!(code(&r.call("echo", None)), ERR_POLICY_DENIED);
        assert_eq!(r.decisions(), ["deny", "deny"]);
    }

    #[test]
    fn audit_chain_is_valid_across_an_allow_deny_mix() {
        let mut r = rig(Pdp::demo_policy(), &["echo", "vault", "shell"]);
        assert!(r.call("echo", None).get("result").is_some());
        assert_eq!(code(&r.call(UNI, None)), ERR_SCOPE_DENIED);
        let secret = json!([label("srvZ", "secret")]);
        assert_eq!(code(&r.call("vault", Some(secret))), ERR_POLICY_DENIED);
        let internal = json!([label("srvZ", "internal")]);
        assert_eq!(
            code(&r.call("shell", Some(internal))),
            ERR_CONFIRMATION_UNAVAILABLE
        );
        assert!(r.call("vault", None).get("result").is_some());
        assert_eq!(r.decisions(), ["allow", "deny", "deny", "deny", "allow"]);
        let entries = r.srv.audit.entries();
        assert_eq!(verify(entries, &r.logger_pk), Ok(()));
        for (i, e) in entries.iter().enumerate() {
            assert_eq!(e.seq, i as u64);
            assert_eq!(e.ts, NOW);
            assert_eq!(e.sid, r.s.ctx().sid);
            assert_eq!(e.actor, r.s.ctx().agent_id);
        }
        assert_eq!(entries[1].action, format!("tools/call {UNI}"));
        let mut forged = entries.to_vec();
        forged[2].decision = Decision::Allow;
        assert!(verify(&forged, &r.logger_pk).is_err());
        assert!(verify(entries, &key(10).verifying_key().to_bytes()).is_err());
    }

    /// State: a tool without a ToolRecord (not registered) or a bad name is INVALID_PARAMS and
    /// is audited as "reject", even when it is outside the scope.
    #[test]
    fn unknown_tool_or_bad_name_is_audited_as_reject() {
        let mut r = rig(Pdp::demo_policy(), &["echo"]);
        assert_eq!(code(&r.call("nope", None)), INVALID_PARAMS);
        assert_eq!(code(&r.call("", None)), INVALID_PARAMS);
        for params in [json!({}), json!({"name": 42}), json!([])] {
            let msg = json!({"jsonrpc":"2.0","id":9,"method":"tools/call","params":params});
            let req = r.sealed(&msg, None);
            assert_eq!(code(&r.exchange(&req)), INVALID_PARAMS, "params {params}");
        }
        // An explicit `"params": null` is not a JSON-RPC request at all.
        let msg = json!({"jsonrpc":"2.0","id":9,"method":"tools/call","params":null});
        let req = r.sealed(&msg, None);
        assert_eq!(code(&r.exchange(&req)), INVALID_REQUEST);
        let msg = json!({"jsonrpc":"2.0","id":10,"method":"tools/call"});
        let req = r.sealed(&msg, None);
        assert_eq!(code(&r.exchange(&req)), INVALID_PARAMS);
        assert_eq!(r.calls.get(), 0);
        // "nope", "", three bad params, and a request without params: one entry each.
        assert_eq!(r.decisions(), ["reject"; 6]);
    }

    #[test]
    fn other_methods_are_method_not_found_without_audit() {
        let mut r = rig(Pdp::demo_policy(), &ALL);
        for m in ["tools/list", "tools/call ", "TOOLS/CALL", ""] {
            let msg = json!({"jsonrpc":"2.0","id":3,"method":m,"params":{"name":"echo"}});
            let req = r.sealed(&msg, None);
            assert_eq!(code(&r.exchange(&req)), METHOD_NOT_FOUND, "method {m:?}");
        }
        assert_eq!(r.calls.get(), 0);
        assert!(r.srv.audit.entries().is_empty());
    }

    #[test]
    fn notification_gets_no_reply_runs_no_handler_and_writes_no_audit() {
        let mut r = rig(Pdp::demo_policy(), &ALL);
        let msg = json!({"jsonrpc":"2.0","method":"tools/call","params":{"name":"echo"}});
        let req = r.sealed(&msg, None);
        assert!(r
            .srv
            .handle(&mut r.s, &req, NOW, &mut OsRng)
            .unwrap()
            .is_empty());
        // A notification that the PEP would deny is not audited either.
        let req = r.sealed(&msg, Some(json!([label("srvZ", "secret")])));
        assert!(r
            .srv
            .handle(&mut r.s, &req, NOW, &mut OsRng)
            .unwrap()
            .is_empty());
        assert_eq!(r.calls.get(), 0);
        assert!(r.srv.audit.entries().is_empty());
    }

    /// State: `"id": null` is not a notification and not a valid request id (m21: the shared
    /// parser): it is answered with INVALID_REQUEST (id null) and nothing runs.
    #[test]
    fn null_id_is_invalid_request() {
        let mut r = rig(Pdp::demo_policy(), &ALL);
        let msg = json!({"jsonrpc":"2.0","id":null,"method":"tools/call","params":{"name":"echo"}});
        let req = r.sealed(&msg, None);
        let reply = r.exchange(&req);
        assert_eq!(code(&reply), INVALID_REQUEST);
        assert_eq!(reply["id"], Value::Null);
        assert_eq!(r.calls.get(), 0);
    }

    #[test]
    fn replayed_request_runs_once_and_is_audited_once() {
        let mut r = rig(Pdp::demo_policy(), &ALL);
        let msg = r.call_msg("echo", json!({}));
        let req = r.sealed(&msg, None);
        assert!(!r
            .srv
            .handle(&mut r.s, &req, NOW, &mut OsRng)
            .unwrap()
            .is_empty());
        assert!(r
            .srv
            .handle(&mut r.s, &req, NOW, &mut OsRng)
            .unwrap()
            .is_empty());
        assert_eq!(r.calls.get(), 1);
        assert_eq!(r.decisions(), ["allow"]);
    }

    #[test]
    fn replayed_denied_request_is_audited_once() {
        let mut r = rig(Pdp::demo_policy(), &["echo"]);
        let msg = r.call_msg("vault", json!({}));
        let req = r.sealed(&msg, None);
        assert!(!r
            .srv
            .handle(&mut r.s, &req, NOW, &mut OsRng)
            .unwrap()
            .is_empty());
        assert!(r
            .srv
            .handle(&mut r.s, &req, NOW, &mut OsRng)
            .unwrap()
            .is_empty());
        assert_eq!(r.decisions(), ["deny"]);
    }

    /// Labels sit under the MAC: stripping a taint label breaks the MAC.
    #[test]
    fn stripping_request_labels_breaks_the_mac() {
        let mut r = rig(Pdp::demo_policy(), &ALL);
        let msg = r.call_msg("echo", json!({}));
        let req = r.sealed(&msg, Some(json!([label("srvZ", "secret")])));
        let mut v: Value = serde_json::from_slice(&req).unwrap();
        v["tmcp"]["labels"] = json!([]);
        let stripped = serde_json::to_vec(&v).unwrap();
        assert!(r
            .srv
            .handle(&mut r.s, &stripped, NOW, &mut OsRng)
            .unwrap()
            .is_empty());
        v["tmcp"].as_object_mut().unwrap().remove("labels");
        let removed = serde_json::to_vec(&v).unwrap();
        assert!(r
            .srv
            .handle(&mut r.s, &removed, NOW, &mut OsRng)
            .unwrap()
            .is_empty());
        assert_eq!(r.calls.get(), 0);
        assert!(r.srv.audit.entries().is_empty());
        // The untouched original is still denied on its merits.
        assert_eq!(code(&r.exchange(&req)), ERR_POLICY_DENIED);
    }

    #[test]
    fn result_label_comes_from_the_signed_record_and_is_maced() {
        let mut r = rig(Pdp::demo_policy(), &ALL);
        let msg = r.call_msg("vault", json!({}));
        let req = r.sealed(&msg, None);
        let reply = r.srv.handle(&mut r.s, &req, NOW, &mut OsRng).unwrap();
        // Downgrade the label in transit: same length, so only the MAC can notice.
        let text = String::from_utf8(reply.clone()).unwrap();
        assert_eq!(text.matches("\"secret\"").count(), 1);
        let lowered = text.replace("\"secret\"", "\"public\"").into_bytes();
        assert!(r.c.open(&lowered, NOW).is_err());
        let v = r.c.open(&reply, NOW).unwrap();
        let own = r.own();
        assert_eq!(v["result"]["labels"], json!([label(&own, "secret")]));
    }

    #[test]
    fn handler_error_is_is_error_and_still_labelled() {
        let mut r = rig(Pdp::demo_policy(), &ALL);
        let msg = r.call_msg("vault", json!({"fail": true}));
        let req = r.sealed(&msg, None);
        let v = r.exchange(&req);
        assert_eq!(v["result"]["isError"], true);
        assert_eq!(v["result"]["content"][0]["text"], "vault failed");
        let own = r.own();
        assert_eq!(v["result"]["labels"], json!([label(&own, "secret")]));
        assert_eq!(r.decisions(), ["allow"]);
    }

    #[test]
    fn huge_arguments_reach_the_handler_intact() {
        let mut r = rig(Pdp::demo_policy(), &ALL);
        let blob = "x".repeat(1 << 20);
        let msg = r.call_msg("echo", json!({"blob": blob}));
        let req = r.sealed(&msg, None);
        let v = r.exchange(&req);
        assert_eq!(
            v["result"]["content"][0]["text"],
            format!("len={}", 1 << 20)
        );
    }

    #[test]
    fn windows_path_arguments_are_passed_unchanged() {
        let mut r = rig(Pdp::demo_policy(), &ALL);
        for p in [r"C:\Users\a b\file.txt", r"\\?\C:\x\y", r"\\server\share\z"] {
            let msg = r.call_msg("echo", json!({"path": p}));
            let req = r.sealed(&msg, None);
            assert_eq!(r.exchange(&req)["result"]["content"][0]["text"], p);
        }
    }

    #[test]
    fn unicode_tool_names_match_bytewise() {
        let mut r = rig(Pdp::demo_policy(), &[UNI, "\u{e9}"]);
        let v = r.call(UNI, None);
        assert_eq!(v["result"]["content"][0]["text"], format!("ran {UNI}"));
        // NFD "e" + combining acute is a different name: not a registered tool.
        assert_eq!(code(&r.call("e\u{301}", None)), INVALID_PARAMS);
        assert!(r.call("\u{e9}", None).get("result").is_some());
        assert_eq!(r.decisions(), ["allow", "reject", "allow"]);
        assert_eq!(verify(r.srv.audit.entries(), &r.logger_pk), Ok(()));
    }

    /// ADR-028 server cases; nested so they reuse the rig above.
    mod edge_tests_adr028 {
        use super::*;

        fn sealed_params(r: &mut Rig, params: Value) -> Vec<u8> {
            let msg = json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":params});
            r.sealed(&msg, None)
        }

        /// State: with no usable name the action is "tools/call " (trailing space).
        #[test]
        fn reject_entry_fields_when_the_name_is_missing_or_not_a_string() {
            for params in [json!({}), json!({"name": 42}), json!({"name": null})] {
                let mut r = rig(Pdp::demo_policy(), &ALL);
                let req = sealed_params(&mut r, params.clone());
                assert_eq!(code(&r.exchange(&req)), INVALID_PARAMS, "{params}");
                let e = r.srv.audit.entries();
                assert_eq!(e.len(), 1, "{params}");
                assert_eq!(e[0].decision, Decision::Reject);
                assert_eq!(e[0].action, "tools/call");
                assert_eq!(e[0].actor, r.s.ctx().agent_id);
                assert_eq!(e[0].sid, r.s.ctx().sid);
                assert_eq!(e[0].ts, NOW);
                assert_eq!(e[0].seq, 0);
                assert_eq!(verify(e, &r.logger_pk), Ok(()));
            }
        }

        #[test]
        fn reject_entry_names_the_tool_when_there_is_one() {
            let mut r = rig(allow_all(vec![]), &ALL);
            assert_eq!(code(&r.call("nope", None)), INVALID_PARAMS);
            assert_eq!(code(&r.call("echo", Some(json!("x")))), INVALID_PARAMS);
            let actions: Vec<&str> = r
                .srv
                .audit
                .entries()
                .iter()
                .map(|e| e.action.as_str())
                .collect();
            assert_eq!(actions, ["tools/call nope", "tools/call echo"]);
            assert_eq!(r.decisions(), ["reject", "reject"]);
            assert_eq!(verify(r.srv.audit.entries(), &r.logger_pk), Ok(()));
        }

        #[test]
        fn reject_allow_deny_mix_keeps_a_valid_chain() {
            let mut r = rig(Pdp::demo_policy(), &["echo", "vault"]);
            assert_eq!(code(&r.call("nope", None)), INVALID_PARAMS);
            assert!(r.call("echo", None).get("result").is_some());
            assert_eq!(code(&r.call("shell", None)), ERR_SCOPE_DENIED);
            assert_eq!(code(&r.call("echo", Some(json!([[1]])))), INVALID_PARAMS);
            assert_eq!(r.decisions(), ["reject", "allow", "deny", "reject"]);
            assert_eq!(verify(r.srv.audit.entries(), &r.logger_pk), Ok(()));
        }

        #[test]
        fn nested_extra_field_in_a_label_array_is_rejected() {
            let own = rig(Pdp::demo_policy(), &ALL).own();
            let bad = [
                json!([label(&own, "public"), {"o": own, "l": "public", "x": {"y": [1]}}]),
                json!([{"o": {"o": own}, "l": "public"}]),
                json!([{"o": own, "l": ["public"]}]),
                json!([label(&own, "public"), [own, "secret"]]),
            ];
            for l in bad {
                let mut r = rig(Pdp::demo_policy(), &ALL);
                assert_eq!(
                    code(&r.call("echo", Some(l.clone()))),
                    INVALID_PARAMS,
                    "{l}"
                );
                assert_eq!(r.calls.get(), 0, "{l}");
                assert_eq!(r.decisions(), ["reject"], "{l}");
            }
        }
    }

    /// Spec-pq §5.3: the call step-up at the server PEP.
    mod stepup_tests {
        use super::*;
        use crate::jsonrpc::ERR_POLICY_DENIED;
        use k256::ecdsa::SigningKey as K1Key;
        use sha3::{Digest, Keccak256};
        use tmcp_core::canon::to_hex;
        use tmcp_core::crypto::{sign, SigningKey};
        use tmcp_core::error::Result as CoreResult;
        use tmcp_core::wallet::{eip712_digest, sol_ocm1_bytes, sol_raw_bytes, Account};

        fn eth_key(seed: u8) -> K1Key {
            K1Key::from_slice(&[seed; 32]).unwrap()
        }
        fn eth_account(k: &K1Key) -> Account {
            let pt = k.verifying_key().to_sec1_point(false);
            let h = Keccak256::digest(&pt.as_bytes()[1..]);
            Account::parse(&format!("eip155:1:0x{}", to_hex(&h[12..]))).unwrap()
        }
        fn sol_key(seed: u8) -> SigningKey {
            SigningKey::from_bytes(&[seed; 32])
        }
        fn sol_account(k: &SigningKey) -> Account {
            let b58 = bs58::encode(k.verifying_key().to_bytes()).into_string();
            Account::parse(&format!("solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp:{b58}")).unwrap()
        }

        /// A wallet signature over `b` in encoding `enc` (`eip1271` signatures are opaque).
        fn wallet_sig(enc: &str, b: &StepUp, eth: &K1Key, sol: &SigningKey) -> Vec<u8> {
            let mut content = b.text().into_bytes();
            content.push(b'\n');
            content.extend_from_slice(&b.canon_body().unwrap());
            match (enc, &b.account) {
                ("eip712", _) => {
                    let (s, r) = eth.sign_prehash_recoverable(&eip712_digest(b).unwrap());
                    let mut v = s.to_bytes().to_vec();
                    v.push(27 + r.to_byte());
                    v
                }
                ("sol-ocm1", Account::Solana { public_key, .. }) => {
                    sign(sol, &sol_ocm1_bytes(public_key, &content).unwrap()).to_vec()
                }
                ("sol-raw", _) => sign(sol, &sol_raw_bytes(&content).unwrap()).to_vec(),
                _ => b"opaque".to_vec(),
            }
        }

        struct Mock(bool);
        impl ContractVerifier for Mock {
            fn is_valid_signature(
                &self,
                _: u64,
                _: [u8; 20],
                _: [u8; 32],
                _: &[u8],
            ) -> CoreResult<bool> {
                Ok(self.0)
            }
        }

        fn args() -> Value {
            json!({"p": "/x"})
        }

        /// A rig whose PDP asks for `wallet_stepup` on every call.
        fn su_rig(account: Option<&Account>, contract: Option<bool>) -> Rig {
            let mut r = rig(
                allow_all(vec![Obligation::WalletStepup, Obligation::Audit]),
                &ALL,
            );
            r.srv.contract = contract.map(|v| Box::new(Mock(v)) as Box<dyn ContractVerifier>);
            r.s.set_wallet(account.map(Account::as_str)).unwrap();
            r
        }

        fn body(r: &Rig, a: &Account, tool: &str, args: &Value, nonce: u8, exp: u64) -> StepUp {
            let ctx = r.s.ctx();
            let server = r.s.server_id();
            StepUp::new(
                a.clone(),
                &ctx.sid,
                ctx.hash(),
                server,
                tool,
                args,
                [nonce; 16],
                exp,
            )
            .unwrap()
        }

        fn wire(b: &StepUp, enc: &str, sig: &[u8]) -> Value {
            json!({"enc": enc, "nonce": to_hex(&b.nonce), "exp": b.exp, "sig": to_hex(sig)})
        }

        fn send(r: &mut Rig, msg: &Value, stepup: Option<Value>) -> Value {
            let req = match stepup {
                Some(s) => {
                    r.c.seal_with(msg, &[("stepup", s)], NOW, &mut OsRng)
                        .unwrap()
                }
                None => r.sealed(msg, None),
            };
            r.exchange(&req)
        }

        /// A call to `tool` with `args` carrying `stepup`.
        fn call_with(r: &mut Rig, tool: &str, args: Value, stepup: Option<Value>) -> Value {
            let msg = r.call_msg(tool, args);
            send(r, &msg, stepup)
        }

        fn denied_with(reply: &Value, e: &FullError) {
            assert_eq!(code(reply), ERR_POLICY_DENIED, "{reply}");
            assert_eq!(reply["error"]["message"], e.to_string(), "{reply}");
        }

        fn ok(reply: &Value) -> bool {
            reply.get("error").is_none()
        }

        /// A signed step-up for `echo` with `args()`, nonce `n`, valid for 100 s.
        fn good(r: &Rig, a: &Account, enc: &str, n: u8, k: &(K1Key, SigningKey)) -> Value {
            let b = body(r, a, "echo", &args(), n, NOW + 100);
            wire(&b, enc, &wallet_sig(enc, &b, &k.0, &k.1))
        }

        fn keys() -> (K1Key, SigningKey) {
            (eth_key(0x42), sol_key(7))
        }

        #[test]
        fn valid_stepups_pass_in_every_encoding() {
            let k = keys();
            for (enc, a, contract) in [
                ("eip712", eth_account(&k.0), None),
                ("eip1271", eth_account(&k.0), Some(true)),
                ("sol-ocm1", sol_account(&k.1), None),
                ("sol-raw", sol_account(&k.1), None),
            ] {
                let mut r = su_rig(Some(&a), contract);
                let su = good(&r, &a, enc, 1, &k);
                let reply = call_with(&mut r, "echo", args(), Some(su));
                assert!(ok(&reply), "{enc}: {reply}");
                assert_eq!(r.calls.get(), 1, "{enc}");
                assert_eq!(r.decisions(), ["allow"], "{enc}");
            }
        }

        /// D7b: the handshake gives the server session the user's wallet, so a call step-up works
        /// in a real session (before, every real session failed with `NoWallet`).
        #[test]
        fn handshake_sets_the_wallet_and_the_call_stepup_passes() {
            let k = keys();
            let a = eth_account(&k.0);
            let mut e = env();
            e.token = token(&e.user, &e.agent_cert, &ALL, 200);
            e.user_cert.wallet = Some(a.as_str().into());
            e.user_cert.sign(&e.reg).unwrap();
            let mut r = rig_in(
                e,
                allow_all(vec![Obligation::WalletStepup, Obligation::Audit]),
            );
            assert_eq!(r.s.wallet(), Some(&a));
            let none = call_with(&mut r, "echo", args(), None);
            denied_with(&none, &FullError::StepUpRequired);
            let su = good(&r, &a, "eip712", 1, &k);
            let reply = call_with(&mut r, "echo", args(), Some(su));
            assert!(ok(&reply), "{reply}");
            assert_eq!(r.calls.get(), 1);
            assert_eq!(r.decisions(), ["deny", "allow"]);
        }

        #[test]
        fn missing_stepup_is_required_and_denied() {
            let a = eth_account(&eth_key(0x42));
            let mut r = su_rig(Some(&a), None);
            let reply = call_with(&mut r, "echo", args(), None);
            denied_with(&reply, &FullError::StepUpRequired);
            let reply = call_with(&mut r, "echo", args(), Some(Value::Null));
            denied_with(&reply, &FullError::StepUpRequired);
            assert_eq!(r.calls.get(), 0);
            assert_eq!(r.decisions(), ["deny", "deny"]);
        }

        #[test]
        fn user_without_wallet_fails_even_with_a_stepup() {
            let k = keys();
            let a = eth_account(&k.0);
            let mut r = su_rig(None, None);
            let su = good(&r, &a, "eip712", 1, &k);
            let reply = call_with(&mut r, "echo", args(), Some(su));
            denied_with(&reply, &FullError::NoWallet);
            assert_eq!(r.calls.get(), 0);
            assert_eq!(r.decisions(), ["deny"]);
        }

        #[test]
        fn wrong_signer_is_bad_stepup() {
            let k = keys();
            let other = (eth_key(0x43), sol_key(8));
            for (enc, a) in [
                ("eip712", eth_account(&k.0)),
                ("sol-ocm1", sol_account(&k.1)),
                ("sol-raw", sol_account(&k.1)),
            ] {
                let mut r = su_rig(Some(&a), None);
                let b = body(&r, &a, "echo", &args(), 1, NOW + 100);
                let su = wire(&b, enc, &wallet_sig(enc, &b, &other.0, &other.1));
                let reply = call_with(&mut r, "echo", args(), Some(su));
                denied_with(&reply, &FullError::BadStepUp);
                assert_eq!(r.calls.get(), 0, "{enc}");
            }
        }

        #[test]
        fn stepup_for_another_tool_args_or_session_is_bad_stepup() {
            let k = keys();
            let a = eth_account(&k.0);
            let mut r = su_rig(Some(&a), None);
            let mut other_sid = body(&r, &a, "echo", &args(), 3, NOW + 100);
            other_sid.sid = "other".into();
            let mut other_ctx = body(&r, &a, "echo", &args(), 4, NOW + 100);
            other_ctx.ctx = [9; 32];
            let mut other_server = body(&r, &a, "echo", &args(), 5, NOW + 100);
            other_server.server = "00".repeat(16);
            let bodies = [
                body(&r, &a, "vault", &args(), 1, NOW + 100),
                body(&r, &a, "echo", &json!({"p": "/y"}), 2, NOW + 100),
                other_sid,
                other_ctx,
                other_server,
            ];
            for b in bodies {
                let su = wire(&b, "eip712", &wallet_sig("eip712", &b, &k.0, &k.1));
                let reply = call_with(&mut r, "echo", args(), Some(su));
                denied_with(&reply, &FullError::BadStepUp);
            }
            assert_eq!(r.calls.get(), 0);
        }

        #[test]
        fn cross_encoding_and_wrong_namespace_are_bad_stepup() {
            let k = keys();
            let (e, s) = (eth_account(&k.0), sol_account(&k.1));
            let mut r = su_rig(Some(&e), None);
            let b = body(&r, &s, "echo", &args(), 1, NOW + 100);
            let su = wire(&b, "sol-raw", &wallet_sig("sol-raw", &b, &k.0, &k.1));
            let reply = call_with(&mut r, "echo", args(), Some(su));
            denied_with(&reply, &FullError::BadStepUp);
            let b = body(&r, &e, "echo", &args(), 2, NOW + 100);
            for enc in ["sol-raw", "nope", ""] {
                let su = wire(&b, enc, &wallet_sig("eip712", &b, &k.0, &k.1));
                let reply = call_with(&mut r, "echo", args(), Some(su));
                denied_with(&reply, &FullError::BadStepUp);
            }
            assert_eq!(r.calls.get(), 0);
        }

        #[test]
        fn expired_and_too_far_exp() {
            let k = keys();
            let a = eth_account(&k.0);
            let mut r = su_rig(Some(&a), None);
            for (exp, e) in [
                (NOW, FullError::StepUpExpired),
                (NOW - 1, FullError::StepUpExpired),
                (0, FullError::StepUpExpired),
                (NOW + 301, FullError::BadStepUp),
                (u64::MAX, FullError::BadStepUp),
            ] {
                let b = body(&r, &a, "echo", &args(), 1, exp);
                let su = wire(&b, "eip712", &wallet_sig("eip712", &b, &k.0, &k.1));
                denied_with(&call_with(&mut r, "echo", args(), Some(su)), &e);
            }
            assert_eq!(r.calls.get(), 0);
            let b = body(&r, &a, "echo", &args(), 1, NOW + 300);
            let su = wire(&b, "eip712", &wallet_sig("eip712", &b, &k.0, &k.1));
            assert!(ok(&call_with(&mut r, "echo", args(), Some(su))));
        }

        #[test]
        fn nonce_replay_in_one_session_but_not_across_sessions() {
            let k = keys();
            let a = eth_account(&k.0);
            let mut r1 = su_rig(Some(&a), None);
            let mut r2 = su_rig(Some(&a), None);
            let su1 = good(&r1, &a, "eip712", 1, &k);
            assert!(ok(&call_with(&mut r1, "echo", args(), Some(su1.clone()))));
            let reply = call_with(&mut r1, "echo", args(), Some(su1));
            denied_with(&reply, &FullError::StepUpReplay);
            // a fresh signature with the same nonce is a replay too
            let su1b = good(&r1, &a, "eip712", 1, &k);
            let reply = call_with(&mut r1, "echo", args(), Some(su1b));
            denied_with(&reply, &FullError::StepUpReplay);
            assert_eq!(r1.calls.get(), 1);
            assert_eq!(r1.decisions(), ["allow", "deny", "deny"]);
            // each session has its own sid, so it signs its own body; same nonce byte
            let su2 = good(&r2, &a, "eip712", 1, &k);
            assert!(ok(&call_with(&mut r2, "echo", args(), Some(su2))));
        }

        #[test]
        fn eip1271_needs_the_contract_to_accept() {
            let k = keys();
            let a = eth_account(&k.0);
            for (contract, accepted) in [(Some(true), true), (Some(false), false), (None, false)] {
                let mut r = su_rig(Some(&a), contract);
                let su = good(&r, &a, "eip1271", 1, &k);
                let reply = call_with(&mut r, "echo", args(), Some(su));
                if accepted {
                    assert!(ok(&reply), "{reply}");
                } else {
                    denied_with(&reply, &FullError::BadStepUp);
                    assert_eq!(r.calls.get(), 0);
                }
            }
        }

        #[test]
        fn stepup_on_a_call_without_the_obligation_is_ignored_and_burns_no_nonce() {
            let k = keys();
            let a = eth_account(&k.0);
            let only = |tool: &str, obligations| Rule {
                effect: Effect::Allow,
                r#match: Match {
                    tool: Some(tool.into()),
                    ..Match::default()
                },
                obligations,
            };
            let pdp = Pdp::new(vec![
                only("echo", vec![Obligation::Audit]),
                only("shell", vec![Obligation::WalletStepup]),
            ]);
            let mut r = rig(pdp, &ALL);
            r.s.set_wallet(Some(a.as_str())).unwrap();
            let su = good(&r, &a, "eip712", 1, &k);
            for junk in [su, json!({"junk": 1}), json!(5)] {
                let reply = call_with(&mut r, "echo", args(), Some(junk));
                assert!(ok(&reply), "{reply}");
            }
            // the same nonce still works where a step-up is needed
            let b = body(&r, &a, "shell", &args(), 1, NOW + 100);
            let su = wire(&b, "eip712", &wallet_sig("eip712", &b, &k.0, &k.1));
            assert!(ok(&call_with(&mut r, "shell", args(), Some(su))));
            assert_eq!(r.calls.get(), 4);
        }

        #[test]
        fn failed_check_burns_no_nonce() {
            let k = keys();
            let a = eth_account(&k.0);
            let mut r = su_rig(Some(&a), None);
            let b = body(&r, &a, "echo", &args(), 1, NOW + 100);
            let bad = wire(
                &b,
                "eip712",
                &wallet_sig("eip712", &b, &eth_key(0x43), &k.1),
            );
            let reply = call_with(&mut r, "echo", args(), Some(bad));
            denied_with(&reply, &FullError::BadStepUp);
            let su = good(&r, &a, "eip712", 1, &k);
            assert!(ok(&call_with(&mut r, "echo", args(), Some(su))));
        }

        #[test]
        fn malformed_stepup_members_are_bad_stepup() {
            let k = keys();
            let a = eth_account(&k.0);
            let mut r = su_rig(Some(&a), None);
            let good_su = good(&r, &a, "eip712", 1, &k);
            let mut cases = vec![json!(5), json!("x"), json!([]), json!({})];
            for (key, v) in [
                ("nonce", json!("00")),
                ("nonce", json!("zz".repeat(16))),
                ("nonce", json!("00".repeat(17))),
                ("nonce", json!(1)),
                ("sig", json!("xyz")),
                ("sig", json!(null)),
                ("exp", json!("100")),
                ("enc", json!(1)),
                ("extra", json!(1)),
            ] {
                let mut s = good_su.clone();
                s[key] = v;
                cases.push(s);
            }
            for key in ["enc", "nonce", "exp", "sig"] {
                let mut s = good_su.clone();
                s.as_object_mut().unwrap().remove(key);
                cases.push(s);
            }
            for s in cases {
                let reply = call_with(&mut r, "echo", args(), Some(s));
                denied_with(&reply, &FullError::BadStepUp);
            }
            assert_eq!(r.calls.get(), 0);
        }

        #[test]
        fn missing_arguments_count_as_an_empty_object() {
            let k = keys();
            let a = eth_account(&k.0);
            let mut r = su_rig(Some(&a), None);
            let b = body(&r, &a, "echo", &json!({}), 1, NOW + 100);
            let su = wire(&b, "eip712", &wallet_sig("eip712", &b, &k.0, &k.1));
            let msg =
                json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo"}});
            assert!(ok(&send(&mut r, &msg, Some(su))));
            // an explicit null is not `{}`
            let b = body(&r, &a, "echo", &json!({}), 2, NOW + 100);
            let su = wire(&b, "eip712", &wallet_sig("eip712", &b, &k.0, &k.1));
            let msg = json!({"jsonrpc":"2.0","id":2,"method":"tools/call",
                             "params":{"name":"echo","arguments":null}});
            denied_with(&send(&mut r, &msg, Some(su)), &FullError::BadStepUp);
        }

        #[test]
        fn nonce_store_keeps_until_exp_and_refuses_when_full() {
            let a = eth_account(&eth_key(0x42));
            let mut r = su_rig(Some(&a), None);
            let n = |i: u32| {
                let mut b = [0u8; 16];
                b[..4].copy_from_slice(&i.to_be_bytes());
                b
            };
            for i in 0..u32::try_from(tmcp_core::replay::MAX_NONCES).unwrap() {
                r.s.use_stepup_nonce(n(i), NOW + 10, NOW).unwrap();
            }
            let dup = r.s.use_stepup_nonce(n(0), NOW + 10, NOW);
            assert_eq!(dup, Err(FullError::StepUpReplay));
            let full = r.s.use_stepup_nonce(n(99_999), NOW + 10, NOW);
            assert_eq!(full, Err(tmcp_core::error::Error::WindowFull.into()));
            // still held one second before exp, free at exp
            let held = r.s.use_stepup_nonce(n(0), NOW + 20, NOW + 9);
            assert_eq!(held, Err(FullError::StepUpReplay));
            assert_eq!(r.s.use_stepup_nonce(n(0), NOW + 20, NOW + 10), Ok(()));
        }

        /// D7a edge cases written from the diff and spec-pq §5.3–5.5 only.
        mod stepup_edge_tests_d7a {
            use super::*;
            use crate::jsonrpc::ERR_CONFIRMATION_UNAVAILABLE;
            use proptest::prelude::*;

            fn params(tool: &str, args: &Value) -> Value {
                json!({"name": tool, "arguments": args})
            }

            /// Run the server PEP step directly, so `now` can move freely.
            fn pep(r: &mut Rig, su: &Value, now: u64) -> Result<(), FullError> {
                let contract = r.srv.contract.as_deref();
                check_stepup(
                    &mut r.s,
                    "echo",
                    &params("echo", &args()),
                    su,
                    now,
                    contract,
                )
            }

            fn signed(r: &Rig, a: &Account, n: u8, exp: u64, k: &(K1Key, SigningKey)) -> Value {
                let b = body(r, a, "echo", &args(), n, exp);
                wire(&b, "eip712", &wallet_sig("eip712", &b, &k.0, &k.1))
            }

            /// AC4: nonce N accepted at t (exp t+10); a call at t+20 prunes it; the clock steps
            /// back to t+5, where N's exp has not passed: the same signed step-up must be refused.
            #[test]
            fn replay_after_clock_steps_back_past_prune_is_refused() {
                let k = keys();
                let a = eth_account(&k.0);
                let mut r = su_rig(Some(&a), None);
                let t = NOW;
                let n1 = signed(&r, &a, 1, t + 10, &k);
                assert_eq!(pep(&mut r, &n1, t), Ok(()));
                let n2 = signed(&r, &a, 2, t + 30, &k);
                assert_eq!(pep(&mut r, &n2, t + 20), Ok(()));
                assert_eq!(pep(&mut r, &n1, t + 5), Err(FullError::StepUpReplay));
            }

            /// Same, at the store level, without any other call in between.
            #[test]
            fn store_replay_after_clock_steps_back_past_prune_is_refused() {
                let a = eth_account(&eth_key(0x42));
                let mut r = su_rig(Some(&a), None);
                let t = NOW;
                assert_eq!(r.s.use_stepup_nonce([1; 16], t + 10, t), Ok(()));
                assert_eq!(r.s.use_stepup_nonce([2; 16], t + 30, t + 20), Ok(()));
                assert_eq!(
                    r.s.use_stepup_nonce([1; 16], t + 10, t + 5),
                    Err(FullError::StepUpReplay)
                );
            }

            /// Boundary: one second before exp it is a replay; at exp == now it is expired.
            #[test]
            fn at_exp_equal_now_is_expired_one_before_is_replay() {
                let k = keys();
                let a = eth_account(&k.0);
                let mut r = su_rig(Some(&a), None);
                let su = signed(&r, &a, 1, NOW + 10, &k);
                assert_eq!(pep(&mut r, &su, NOW), Ok(()));
                assert_eq!(pep(&mut r, &su, NOW + 9), Err(FullError::StepUpReplay));
                assert_eq!(pep(&mut r, &su, NOW + 10), Err(FullError::StepUpExpired));
                assert_eq!(pep(&mut r, &su, NOW + 11), Err(FullError::StepUpExpired));
            }

            #[test]
            fn same_signature_with_another_jsonrpc_id_is_replay() {
                let k = keys();
                let a = eth_account(&k.0);
                let mut r = su_rig(Some(&a), None);
                let su = good(&r, &a, "eip712", 1, &k);
                for id in [json!(7), json!("seven"), json!(8)] {
                    let msg = json!({"jsonrpc":"2.0","id":id,"method":"tools/call",
                                     "params":{"name":"echo","arguments":args()}});
                    let reply = send(&mut r, &msg, Some(su.clone()));
                    if id == json!(7) {
                        assert!(ok(&reply), "{reply}");
                    } else {
                        denied_with(&reply, &FullError::StepUpReplay);
                        assert_eq!(reply["id"], id);
                    }
                }
                assert_eq!(r.calls.get(), 1);
                assert_eq!(r.decisions(), ["allow", "deny", "deny"]);
            }

            /// `eip712` / `eip1271` for a Solana wallet and `sol-*` for an Ethereum wallet are
            /// refused even when the contract oracle would say yes to anything.
            #[test]
            fn encoding_that_does_not_fit_the_wallet_namespace_is_bad_stepup() {
                let k = keys();
                let (e, s) = (eth_account(&k.0), sol_account(&k.1));
                for (wallet, enc) in [
                    (&s, "eip712"),
                    (&s, "eip1271"),
                    (&e, "sol-ocm1"),
                    (&e, "sol-raw"),
                ] {
                    let mut r = su_rig(Some(wallet), Some(true));
                    let b = body(&r, wallet, "echo", &args(), 1, NOW + 100);
                    for sig in [b"opaque".to_vec(), vec![0u8; 64], vec![0u8; 65]] {
                        let su = wire(&b, enc, &sig);
                        let reply = call_with(&mut r, "echo", args(), Some(su));
                        denied_with(&reply, &FullError::BadStepUp);
                    }
                    assert_eq!(r.calls.get(), 0, "{enc}");
                }
            }

            #[test]
            fn stepup_denial_audit_entry_fields() {
                let k = keys();
                let a = eth_account(&k.0);
                let mut r = su_rig(Some(&a), None);
                let reply = call_with(&mut r, "echo", args(), None);
                denied_with(&reply, &FullError::StepUpRequired);
                let bad = wire(
                    &body(&r, &a, "echo", &args(), 1, NOW + 100),
                    "eip712",
                    &[0u8; 65],
                );
                let reply = call_with(&mut r, "echo", args(), Some(bad));
                denied_with(&reply, &FullError::BadStepUp);
                let entries = r.srv.audit.entries();
                assert_eq!(entries.len(), 2);
                for e in entries {
                    assert_eq!(e.decision, Decision::Deny);
                    assert_eq!(e.decision.as_str(), "deny");
                    assert_eq!(e.action, "tools/call echo");
                    assert_eq!(e.ts, NOW);
                    assert_eq!(e.user_id, r.s.ctx().user_id);
                    assert_eq!(e.actor, r.c.ctx().agent_id);
                }
                assert_eq!(verify(entries, &r.logger_pk), Ok(()));
            }

            /// PEP order: `user_confirm` is checked before `wallet_stepup`, so it wins even with a
            /// valid step-up, and the step-up nonce is not burned.
            #[test]
            fn user_confirm_wins_over_wallet_stepup_and_burns_no_nonce() {
                let k = keys();
                let a = eth_account(&k.0);
                let mut r = rig(
                    allow_all(vec![Obligation::WalletStepup, Obligation::UserConfirm]),
                    &ALL,
                );
                r.s.set_wallet(Some(a.as_str())).unwrap();
                let su = good(&r, &a, "eip712", 1, &k);
                let reply = call_with(&mut r, "echo", args(), Some(su));
                assert_eq!(code(&reply), ERR_CONFIRMATION_UNAVAILABLE, "{reply}");
                let reply = call_with(&mut r, "echo", args(), None);
                assert_eq!(code(&reply), ERR_CONFIRMATION_UNAVAILABLE, "{reply}");
                assert_eq!(r.calls.get(), 0);
                assert_eq!(r.decisions(), ["deny", "deny"]);
                assert_eq!(r.s.use_stepup_nonce([1; 16], NOW + 100, NOW), Ok(()));
            }

            /// A float in `arguments` fails at body build, before any signature check, whatever
            /// the signature or encoding; no nonce is burned.
            #[test]
            fn float_arguments_are_rejected_before_the_signature() {
                let k = keys();
                let a = eth_account(&k.0);
                let mut r = su_rig(Some(&a), None);
                let float_args = json!({"p": "/x", "n": 1.5});
                for (enc, sig) in [("eip712", "00".repeat(65)), ("nope", "zz".to_string())] {
                    let su = json!({"enc": enc, "nonce": "01".repeat(16), "exp": NOW + 100,
                                    "sig": sig});
                    let res = check_stepup(
                        &mut r.s,
                        "echo",
                        &params("echo", &float_args),
                        &su,
                        NOW,
                        None,
                    );
                    if enc == "eip712" {
                        assert_eq!(res, Err(CoreError::Float.into()), "{enc}");
                    } else {
                        // a non-hex sig is a form error and comes first
                        assert_eq!(res, Err(FullError::BadStepUp), "{enc}");
                    }
                }
                let su = json!({"enc": "nope", "nonce": "01".repeat(16), "exp": NOW + 100,
                                "sig": "00"});
                let res = check_stepup(
                    &mut r.s,
                    "echo",
                    &params("echo", &float_args),
                    &su,
                    NOW,
                    None,
                );
                assert_eq!(res, Err(CoreError::Float.into()));
                assert_eq!(r.s.use_stepup_nonce([1; 16], NOW + 100, NOW), Ok(()));
            }

            /// The cert may carry upper-case hex; the session wallet is the lower-case canonical
            /// account, and a step-up signed for it passes.
            #[test]
            fn uppercase_hex_wallet_matches_lowercase_signed_stepup() {
                let k = keys();
                let a = eth_account(&k.0);
                let lower = a.as_str().to_string();
                let (prefix, hex) = lower.split_at("eip155:1:0x".len());
                let upper = format!("{prefix}{}", hex.to_ascii_uppercase());
                assert_ne!(upper, lower);
                let mut r = rig(
                    allow_all(vec![Obligation::WalletStepup, Obligation::Audit]),
                    &ALL,
                );
                r.s.set_wallet(Some(&upper)).unwrap();
                assert_eq!(r.s.wallet().unwrap().as_str(), lower);
                let su = good(&r, &a, "eip712", 1, &k);
                assert!(ok(&call_with(&mut r, "echo", args(), Some(su))));
                assert_eq!(r.calls.get(), 1);
            }

            /// AC2 order: StepUpRequired → NoWallet → form → exp / signature → nonce.
            #[test]
            fn check_order_first_failure_wins() {
                let k = keys();
                let a = eth_account(&k.0);
                let mut nw = su_rig(None, None);
                assert_eq!(
                    pep(&mut nw, &Value::Null, NOW),
                    Err(FullError::StepUpRequired)
                );
                assert_eq!(pep(&mut nw, &json!(5), NOW), Err(FullError::NoWallet));
                let mut r = su_rig(Some(&a), None);
                // form before exp
                let mut su = signed(&r, &a, 1, NOW, &k);
                su["nonce"] = json!("00");
                assert_eq!(pep(&mut r, &su, NOW), Err(FullError::BadStepUp));
                // exp before signature
                let mut su = signed(&r, &a, 1, NOW, &k);
                su["sig"] = json!("00".repeat(65));
                assert_eq!(pep(&mut r, &su, NOW), Err(FullError::StepUpExpired));
                // burn nonce 1, then: bad signature before replay, expired before replay
                let first = signed(&r, &a, 1, NOW + 100, &k);
                assert_eq!(pep(&mut r, &first, NOW), Ok(()));
                let mut su = signed(&r, &a, 1, NOW + 100, &k);
                su["sig"] = json!("00".repeat(65));
                assert_eq!(pep(&mut r, &su, NOW), Err(FullError::BadStepUp));
                let su = signed(&r, &a, 1, NOW + 1, &k);
                assert_eq!(pep(&mut r, &su, NOW + 1), Err(FullError::StepUpExpired));
                assert_eq!(pep(&mut r, &su, NOW), Err(FullError::StepUpReplay));
            }

            /// AC3: the client cannot pick the account or any body field.
            #[test]
            fn client_cannot_choose_body_values() {
                let k = keys();
                let victim = eth_account(&k.0);
                let attacker = (eth_key(0x66), sol_key(9));
                let mut r = su_rig(Some(&victim), None);
                let att = eth_account(&attacker.0);
                let b = body(&r, &att, "echo", &args(), 1, NOW + 100);
                let su = wire(
                    &b,
                    "eip712",
                    &wallet_sig("eip712", &b, &attacker.0, &attacker.1),
                );
                denied_with(
                    &call_with(&mut r, "echo", args(), Some(su)),
                    &FullError::BadStepUp,
                );
                let base = good(&r, &victim, "eip712", 2, &k);
                for (key, v) in [
                    ("account", json!(att.as_str())),
                    ("sid", json!("other")),
                    ("ctx", json!("00".repeat(32))),
                    ("server", json!("00".repeat(16))),
                    ("tool", json!("echo")),
                    ("arguments", args()),
                ] {
                    let mut su = base.clone();
                    su[key] = v;
                    let reply = call_with(&mut r, "echo", args(), Some(su));
                    denied_with(&reply, &FullError::BadStepUp);
                }
                assert_eq!(r.calls.get(), 0);
                assert!(ok(&call_with(&mut r, "echo", args(), Some(base))));
            }

            /// A full store refuses a valid step-up: denied, audited, the tool does not run.
            #[test]
            fn full_store_refuses_a_valid_stepup_and_audits_deny() {
                let k = keys();
                let a = eth_account(&k.0);
                let mut r = su_rig(Some(&a), None);
                for i in 0..u32::try_from(tmcp_core::replay::MAX_NONCES).unwrap() {
                    let mut n = [0xffu8; 16];
                    n[..4].copy_from_slice(&i.to_be_bytes());
                    r.s.use_stepup_nonce(n, NOW + 10, NOW).unwrap();
                }
                let su = good(&r, &a, "eip712", 1, &k);
                let reply = call_with(&mut r, "echo", args(), Some(su.clone()));
                assert_eq!(code(&reply), ERR_POLICY_DENIED, "{reply}");
                assert_eq!(r.calls.get(), 0);
                assert_eq!(r.decisions(), ["deny"]);
                // once they expire the same step-up passes (not burned by the refusal)
                assert_eq!(pep(&mut r, &su, NOW + 10), Ok(()));
            }

            fn any_json() -> impl Strategy<Value = Value> {
                let leaf = prop_oneof![
                    Just(Value::Null),
                    any::<bool>().prop_map(Value::from),
                    any::<i64>().prop_map(Value::from),
                    any::<u64>().prop_map(Value::from),
                    any::<f64>().prop_map(|f| json!(f)),
                    ".{0,40}".prop_map(Value::from),
                    "[0-9a-f]{0,140}".prop_map(Value::from),
                ];
                leaf.prop_recursive(3, 24, 6, |inner| {
                    prop_oneof![
                        prop::collection::vec(inner.clone(), 0..6).prop_map(Value::from),
                        prop::collection::btree_map(
                            prop_oneof![
                                Just("enc".to_string()),
                                Just("nonce".to_string()),
                                Just("exp".to_string()),
                                Just("sig".to_string()),
                                ".{0,8}"
                            ],
                            inner,
                            0..6
                        )
                        .prop_map(|m| Value::Object(m.into_iter().collect())),
                    ]
                })
            }

            fn stepup_shaped() -> impl Strategy<Value = Value> {
                (
                    prop_oneof![
                        Just("eip712".to_string()),
                        Just("eip1271".to_string()),
                        Just("sol-ocm1".to_string()),
                        Just("sol-raw".to_string()),
                        ".{0,8}"
                    ],
                    "[0-9a-f]{0,40}",
                    any::<u64>(),
                    "[0-9a-f]{0,160}",
                )
                    .prop_map(|(enc, nonce, exp, sig)| {
                        json!({"enc": enc, "nonce": nonce, "exp": exp, "sig": sig})
                    })
            }

            proptest! {
                #![proptest_config(ProptestConfig::with_cases(48))]

                /// The PEP never panics on any `tmcp.stepup` value and never accepts one it did
                /// not get a real signature for.
                #[test]
                fn pep_never_panics_on_random_stepup(
                    su in prop_oneof![any_json(), stepup_shaped()],
                    now in prop_oneof![Just(NOW), any::<u64>()],
                    eth in any::<bool>(),
                    contract in any::<bool>(),
                ) {
                    let k = keys();
                    let a = if eth { eth_account(&k.0) } else { sol_account(&k.1) };
                    let mut r = su_rig(Some(&a), Some(contract).filter(|c| !c));
                    prop_assert!(pep(&mut r, &su, now).is_err());
                    let mut nw = su_rig(None, None);
                    prop_assert!(pep(&mut nw, &su, now).is_err());
                }
            }
        }
    }
}
