//! FULL security context and the context-bound session (spec §4, §5).

use crate::lite::handshake::Tier;
use crate::lite::session::{LiteError, Session};
use rand::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use thiserror::Error;
use tmcp_core::canon::{canon, sha256, to_hex};
use tmcp_core::cert::Risk;
use tmcp_core::error::Error as CoreError;
use tmcp_core::replay::MAX_NONCES;
use tmcp_core::wallet::Account;

/// Why a FULL handshake step or a FULL message was refused.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum FullError {
    /// A LITE-layer failure: handshake, session, core or serialisation error.
    #[error(transparent)]
    Lite(#[from] LiteError),
    /// The server chose a tier other than full.
    #[error("server chose a tier other than full")]
    NotFull,
    /// An identity certificate has the wrong kind for its role.
    #[error("identity certificate has the wrong kind")]
    WrongKind,
    /// No delegation token was presented.
    #[error("no delegation presented")]
    NoDelegation,
    /// The delegation token was not issued by the user whose certificate was presented.
    #[error("delegation chain is broken")]
    BrokenChain,
    /// The delegation token has expired.
    #[error("delegation token expired")]
    DelegationExpired,
    /// The delegation token's signature does not verify under the user's key.
    #[error("delegation token signature invalid")]
    BadDelegationSig,
    /// More than one delegation token was presented (v1 is single hop).
    #[error("more than one delegation token (v1 is single hop)")]
    MultiHopDelegation,
    /// The delegation token delegates to its own issuer.
    #[error("delegation token delegates to its own issuer")]
    SelfDelegation,
    /// The delegation token names an agent other than the presenting agent.
    #[error("delegation does not end at the presenting agent")]
    WrongDelegate,
    /// The finish signature is malformed or does not verify.
    #[error("finish signature invalid")]
    BadFinish,
    /// The finish carries a security context whose session id, user id, agent id or
    /// delegation hashes differ from the handshake's (the declared risk is not compared:
    /// `sig_c` covers it).
    #[error("security context differs from the handshake")]
    CtxMismatch,
    /// A message's context hash is absent or differs from the session's.
    #[error("message context hash differs from the session")]
    BadCtx,
    /// The tool is not in the delegation scope.
    #[error("tool not in the delegation scope")]
    ScopeDenied,
    /// The policy needs a wallet step-up and the call carries none.
    #[error("wallet step-up required")]
    StepUpRequired,
    /// The step-up is malformed, for another body, or its signature does not verify.
    #[error("wallet step-up invalid")]
    BadStepUp,
    /// The step-up has expired (`exp <= now`).
    #[error("wallet step-up expired")]
    StepUpExpired,
    /// The step-up nonce was already used in this session.
    #[error("wallet step-up nonce already used")]
    StepUpReplay,
    /// The user certificate has no `wallet`, so no step-up can be valid.
    #[error("user certificate has no wallet")]
    NoWallet,
}

/// The one way a core error becomes a `FullError`: through `LiteError::Core`.
impl From<CoreError> for FullError {
    fn from(e: CoreError) -> Self {
        FullError::Lite(LiteError::Core(e))
    }
}

/// `{sid, user_id, agent_id, delegation:[H(token)..], risk}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecurityContext {
    /// Session id.
    pub sid: String,
    /// The delegating user's id.
    pub user_id: String,
    /// The presenting agent's id.
    pub agent_id: String,
    /// Hex hash of each delegation token (v1: exactly one).
    pub delegation: Vec<String>,
    /// Declared by the agent; the PDP must use max(declared, tool risk) (ADR-025).
    pub risk: Risk,
}

impl SecurityContext {
    /// H(canon(ctx)).
    pub fn hash(&self) -> [u8; 32] {
        let v = serde_json::to_value(self).expect("context serializes");
        sha256(&canon(&v).expect("no floats in context"))
    }
}

/// `tmcp` fields the session sets itself; `seal_with` must not let a caller override them.
const RESERVED: [&str; 9] = [
    "v", "tier", "sid", "dir", "ts", "nonce", "origin", "ctx", "mac",
];

/// One end of a FULL session: a LITE session whose messages carry and check the context hash.
/// The fields are private; `Debug` prints the LITE session's (redacted) form and the ctx.
pub struct FullSession {
    lite: Session,
    ctx: SecurityContext,
    /// Hex of `ctx.hash()`.
    ctx_hash: String,
    /// One scope list per delegation token; a tool must be listed in every one (exact match).
    scopes: Vec<Vec<String>>,
    /// The user's wallet account (spec-pq §5.1); `None` until set, so step-ups fail closed.
    wallet: Option<Account>,
    /// Step-up nonces accepted in this session, each with its `exp`; kept until `exp`.
    stepup_nonces: HashMap<[u8; 16], u64>,
    /// Highest clock reading seen by the step-up store: time never runs backwards for it.
    stepup_high: u64,
}

impl std::fmt::Debug for FullSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FullSession")
            .field("lite", &self.lite)
            .field("ctx", &self.ctx)
            .finish_non_exhaustive()
    }
}

impl FullSession {
    pub(super) fn new(lite: Session, ctx: SecurityContext, scopes: Vec<Vec<String>>) -> Self {
        let ctx_hash = to_hex(&ctx.hash());
        Self {
            lite,
            ctx,
            ctx_hash,
            scopes,
            wallet: None,
            stepup_nonces: HashMap::new(),
            stepup_high: 0,
        }
    }

    /// Set the user's wallet from the user certificate's `wallet` member (the caller has
    /// checked the certificate; the string is parsed again here).
    ///
    /// # Errors
    /// [`FullError::Lite`] wrapping `UnsupportedChain` if `wallet` is not a supported account.
    pub fn set_wallet(&mut self, wallet: Option<&str>) -> Result<(), FullError> {
        self.wallet = wallet.map(Account::parse).transpose()?;
        Ok(())
    }

    /// The user's wallet account, if the user certificate has one.
    pub fn wallet(&self) -> Option<&Account> {
        self.wallet.as_ref()
    }

    /// Record a step-up nonce until `exp`. The store keeps the highest `now` it has seen and
    /// drops an entry only once `exp <=` that value, which never decreases. So that a dropped
    /// nonce can never again be accepted with a live `exp`, a call whose `now` is below that
    /// value (the clock stepped back) is refused as a possible replay until the clock catches
    /// up (fail closed, unlike `ReplayWindow`, which accepts a fresh timestamp). At most
    /// `MAX_NONCES` live entries: nothing is evicted early, a full store refuses.
    ///
    /// # Errors
    /// [`FullError::StepUpReplay`] if `now` is below the highest `now` seen or the nonce is
    /// live; [`FullError::StepUpExpired`] if `exp <= now`; `Lite(Core(WindowFull))` if the
    /// store is full.
    pub(super) fn use_stepup_nonce(
        &mut self,
        nonce: [u8; 16],
        exp: u64,
        now: u64,
    ) -> Result<(), FullError> {
        if now < self.stepup_high {
            return Err(FullError::StepUpReplay);
        }
        self.stepup_high = now;
        if exp <= now {
            return Err(FullError::StepUpExpired);
        }
        self.stepup_nonces.retain(|_, e| *e > now);
        if self.stepup_nonces.contains_key(&nonce) {
            return Err(FullError::StepUpReplay);
        }
        if self.stepup_nonces.len() >= MAX_NONCES {
            return Err(CoreError::WindowFull.into());
        }
        self.stepup_nonces.insert(nonce, exp);
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn lite(&self) -> &Session {
        &self.lite
    }

    #[cfg(test)]
    pub(crate) fn lite_mut(&mut self) -> &mut Session {
        &mut self.lite
    }

    /// For the attack-suite adversary (key holder); not part of the protocol API.
    #[cfg(any(test, feature = "adversary"))]
    pub fn ctx_hash(&self) -> &str {
        &self.ctx_hash
    }

    #[cfg(test)]
    pub(crate) fn scopes(&self) -> &[Vec<String>] {
        &self.scopes
    }

    /// For the attack-suite adversary (key holder); not part of the protocol API. Like
    /// `Session::seal_raw`: the caller supplies the whole object with its own `tmcp` members
    /// (`ctx` included) and nothing is checked, added or overwritten.
    ///
    /// # Errors
    /// As `Session::seal_raw`.
    #[cfg(feature = "adversary")]
    pub fn seal_raw(&self, msg: &Value) -> Result<Vec<u8>, FullError> {
        Ok(self.lite.seal_raw(msg)?)
    }

    /// The security context of the session (callers: the FULL host and server).
    pub fn ctx(&self) -> &SecurityContext {
        &self.ctx
    }

    /// The server this session is with (callers: the FULL host and server).
    pub fn server_id(&self) -> &str {
        self.lite.server_id()
    }

    /// Per-call check against every delegation token's scope: an exact match of the tool
    /// name, so `"*"` is an ordinary literal and grants nothing but a tool named `*`.
    ///
    /// # Errors
    /// [`FullError::ScopeDenied`] if there is no scope or some token's scope omits `tool`.
    pub fn check_scope(&self, tool: &str) -> Result<(), FullError> {
        let ok = !self.scopes.is_empty() && self.scopes.iter().all(|s| s.iter().any(|t| t == tool));
        if ok {
            Ok(())
        } else {
            Err(FullError::ScopeDenied)
        }
    }

    /// Seal a JSON-RPC message: tier "full", `ctx` under the MAC.
    ///
    /// # Errors
    /// As [`FullSession::seal_with`].
    pub fn seal<R: RngCore + CryptoRng>(
        &mut self,
        msg: &Value,
        now: u64,
        rng: &mut R,
    ) -> Result<Vec<u8>, FullError> {
        self.seal_with(msg, &[], now, rng)
    }

    /// Like `seal`, with more fields (such as `labels`) inside the MACed `tmcp` object.
    ///
    /// # Errors
    /// [`FullError::Lite`] wrapping `SessionExpired` once the session has ended (checked
    /// first), `Malformed` if `extra` names a reserved `tmcp` field or `msg` is not an object,
    /// or `Core` if the message cannot be canonicalised.
    pub fn seal_with<R: RngCore + CryptoRng>(
        &mut self,
        msg: &Value,
        extra: &[(&str, Value)],
        now: u64,
        rng: &mut R,
    ) -> Result<Vec<u8>, FullError> {
        // the session lifetime comes first, before any other check
        self.lite.check_alive(now)?;
        if extra.iter().any(|(k, _)| RESERVED.contains(k)) {
            return Err(LiteError::Malformed("reserved field").into());
        }
        let mut fields = vec![("ctx", json!(self.ctx_hash))];
        fields.extend_from_slice(extra);
        Ok(self.lite.seal_ext(msg, Tier::Full, &fields, now, rng)?)
    }

    /// All LITE checks (tier "full"); `ctx` must be present and equal the session's, which is
    /// checked before the nonce is consumed.
    ///
    /// # Errors
    /// [`FullError::BadCtx`] if the context hash is absent or differs; otherwise
    /// [`FullError::Lite`] wrapping the errors of `Session::open`.
    pub fn open(&mut self, bytes: &[u8], now: u64) -> Result<Value, FullError> {
        self.open_with_tmcp(bytes, now).map(|(v, _)| v)
    }

    /// Like `open`; also returns the MAC-verified `tmcp` object for tier-specific fields.
    ///
    /// # Errors
    /// As [`FullSession::open`].
    pub fn open_with_tmcp(
        &mut self,
        bytes: &[u8],
        now: u64,
    ) -> Result<(Value, Map<String, Value>), FullError> {
        self.lite
            .open_ext(bytes, now, Tier::Full, Some(&self.ctx_hash))
            .map_err(|e| match e {
                LiteError::BadCtx => FullError::BadCtx,
                e => e.into(),
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::full::handshake::fixtures::{full_pair, NOW};
    use proptest::prelude::*;
    use rand::rngs::OsRng;

    fn call() -> Value {
        json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo"}})
    }

    fn sealed(c: &mut FullSession) -> Value {
        serde_json::from_slice(&c.seal(&call(), NOW, &mut OsRng).unwrap()).unwrap()
    }

    #[test]
    fn messages_both_ways() {
        let (mut c, mut s) = full_pair();
        let b = c.seal(&call(), NOW, &mut OsRng).unwrap();
        assert_eq!(s.open(&b, NOW).unwrap(), call());
        let r = json!({"jsonrpc":"2.0","id":1,"result":{}});
        let b = s.seal(&r, NOW, &mut OsRng).unwrap();
        assert_eq!(c.open(&b, NOW).unwrap(), r);
    }

    #[test]
    fn ctx_and_tier_are_in_the_message() {
        let (mut c, _) = full_pair();
        let v = sealed(&mut c);
        assert_eq!(v["tmcp"]["tier"], "full");
        assert_eq!(v["tmcp"]["ctx"], c.ctx_hash);
        assert_eq!(c.ctx_hash.len(), 64);
    }

    #[test]
    fn replay_and_tamper_rejected() {
        let (mut c, mut s) = full_pair();
        let b = c.seal(&call(), NOW, &mut OsRng).unwrap();
        s.open(&b, NOW).unwrap();
        assert_eq!(
            s.open(&b, NOW).unwrap_err(),
            FullError::Lite(LiteError::Core(CoreError::DuplicateNonce))
        );
        let mut v = sealed(&mut c);
        v["params"]["name"] = json!("rm");
        assert_eq!(
            s.open(&canon(&v).unwrap(), NOW).unwrap_err(),
            FullError::Lite(LiteError::Core(CoreError::BadMac))
        );
        // swapping the ctx without re-MAC fails the MAC
        let mut v = sealed(&mut c);
        v["tmcp"]["ctx"] = json!("00".repeat(32));
        assert_eq!(
            s.open(&canon(&v).unwrap(), NOW).unwrap_err(),
            FullError::Lite(LiteError::Core(CoreError::BadMac))
        );
    }

    #[test]
    fn lite_and_full_do_not_cross() {
        let (mut c, mut s) = full_pair();
        let b = c.seal(&call(), NOW, &mut OsRng).unwrap();
        assert_eq!(
            s.lite.open(&b, NOW).unwrap_err(),
            LiteError::Malformed("version or tier")
        );
        let b = c.lite.seal(&call(), NOW, &mut OsRng).unwrap();
        assert_eq!(
            s.open(&b, NOW).unwrap_err(),
            FullError::Lite(LiteError::Malformed("version or tier"))
        );
    }

    #[test]
    fn wrong_direction_and_sampling_origin() {
        let (mut c, mut s) = full_pair();
        let b = c.seal(&call(), NOW, &mut OsRng).unwrap();
        assert_eq!(
            c.open(&b, NOW).unwrap_err(),
            FullError::Lite(LiteError::Core(CoreError::BadMac))
        );
        let samp = json!({"jsonrpc":"2.0","id":2,"method":"sampling/createMessage","params":{}});
        let b = s.seal(&samp, NOW, &mut OsRng).unwrap();
        let v: Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(v["tmcp"]["origin"], s.lite.server_id());
        c.open(&b, NOW).unwrap();
    }

    #[test]
    fn scope_check() {
        let (c, _) = full_pair();
        c.check_scope("echo").unwrap();
        assert_eq!(c.check_scope("rm"), Err(FullError::ScopeDenied));
        assert_eq!(c.check_scope(""), Err(FullError::ScopeDenied));
    }

    #[test]
    fn scope_needs_every_token_exact_match() {
        let (mut c, _) = full_pair();
        c.scopes = vec![vec!["echo".into(), "rm".into()], vec!["echo".into()]];
        c.check_scope("echo").unwrap();
        assert_eq!(c.check_scope("rm"), Err(FullError::ScopeDenied));
        // "*" is an ordinary literal: it grants nothing but a tool named "*"
        c.scopes = vec![vec!["*".into()]];
        assert_eq!(c.check_scope("rm"), Err(FullError::ScopeDenied));
        assert_eq!(c.check_scope("echo"), Err(FullError::ScopeDenied));
        c.check_scope("*").unwrap();
        c.scopes = vec![];
        assert_eq!(c.check_scope("rm"), Err(FullError::ScopeDenied));
    }

    #[test]
    fn context_hash_is_stable_and_field_sensitive() {
        let (c, _) = full_pair();
        let base = c.ctx.clone();
        assert_eq!(base.hash(), base.clone().hash());
        let mut x = base.clone();
        x.risk = Risk::High;
        assert_ne!(x.hash(), base.hash());
        let mut x = base.clone();
        x.delegation.push("aa".into());
        assert_ne!(x.hash(), base.hash());
        let mut x = base.clone();
        x.sid.push('0');
        assert_ne!(x.hash(), base.hash());
    }

    proptest! {
        // A message sealed under ctx X is rejected in a session with ctx Y.
        #[test]
        fn other_context_rejected(y in "[0-9a-f]{64}", id in any::<i32>()) {
            let (mut c, mut s) = full_pair();
            prop_assume!(y != s.ctx_hash);
            s.ctx_hash = y;
            let msg = json!({"jsonrpc":"2.0","id":id,"method":"tools/call","params":{}});
            let b = c.seal(&msg, NOW, &mut OsRng).unwrap();
            prop_assert_eq!(s.open(&b, NOW).unwrap_err(), FullError::BadCtx);
        }

        #[test]
        fn same_context_roundtrips(id in any::<i32>(), s_ in "[a-z]{0,12}") {
            let (mut c, mut s) = full_pair();
            let msg = json!({"jsonrpc":"2.0","id":id,"result":{"s":s_}});
            let b = c.seal(&msg, NOW, &mut OsRng).unwrap();
            prop_assert_eq!(s.open(&b, NOW).unwrap(), msg);
        }
    }
}

#[cfg(test)]
mod edge_tests {
    use super::*;
    use crate::full::handshake::fixtures::{full_pair, NOW};
    use rand::rngs::OsRng;

    fn call() -> Value {
        json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo"}})
    }

    #[test]
    fn uppercase_ctx_hash_on_the_wire_rejected() {
        let (mut c, mut s) = full_pair();
        c.ctx_hash = c.ctx_hash.to_uppercase();
        assert_ne!(c.ctx_hash, s.ctx_hash);
        let b = c.seal(&call(), NOW, &mut OsRng).unwrap();
        assert_eq!(s.open(&b, NOW).unwrap_err(), FullError::BadCtx);
    }

    #[test]
    fn missing_or_non_string_ctx_rejected() {
        let (mut c, mut s) = full_pair();
        // key holder seals tier "full" without ctx
        let b = c
            .lite
            .seal_ext(&call(), Tier::Full, &[], NOW, &mut OsRng)
            .unwrap();
        assert_eq!(s.open(&b, NOW).unwrap_err(), FullError::BadCtx);
        for x in [
            json!(null),
            json!(0),
            json!([c.ctx_hash.clone()]),
            json!(""),
        ] {
            let b = c
                .lite
                .seal_ext(&call(), Tier::Full, &[("ctx", x)], NOW, &mut OsRng)
                .unwrap();
            assert_eq!(s.open(&b, NOW).unwrap_err(), FullError::BadCtx);
        }
    }

    #[test]
    fn lite_tier_with_valid_ctx_rejected_by_full() {
        let (mut c, mut s) = full_pair();
        let extra = [("ctx", json!(c.ctx_hash.clone()))];
        let b = c
            .lite
            .seal_ext(&call(), Tier::Lite, &extra, NOW, &mut OsRng)
            .unwrap();
        assert_eq!(
            s.open(&b, NOW).unwrap_err(),
            FullError::Lite(LiteError::Malformed("version or tier"))
        );
    }

    #[test]
    fn tier_spelling_variants_rejected() {
        let (mut c, mut s) = full_pair();
        for tier in ["FULL", "Full", "full ", ""] {
            // a validly MACed message whose tier member is spelled differently
            let mut v: Value =
                serde_json::from_slice(&c.seal(&call(), NOW, &mut OsRng).unwrap()).unwrap();
            v["tmcp"]["tier"] = json!(tier);
            v["tmcp"].as_object_mut().unwrap().remove("mac");
            let mac = tmcp_core::crypto::hmac_sha256(c.lite.k_send(), &canon(&v).unwrap());
            v["tmcp"]["mac"] = json!(to_hex(&mac));
            let b = canon(&v).unwrap();
            assert_eq!(
                s.open(&b, NOW).unwrap_err(),
                FullError::Lite(LiteError::Malformed("version or tier")),
                "{tier:?}"
            );
        }
    }

    /// m3: the expected ctx is checked before the nonce is consumed, so a wrong-ctx message
    /// burns no nonce: the same bytes open once the receiver holds the matching ctx.
    #[test]
    fn ctx_mismatch_does_not_consume_the_nonce() {
        let (mut c, mut s) = full_pair();
        let good = c.ctx_hash.clone();
        c.ctx_hash = "00".repeat(32);
        let b = c.seal(&call(), NOW, &mut OsRng).unwrap();
        assert_eq!(s.open(&b, NOW).unwrap_err(), FullError::BadCtx);
        assert_eq!(s.open(&b, NOW).unwrap_err(), FullError::BadCtx);
        // the receiver's ctx now matches the message: the very same bytes are accepted once
        let real = std::mem::replace(&mut s.ctx_hash, c.ctx_hash.clone());
        assert_eq!(s.open(&b, NOW).unwrap(), call());
        assert_eq!(
            s.open(&b, NOW).unwrap_err(),
            FullError::Lite(LiteError::Core(CoreError::DuplicateNonce))
        );
        s.ctx_hash = real;
        // the session keeps working for correct messages
        c.ctx_hash = good;
        let b = c.seal(&call(), NOW, &mut OsRng).unwrap();
        assert_eq!(s.open(&b, NOW).unwrap(), call());
    }

    #[test]
    fn messages_from_another_full_session_rejected() {
        let (mut c1, _) = full_pair();
        let (_, mut s2) = full_pair();
        let b = c1.seal(&call(), NOW, &mut OsRng).unwrap();
        assert!(s2.open(&b, NOW).is_err());
    }

    #[test]
    fn check_scope_is_exact_match() {
        let (c, _) = full_pair();
        c.check_scope("echo").unwrap();
        // case, whitespace, NUL, Cyrillic 'о' (U+043E), fullwidth, prefix/suffix
        for tool in [
            "Echo",
            "ECHO",
            "echo ",
            " echo",
            "echo\0",
            "ech\u{043E}",
            "ｅｃｈｏ",
            "ech",
            "echoo",
        ] {
            assert_eq!(c.check_scope(tool), Err(FullError::ScopeDenied), "{tool:?}");
        }
    }

    #[test]
    fn check_scope_empty_lists() {
        let (mut c, _) = full_pair();
        c.scopes = vec![vec![]];
        for tool in ["echo", "", "*"] {
            assert_eq!(c.check_scope(tool), Err(FullError::ScopeDenied), "{tool:?}");
        }
        // one token allows everything, the other nothing: denied
        c.scopes = vec![vec!["*".into()], vec![]];
        assert_eq!(c.check_scope("echo"), Err(FullError::ScopeDenied));
        // "*" must be exact, not a glob
        c.scopes = vec![vec!["ec*".into()]];
        assert_eq!(c.check_scope("echo"), Err(FullError::ScopeDenied));
        c.scopes = vec![vec![" *".into()]];
        assert_eq!(c.check_scope("echo"), Err(FullError::ScopeDenied));
    }

    #[test]
    fn seal_with_rejects_reserved_extra_keys() {
        let (mut c, _) = full_pair();
        for key in RESERVED {
            let r = c.seal_with(&call(), &[(key, json!("x"))], NOW, &mut OsRng);
            assert_eq!(
                r,
                Err(LiteError::Malformed("reserved field").into()),
                "{key}"
            );
        }
        assert!(c
            .seal_with(&call(), &[("labels", json!([]))], NOW, &mut OsRng)
            .is_ok());
    }

    #[test]
    fn ctx_hash_is_lowercase_hex_and_covers_every_field() {
        let (c, _) = full_pair();
        assert!(c
            .ctx_hash
            .chars()
            .all(|ch| ch.is_ascii_digit() || ('a'..='f').contains(&ch)));
        let base = c.ctx.clone();
        let mut x = base.clone();
        x.user_id.push('0');
        assert_ne!(x.hash(), base.hash());
        let mut x = base.clone();
        x.agent_id.push('0');
        assert_ne!(x.hash(), base.hash());
        let mut x = base.clone();
        x.risk = Risk::Medium;
        assert_ne!(x.hash(), base.hash());
        // swapping user and agent ids changes the hash
        let mut x = base.clone();
        std::mem::swap(&mut x.user_id, &mut x.agent_id);
        assert_ne!(x.hash(), base.hash());
        let mut x = base.clone();
        x.delegation.clear();
        assert_ne!(x.hash(), base.hash());
    }
}

#[cfg(test)]
mod edge_tests_adr028 {
    use super::*;
    use crate::full::handshake::fixtures::{full_pair, NOW};
    use rand::rngs::OsRng;

    fn call() -> Value {
        json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo"}})
    }

    /// State: the reserved check is case-sensitive. "CTX"/"Mac"/" ctx" are ordinary keys
    /// (JSON keys are case-sensitive), so they are sealed, MACed and cannot shadow `ctx`.
    #[test]
    fn reserved_key_in_another_case_is_an_ordinary_field() {
        let (mut c, mut s) = full_pair();
        let extra = [
            ("CTX", json!("forged")),
            ("Mac", json!("x")),
            (" ctx", json!("y")),
        ];
        let sealed = c.seal_with(&call(), &extra, NOW, &mut OsRng).unwrap();
        let (_, tmcp) = s.open_with_tmcp(&sealed, NOW).unwrap();
        assert_eq!(tmcp["ctx"], json!(s.ctx_hash));
        assert_eq!(tmcp["CTX"], "forged");
        assert_eq!(tmcp["Mac"], "x");
        assert_eq!(tmcp[" ctx"], "y");
    }

    #[test]
    fn a_reserved_key_anywhere_in_extra_rejects_the_whole_seal() {
        let (mut c, _) = full_pair();
        let extra = [("labels", json!([])), ("nonce", json!("00"))];
        assert_eq!(
            c.seal_with(&call(), &extra, NOW, &mut OsRng),
            Err(LiteError::Malformed("reserved field").into())
        );
    }

    /// State: a repeated extra key is not rejected; the last value wins.
    #[test]
    fn repeated_extra_key_last_value_wins() {
        let (mut c, mut s) = full_pair();
        let extra = [("labels", json!(["a"])), ("labels", json!(["b"]))];
        let sealed = c.seal_with(&call(), &extra, NOW, &mut OsRng).unwrap();
        let (_, tmcp) = s.open_with_tmcp(&sealed, NOW).unwrap();
        assert_eq!(tmcp["labels"], json!(["b"]));
    }
}

#[cfg(test)]
mod edge_tests_fw1_03 {
    use super::*;
    use crate::full::handshake::fixtures::{full_pair, NOW};
    use rand::rngs::OsRng;

    fn call() -> Value {
        json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo"}})
    }

    /// AC core-n1 on the FULL open path: an upper-case MAC is rejected as hex and burns
    /// no nonce; the canonical message still opens once.
    #[test]
    fn uppercase_mac_rejected_on_full_open() {
        let (mut c, mut s) = full_pair();
        let b = c.seal(&call(), NOW, &mut OsRng).unwrap();
        let mut v: Value = serde_json::from_slice(&b).unwrap();
        let mac = v["tmcp"]["mac"].as_str().unwrap().to_uppercase();
        v["tmcp"]["mac"] = json!(mac);
        assert_eq!(
            s.open(&serde_json::to_vec(&v).unwrap(), NOW).unwrap_err(),
            FullError::Lite(LiteError::Core(CoreError::Hex("non-hex character")))
        );
        assert_eq!(s.open(&b, NOW).unwrap(), call());
        assert_eq!(
            s.open(&b, NOW).unwrap_err(),
            FullError::Lite(LiteError::Core(CoreError::DuplicateNonce))
        );
    }

    /// core-M1 on the FULL path: after the clock steps back, an evicted message is stale.
    #[test]
    fn full_clock_step_back_cannot_replay() {
        let (mut c, mut s) = full_pair();
        let b = c.seal(&call(), NOW, &mut OsRng).unwrap();
        s.open(&b, NOW).unwrap();
        let later = c.seal(&call(), NOW + 40, &mut OsRng).unwrap();
        s.open(&later, NOW + 40).unwrap();
        assert_eq!(
            s.open(&b, NOW).unwrap_err(),
            FullError::Lite(LiteError::Core(CoreError::StaleTimestamp))
        );
    }
}

#[cfg(test)]
mod edge_tests_fw1_33_tw {
    use super::*;
    use crate::full::handshake::fixtures::{full_pair, NOW};
    use rand::rngs::OsRng;
    use tmcp_core::crypto::hmac_sha256;
    use tmcp_core::replay::MAX_NONCES;

    fn call() -> Value {
        json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo"}})
    }

    struct Fixed(u8);
    impl RngCore for Fixed {
        fn next_u32(&mut self) -> u32 {
            u32::from_le_bytes([self.0; 4])
        }
        fn next_u64(&mut self) -> u64 {
            u64::from_le_bytes([self.0; 8])
        }
        fn fill_bytes(&mut self, d: &mut [u8]) {
            d.fill(self.0)
        }
        fn try_fill_bytes(&mut self, d: &mut [u8]) -> Result<(), rand::Error> {
            d.fill(self.0);
            Ok(())
        }
    }
    impl CryptoRng for Fixed {}

    fn remac(b: &[u8], key: &[u8; 32], edit: impl FnOnce(&mut Map<String, Value>)) -> Vec<u8> {
        let mut v: Value = serde_json::from_slice(b).unwrap();
        let t = v["tmcp"].as_object_mut().unwrap();
        t.remove("mac");
        edit(t);
        let mac = hmac_sha256(key, &canon(&v).unwrap());
        v["tmcp"]["mac"] = json!(to_hex(&mac));
        canon(&v).unwrap()
    }

    const EXPIRED: FullError = FullError::Lite(LiteError::SessionExpired);

    // m3: wrong-ctx messages, however many, burn no nonce, so they never fill the replay
    // window; a correct message still opens afterwards.
    #[test]
    fn wrong_ctx_repeated_never_fills_the_replay_window() {
        let (mut c, mut s) = full_pair();
        let good = c.ctx_hash.clone();
        c.ctx_hash = "00".repeat(32);
        for _ in 0..MAX_NONCES + 5 {
            let b = c.seal(&call(), NOW, &mut OsRng).unwrap();
            assert_eq!(s.open(&b, NOW).unwrap_err(), FullError::BadCtx);
        }
        c.ctx_hash = good;
        let b = c.seal(&call(), NOW, &mut OsRng).unwrap();
        assert_eq!(s.open(&b, NOW).unwrap(), call());
    }

    // m3: one wrong-ctx copy repeated many times, then the right-ctx receiver: opens once.
    #[test]
    fn same_bytes_wrong_ctx_many_times_then_right_ctx_opens_once() {
        let (mut c, mut s) = full_pair();
        let real = s.ctx_hash.clone();
        s.ctx_hash = "11".repeat(32);
        let b = c.seal(&call(), NOW, &mut OsRng).unwrap();
        for _ in 0..50 {
            assert_eq!(s.open(&b, NOW).unwrap_err(), FullError::BadCtx);
        }
        s.ctx_hash = real;
        assert_eq!(s.open(&b, NOW).unwrap(), call());
        assert_eq!(
            s.open(&b, NOW).unwrap_err(),
            FullError::Lite(LiteError::Core(CoreError::DuplicateNonce))
        );
    }

    // The ctx check precedes the replay check: a wrong-ctx message whose nonce was already
    // used is BadCtx, not DuplicateNonce.
    #[test]
    fn bad_ctx_wins_over_duplicate_nonce() {
        let (mut c, mut s) = full_pair();
        let b = c.seal(&call(), NOW, &mut Fixed(4)).unwrap();
        assert_eq!(s.open(&b, NOW).unwrap(), call());
        c.ctx_hash = "00".repeat(32);
        let b = c.seal(&call(), NOW, &mut Fixed(4)).unwrap();
        assert_eq!(s.open(&b, NOW).unwrap_err(), FullError::BadCtx);
    }

    // A wrong-ctx open does not lift the replay window's clock: after one at now = 199 (the
    // last live instant), a message with ts = NOW (49 s earlier) still opens at NOW.
    #[test]
    fn bad_ctx_does_not_move_the_window_clock() {
        let (mut c, mut s) = full_pair();
        let good = c.ctx_hash.clone();
        c.ctx_hash = "00".repeat(32);
        let b = c.seal(&call(), 199, &mut OsRng).unwrap();
        assert_eq!(s.open(&b, 199).unwrap_err(), FullError::BadCtx);
        c.ctx_hash = good;
        let b = c.seal(&call(), NOW, &mut OsRng).unwrap();
        assert_eq!(s.open(&b, NOW).unwrap(), call());
    }

    // Expiry wins over a wrong ctx, a duplicate nonce and a bad MAC on the FULL path, and the
    // ctx mismatch maps to FullError::BadCtx only (never FullError::Lite(LiteError::BadCtx)).
    #[test]
    fn full_session_expired_wins_and_bad_ctx_has_one_spelling() {
        let (mut c, mut s) = full_pair();
        assert_eq!(s.lite.not_after(), 200);
        let ok = c.seal(&call(), NOW, &mut OsRng).unwrap();
        assert_eq!(s.open(&ok, NOW).unwrap(), call());
        let good = c.ctx_hash.clone();
        c.ctx_hash = "00".repeat(32);
        let wrong_ctx = c.seal(&call(), NOW, &mut OsRng).unwrap();
        c.ctx_hash = good;
        let mut v: Value = serde_json::from_slice(&ok).unwrap();
        v["tmcp"]["mac"] = json!("00".repeat(32));
        let bad_mac = canon(&v).unwrap();
        for now in [200, u64::MAX] {
            for b in [&ok, &wrong_ctx, &bad_mac] {
                assert_eq!(s.open(b, now).unwrap_err(), EXPIRED);
                assert_eq!(s.open_with_tmcp(b, now).unwrap_err(), EXPIRED);
            }
            assert_eq!(c.seal(&call(), now, &mut OsRng).unwrap_err(), EXPIRED);
        }
        let e = s.open(&wrong_ctx, NOW).unwrap_err();
        assert_eq!(e, FullError::BadCtx);
        assert_ne!(e, FullError::Lite(LiteError::BadCtx));
        // the wrong-ctx message burned nothing while it was refused for expiry or ctx
        assert_eq!(
            s.open(&ok, NOW).unwrap_err(),
            FullError::Lite(LiteError::Core(CoreError::DuplicateNonce))
        );
    }

    // "checked first" on the FULL seal: an expired session refuses before the reserved-field
    // check of seal_with.
    #[test]
    fn full_seal_with_expiry_checked_before_reserved_fields() {
        let (mut c, _) = full_pair();
        let r = c.seal_with(&call(), &[("ctx", json!("x"))], 200, &mut OsRng);
        assert_eq!(r.unwrap_err(), EXPIRED);
    }

    // m4 on the FULL path: a present origin that is not the server is BadOrigin in both
    // directions, and the origin check runs before the ctx check.
    #[test]
    fn full_present_origin_must_be_the_server() {
        let (mut c, mut s) = full_pair();
        let b = c.seal(&call(), NOW, &mut OsRng).unwrap();
        let f = remac(&b, c.lite.k_send(), |t| {
            t.insert("origin".into(), json!("evil"));
            t.insert("ctx".into(), json!("00".repeat(32)));
        });
        assert_eq!(
            s.open(&f, NOW).unwrap_err(),
            FullError::Lite(LiteError::BadOrigin)
        );
        let r = json!({"jsonrpc":"2.0","id":1,"result":{}});
        let b = s.seal(&r, NOW, &mut OsRng).unwrap();
        let f = remac(&b, s.lite.k_send(), |t| {
            t.insert("origin".into(), json!(s.lite.server_id().to_uppercase()));
        });
        assert_eq!(
            c.open(&f, NOW).unwrap_err(),
            FullError::Lite(LiteError::BadOrigin)
        );
        // the refusal burned no nonce: the genuine message opens
        assert_eq!(c.open(&b, NOW).unwrap(), r);
    }

    // m18: a core error has exactly one FullError spelling, through LiteError::Core, both by
    // `From` and by `?`.
    #[test]
    fn core_error_conversion_is_lite_core_only() {
        fn via_q() -> Result<(), FullError> {
            Err(CoreError::Revoked)?
        }
        assert_eq!(
            via_q().unwrap_err(),
            FullError::Lite(LiteError::Core(CoreError::Revoked))
        );
        let all = || {
            [
                CoreError::Expired,
                CoreError::BadMac,
                CoreError::DuplicateNonce,
                CoreError::UnknownIssuer,
            ]
        };
        for (e, want) in all().into_iter().zip(all()) {
            let f: FullError = e.into();
            assert_eq!(f, FullError::Lite(LiteError::Core(want)));
        }
    }
}

#[cfg(test)]
mod edge_tests_d7a {
    //! D7a: the step-up nonce store (spec-pq §5.5), from the diff and AC only.
    use super::*;
    use crate::full::handshake::fixtures::{full_pair, NOW};
    use proptest::prelude::*;

    fn n(i: u32) -> [u8; 16] {
        let mut b = [0u8; 16];
        b[..4].copy_from_slice(&i.to_be_bytes());
        b
    }

    /// AC4: accepted at t with exp t+10, pruned by a call at t+20, then the clock steps back to
    /// t+5 (exp not passed): the nonce must still be refused.
    #[test]
    fn clock_step_back_after_prune_still_refuses_live_nonce() {
        let (_, mut s) = full_pair();
        let t = NOW;
        assert_eq!(s.use_stepup_nonce(n(1), t + 10, t), Ok(()));
        assert_eq!(s.use_stepup_nonce(n(2), t + 30, t + 20), Ok(()));
        assert_eq!(
            s.use_stepup_nonce(n(1), t + 10, t + 5),
            Err(FullError::StepUpReplay)
        );
    }

    /// A clock that steps back without a prune in between keeps the nonce.
    #[test]
    fn clock_step_back_without_prune_refuses() {
        let (_, mut s) = full_pair();
        assert_eq!(s.use_stepup_nonce(n(1), NOW + 10, NOW + 5), Ok(()));
        assert_eq!(
            s.use_stepup_nonce(n(1), NOW + 10, NOW),
            Err(FullError::StepUpReplay)
        );
        assert_eq!(
            s.use_stepup_nonce(n(1), NOW + 10, 0),
            Err(FullError::StepUpReplay)
        );
    }

    #[test]
    fn entry_with_exp_equal_now_is_dropped_one_before_is_held() {
        let (_, mut s) = full_pair();
        s.use_stepup_nonce(n(1), NOW + 10, NOW).unwrap();
        assert_eq!(
            s.use_stepup_nonce(n(1), NOW + 10, NOW + 9),
            Err(FullError::StepUpReplay)
        );
        assert_eq!(s.stepup_nonces.len(), 1);
        assert_eq!(s.use_stepup_nonce(n(2), NOW + 20, NOW + 10), Ok(()));
        assert_eq!(s.stepup_nonces.len(), 1, "exp == now was dropped");
        assert!(!s.stepup_nonces.contains_key(&n(1)));
    }

    #[test]
    fn store_at_max_minus_one_takes_one_then_refuses_the_next() {
        let (_, mut s) = full_pair();
        let max = u32::try_from(MAX_NONCES).unwrap();
        for i in 0..max - 1 {
            s.use_stepup_nonce(n(i), NOW + 10, NOW).unwrap();
        }
        assert_eq!(s.use_stepup_nonce(n(max - 1), NOW + 10, NOW), Ok(()));
        assert_eq!(s.stepup_nonces.len(), MAX_NONCES);
        assert_eq!(
            s.use_stepup_nonce(n(max), NOW + 10, NOW),
            Err(CoreError::WindowFull.into())
        );
        assert_eq!(s.stepup_nonces.len(), MAX_NONCES);
        // a live one is still reported as a replay, not as a full store
        assert_eq!(
            s.use_stepup_nonce(n(0), NOW + 10, NOW + 9),
            Err(FullError::StepUpReplay)
        );
        // the refused nonce was not recorded: it is accepted once space frees up
        assert_eq!(s.use_stepup_nonce(n(max), NOW + 20, NOW + 10), Ok(()));
        assert_eq!(s.stepup_nonces.len(), 1);
    }

    #[test]
    fn full_store_with_one_expiring_now_frees_exactly_one_slot() {
        let (_, mut s) = full_pair();
        let max = u32::try_from(MAX_NONCES).unwrap();
        s.use_stepup_nonce(n(0), NOW + 5, NOW).unwrap();
        for i in 1..max {
            s.use_stepup_nonce(n(i), NOW + 10, NOW).unwrap();
        }
        assert_eq!(
            s.use_stepup_nonce(n(max), NOW + 10, NOW + 4),
            Err(CoreError::WindowFull.into())
        );
        assert_eq!(s.use_stepup_nonce(n(max), NOW + 10, NOW + 5), Ok(()));
        assert_eq!(
            s.use_stepup_nonce(n(max + 1), NOW + 10, NOW + 5),
            Err(CoreError::WindowFull.into())
        );
    }

    #[test]
    fn set_wallet_none_clears_and_bad_wallet_is_refused() {
        let (_, mut s) = full_pair();
        assert!(s.wallet().is_none());
        let w = "eip155:1:0xAbCdEf0123456789abcdef0123456789ABCDEF01";
        s.set_wallet(Some(w)).unwrap();
        assert_eq!(
            s.wallet().unwrap().as_str(),
            "eip155:1:0xabcdef0123456789abcdef0123456789abcdef01"
        );
        for bad in [
            "",
            "eip155:1",
            "cosmos:1:abc",
            "eip155:01:0xabcdef0123456789abcdef0123456789abcdef01",
            "eip155:1:abcdef0123456789abcdef0123456789abcdef0102",
        ] {
            assert_eq!(
                s.set_wallet(Some(bad)),
                Err(CoreError::UnsupportedChain.into()),
                "{bad}"
            );
        }
        s.set_wallet(None).unwrap();
        assert!(s.wallet().is_none());
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]

        /// AC4 for ANY sequence of `now` (the caller's verify guarantees now < exp <= now+300):
        /// a nonce is never accepted while an earlier acceptance of it is still live, and the
        /// store stays bounded.
        #[test]
        fn never_accepted_twice_while_live_for_any_clock(
            ops in prop::collection::vec((0u32..6, 0u64..2_000, 1u64..=300), 1..80)
        ) {
            let (_, mut s) = full_pair();
            let mut accepted: HashMap<u32, u64> = HashMap::new();
            for (id, now, ttl) in ops {
                let exp = now + ttl;
                if s.use_stepup_nonce(n(id), exp, now).is_ok() {
                    if let Some(prev) = accepted.get(&id) {
                        prop_assert!(*prev <= now, "nonce {id} accepted at {now}, live until {prev}");
                    }
                    let e = accepted.entry(id).or_insert(exp);
                    *e = (*e).max(exp);
                }
                prop_assert!(s.stepup_nonces.len() <= MAX_NONCES);
            }
        }

        /// The same with a clock that never steps back.
        #[test]
        fn never_accepted_twice_while_live_for_monotone_clock(
            ops in prop::collection::vec((0u32..6, 0u64..20, 1u64..=300), 1..80)
        ) {
            let (_, mut s) = full_pair();
            let mut now = NOW;
            let mut accepted: HashMap<u32, u64> = HashMap::new();
            for (id, step, ttl) in ops {
                now += step;
                let exp = now + ttl;
                if s.use_stepup_nonce(n(id), exp, now).is_ok() {
                    if let Some(prev) = accepted.get(&id) {
                        prop_assert!(*prev <= now, "nonce {id} accepted at {now}, live until {prev}");
                    }
                    accepted.insert(id, exp);
                }
                prop_assert!(s.stepup_nonces.len() <= MAX_NONCES);
            }
        }
    }
}
