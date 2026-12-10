//! FULL handshake with signed transcript (spec §5, model proofs/full.pv).
//!
//! ONE transcript, the LITE one (`lite::handshake::transcript_hash`) plus an `ext` member:
//! `ext = H(canon({agent_cert, user_cert, delegation, server_identity}))`,
//! `h = H(T)`, `sid = hex(h[0..16])`.
//! sig_s = Sign(sk_s, typed_bytes({"h": hex(h)}, TAG_HS)), so the server signs the agent cert,
//! user cert, delegation and server identity it saw;
//! sig_c = Sign(sk_agent, typed_bytes({"h": hex(H(h ‖ H(canon(ctx))))}, TAG_FIN)).
//! Session keys are HKDF(salt = nc‖ns, ikm = dh, info = INFO_dir ‖ h) as in LITE.

use super::context::{FullError, FullSession, SecurityContext};
use crate::lite::handshake::{
    check_hello_format, client_hello, client_hello_hybrid, ed25519_signer, finish_core, parse_wire,
    respond_core_with_signer, select_tier, Hello, ServerHello, Tier,
};
use rand::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tmcp_core::canon::{canon, from_hex, sha256, to_hex, typed_bytes, TAG_FIN};
use tmcp_core::cert::{
    CapabilityCert, CertSigner, DelegationToken, IdentityCert, IdentityKind, Risk, ToolRecord,
    TrustStore, VerifyingKey,
};
#[cfg(test)]
use tmcp_core::crypto;
use tmcp_core::crypto::{SigningKey, StaticSecret};
use tmcp_core::error::Error as CoreError;
use tmcp_core::kem::KemSeed;
use tmcp_core::wallet::{delegation_message, verify_delegation_message, Account, ContractVerifier};

/// The FULL client hello: the LITE hello plus the agent and user identities and the
/// delegation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FullHello {
    /// The LITE hello.
    pub lite: Hello,
    /// The agent's identity certificate.
    pub agent_cert: IdentityCert,
    /// The delegating user's identity certificate.
    pub user_cert: IdentityCert,
    /// Delegation tokens (v1 accepts exactly one).
    pub delegation: Vec<DelegationToken>,
    /// The user wallet's step-up for the delegation (spec-pq §5.2). It is part of `ext`, so
    /// `sig_s` covers it; absent, the v1 bytes are unchanged.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deleg_stepup: Option<DelegStepUp>,
}

/// The wallet signature over the CAIP-122 delegation message. The message itself is not sent:
/// the server rebuilds it from the handshake (`delegation_message`) and `issued_at`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegStepUp {
    /// `eip191`, `eip1271` or `solana:ed25519`.
    #[serde(rename = "type")]
    pub typ: String,
    /// Unix seconds the wallet put in `Issued At`.
    pub issued_at: u64,
    /// Hex signature over the message bytes.
    pub sig: String,
}

/// The FULL server hello: the LITE server hello plus the server identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FullServerHello {
    /// The LITE server hello.
    pub lite: ServerHello,
    /// The server's identity certificate.
    pub server_identity: IdentityCert,
}

/// The client's closing message: its security context and a signature over it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Finish {
    /// The security context the client commits to.
    pub ctx: SecurityContext,
    /// Hex signature by the agent key over the transcript hash and the context hash.
    pub sig_c: String,
}

impl FullHello {
    /// The CAIP-122 message the user's wallet signs for this hello (UTF-8 bytes), for the server
    /// `server_id`. The message does not depend on [`FullHello::attach_deleg_stepup`].
    ///
    /// # Errors
    /// [`FullError::NoDelegation`] without a token, [`FullError::NoWallet`] if the user
    /// certificate has no `wallet`, [`FullError::Lite`] for an unsupported wallet.
    pub fn deleg_message(&self, server_id: &str, issued_at: u64) -> Result<Vec<u8>, FullError> {
        let token = self.delegation.first().ok_or(FullError::NoDelegation)?;
        let wallet = self
            .user_cert
            .wallet
            .as_deref()
            .ok_or(FullError::NoWallet)?;
        Ok(delegation_message(
            &Account::parse(wallet)?,
            server_id,
            &self.lite.nc,
            token,
            issued_at,
        )?
        .into_bytes())
    }

    /// Attach the wallet's signature (`typ`: `eip191`, `eip1271` or `solana:ed25519`) over
    /// [`FullHello::deleg_message`] with the same `issued_at`.
    pub fn attach_deleg_stepup(&mut self, typ: &str, issued_at: u64, sig: &[u8]) {
        self.deleg_stepup = Some(DelegStepUp {
            typ: typ.into(),
            issued_at,
            sig: to_hex(sig),
        });
    }

    /// Parse the wire bytes.
    ///
    /// # Errors
    /// [`FullError::Lite`] wrapping `LiteError::Malformed` if the bytes are not JSON, repeat a
    /// key, or are not exactly this message (unknown or missing members).
    pub fn parse(bytes: &[u8]) -> Result<Self, FullError> {
        Ok(parse_wire(bytes)?)
    }
}

impl FullServerHello {
    /// Parse the wire bytes.
    ///
    /// # Errors
    /// [`FullError::Lite`] wrapping `LiteError::Malformed` if the bytes are not JSON, repeat a
    /// key, or are not exactly this message (unknown or missing members).
    pub fn parse(bytes: &[u8]) -> Result<Self, FullError> {
        Ok(parse_wire(bytes)?)
    }
}

impl Finish {
    /// Parse the wire bytes.
    ///
    /// # Errors
    /// [`FullError::Lite`] wrapping `LiteError::Malformed` if the bytes are not JSON, repeat a
    /// key, or are not exactly this message (unknown or missing members).
    pub fn parse(bytes: &[u8]) -> Result<Self, FullError> {
        Ok(parse_wire(bytes)?)
    }
}

fn h_of<T: Serialize>(t: &T) -> Result<[u8; 32], FullError> {
    let v = serde_json::to_value(t).map_err(|e| CoreError::Json(e.to_string()))?;
    Ok(sha256(&canon(&v)?))
}

#[cfg(test)]
fn pk32(hex: &str) -> Result<[u8; 32], FullError> {
    Ok(from_hex(hex)?.try_into().map_err(|_| CoreError::BadKey)?)
}

fn delegation_hashes(tokens: &[DelegationToken]) -> Result<Vec<String>, FullError> {
    tokens.iter().map(|t| Ok(to_hex(&h_of(t)?))).collect()
}

/// ext = H(canon({agent_cert, user_cert, delegation, server_identity[, deleg_stepup]})): the FULL material that
/// joins the transcript, so sig_s covers what the server saw of the agent, user and delegation.
fn ext_hash(fh: &FullHello, server_identity: &IdentityCert) -> Result<[u8; 32], FullError> {
    let mut ext = json!({
        "agent_cert": fh.agent_cert,
        "user_cert": fh.user_cert,
        "delegation": fh.delegation,
        "server_identity": server_identity,
    });
    // only when present, so a hello without it hashes as in v1
    if let Some(d) = &fh.deleg_stepup {
        ext["deleg_stepup"] =
            serde_json::to_value(d).map_err(|e| CoreError::Json(e.to_string()))?;
    }
    h_of(&ext)
}

/// The FULL end of the session: the earliest of the server identity, the agent and user certs
/// and every delegation token (the LITE end, the capability cert, is already in the session).
fn session_end(fh: &FullHello, server_identity: &IdentityCert) -> u64 {
    [
        server_identity.expires_at,
        fh.agent_cert.expires_at,
        fh.user_cert.expires_at,
    ]
    .into_iter()
    .chain(fh.delegation.iter().map(|t| t.exp))
    .fold(u64::MAX, u64::min)
}

/// The bytes sig_c covers: `typed_bytes({"h": hex(H(h ‖ H(canon(ctx))))}, TAG_FIN)`.
fn fin_input(h: &[u8; 32], ctx: &SecurityContext) -> Result<Vec<u8>, FullError> {
    let mut m = h.to_vec();
    m.extend_from_slice(&ctx.hash());
    Ok(typed_bytes(&json!({"h": to_hex(&sha256(&m))}), TAG_FIN)?)
}

fn fin_sig_with<R: RngCore + CryptoRng>(
    signer: &CertSigner,
    h: &[u8; 32],
    ctx: &SecurityContext,
    rng: &mut R,
) -> Result<String, FullError> {
    Ok(to_hex(&signer.sign(&fin_input(h, ctx)?, rng)?))
}

#[cfg(test)]
fn fin_sig(sk: &SigningKey, h: &[u8; 32], ctx: &SecurityContext) -> Result<String, FullError> {
    fin_sig_with(&ed25519_signer(sk), h, ctx, &mut rand::rngs::OsRng)
}

fn check_identity(
    c: &IdentityCert,
    kind: IdentityKind,
    trust: &TrustStore,
    now: u64,
) -> Result<(), FullError> {
    if c.kind != kind {
        return Err(FullError::WrongKind);
    }
    Ok(trust.check_identity_cert(c, now)?)
}

/// Shape of the delegation, before any signature work: exactly one token (v1 is single hop;
/// multi-hop would need the intermediate certs) that does not delegate to its own issuer.
fn check_delegation_shape(tokens: &[DelegationToken]) -> Result<(), FullError> {
    match tokens {
        [] => Err(FullError::NoDelegation),
        [t] if t.to == t.from => Err(FullError::SelfDelegation),
        [_] => Ok(()),
        _ => Err(FullError::MultiHopDelegation),
    }
}

/// user -> agent: the single token is issued by the user, unexpired, signed by the user key,
/// and names the presenting agent.
fn check_delegation(
    token: &DelegationToken,
    user: &IdentityCert,
    agent_id: &str,
    now: u64,
) -> Result<(), FullError> {
    if token.from != user.id {
        return Err(FullError::BrokenChain);
    }
    if now >= token.exp {
        return Err(FullError::DelegationExpired);
    }
    token
        .verify_with(&user.verifying_key()?)
        .map_err(|_| FullError::BadDelegationSig)?;
    if token.to != agent_id {
        return Err(FullError::WrongDelegate);
    }
    Ok(())
}

/// The delegation step-up (spec-pq §5.2); `fh.delegation` is one token the user issued to the agent
/// (checked before). The message is rebuilt from the handshake values, never parsed.
fn check_deleg_stepup(
    fh: &FullHello,
    server_id: &str,
    now: u64,
    required: bool,
    contract: Option<&dyn ContractVerifier>,
) -> Result<(), FullError> {
    let Some(d) = &fh.deleg_stepup else {
        return if required {
            Err(FullError::StepUpRequired)
        } else {
            Ok(())
        };
    };
    let wallet = fh.user_cert.wallet.as_deref().ok_or(FullError::NoWallet)?;
    let account = Account::parse(wallet)?;
    if d.issued_at > now || d.issued_at >= fh.delegation[0].exp {
        return Err(FullError::BadStepUp);
    }
    let msg = delegation_message(
        &account,
        server_id,
        &fh.lite.nc,
        &fh.delegation[0],
        d.issued_at,
    )
    // a scope name the statement cannot carry, or a time past year 9999: no message to verify
    .map_err(|_| FullError::BadStepUp)?;
    let sig = from_hex(&d.sig).map_err(|_| FullError::BadStepUp)?;
    verify_delegation_message(&account, msg.as_bytes(), &d.typ, &sig, contract)
        .map_err(|_| FullError::BadStepUp)
}

/// Client: build the hello (FULL only; a LITE downgrade is not offered).
pub fn full_client_hello<R: RngCore + CryptoRng>(
    agent_cert: IdentityCert,
    user_cert: IdentityCert,
    delegation: Vec<DelegationToken>,
    rng: &mut R,
) -> (FullHello, StaticSecret) {
    let (lite, secret) = client_hello(vec![Tier::Full], rng);
    (
        FullHello {
            lite,
            agent_cert,
            user_cert,
            delegation,
            deleg_stepup: None,
        },
        secret,
    )
}

/// [`full_client_hello`] that also offers `x25519-mlkem768`. The caller keeps the seed for
/// [`full_finish_with_kem`] and drops it after.
pub fn full_client_hello_hybrid<R: RngCore + CryptoRng>(
    agent_cert: IdentityCert,
    user_cert: IdentityCert,
    delegation: Vec<DelegationToken>,
    rng: &mut R,
) -> (FullHello, StaticSecret, KemSeed) {
    let (lite, secret, seed) = client_hello_hybrid(vec![Tier::Full], rng);
    (
        FullHello {
            lite,
            agent_cert,
            user_cert,
            delegation,
            deleg_stepup: None,
        },
        secret,
        seed,
    )
}

/// Server state between `full_respond` and `full_accept_finish`.
#[derive(Debug)]
pub struct PendingFull {
    session: crate::lite::session::Session,
    h: [u8; 32],
    agent_key: VerifyingKey,
    user_id: String,
    agent_id: String,
    wallet: Option<String>,
    delegation: Vec<String>,
    scopes: Vec<Vec<String>>,
}

/// Server: check agent and user certs and the delegation chain, then answer the hello.
/// Delegation is single-hop (user -> agent) in v1; multi-hop needs intermediate certs
/// (documented limit).
///
/// # Errors
/// In this order: the cheap checks, [`FullError::Lite`] for an unsupported version, no FULL
/// tier offered or a badly formatted nonce or key; [`FullError::NoDelegation`],
/// [`FullError::SelfDelegation`], [`FullError::MultiHopDelegation`]; the agent certificate,
/// then the user certificate: [`FullError::WrongKind`], or `Lite(Core(_))` with
/// `UnknownIssuer`, `Hex`, `BadKey`, `SelfSigned`, `BadSignature`, `IdMismatch`, `Expired`,
/// `NotYetValid` or `Revoked`; [`FullError::SelfDelegation`] if the agent key shares a component
/// key with the user key; the token: [`FullError::BrokenChain`],
/// [`FullError::DelegationExpired`], [`FullError::BadDelegationSig`],
/// [`FullError::WrongDelegate`]; last, `Lite(Core(WeakSecret))` for a degenerate shared
/// secret.
#[allow(clippy::too_many_arguments)] // LITE `respond` already takes 6; identity adds the trust store and time
pub fn full_respond<R: RngCore + CryptoRng>(
    fh: &FullHello,
    cert: &CapabilityCert,
    sk_server: &SigningKey,
    tool_records: Vec<ToolRecord>,
    server_identity: &IdentityCert,
    trust: &TrustStore,
    now: u64,
    rng: &mut R,
) -> Result<(FullServerHello, PendingFull), FullError> {
    full_respond_with_signer(
        fh,
        cert,
        &ed25519_signer(sk_server),
        tool_records,
        server_identity,
        trust,
        now,
        false,
        None,
        rng,
    )
}

/// [`full_respond`] with the server's cert key of either algorithm: `sig_s` is made with
/// `signer`'s algorithm. The delegation is checked under the user cert's algorithm and `sig_c`
/// is later checked under the agent cert's. A signer whose algorithm differs from `cert`'s is
/// not checked here: its `sig_s` fails at the client.
///
/// Delegation step-up (spec-pq §5.2), after the token checks: a present `deleg_stepup` is always
/// verified; with `require_deleg_stepup`, an absent one is [`FullError::StepUpRequired`].
/// `contract` answers EIP-1271 signatures (`None`: `eip1271` fails as `BadStepUp`).
///
/// # Errors
/// Those of [`full_respond`], and `Lite(Core(BadSignature))` if composite signing gives up;
/// after the token checks [`FullError::StepUpRequired`], [`FullError::NoWallet`] (a step-up, but
/// no `wallet` in the user certificate) and [`FullError::BadStepUp`] (`issued_at` after `now` or
/// not before the token `exp`, an unknown or misfit `type`, or a signature that does not verify
/// over the rebuilt message).
#[allow(clippy::too_many_arguments)] // `full_respond` with a signer in place of the key, plus the step-up policy
pub fn full_respond_with_signer<R: RngCore + CryptoRng>(
    fh: &FullHello,
    cert: &CapabilityCert,
    signer: &CertSigner,
    tool_records: Vec<ToolRecord>,
    server_identity: &IdentityCert,
    trust: &TrustStore,
    now: u64,
    require_deleg_stepup: bool,
    contract: Option<&dyn ContractVerifier>,
    rng: &mut R,
) -> Result<(FullServerHello, PendingFull), FullError> {
    // cheap checks first (version, tier, hello format, delegation shape), then signatures
    let tier = select_tier(&fh.lite, &[Tier::Full])?;
    check_hello_format(&fh.lite)?;
    check_delegation_shape(&fh.delegation)?;
    check_identity(&fh.agent_cert, IdentityKind::Agent, trust, now)?;
    check_identity(&fh.user_cert, IdentityKind::User, trust, now)?;
    // an agent key sharing a component with the user's key is a self-delegation the id check
    // cannot see (RFC 10073 forbids component reuse)
    if fh
        .agent_cert
        .verifying_key()?
        .shares_component(&fh.user_cert.verifying_key()?)
    {
        return Err(FullError::SelfDelegation);
    }
    check_delegation(&fh.delegation[0], &fh.user_cert, &fh.agent_cert.id, now)?;
    check_deleg_stepup(fh, &cert.server_id, now, require_deleg_stepup, contract)?;
    let ext = ext_hash(fh, server_identity)?;
    let (lite, mut session, h) =
        respond_core_with_signer(&fh.lite, tier, Some(&ext), cert, signer, tool_records, rng)?;
    let sh = FullServerHello {
        lite,
        server_identity: server_identity.clone(),
    };
    session.lower_not_after(session_end(fh, server_identity));
    let pending = PendingFull {
        h,
        agent_key: fh.agent_cert.verifying_key()?,
        user_id: fh.user_cert.id.clone(),
        agent_id: fh.agent_cert.id.clone(),
        wallet: fh.user_cert.wallet.clone(),
        delegation: delegation_hashes(&fh.delegation)?,
        scopes: fh.delegation.iter().map(|t| t.scope.clone()).collect(),
        session,
    };
    Ok((sh, pending))
}

/// Server: check sig_c and that the context matches the handshake.
///
/// # Errors
/// [`FullError::BadFinish`] if `sig_c` is malformed or does not verify under the agent cert's
/// key and algorithm (a wrong-length signature included);
/// [`FullError::CtxMismatch`] if the session id, user id, agent id or delegation hashes
/// differ from the handshake's (the declared risk is not compared; `sig_c` covers it).
pub fn full_accept_finish(p: PendingFull, fin: &Finish) -> Result<FullSession, FullError> {
    let sig = from_hex(&fin.sig_c).map_err(|_| FullError::BadFinish)?;
    p.agent_key
        .verify(&fin_input(&p.h, &fin.ctx)?, &sig)
        .map_err(|_| FullError::BadFinish)?;
    let c = &fin.ctx;
    if c.sid != p.session.sid()
        || c.user_id != p.user_id
        || c.agent_id != p.agent_id
        || c.delegation != p.delegation
    {
        return Err(FullError::CtxMismatch);
    }
    let mut session = FullSession::new(p.session, fin.ctx.clone(), p.scopes);
    session.set_wallet(p.wallet.as_deref())?;
    Ok(session)
}

/// Client: LITE checks, server identity, then build the finish message.
///
/// # Errors
/// [`FullError::Lite`] for any failure of the LITE checks (certificate, server id,
/// capabilities, tier offered, transcript signature, tool records); [`FullError::NotFull`]
/// if the server chose LITE although the hello also offered it (a hello offering only FULL
/// gets `Lite(TierNotOffered)` instead); [`FullError::WrongKind`] or a wrapped core error for the
/// server identity certificate, including one that does not match the capability certificate.
/// A hybrid reply needs [`full_finish_with_kem`].
#[allow(clippy::too_many_arguments)] // LITE `finish` already takes 7; FULL adds the agent key and risk
pub fn full_finish(
    fh: &FullHello,
    client_secret: &StaticSecret,
    sh: &FullServerHello,
    trust: &TrustStore,
    expected_server_id: &str,
    advertised_caps: &[String],
    sk_agent: &SigningKey,
    risk: Risk,
    now: u64,
) -> Result<(Finish, FullSession), FullError> {
    full_finish_with_kem(
        fh,
        client_secret,
        None,
        sh,
        trust,
        expected_server_id,
        advertised_caps,
        sk_agent,
        risk,
        now,
    )
}

/// [`full_finish`] with the KEM seed of [`full_client_hello_hybrid`] (`None` for a classical
/// hello). sig_s and sig_c cover the transcript with the hybrid `kem` and `ct`.
///
/// # Errors
/// Those of [`full_finish`] and of `lite::handshake::finish_with_kem` (`BadKemOffer`,
/// `KemNotOffered`, `Core(BadCt)`, and `Malformed("kem seed missing")` for a hybrid reply with
/// no seed), all as [`FullError::Lite`].
#[allow(clippy::too_many_arguments)] // `full_finish` plus the seed
pub fn full_finish_with_kem(
    fh: &FullHello,
    client_secret: &StaticSecret,
    kem_seed: Option<&KemSeed>,
    sh: &FullServerHello,
    trust: &TrustStore,
    expected_server_id: &str,
    advertised_caps: &[String],
    sk_agent: &SigningKey,
    risk: Risk,
    now: u64,
) -> Result<(Finish, FullSession), FullError> {
    // an Ed25519 signer never draws from the rng
    full_finish_with_signer(
        fh,
        client_secret,
        kem_seed,
        sh,
        trust,
        expected_server_id,
        advertised_caps,
        &ed25519_signer(sk_agent),
        risk,
        now,
        &mut rand::rngs::OsRng,
    )
}

/// [`full_finish_with_kem`] with the agent's cert key of either algorithm: `sig_c` is made with
/// `signer`'s algorithm and the server checks it under the agent cert's. A signer whose algorithm
/// differs from the agent cert's is not checked here: its `sig_c` fails at the server
/// ([`FullError::BadFinish`]).
///
/// # Errors
/// Those of [`full_finish_with_kem`], and `Lite(Core(BadSignature))` if composite signing gives up.
#[allow(clippy::too_many_arguments)] // `full_finish_with_kem` with a signer and an rng
pub fn full_finish_with_signer<R: RngCore + CryptoRng>(
    fh: &FullHello,
    client_secret: &StaticSecret,
    kem_seed: Option<&KemSeed>,
    sh: &FullServerHello,
    trust: &TrustStore,
    expected_server_id: &str,
    advertised_caps: &[String],
    signer: &CertSigner,
    risk: Risk,
    now: u64,
    rng: &mut R,
) -> Result<(Finish, FullSession), FullError> {
    // FULL transcripts carry ext; a LITE-tier reply is verified as LITE and then refused below
    let ext = if sh.lite.tier == Tier::Full {
        Some(ext_hash(fh, &sh.server_identity)?)
    } else {
        None
    };
    let (mut session, h) = finish_core(
        &fh.lite,
        client_secret,
        kem_seed,
        &sh.lite,
        trust,
        expected_server_id,
        advertised_caps,
        now,
        ext.as_ref(),
    )?;
    if sh.lite.tier != Tier::Full {
        return Err(FullError::NotFull);
    }
    check_identity(&sh.server_identity, IdentityKind::Server, trust, now)?;
    if sh.server_identity.id != sh.lite.cert.server_id || sh.server_identity.pk != sh.lite.cert.pk {
        return Err(CoreError::ServerMismatch.into());
    }
    session.lower_not_after(session_end(fh, &sh.server_identity));
    let ctx = SecurityContext {
        sid: session.sid().to_owned(),
        user_id: fh.user_cert.id.clone(),
        agent_id: fh.agent_cert.id.clone(),
        delegation: delegation_hashes(&fh.delegation)?,
        risk,
    };
    let fin = Finish {
        sig_c: fin_sig_with(signer, &h, &ctx, rng)?,
        ctx: ctx.clone(),
    };
    let scopes = fh.delegation.iter().map(|t| t.scope.clone()).collect();
    Ok((fin, FullSession::new(session, ctx, scopes)))
}

#[cfg(test)]
pub(crate) mod fixtures {
    use super::*;
    use crate::lite::handshake::fixtures::{world, World};
    use crate::lite::handshake::{sig_input, transcript_hash};
    use rand::rngs::OsRng;
    use tmcp_core::canon::id_of;

    pub use crate::lite::handshake::fixtures::{key, NOW};

    pub struct Env {
        pub w: World,
        pub reg: SigningKey,
        pub user: SigningKey,
        pub agent: SigningKey,
        pub user_cert: IdentityCert,
        pub agent_cert: IdentityCert,
        pub server_identity: IdentityCert,
        pub token: DelegationToken,
    }

    pub fn id_cert(reg: &SigningKey, sk: &SigningKey, kind: IdentityKind) -> IdentityCert {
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

    pub fn token(
        from: &SigningKey,
        to: &IdentityCert,
        scope: &[&str],
        exp: u64,
    ) -> DelegationToken {
        let mut t = DelegationToken {
            from: id_of(&from.verifying_key().to_bytes()),
            to: to.id.clone(),
            scope: scope.iter().map(|s| s.to_string()).collect(),
            exp,
            sig: String::new(),
        };
        t.sign(from).unwrap();
        t
    }

    pub fn env() -> Env {
        let mut w = world();
        let (reg, user, agent) = (key(3), key(4), key(5));
        w.trust.add_registry("reg", reg.verifying_key().to_bytes());
        let user_cert = id_cert(&reg, &user, IdentityKind::User);
        let agent_cert = id_cert(&reg, &agent, IdentityKind::Agent);
        let server_identity = id_cert(&reg, &w.srv, IdentityKind::Server);
        let token = token(&user, &agent_cert, &["echo"], 200);
        Env {
            w,
            reg,
            user,
            agent,
            user_cert,
            agent_cert,
            server_identity,
            token,
        }
    }

    pub fn hello(e: &Env) -> (FullHello, StaticSecret) {
        full_client_hello(
            e.agent_cert.clone(),
            e.user_cert.clone(),
            vec![e.token.clone()],
            &mut OsRng,
        )
    }

    pub fn server(e: &Env, fh: &FullHello) -> Result<(FullServerHello, PendingFull), FullError> {
        full_respond(
            fh,
            &e.w.cert,
            &e.w.srv,
            e.w.records.clone(),
            &e.server_identity,
            &e.w.trust,
            NOW,
            &mut OsRng,
        )
    }

    pub fn client(
        e: &Env,
        fh: &FullHello,
        secret: &StaticSecret,
        sh: &FullServerHello,
    ) -> Result<(Finish, FullSession), FullError> {
        full_finish(
            fh,
            secret,
            sh,
            &e.w.trust,
            &e.w.cert.server_id,
            &["tools".into()],
            &e.agent,
            Risk::Low,
            NOW,
        )
    }

    /// h of a FULL handshake, recomputed from the messages.
    pub fn bind(fh: &FullHello, sh: &FullServerHello) -> [u8; 32] {
        let ext = ext_hash(fh, &sh.server_identity).unwrap();
        transcript_hash(
            &fh.lite,
            sh.lite.tier,
            &sh.lite.ns,
            &sh.lite.epk_s,
            &sh.lite.cert,
            &sh.lite.tool_records,
            Some(&ext),
            None,
        )
        .unwrap()
    }

    /// Re-sign sig_s with the server key over the transcript of the (modified) messages, so a
    /// test can isolate the check that fires after sig_s.
    pub fn resign_s(e: &Env, fh: &FullHello, sh: &mut FullServerHello) {
        let h = bind(fh, sh);
        sh.lite.sig_s = to_hex(&crypto::sign(&e.w.srv, &sig_input(&h).unwrap()));
    }

    pub fn full_pair() -> (FullSession, FullSession) {
        let e = env();
        let (fh, secret) = hello(&e);
        let (sh, pending) = server(&e, &fh).unwrap();
        let (fin, c) = client(&e, &fh, &secret, &sh).unwrap();
        let s = full_accept_finish(pending, &fin).unwrap();
        (c, s)
    }
}

#[cfg(test)]
mod tests {
    use super::fixtures::*;
    use super::*;
    use crate::lite::session::LiteError;
    use rand::rngs::OsRng;

    fn err<T>(r: Result<T, FullError>) -> FullError {
        r.err().expect("expected an error")
    }

    fn resign(c: &mut IdentityCert, reg: &SigningKey) {
        c.sign(reg).unwrap();
    }

    #[test]
    fn full_handshake_and_messages() {
        let (mut c, mut s) = full_pair();
        assert_eq!(c.ctx(), s.ctx());
        assert_eq!(c.lite().sid(), s.lite().sid());
        let m = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo"}});
        let b = c.seal(&m, NOW, &mut OsRng).unwrap();
        assert_eq!(s.open(&b, NOW).unwrap(), m);
        s.check_scope("echo").unwrap();
    }

    #[test]
    fn wire_roundtrip_and_duplicate_keys() {
        let e = env();
        let (fh, secret) = hello(&e);
        let bytes = canon(&serde_json::to_value(&fh).unwrap()).unwrap();
        let fh2 = FullHello::parse(&bytes).unwrap();
        assert_eq!(fh2, fh);
        let (sh, pending) = server(&e, &fh2).unwrap();
        let sh2 =
            FullServerHello::parse(&canon(&serde_json::to_value(&sh).unwrap()).unwrap()).unwrap();
        let (fin, _) = client(&e, &fh, &secret, &sh2).unwrap();
        let fin2 = Finish::parse(&canon(&serde_json::to_value(&fin).unwrap()).unwrap()).unwrap();
        full_accept_finish(pending, &fin2).unwrap();
        assert_eq!(
            err(FullHello::parse(br#"{"lite":1,"lite":2}"#)),
            FullError::Lite(LiteError::Malformed("duplicate key"))
        );
        assert!(Finish::parse(b"{}").is_err());
        assert!(Finish::parse(b"nope").is_err());
    }

    #[test]
    fn unregistered_agent_rejected() {
        let e = env();
        let rogue = key(9);
        let mut cert = id_cert(&e.reg, &e.agent, IdentityKind::Agent);
        cert.registry = "unknown".into();
        resign(&mut cert, &rogue);
        let (mut fh, _) = hello(&e);
        fh.agent_cert = cert;
        assert_eq!(
            err(server(&e, &fh)),
            FullError::Lite(LiteError::Core(CoreError::UnknownIssuer))
        );
    }

    #[test]
    fn wrong_kind_rejected() {
        let e = env();
        let (mut fh, _) = hello(&e);
        fh.agent_cert = id_cert(&e.reg, &e.agent, IdentityKind::Tool);
        assert_eq!(err(server(&e, &fh)), FullError::WrongKind);
        let (mut fh, _) = hello(&e);
        fh.user_cert = id_cert(&e.reg, &e.user, IdentityKind::Agent);
        assert_eq!(err(server(&e, &fh)), FullError::WrongKind);
    }

    #[test]
    fn agent_id_not_id_of_pk_rejected() {
        let e = env();
        let (mut fh, _) = hello(&e);
        fh.agent_cert.id = "00".repeat(16);
        resign(&mut fh.agent_cert, &e.reg);
        assert_eq!(
            err(server(&e, &fh)),
            FullError::Lite(LiteError::Core(CoreError::IdMismatch))
        );
    }

    #[test]
    fn revoked_and_expired_identity_rejected() {
        let mut e = env();
        e.w.trust.revoke(&e.agent_cert.id);
        let (fh, _) = hello(&e);
        assert_eq!(
            err(server(&e, &fh)),
            FullError::Lite(LiteError::Core(CoreError::Revoked))
        );
        let mut e = env();
        e.w.trust.revoke(&e.user_cert.id);
        let (fh, _) = hello(&e);
        assert_eq!(
            err(server(&e, &fh)),
            FullError::Lite(LiteError::Core(CoreError::Revoked))
        );
        let e = env();
        let (mut fh, _) = hello(&e);
        fh.agent_cert.expires_at = NOW;
        resign(&mut fh.agent_cert, &e.reg);
        assert_eq!(
            err(server(&e, &fh)),
            FullError::Lite(LiteError::Core(CoreError::Expired))
        );
    }

    #[test]
    fn tampered_identity_cert_rejected() {
        let e = env();
        let (mut fh, _) = hello(&e);
        fh.agent_cert.expires_at += 1;
        assert_eq!(
            err(server(&e, &fh)),
            FullError::Lite(LiteError::Core(CoreError::BadSignature))
        );
    }

    #[test]
    fn bad_sig_c_rejected() {
        let e = env();
        let (fh, secret) = hello(&e);
        let (sh, pending) = server(&e, &fh).unwrap();
        let (mut fin, _) = client(&e, &fh, &secret, &sh).unwrap();
        let mut sig = from_hex(&fin.sig_c).unwrap();
        sig[0] ^= 1;
        fin.sig_c = to_hex(&sig);
        assert_eq!(err(full_accept_finish(pending, &fin)), FullError::BadFinish);
        let (_, pending) = server(&e, &fh).unwrap();
        fin.sig_c = "zz".into();
        assert_eq!(err(full_accept_finish(pending, &fin)), FullError::BadFinish);
    }

    #[test]
    fn sig_c_by_another_agent_rejected() {
        let e = env();
        let (fh, secret) = hello(&e);
        let (sh, pending) = server(&e, &fh).unwrap();
        let (mut fin, _) = client(&e, &fh, &secret, &sh).unwrap();
        let b = bind(&fh, &sh);
        fin.sig_c = fin_sig(&key(77), &b, &fin.ctx).unwrap();
        assert_eq!(err(full_accept_finish(pending, &fin)), FullError::BadFinish);
    }

    #[test]
    fn sig_c_does_not_cover_another_session() {
        let e = env();
        let (fh, secret) = hello(&e);
        let (sh, _) = server(&e, &fh).unwrap();
        let (fin, _) = client(&e, &fh, &secret, &sh).unwrap();
        // the same finish replayed into a second handshake of the same peers
        let (fh2, _) = hello(&e);
        let (_, pending2) = server(&e, &fh2).unwrap();
        let r = full_accept_finish(pending2, &fin);
        assert_eq!(err(r), FullError::BadFinish);
    }

    #[test]
    fn expired_delegation_rejected() {
        let e = env();
        let (mut fh, _) = hello(&e);
        fh.delegation = vec![token(&e.user, &e.agent_cert, &["echo"], NOW)];
        assert_eq!(err(server(&e, &fh)), FullError::DelegationExpired);
    }

    #[test]
    fn no_or_forged_delegation_rejected() {
        let e = env();
        let (mut fh, _) = hello(&e);
        fh.delegation = vec![];
        assert_eq!(err(server(&e, &fh)), FullError::NoDelegation);
        // signed by the agent itself instead of the user
        let (mut fh, _) = hello(&e);
        let mut t = e.token.clone();
        t.sign(&e.agent).unwrap();
        fh.delegation = vec![t];
        assert_eq!(err(server(&e, &fh)), FullError::BadDelegationSig);
        // token not from the user at all
        let (mut fh, _) = hello(&e);
        let a2 = id_cert(&e.reg, &key(6), IdentityKind::Agent);
        fh.delegation = vec![token(&e.agent, &a2, &["echo"], 200)];
        assert_eq!(err(server(&e, &fh)), FullError::BrokenChain);
    }

    #[test]
    fn scope_without_tool_denied_per_call() {
        let e = env();
        let (mut fh, secret) = hello(&e);
        fh.delegation = vec![token(&e.user, &e.agent_cert, &["other"], 200)];
        let (sh, pending) = server(&e, &fh).unwrap();
        let (fin, c) = client(&e, &fh, &secret, &sh).unwrap();
        let s = full_accept_finish(pending, &fin).unwrap();
        assert_eq!(s.check_scope("echo"), Err(FullError::ScopeDenied));
        assert_eq!(c.check_scope("echo"), Err(FullError::ScopeDenied));
        s.check_scope("other").unwrap();
    }

    #[test]
    fn star_scope_is_a_literal_and_grants_no_tool() {
        let e = env();
        let (mut fh, secret) = hello(&e);
        fh.delegation = vec![token(&e.user, &e.agent_cert, &["*"], 200)];
        let (sh, pending) = server(&e, &fh).unwrap();
        let (fin, c) = client(&e, &fh, &secret, &sh).unwrap();
        let s = full_accept_finish(pending, &fin).unwrap();
        for side in [&s, &c] {
            for tool in ["echo", "any", ""] {
                assert_eq!(
                    side.check_scope(tool),
                    Err(FullError::ScopeDenied),
                    "{tool:?}"
                );
            }
            side.check_scope("*").unwrap(); // only a tool literally named "*"
        }
    }

    #[test]
    fn two_token_chain_with_a_foreign_hop_rejected() {
        let e = env();
        let other = key(8);
        let b_cert = id_cert(&e.reg, &other, IdentityKind::Agent);
        let (mut fh, _) = hello(&e);
        // U -> B, then C -> A where C is not B
        fh.delegation = vec![
            token(&e.user, &b_cert, &["echo"], 200),
            token(&key(10), &e.agent_cert, &["echo"], 200),
        ];
        assert_eq!(err(server(&e, &fh)), FullError::MultiHopDelegation);
    }

    #[test]
    fn multi_hop_without_delegator_cert_rejected() {
        let e = env();
        let b = key(8);
        let b_cert = id_cert(&e.reg, &b, IdentityKind::Agent);
        let (mut fh, _) = hello(&e);
        fh.delegation = vec![
            token(&e.user, &b_cert, &["echo"], 200),
            token(&b, &e.agent_cert, &["echo"], 200),
        ];
        assert_eq!(err(server(&e, &fh)), FullError::MultiHopDelegation);
    }

    #[test]
    fn delegation_to_another_agent_rejected() {
        let e = env();
        let a2 = id_cert(&e.reg, &key(6), IdentityKind::Agent);
        let (mut fh, _) = hello(&e);
        // agent A presents the token the user issued to A2
        fh.delegation = vec![token(&e.user, &a2, &["echo"], 200)];
        assert_eq!(err(server(&e, &fh)), FullError::WrongDelegate);
    }

    #[test]
    fn ctx_field_mismatch_rejected() {
        let e = env();
        type Mutate = fn(&mut SecurityContext);
        let muts: [Mutate; 4] = [
            |c| c.sid.push('0'),
            |c| c.user_id = "00".repeat(16),
            |c| c.agent_id = "00".repeat(16),
            |c| c.delegation = vec!["00".repeat(32)],
        ];
        for (i, f) in muts.iter().enumerate() {
            let (fh, secret) = hello(&e);
            let (sh, pending) = server(&e, &fh).unwrap();
            let (mut fin, _) = client(&e, &fh, &secret, &sh).unwrap();
            f(&mut fin.ctx);
            // validly signed by the real agent: only the context check can fire
            let b = bind(&fh, &sh);
            fin.sig_c = fin_sig(&e.agent, &b, &fin.ctx).unwrap();
            assert_eq!(
                err(full_accept_finish(pending, &fin)),
                FullError::CtxMismatch,
                "mutation {i}"
            );
        }
    }

    #[test]
    fn ctx_changed_after_signing_rejected() {
        let e = env();
        let (fh, secret) = hello(&e);
        let (sh, pending) = server(&e, &fh).unwrap();
        let (mut fin, _) = client(&e, &fh, &secret, &sh).unwrap();
        fin.ctx.risk = Risk::High;
        assert_eq!(err(full_accept_finish(pending, &fin)), FullError::BadFinish);
    }

    #[test]
    fn client_rejects_bad_server_identity() {
        let e = env();
        let (fh, secret) = hello(&e);
        let (sh, _) = server(&e, &fh).unwrap();
        // wrong kind
        let mut bad = sh.clone();
        bad.server_identity = id_cert(&e.reg, &e.w.srv, IdentityKind::Agent);
        resign_s(&e, &fh, &mut bad);
        assert_eq!(err(client(&e, &fh, &secret, &bad)), FullError::WrongKind);
        // identity of another key
        let mut bad = sh.clone();
        bad.server_identity = id_cert(&e.reg, &key(11), IdentityKind::Server);
        resign_s(&e, &fh, &mut bad);
        assert_eq!(
            err(client(&e, &fh, &secret, &bad)),
            FullError::Lite(LiteError::Core(CoreError::ServerMismatch))
        );
        // revoked
        let mut e2 = env();
        e2.w.trust.revoke(&e2.server_identity.id);
        assert_eq!(
            err(client(&e2, &fh, &secret, &sh)),
            // the server id is revoked, so the LITE cert check fires first
            FullError::Lite(LiteError::Core(CoreError::Revoked))
        );
    }

    #[test]
    fn client_runs_lite_checks_and_tier() {
        let e = env();
        let (fh, secret) = hello(&e);
        let (mut sh, _) = server(&e, &fh).unwrap();
        sh.lite.ns = "00".repeat(16);
        assert!(client(&e, &fh, &secret, &sh).is_err());
        // a LITE-only hello gets no FULL server
        let (mut fh, _) = hello(&e);
        fh.lite.tiers_offered = vec![Tier::Lite];
        assert_eq!(
            err(server(&e, &fh)),
            FullError::Lite(LiteError::NoCommonTier)
        );
    }
}

#[cfg(test)]
mod edge_tests {
    use super::fixtures::*;
    use super::*;
    use crate::lite::session::LiteError;
    use rand::rngs::OsRng;
    use serde_json::Value;

    fn err<T>(r: Result<T, FullError>) -> FullError {
        r.err().expect("expected an error")
    }

    /// Full run with a custom hello; returns the server session.
    fn run(e: &Env, fh: &FullHello, secret: &StaticSecret) -> Result<FullSession, FullError> {
        let (sh, pending) = server(e, fh)?;
        let (fin, _) = client(e, fh, secret, &sh)?;
        full_accept_finish(pending, &fin)
    }

    // --- identity certs ---

    #[test]
    fn a2_presenting_the_u_to_a_token_rejected() {
        let e = env();
        let a2 = key(6);
        let (mut fh, _) = hello(&e);
        fh.agent_cert = id_cert(&e.reg, &a2, IdentityKind::Agent);
        // delegation is still the fixture token U -> A
        assert_eq!(err(server(&e, &fh)), FullError::WrongDelegate);
    }

    #[test]
    fn swapped_user_and_agent_certs_rejected() {
        let e = env();
        let (mut fh, _) = hello(&e);
        std::mem::swap(&mut fh.agent_cert, &mut fh.user_cert);
        assert_eq!(err(server(&e, &fh)), FullError::WrongKind);
        // user cert re-issued with kind=agent, agent cert with kind=user
        let (mut fh, _) = hello(&e);
        fh.user_cert = id_cert(&e.reg, &e.user, IdentityKind::Agent);
        fh.agent_cert = id_cert(&e.reg, &e.agent, IdentityKind::User);
        assert_eq!(err(server(&e, &fh)), FullError::WrongKind);
        // server-kind cert in the user slot
        let (mut fh, _) = hello(&e);
        fh.user_cert = id_cert(&e.reg, &e.user, IdentityKind::Server);
        assert_eq!(err(server(&e, &fh)), FullError::WrongKind);
    }

    #[test]
    fn agent_cert_signed_by_non_registry_key_rejected() {
        let e = env();
        let (mut fh, _) = hello(&e);
        // claims registry "reg" but is signed by the LITE capability CA key
        fh.agent_cert.sign(&key(1)).unwrap();
        assert_eq!(
            err(server(&e, &fh)),
            FullError::Lite(LiteError::Core(CoreError::BadSignature))
        );
    }

    /// ADR-025: the capability issuer "ca" is not an identity registry.
    #[test]
    fn capability_issuer_cannot_mint_identity_certs() {
        let e = env();
        let mut cert = id_cert(&e.reg, &e.agent, IdentityKind::Agent);
        cert.registry = "ca".into();
        cert.sign(&key(1)).unwrap();
        let (mut fh, _) = hello(&e);
        fh.agent_cert = cert;
        assert_eq!(
            err(server(&e, &fh)),
            FullError::Lite(LiteError::Core(CoreError::UnknownIssuer))
        );
    }

    #[test]
    fn user_cert_validity_boundaries() {
        let e = env();
        // expires exactly now -> expired
        let (mut fh, _) = hello(&e);
        fh.user_cert.expires_at = NOW;
        fh.user_cert.sign(&e.reg).unwrap();
        assert_eq!(
            err(server(&e, &fh)),
            FullError::Lite(LiteError::Core(CoreError::Expired))
        );
        // one second later -> valid
        let (mut fh, secret) = hello(&e);
        fh.user_cert.expires_at = NOW + 1;
        fh.user_cert.sign(&e.reg).unwrap();
        run(&e, &fh, &secret).unwrap();
        // not yet valid
        let (mut fh, _) = hello(&e);
        fh.user_cert.issued_at = NOW + 1;
        fh.user_cert.sign(&e.reg).unwrap();
        assert_eq!(
            err(server(&e, &fh)),
            FullError::Lite(LiteError::Core(CoreError::NotYetValid))
        );
        // issued exactly now -> valid
        let (mut fh, secret) = hello(&e);
        fh.user_cert.issued_at = NOW;
        fh.user_cert.sign(&e.reg).unwrap();
        run(&e, &fh, &secret).unwrap();
    }

    #[test]
    fn revoked_user_only_rejected_unrelated_revocation_ignored() {
        let mut e = env();
        e.w.trust.revoke(&e.user_cert.id);
        let (fh, _) = hello(&e);
        assert_eq!(
            err(server(&e, &fh)),
            FullError::Lite(LiteError::Core(CoreError::Revoked))
        );
        let mut e = env();
        e.w.trust.revoke(&"00".repeat(16));
        let (fh, secret) = hello(&e);
        run(&e, &fh, &secret).unwrap();
    }

    #[test]
    fn user_cert_with_empty_pk_rejected() {
        let e = env();
        let (mut fh, _) = hello(&e);
        fh.user_cert.pk = String::new();
        fh.user_cert.sign(&e.reg).unwrap();
        assert!(server(&e, &fh).is_err());
    }

    // --- delegation ---

    #[test]
    fn token_expiry_boundaries() {
        let e = env();
        for (exp, ok) in [(NOW - 1, false), (NOW, false), (NOW + 1, true), (0, false)] {
            let (mut fh, secret) = hello(&e);
            fh.delegation = vec![token(&e.user, &e.agent_cert, &["echo"], exp)];
            let r = run(&e, &fh, &secret);
            if ok {
                r.unwrap();
            } else {
                assert_eq!(err(r), FullError::DelegationExpired, "exp {exp}");
            }
        }
    }

    #[test]
    fn duplicate_u_to_a_tokens_rejected() {
        let e = env();
        let (mut fh, _) = hello(&e);
        fh.delegation = vec![e.token.clone(), e.token.clone()];
        assert_eq!(err(server(&e, &fh)), FullError::MultiHopDelegation);
    }

    #[test]
    fn token_field_tamper_rejected() {
        let e = env();
        type Mutate = fn(&mut DelegationToken);
        let muts: [Mutate; 3] = [
            |t| t.scope = vec!["*".into()],
            |t| t.exp += 1,
            |t| t.sig = String::new(),
        ];
        for (i, f) in muts.iter().enumerate() {
            let (mut fh, _) = hello(&e);
            let mut t = e.token.clone();
            f(&mut t);
            fh.delegation = vec![t];
            assert_eq!(
                err(server(&e, &fh)),
                FullError::BadDelegationSig,
                "mutation {i}"
            );
        }
    }

    #[test]
    fn empty_scope_handshake_ok_but_every_call_denied() {
        let e = env();
        let (mut fh, secret) = hello(&e);
        fh.delegation = vec![token(&e.user, &e.agent_cert, &[], 200)];
        let s = run(&e, &fh, &secret).unwrap();
        for tool in ["echo", "", "*"] {
            assert_eq!(s.check_scope(tool), Err(FullError::ScopeDenied), "{tool:?}");
        }
    }

    #[test]
    fn star_tool_name_is_not_a_wildcard_on_the_call_side() {
        let e = env();
        let (fh, secret) = hello(&e);
        let s = run(&e, &fh, &secret).unwrap();
        assert_eq!(s.check_scope("*"), Err(FullError::ScopeDenied));
    }

    // --- finish / sig_c ---

    /// Records behaviour: risk is chosen by the agent and only bound by sig_c; the server has
    /// no reference value to compare it to in F1. A client/server risk split makes every
    /// later message fail with BadCtx.
    #[test]
    fn agent_signed_other_risk_accepted_then_messages_fail() {
        let e = env();
        let (fh, secret) = hello(&e);
        let (sh, pending) = server(&e, &fh).unwrap();
        let (mut fin, mut c) = client(&e, &fh, &secret, &sh).unwrap();
        fin.ctx.risk = Risk::High;
        let b = bind(&fh, &sh);
        fin.sig_c = fin_sig(&e.agent, &b, &fin.ctx).unwrap();
        let mut s = full_accept_finish(pending, &fin).unwrap();
        assert_eq!(s.ctx().risk, Risk::High);
        let m = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{}});
        let bytes = c.seal(&m, NOW, &mut OsRng).unwrap();
        assert_eq!(s.open(&bytes, NOW).unwrap_err(), FullError::BadCtx);
    }

    #[test]
    fn sig_c_replay_with_rewritten_sid_rejected() {
        let e = env();
        let (fh, secret) = hello(&e);
        let (sh, _) = server(&e, &fh).unwrap();
        let (fin, _) = client(&e, &fh, &secret, &sh).unwrap();
        let (fh2, secret2) = hello(&e);
        let (sh2, pending2) = server(&e, &fh2).unwrap();
        let (fin2, _) = client(&e, &fh2, &secret2, &sh2).unwrap();
        let mut replay = fin.clone();
        replay.ctx.sid = fin2.ctx.sid.clone();
        assert_eq!(
            err(full_accept_finish(pending2, &replay)),
            FullError::BadFinish
        );
    }

    #[test]
    fn same_hello_answered_twice_finish_does_not_cross() {
        let e = env();
        let (fh, secret) = hello(&e);
        let (sh1, _) = server(&e, &fh).unwrap();
        let (_, pending2) = server(&e, &fh).unwrap();
        let (fin1, _) = client(&e, &fh, &secret, &sh1).unwrap();
        assert_eq!(
            err(full_accept_finish(pending2, &fin1)),
            FullError::BadFinish
        );
    }

    #[test]
    fn sig_c_by_user_key_rejected() {
        let e = env();
        let (fh, secret) = hello(&e);
        let (sh, pending) = server(&e, &fh).unwrap();
        let (mut fin, _) = client(&e, &fh, &secret, &sh).unwrap();
        let b = bind(&fh, &sh);
        fin.sig_c = fin_sig(&e.user, &b, &fin.ctx).unwrap();
        assert_eq!(err(full_accept_finish(pending, &fin)), FullError::BadFinish);
    }

    #[test]
    fn sig_c_bad_lengths_rejected() {
        let e = env();
        let (fh, secret) = hello(&e);
        let (sh, _) = server(&e, &fh).unwrap();
        let (fin, _) = client(&e, &fh, &secret, &sh).unwrap();
        for sig in [
            String::new(),
            "00".repeat(63),
            "00".repeat(65),
            "0".repeat(127),
        ] {
            // a fresh pending of the same hello: sid differs, but the length check comes first
            let (_, pending) = server(&e, &fh).unwrap();
            let mut f = fin.clone();
            f.sig_c = sig;
            assert_eq!(err(full_accept_finish(pending, &f)), FullError::BadFinish);
        }
    }

    /// from_hex is lowercase-only, so an uppercased sig_c does not decode.
    #[test]
    fn uppercase_sig_c_hex_rejected() {
        let e = env();
        let (fh, secret) = hello(&e);
        let (sh, pending) = server(&e, &fh).unwrap();
        let (mut fin, _) = client(&e, &fh, &secret, &sh).unwrap();
        fin.sig_c = fin.sig_c.to_uppercase();
        assert!(matches!(
            full_accept_finish(pending, &fin),
            Err(FullError::BadFinish)
        ));
    }

    fn resigned_ctx_mismatch(e: &Env, f: fn(&mut SecurityContext)) -> FullError {
        let (fh, secret) = hello(e);
        let (sh, pending) = server(e, &fh).unwrap();
        let (mut fin, _) = client(e, &fh, &secret, &sh).unwrap();
        f(&mut fin.ctx);
        // validly signed by the real agent: only the context check can fire
        let b = bind(&fh, &sh);
        fin.sig_c = fin_sig(&e.agent, &b, &fin.ctx).unwrap();
        err(full_accept_finish(pending, &fin))
    }

    #[test]
    fn ctx_uppercase_hex_fields_rejected() {
        let e = env();
        type Mutate = fn(&mut SecurityContext);
        let muts: [Mutate; 4] = [
            |c| c.sid = c.sid.to_uppercase(),
            |c| c.user_id = c.user_id.to_uppercase(),
            |c| c.agent_id = c.agent_id.to_uppercase(),
            |c| c.delegation = c.delegation.iter().map(|d| d.to_uppercase()).collect(),
        ];
        for (i, f) in muts.iter().enumerate() {
            assert_eq!(
                resigned_ctx_mismatch(&e, *f),
                FullError::CtxMismatch,
                "mutation {i}"
            );
        }
    }

    #[test]
    fn ctx_empty_or_duplicated_delegation_rejected() {
        let e = env();
        type Mutate = fn(&mut SecurityContext);
        let muts: [Mutate; 4] = [
            |c| c.delegation.clear(),
            |c| {
                let d = c.delegation[0].clone();
                c.delegation.push(d)
            },
            |c| c.sid.clear(),
            |c| std::mem::swap(&mut c.user_id, &mut c.agent_id),
        ];
        for (i, f) in muts.iter().enumerate() {
            assert_eq!(
                resigned_ctx_mismatch(&e, *f),
                FullError::CtxMismatch,
                "mutation {i}"
            );
        }
    }

    // --- wire parsing of Finish ---

    fn fin_value() -> (PendingFull, Value) {
        let e = env();
        let (fh, secret) = hello(&e);
        let (sh, pending) = server(&e, &fh).unwrap();
        let (fin, _) = client(&e, &fh, &secret, &sh).unwrap();
        (pending, serde_json::to_value(&fin).unwrap())
    }

    #[test]
    fn finish_missing_field_rejected() {
        for k in ["sid", "user_id", "agent_id", "delegation", "risk"] {
            let (_, mut v) = fin_value();
            v["ctx"].as_object_mut().unwrap().remove(k);
            assert_eq!(
                err(Finish::parse(&canon(&v).unwrap())),
                FullError::Lite(LiteError::Malformed("bad handshake message")),
                "{k}"
            );
        }
        for k in ["ctx", "sig_c"] {
            let (_, mut v) = fin_value();
            v.as_object_mut().unwrap().remove(k);
            assert!(Finish::parse(&canon(&v).unwrap()).is_err(), "{k}");
        }
    }

    #[test]
    fn finish_bad_types_rejected() {
        let bad: [(&str, Value); 4] = [
            ("risk", json!("critical")),
            ("risk", json!("LOW")),
            ("sid", json!(null)),
            ("delegation", json!("abc")),
        ];
        for (k, x) in bad {
            let (_, mut v) = fin_value();
            v["ctx"][k] = x;
            assert!(Finish::parse(&canon(&v).unwrap()).is_err(), "{k}");
        }
        for raw in [&b""[..], b"null", b"[]", b"{\"ctx\":null,\"sig_c\":\"\"}"] {
            assert!(Finish::parse(raw).is_err());
        }
    }

    #[test]
    fn finish_duplicate_key_inside_ctx_rejected() {
        let raws: [&[u8]; 2] = [
            br#"{"ctx":{"sid":"a","sid":"b","user_id":"u","agent_id":"g","delegation":[],"risk":"low"},"sig_c":""}"#,
            br#"{"ctx":{"sid":"a","user_id":"u","agent_id":"g","delegation":[],"risk":"low","risk":"high"},"sig_c":""}"#,
        ];
        for raw in raws {
            assert_eq!(
                err(Finish::parse(raw)),
                FullError::Lite(LiteError::Malformed("duplicate key"))
            );
        }
    }

    /// Unknown members are rejected (deny_unknown_fields), in the ctx and at the top level;
    /// the unmodified message is still accepted.
    #[test]
    fn finish_unknown_ctx_field_rejected() {
        let (pending, v) = fin_value();
        let fin = Finish::parse(&canon(&v).unwrap()).unwrap();
        full_accept_finish(pending, &fin).unwrap();
        let bad = FullError::Lite(LiteError::Malformed("bad handshake message"));
        let mut w = v.clone();
        w["ctx"]["role"] = json!("admin");
        assert_eq!(err(Finish::parse(&canon(&w).unwrap())), bad);
        let mut w = v;
        w["extra"] = json!(1);
        assert_eq!(err(Finish::parse(&canon(&w).unwrap())), bad);
    }

    // --- downgrade ---

    #[test]
    fn tampered_lite_tier_in_server_hello_rejected() {
        let e = env();
        let (fh, secret) = hello(&e);
        let (mut sh, _) = server(&e, &fh).unwrap();
        sh.lite.tier = Tier::Lite;
        assert_eq!(
            err(client(&e, &fh, &secret, &sh)),
            FullError::Lite(LiteError::TierNotOffered)
        );
    }

    #[test]
    fn genuine_lite_answer_to_full_hello_rejected() {
        let e = env();
        let (mut fh, secret) = hello(&e);
        fh.lite.tiers_offered = vec![Tier::Full, Tier::Lite];
        let (lite_sh, _) = crate::lite::handshake::respond(
            &fh.lite,
            &e.w.cert,
            &e.w.srv,
            e.w.records.clone(),
            &[Tier::Lite],
            &mut OsRng,
        )
        .unwrap();
        assert_eq!(lite_sh.tier, Tier::Lite);
        let sh = FullServerHello {
            lite: lite_sh,
            server_identity: e.server_identity.clone(),
        };
        assert_eq!(err(client(&e, &fh, &secret, &sh)), FullError::NotFull);
    }

    #[test]
    fn full_finish_requires_the_exact_server_id() {
        let e = env();
        let (fh, secret) = hello(&e);
        let (sh, _) = server(&e, &fh).unwrap();
        let id = e.w.cert.server_id.clone();
        let with = |expected: &str| {
            full_finish(
                &fh,
                &secret,
                &sh,
                &e.w.trust,
                expected,
                &["tools".into()],
                &e.agent,
                Risk::Low,
                NOW,
            )
        };
        assert!(with(&id).is_ok());
        for bad in ["", id.to_uppercase().as_str(), "other"] {
            assert_eq!(err(with(bad)), FullError::Lite(LiteError::ServerIdMismatch));
        }
    }

    #[test]
    fn server_identity_expiry_boundary() {
        let e = env();
        let (fh, secret) = hello(&e);
        let (mut sh, _) = server(&e, &fh).unwrap();
        sh.server_identity.expires_at = NOW;
        sh.server_identity.sign(&e.reg).unwrap();
        resign_s(&e, &fh, &mut sh);
        assert_eq!(
            err(client(&e, &fh, &secret, &sh)),
            FullError::Lite(LiteError::Core(CoreError::Expired))
        );
        sh.server_identity.expires_at = NOW + 1;
        sh.server_identity.sign(&e.reg).unwrap();
        resign_s(&e, &fh, &mut sh);
        client(&e, &fh, &secret, &sh).unwrap();
    }
}

#[cfg(test)]
mod edge_tests_fw1_02 {
    use super::fixtures::*;
    use super::*;
    use crate::lite::handshake::edge_tests_fw1_02::small_order_points;
    use crate::lite::session::LiteError;

    // AC M3: FULL still completes and both sides derive the same keys.
    #[test]
    fn full_handshake_derives_mirrored_keys() {
        let (c, s) = full_pair();
        assert_eq!(c.lite().sid(), s.lite().sid());
        assert_eq!(c.lite().k_send(), s.lite().k_recv());
        assert_eq!(c.lite().k_recv(), s.lite().k_send());
        assert_eq!(c.ctx_hash(), s.ctx_hash());
    }

    // AC m2: a small-order epk_c in a FULL hello -> FullError::Lite(Core(WeakSecret)).
    #[test]
    fn full_small_order_epk_c_rejected_by_server() {
        let e = env();
        for pt in small_order_points() {
            let (mut fh, _) = hello(&e);
            fh.lite.epk_c = to_hex(&pt);
            assert_eq!(
                server(&e, &fh).unwrap_err(),
                FullError::Lite(LiteError::Core(CoreError::WeakSecret)),
                "{}",
                fh.lite.epk_c
            );
        }
    }

    // AC m2: a small-order epk_s, validly signed by the server -> client WeakSecret.
    #[test]
    fn full_small_order_epk_s_rejected_by_client() {
        let e = env();
        for pt in small_order_points() {
            let (fh, secret) = hello(&e);
            let (mut sh, _) = server(&e, &fh).unwrap();
            sh.lite.epk_s = to_hex(&pt);
            resign_s(&e, &fh, &mut sh);
            assert_eq!(
                client(&e, &fh, &secret, &sh).unwrap_err(),
                FullError::Lite(LiteError::Core(CoreError::WeakSecret)),
                "{}",
                sh.lite.epk_s
            );
        }
    }
}

#[cfg(test)]
mod edge_tests_fw1_30 {
    use super::fixtures::*;
    use super::*;
    use crate::lite::handshake::edge_tests_fw1_30::variants_for;
    use crate::lite::handshake::respond;
    use crate::lite::session::LiteError;
    use rand::rngs::OsRng;

    fn finish_with(
        e: &Env,
        fh: &FullHello,
        secret: &StaticSecret,
        sh: &FullServerHello,
        expected: &str,
    ) -> Result<(Finish, FullSession), FullError> {
        full_finish(
            fh,
            secret,
            sh,
            &e.w.trust,
            expected,
            &["tools".into()],
            &e.agent,
            Risk::Low,
            NOW,
        )
    }

    // AC M4: full_* still completes end to end, whatever order the hello lists the tiers in;
    // the server answers FULL because full_respond supports only FULL.
    #[test]
    fn full_handshake_completes_for_every_offer_containing_full() {
        let e = env();
        for offered in [
            vec![Tier::Full],
            vec![Tier::Full, Tier::Lite],
            vec![Tier::Lite, Tier::Full],
        ] {
            let (mut fh, secret) = hello(&e);
            fh.lite.tiers_offered = offered.clone();
            let (sh, pending) = server(&e, &fh).unwrap();
            assert_eq!(sh.lite.tier, Tier::Full, "{offered:?}");
            let (fin, c) = client(&e, &fh, &secret, &sh).unwrap();
            let s = full_accept_finish(pending, &fin).unwrap();
            assert_eq!(c.lite().sid(), s.lite().sid());
            assert_eq!(c.lite().k_send(), s.lite().k_recv());
        }
    }

    // full_respond never falls back to LITE.
    #[test]
    fn full_respond_rejects_lite_only_and_empty_offers() {
        let e = env();
        for offered in [vec![Tier::Lite], vec![]] {
            let (mut fh, _) = hello(&e);
            fh.lite.tiers_offered = offered;
            assert_eq!(
                server(&e, &fh).unwrap_err(),
                FullError::Lite(LiteError::NoCommonTier)
            );
        }
    }

    // full_finish rejects a genuine LITE reply even when the hello offered both tiers
    // (the TierNotOffered check passes, so NotFull is what stops it).
    #[test]
    fn full_finish_rejects_genuine_lite_reply_with_any_both_tier_offer() {
        let e = env();
        for offered in [vec![Tier::Lite, Tier::Full], vec![Tier::Full, Tier::Lite]] {
            let (mut fh, secret) = hello(&e);
            fh.lite.tiers_offered = offered;
            let (lite, _) = respond(
                &fh.lite,
                &e.w.cert,
                &e.w.srv,
                e.w.records.clone(),
                &[Tier::Lite],
                &mut OsRng,
            )
            .unwrap();
            let sh = FullServerHello {
                lite,
                server_identity: e.server_identity.clone(),
            };
            assert_eq!(
                client(&e, &fh, &secret, &sh).unwrap_err(),
                FullError::NotFull
            );
        }
    }

    // AC M10: full_finish compares the expected id exactly.
    #[test]
    fn full_finish_expected_server_id_is_exact() {
        let e = env();
        let (fh, secret) = hello(&e);
        let (sh, _) = server(&e, &fh).unwrap();
        let id = e.w.cert.server_id.clone();
        assert!(finish_with(&e, &fh, &secret, &sh, &id).is_ok());
        for bad in variants_for(&id, &e.w) {
            assert_eq!(
                finish_with(&e, &fh, &secret, &sh, &bad).unwrap_err(),
                FullError::Lite(LiteError::ServerIdMismatch),
                "{bad:?}"
            );
        }
    }
}

#[cfg(test)]
mod edge_tests_fw1_31 {
    use super::fixtures::*;
    use super::*;
    use crate::lite::session::LiteError;
    use rand::rngs::OsRng;
    use serde_json::Value;

    fn err<T>(r: Result<T, FullError>) -> FullError {
        r.err().expect("expected an error")
    }

    // m1: exactly one delegation token, user -> agent, to != from.
    #[test]
    fn zero_and_two_delegation_tokens_rejected() {
        let e = env();
        let (mut fh, _) = hello(&e);
        fh.delegation = vec![];
        assert_eq!(err(server(&e, &fh)), FullError::NoDelegation);
        fh.delegation = vec![e.token.clone(), e.token.clone()];
        assert_eq!(err(server(&e, &fh)), FullError::MultiHopDelegation);
        fh.delegation = vec![e.token.clone(); 3];
        assert_eq!(err(server(&e, &fh)), FullError::MultiHopDelegation);
        fh.delegation = vec![e.token.clone()];
        server(&e, &fh).unwrap();
    }

    #[test]
    fn self_delegation_rejected() {
        let e = env();
        let (mut fh, _) = hello(&e);
        // user -> user: validly signed, but to == from
        fh.delegation = vec![token(&e.user, &e.user_cert, &["echo"], 200)];
        assert_eq!(err(server(&e, &fh)), FullError::SelfDelegation);
        // agent -> agent likewise (shape is checked before the issuer)
        fh.delegation = vec![token(&e.agent, &e.agent_cert, &["echo"], 200)];
        assert_eq!(err(server(&e, &fh)), FullError::SelfDelegation);
    }

    // m1: the cheap respond checks come first, the delegation shape before any signature work.
    #[test]
    fn cheap_checks_run_before_the_delegation_shape() {
        let e = env();
        let two = vec![e.token.clone(), e.token.clone()];
        let (mut fh, _) = hello(&e);
        fh.delegation = two.clone();
        fh.lite.v = 2;
        assert_eq!(
            err(server(&e, &fh)),
            FullError::Lite(LiteError::Malformed("unsupported version"))
        );
        let (mut fh, _) = hello(&e);
        fh.delegation = two.clone();
        fh.lite.tiers_offered = vec![Tier::Lite];
        assert_eq!(
            err(server(&e, &fh)),
            FullError::Lite(LiteError::NoCommonTier)
        );
        let (mut fh, _) = hello(&e);
        fh.delegation = two.clone();
        fh.lite.nc = "00".into();
        assert!(matches!(
            err(server(&e, &fh)),
            FullError::Lite(LiteError::Malformed(_))
        ));
        let (mut fh, _) = hello(&e);
        fh.delegation = two.clone();
        fh.lite.epk_c = "00".into();
        assert!(matches!(
            err(server(&e, &fh)),
            FullError::Lite(LiteError::Malformed(_))
        ));
        // shape before signatures: a broken agent cert signature does not mask it
        let (mut fh, _) = hello(&e);
        fh.delegation = two;
        fh.agent_cert.sig = "00".repeat(64);
        assert_eq!(err(server(&e, &fh)), FullError::MultiHopDelegation);
        let (mut fh, _) = hello(&e);
        fh.agent_cert.sig = "00".repeat(64);
        assert!(!matches!(
            err(server(&e, &fh)),
            FullError::MultiHopDelegation
        ));
    }

    // Token binding: `from` is the user cert id (which the cert check ties to the user cert
    // key, cert.rs IdMismatch), the signature is verified against that cert key (the token
    // carries no key), and `to` must be the presenting agent cert id.
    #[test]
    fn token_from_names_user_but_signed_by_another_key_rejected() {
        let e = env();
        let (mut fh, _) = hello(&e);
        let mut t = token(&e.user, &e.agent_cert, &["echo"], 200);
        assert_eq!(t.from, e.user_cert.id);
        t.sign(&key(11)).unwrap(); // from still names the user, signature is by another key
        fh.delegation = vec![t];
        assert_eq!(err(server(&e, &fh)), FullError::BadDelegationSig);
    }

    #[test]
    fn token_to_another_agent_rejected() {
        let e = env();
        let (mut fh, _) = hello(&e);
        let other = id_cert(&e.reg, &key(6), IdentityKind::Agent);
        assert_ne!(other.id, e.agent_cert.id);
        fh.delegation = vec![token(&e.user, &other, &["echo"], 200)];
        assert_eq!(err(server(&e, &fh)), FullError::WrongDelegate);
    }

    // m12: the server identity key must be the capability cert key, even with valid signatures.
    // Both cert checks tie id to pk (IdMismatch), so a different pk is already caught by them
    // (same id) or by the id comparison (own id); the explicit pk comparison is a third guard.
    #[test]
    fn server_identity_pk_must_equal_cert_pk() {
        let e = env();
        let (fh, secret) = hello(&e);
        let (sh, _) = server(&e, &fh).unwrap();
        client(&e, &fh, &secret, &sh).unwrap();
        // same id, other pk, valid registry signature
        let mut same_id = sh.clone();
        same_id.server_identity.pk = to_hex(&key(9).verifying_key().to_bytes());
        same_id.server_identity.sign(&e.reg).unwrap();
        resign_s(&e, &fh, &mut same_id);
        assert_eq!(
            err(client(&e, &fh, &secret, &same_id)),
            FullError::Lite(LiteError::Core(CoreError::IdMismatch))
        );
        // a fully valid identity cert of another key
        let mut other = sh;
        other.server_identity = id_cert(&e.reg, &key(9), IdentityKind::Server);
        resign_s(&e, &fh, &mut other);
        assert_eq!(
            err(client(&e, &fh, &secret, &other)),
            FullError::Lite(LiteError::Core(CoreError::ServerMismatch))
        );
    }

    // m13: unknown members are rejected on every handshake wire type.
    #[test]
    fn unknown_member_rejected_per_wire_type() {
        let e = env();
        let (fh, secret) = hello(&e);
        let (sh, _pending) = server(&e, &fh).unwrap();
        let (fin, _) = client(&e, &fh, &secret, &sh).unwrap();
        let bad = FullError::Lite(LiteError::Malformed("bad handshake message"));
        let with_extra = |v: &Value, path: &[&str]| -> Vec<u8> {
            let mut v = v.clone();
            let mut at = &mut v;
            for k in path {
                at = &mut at[*k];
            }
            at["x"] = serde_json::json!(1);
            canon(&v).unwrap()
        };
        let v = serde_json::to_value(&fh).unwrap();
        FullHello::parse(&canon(&v).unwrap()).unwrap();
        for path in [&[][..], &["lite"][..]] {
            assert_eq!(
                err(FullHello::parse(&with_extra(&v, path))),
                bad,
                "{path:?}"
            );
        }
        let v = serde_json::to_value(&sh).unwrap();
        FullServerHello::parse(&canon(&v).unwrap()).unwrap();
        for path in [&[][..], &["lite"][..]] {
            assert_eq!(
                err(FullServerHello::parse(&with_extra(&v, path))),
                bad,
                "{path:?}"
            );
        }
        let v = serde_json::to_value(&fin).unwrap();
        Finish::parse(&canon(&v).unwrap()).unwrap();
        for path in [&[][..], &["ctx"][..]] {
            assert_eq!(err(Finish::parse(&with_extra(&v, path))), bad, "{path:?}");
        }
        let mut c = serde_json::to_value(&fin.ctx).unwrap();
        assert!(serde_json::from_value::<SecurityContext>(c.clone()).is_ok());
        c["x"] = serde_json::json!(1);
        assert!(serde_json::from_value::<SecurityContext>(c).is_err());
    }

    fn garbage_sigs(fh: &mut FullHello) {
        fh.agent_cert.sig = "00".repeat(64);
        fh.user_cert.sig = "00".repeat(64);
        for t in &mut fh.delegation {
            t.sig = "00".repeat(64);
        }
    }

    // Agent B replays a token the user issued to agent A, presenting B's own valid cert.
    #[test]
    fn token_for_agent_a_replayed_by_agent_b_is_wrong_delegate() {
        let e = env();
        let b_cert = id_cert(&e.reg, &key(6), IdentityKind::Agent);
        assert_eq!(e.token.to, e.agent_cert.id);
        let (fh, _) = full_client_hello(
            b_cert,
            e.user_cert.clone(),
            vec![e.token.clone()],
            &mut OsRng,
        );
        assert_eq!(err(server(&e, &fh)), FullError::WrongDelegate);
    }

    // exp is exclusive (now >= exp is expired); u64::MAX never expires the token itself.
    #[test]
    fn token_expiry_exact_boundary_and_max() {
        let e = env();
        for (exp, ok) in [
            (NOW, false),
            (NOW - 1, false),
            (NOW + 1, true),
            (u64::MAX, true),
        ] {
            let (mut fh, _) = hello(&e);
            fh.delegation = vec![token(&e.user, &e.agent_cert, &["echo"], exp)];
            let r = server(&e, &fh);
            if ok {
                r.unwrap();
            } else {
                assert_eq!(err(r), FullError::DelegationExpired, "exp {exp}");
            }
        }
    }

    // Scope comes from the server-verified token (PendingFull), never from the client ctx,
    // which has no scope member at all; every call is checked against the token scope.
    #[test]
    fn server_session_scope_is_the_token_scope() {
        let e = env();
        let (fh, secret) = hello(&e);
        let (sh, pending) = server(&e, &fh).unwrap();
        let (fin, _) = client(&e, &fh, &secret, &sh).unwrap();
        let s = full_accept_finish(pending, &fin).unwrap();
        assert_eq!(s.scopes(), vec![vec!["echo".to_string()]]);
        s.check_scope("echo").unwrap();
        assert_eq!(s.check_scope("rm"), Err(FullError::ScopeDenied));
        assert_eq!(s.check_scope("*"), Err(FullError::ScopeDenied));
        // a client cannot widen scope through the ctx: no such member is accepted
        let mut v = serde_json::to_value(&fin).unwrap();
        v["ctx"]["scope"] = serde_json::json!(["*"]);
        assert!(Finish::parse(&canon(&v).unwrap()).is_err());
    }

    // A user cert from an untrusted registry whose id matches token.from: the identity check
    // rejects it (UnknownIssuer) before the delegation is looked at, even with a garbage token
    // signature; the agent cert is checked before the user cert.
    #[test]
    fn untrusted_user_registry_rejected_before_delegation() {
        let e = env();
        let evil = key(12);
        let mut u = e.user_cert.clone();
        u.registry = "evil".into();
        u.sign(&evil).unwrap();
        assert_eq!(u.id, e.token.from);
        let (mut fh, _) = hello(&e);
        fh.user_cert = u;
        let unknown = FullError::Lite(LiteError::Core(CoreError::UnknownIssuer));
        assert_eq!(err(server(&e, &fh)), unknown);
        fh.delegation[0].sig = "00".repeat(64);
        assert_eq!(err(server(&e, &fh)), unknown);
        fh.agent_cert.registry = "evil".into();
        fh.agent_cert.sign(&evil).unwrap();
        fh.user_cert.sig = "00".repeat(64);
        assert_eq!(err(server(&e, &fh)), unknown);
    }

    // Every signature garbage plus a shape error: the shape error wins, no signature error.
    #[test]
    fn shape_error_wins_over_all_garbage_signatures() {
        let e = env();
        let (mut fh, _) = hello(&e);
        fh.delegation = vec![];
        garbage_sigs(&mut fh);
        assert_eq!(err(server(&e, &fh)), FullError::NoDelegation);
        let (mut fh, _) = hello(&e);
        fh.delegation = vec![e.token.clone(), e.token.clone()];
        garbage_sigs(&mut fh);
        assert_eq!(err(server(&e, &fh)), FullError::MultiHopDelegation);
        let (mut fh, _) = hello(&e);
        fh.delegation = vec![token(&e.user, &e.user_cert, &["echo"], 200)];
        garbage_sigs(&mut fh);
        assert_eq!(err(server(&e, &fh)), FullError::SelfDelegation);
        // a version error beats both a shape error and garbage signatures
        let (mut fh, _) = hello(&e);
        fh.delegation = vec![];
        garbage_sigs(&mut fh);
        fh.lite.v = 0;
        assert_eq!(
            err(server(&e, &fh)),
            FullError::Lite(LiteError::Malformed("unsupported version"))
        );
    }

    // Valid shape, garbage signatures: a signature error, in check order.
    #[test]
    fn valid_shape_with_garbage_signatures_is_a_signature_error() {
        let e = env();
        let bad_sig = FullError::Lite(LiteError::Core(CoreError::BadSignature));
        let (mut fh, _) = hello(&e);
        garbage_sigs(&mut fh);
        assert_eq!(err(server(&e, &fh)), bad_sig);
        let (mut fh, _) = hello(&e);
        fh.user_cert.sig = "00".repeat(64);
        fh.delegation[0].sig = "00".repeat(64);
        assert_eq!(err(server(&e, &fh)), bad_sig);
        let (mut fh, _) = hello(&e);
        fh.delegation[0].sig = "00".repeat(64);
        assert_eq!(err(server(&e, &fh)), FullError::BadDelegationSig);
    }

    // Nested members of the FULL wire types are strict too (certs, token, records, ctx, enums).
    #[test]
    fn unknown_member_rejected_in_nested_full_types() {
        let e = env();
        let (fh, secret) = hello(&e);
        let (sh, _) = server(&e, &fh).unwrap();
        let (fin, _) = client(&e, &fh, &secret, &sh).unwrap();
        let bad = FullError::Lite(LiteError::Malformed("bad handshake message"));
        let extra = |v: &Value, p: &str, k: &str, x: Value| -> Vec<u8> {
            let mut v = v.clone();
            v.pointer_mut(p).unwrap()[k] = x;
            canon(&v).unwrap()
        };
        let v = serde_json::to_value(&fh).unwrap();
        for p in ["/agent_cert", "/user_cert", "/delegation/0"] {
            let b = extra(&v, p, "x", 1.into());
            assert_eq!(err(FullHello::parse(&b)), bad, "{p}");
        }
        let b = extra(&v, "/agent_cert", "kind", "root".into());
        assert_eq!(err(FullHello::parse(&b)), bad);
        let v = serde_json::to_value(&sh).unwrap();
        assert!(!sh.lite.tool_records.is_empty());
        for p in ["/server_identity", "/lite/cert", "/lite/tool_records/0"] {
            let b = extra(&v, p, "x", 1.into());
            assert_eq!(err(FullServerHello::parse(&b)), bad, "{p}");
        }
        let v = serde_json::to_value(&fin).unwrap();
        let b = extra(&v, "/ctx", "risk", "extreme".into());
        assert_eq!(err(Finish::parse(&b)), bad);
    }
}

#[cfg(test)]
mod edge_tests_fw1_32 {
    use super::fixtures::*;
    use super::*;
    use crate::lite::session::LiteError;
    use tmcp_core::canon::{INFO_C2S, INFO_S2C, TAG_HS};
    use tmcp_core::error::Error as CE;

    fn err<T>(r: Result<T, FullError>) -> FullError {
        r.err().expect("expected an error")
    }

    // (1) The unknown-key-share attack of proofs/full.pv: agent A2 forwards the honest
    // client's LITE hello to the honest server with its OWN agent cert, user cert and
    // delegation. The server answers for A2; the honest client must not accept that.
    #[test]
    fn relay_with_another_agent_identity_fails_sig_s() {
        let e = env();
        let (fh, secret) = hello(&e);
        let a2 = id_cert(&e.reg, &key(6), IdentityKind::Agent);
        let u2 = id_cert(&e.reg, &key(7), IdentityKind::User);
        let mut fh2 = fh.clone();
        fh2.agent_cert = a2.clone();
        fh2.user_cert = u2;
        fh2.delegation = vec![token(&key(7), &a2, &["echo"], 200)];
        let (sh2, _) = server(&e, &fh2).unwrap(); // the server happily serves A2
        assert_eq!(
            err(client(&e, &fh, &secret, &sh2)),
            FullError::Lite(LiteError::Core(CE::BadSignature))
        );
        // single members swapped: the honest server's outcome is explicit per variant (the
        // client side of every variant is in edge_tests_fw1_32_tw::each_single_ext_member_*)
        let mut agent_only = fh.clone();
        agent_only.agent_cert = id_cert(&e.reg, &key(6), IdentityKind::Agent);
        assert_eq!(err(server(&e, &agent_only)), FullError::WrongDelegate);
        let mut user_only = fh.clone();
        user_only.user_cert = id_cert(&e.reg, &key(7), IdentityKind::User);
        assert_eq!(err(server(&e, &user_only)), FullError::BrokenChain);
        let mut deleg_only = fh.clone();
        deleg_only.delegation = vec![token(&e.user, &e.agent_cert, &["other"], 200)];
        let (sh3, _) = server(&e, &deleg_only).unwrap();
        assert_eq!(
            err(client(&e, &fh, &secret, &sh3)),
            FullError::Lite(LiteError::Core(CE::BadSignature))
        );
    }

    // (2) server_identity swapped for another object (same key): sig_s covers it.
    #[test]
    fn swapped_server_identity_object_fails_sig_s() {
        let e = env();
        let (fh, secret) = hello(&e);
        let (mut sh, _) = server(&e, &fh).unwrap();
        client(&e, &fh, &secret, &sh).unwrap();
        sh.server_identity.expires_at += 1; // same id and key, different object
        sh.server_identity.sign(&e.reg).unwrap(); // a valid registry signature
        assert_eq!(
            err(client(&e, &fh, &secret, &sh)),
            FullError::Lite(LiteError::Core(CE::BadSignature))
        );
        // re-signed sig_s (what only the server could do) makes it pass again
        resign_s(&e, &fh, &mut sh);
        client(&e, &fh, &secret, &sh).unwrap();
    }

    // (6) cross-protocol: sig_c under TAG_HS and sig_s under TAG_FIN are refused.
    #[test]
    fn sig_c_under_the_hs_tag_refused() {
        let e = env();
        let (fh, secret) = hello(&e);
        let (sh, pending) = server(&e, &fh).unwrap();
        let (mut fin, _) = client(&e, &fh, &secret, &sh).unwrap();
        let h = bind(&fh, &sh);
        let mut m = h.to_vec();
        m.extend_from_slice(&fin.ctx.hash());
        let body = typed_bytes(&json!({"h": to_hex(&sha256(&m))}), TAG_HS).unwrap();
        fin.sig_c = to_hex(&crypto::sign(&e.agent, &body));
        assert_eq!(err(full_accept_finish(pending, &fin)), FullError::BadFinish);
        // the server's sig_s is not a valid sig_c shape either: sign h itself under TAG_FIN
        let (sh, pending) = server(&e, &fh).unwrap();
        let (mut fin, _) = client(&e, &fh, &secret, &sh).unwrap();
        let body = typed_bytes(&json!({"h": to_hex(&bind(&fh, &sh))}), TAG_FIN).unwrap();
        fin.sig_c = to_hex(&crypto::sign(&e.agent, &body));
        assert_eq!(err(full_accept_finish(pending, &fin)), FullError::BadFinish);
    }

    #[test]
    fn sig_s_under_the_fin_tag_refused() {
        let e = env();
        let (fh, secret) = hello(&e);
        let (mut sh, _) = server(&e, &fh).unwrap();
        let body = typed_bytes(&json!({"h": to_hex(&bind(&fh, &sh))}), TAG_FIN).unwrap();
        sh.lite.sig_s = to_hex(&crypto::sign(&e.w.srv, &body));
        assert_eq!(
            err(client(&e, &fh, &secret, &sh)),
            FullError::Lite(LiteError::Core(CE::BadSignature))
        );
    }

    // (3) ctx altered after sig_c: BadFinish (sig_c covers h and H(ctx)).
    #[test]
    fn ctx_altered_after_sig_c_is_bad_finish() {
        let e = env();
        let (fh, secret) = hello(&e);
        let (sh, pending) = server(&e, &fh).unwrap();
        let (mut fin, _) = client(&e, &fh, &secret, &sh).unwrap();
        fin.ctx.risk = Risk::High;
        assert_eq!(err(full_accept_finish(pending, &fin)), FullError::BadFinish);
    }

    // (7) FULL end to end: equal keys, equal to HKDF(nc||ns, dh, INFO || h) with the FULL h,
    // and sid = hex(h[0..16]).
    #[test]
    fn full_keys_are_hkdf_with_info_and_the_full_transcript_hash() {
        let e = env();
        let (fh, secret) = hello(&e);
        let (sh, pending) = server(&e, &fh).unwrap();
        let (fin, c) = client(&e, &fh, &secret, &sh).unwrap();
        let s = full_accept_finish(pending, &fin).unwrap();
        let h = bind(&fh, &sh);
        assert_eq!(c.lite().sid(), to_hex(&h[..16]));
        assert_eq!(s.lite().sid(), c.lite().sid());
        let mut salt = from_hex(&fh.lite.nc).unwrap();
        salt.extend(from_hex(&sh.lite.ns).unwrap());
        let dh = crypto::x25519_shared(&secret, &pk32(&sh.lite.epk_s).unwrap()).unwrap();
        let k = |dir: &[u8]| {
            crypto::hkdf_sha256(&salt, &dh, &[dir, h.as_slice()].concat(), 32).unwrap()
        };
        assert_eq!(c.lite().k_send().to_vec(), k(INFO_C2S));
        assert_eq!(c.lite().k_recv().to_vec(), k(INFO_S2C));
        assert_eq!(
            (c.lite().k_send(), c.lite().k_recv()),
            (s.lite().k_recv(), s.lite().k_send())
        );
        // the FULL h differs from the LITE-style hash without ext
        let lite_h = crate::lite::handshake::transcript_hash(
            &fh.lite,
            sh.lite.tier,
            &sh.lite.ns,
            &sh.lite.epk_s,
            &sh.lite.cert,
            &sh.lite.tool_records,
            None,
            None,
        )
        .unwrap();
        assert_ne!(h, lite_h);
    }
}

/// FW1-32 test-writer cases: the C1 unknown-key-share attack and q7 of proofs/full.pv with
/// explicit expected outcomes per variant, transcript-bound keys, cross-tag refusal with
/// positive controls, and the FULL/LITE downgrade paths around `ext`.
#[cfg(test)]
mod edge_tests_fw1_32_tw {
    use super::fixtures::*;
    use super::*;
    use crate::lite::handshake::{finish_core, respond_core, respond_with_tier};
    use crate::lite::session::{LiteError, Session};
    use rand::rngs::{OsRng, StdRng};
    use rand::SeedableRng;
    use tmcp_core::canon::TAG_HS;
    use tmcp_core::error::Error as CE;

    const BAD_SIG: FullError = FullError::Lite(LiteError::Core(CE::BadSignature));

    fn err<T>(r: Result<T, FullError>) -> FullError {
        r.err().expect("expected an error")
    }

    /// The compromised agent A2 (key 6) and user U2 (key 7), with registry certs.
    struct Adv {
        a2k: SigningKey,
        a2: IdentityCert,
        u2k: SigningKey,
        u2: IdentityCert,
    }

    fn adv(e: &Env) -> Adv {
        let (a2k, u2k) = (key(6), key(7));
        Adv {
            a2: id_cert(&e.reg, &a2k, IdentityKind::Agent),
            u2: id_cert(&e.reg, &u2k, IdentityKind::User),
            a2k,
            u2k,
        }
    }

    /// A's hello relayed with A2's own agent cert, user cert and delegation.
    fn relayed_as_a2(fh: &FullHello, x: &Adv) -> FullHello {
        let mut r = fh.clone();
        r.agent_cert = x.a2.clone();
        r.user_cert = x.u2.clone();
        r.delegation = vec![token(&x.u2k, &x.a2, &["echo"], 200)];
        r
    }

    /// The finish an agent holding `sk` builds for the transcript of (`fh`, `sh`) without
    /// the client's ephemeral secret (sig_c needs only h and ctx).
    fn finish_as(sk: &SigningKey, fh: &FullHello, sh: &FullServerHello) -> Finish {
        let h = bind(fh, sh);
        let ctx = SecurityContext {
            sid: to_hex(&h[..16]),
            user_id: fh.user_cert.id.clone(),
            agent_id: fh.agent_cert.id.clone(),
            delegation: delegation_hashes(&fh.delegation).unwrap(),
            risk: Risk::Low,
        };
        Finish {
            sig_c: fin_sig(sk, &h, &ctx).unwrap(),
            ctx,
        }
    }

    /// A reply signed by the honest server key over ext(`signed_fh`, `signed_si`) for the
    /// LITE hello of `signed_fh`, sent with `sent_si`: models a server that accepted any
    /// variant (its acceptance checks bypassed) and an attacker swapping in transit.
    fn reply_over(
        e: &Env,
        signed_fh: &FullHello,
        signed_si: &IdentityCert,
        sent_si: &IdentityCert,
    ) -> FullServerHello {
        let ext = ext_hash(signed_fh, signed_si).unwrap();
        let (lite, _, _) = respond_core(
            &signed_fh.lite,
            Tier::Full,
            Some(&ext),
            &e.w.cert,
            &e.w.srv,
            e.w.records.clone(),
            &mut OsRng,
        )
        .unwrap();
        FullServerHello {
            lite,
            server_identity: sent_si.clone(),
        }
    }

    fn keys(s: &Session) -> [[u8; 32]; 2] {
        [*s.k_send(), *s.k_recv()]
    }

    // C1 (a): A2 relays honest A's hello with its own identity. S accepts A2; A fails at
    // sig_s; S's A2 session shares neither sid nor keys with the session A finishes.
    #[test]
    fn c1_relay_server_accepts_a2_but_a_fails_and_nothing_is_shared() {
        let e = env();
        let x = adv(&e);
        let (fh, secret) = hello(&e);
        let fh2 = relayed_as_a2(&fh, &x);
        assert_eq!(fh2.lite, fh.lite, "the relay keeps A's nc and epk_c");
        // S serves A2 and accepts A2's own finish
        let (sh2, pending2) = server(&e, &fh2).unwrap();
        let s2 = full_accept_finish(pending2, &finish_as(&x.a2k, &fh2, &sh2)).unwrap();
        assert_eq!(s2.ctx().agent_id, x.a2.id);
        assert_eq!(s2.ctx().user_id, x.u2.id);
        // the honest client A must not finish on that reply
        assert_eq!(err(client(&e, &fh, &secret, &sh2)), BAD_SIG);
        // A's honest session with S on the same hello
        let (sh1, pending1) = server(&e, &fh).unwrap();
        let (fin1, c1) = client(&e, &fh, &secret, &sh1).unwrap();
        let s1 = full_accept_finish(pending1, &fin1).unwrap();
        assert_eq!(s1.ctx().agent_id, e.agent_cert.id);
        assert_eq!(c1.lite().sid(), s1.lite().sid());
        // nothing of S's A2 session is shared with A's session
        assert_ne!(s2.lite().sid(), c1.lite().sid());
        for k in keys(s2.lite()) {
            assert!(!keys(c1.lite()).contains(&k));
        }
        // A2 cannot move A's finish onto a session S runs for A2
        let (_, pending2b) = server(&e, &fh2).unwrap();
        assert_eq!(
            err(full_accept_finish(pending2b, &fin1)),
            FullError::BadFinish
        );
    }

    // q7: ServerAcceptAgent(a, S, sid) && ClientFinish(A, S, sid) ==> a = A, over honest and
    // relay runs on one hello; the honest pair makes the check non-vacuous.
    #[test]
    fn q7_server_agent_equals_client_agent_at_every_shared_sid() {
        let e = env();
        let x = adv(&e);
        let (fh, secret) = hello(&e);
        let mut accepted: Vec<(String, String, [[u8; 32]; 2])> = Vec::new();
        let mut finished: Vec<(String, [[u8; 32]; 2])> = Vec::new();
        let mut accept = |p: PendingFull, f: &Finish| -> Result<(), FullError> {
            let s = full_accept_finish(p, f)?;
            accepted.push((
                s.ctx().agent_id.clone(),
                s.lite().sid().to_owned(),
                keys(s.lite()),
            ));
            Ok(())
        };

        // 1. honest A with S
        let (sh1, p1) = server(&e, &fh).unwrap();
        let (fin1, c1) = client(&e, &fh, &secret, &sh1).unwrap();
        finished.push((c1.lite().sid().to_owned(), keys(c1.lite())));
        accept(p1, &fin1).unwrap();

        // 2. relay as A2 (A2's agent, user and delegation): S accepts A2, A does not finish
        let fh2 = relayed_as_a2(&fh, &x);
        let (sh2, p2) = server(&e, &fh2).unwrap();
        assert_eq!(err(client(&e, &fh, &secret, &sh2)), BAD_SIG);
        accept(p2, &finish_as(&x.a2k, &fh2, &sh2)).unwrap();
        // A's finish replayed onto another A2 session: refused
        let (_, p2b) = server(&e, &fh2).unwrap();
        assert_eq!(err(accept(p2b, &fin1)), FullError::BadFinish);

        // 3. A's agent cert, but the compromised U2 delegating to A: S answers, A does not
        //    finish, and nobody can produce A's sig_c over that transcript
        let mut fh3 = fh.clone();
        fh3.user_cert = x.u2.clone();
        fh3.delegation = vec![token(&x.u2k, &e.agent_cert, &["echo"], 200)];
        let (sh3, p3) = server(&e, &fh3).unwrap();
        assert_eq!(err(client(&e, &fh, &secret, &sh3)), BAD_SIG);
        assert_eq!(err(accept(p3, &fin1)), FullError::BadFinish);
        let (_, p3b) = server(&e, &fh3).unwrap();
        assert_eq!(
            err(accept(p3b, &finish_as(&x.a2k, &fh3, &sh3))),
            FullError::BadFinish
        );

        // 4. A2 claims A's agent cert with its own key on A's own transcript: BadFinish
        let (sh4, p4) = server(&e, &fh).unwrap();
        assert_eq!(
            err(accept(p4, &finish_as(&x.a2k, &fh, &sh4))),
            FullError::BadFinish
        );

        assert_eq!(accepted.len(), 2);
        assert_eq!(finished.len(), 1);
        let mut shared = 0;
        for (a, sid, sk) in &accepted {
            for (csid, ck) in &finished {
                if sid == csid {
                    shared += 1;
                    assert_eq!(a, &e.agent_cert.id, "q7 violated at sid {sid}");
                    assert_eq!([sk[1], sk[0]], *ck, "mirrored keys at the shared sid");
                } else {
                    for k in sk {
                        assert!(!ck.contains(k), "keys shared across sids");
                    }
                }
            }
        }
        assert_eq!(shared, 1, "exactly the honest pair shares a sid");
    }

    // C1 (c): each single ext member swapped. The server's own outcome is pinned per variant;
    // independent of it, a reply signed over the swapped member never finishes for A.
    #[test]
    fn each_single_ext_member_swapped_fails_a_finish() {
        let e = env();
        let x = adv(&e);
        let (fh, secret) = hello(&e);
        // control: a reply over A's own ext finishes
        let ok = reply_over(&e, &fh, &e.server_identity, &e.server_identity);
        client(&e, &fh, &secret, &ok).unwrap();

        let mut agent = fh.clone();
        agent.agent_cert = x.a2.clone();
        let mut user = fh.clone();
        user.user_cert = x.u2.clone();
        let mut deleg = fh.clone();
        deleg.delegation = vec![token(&e.user, &e.agent_cert, &["other"], 200)];
        let variants: [(&str, &FullHello, Result<(), FullError>); 3] = [
            ("agent_cert", &agent, Err(FullError::WrongDelegate)),
            ("user_cert", &user, Err(FullError::BrokenChain)),
            ("delegation", &deleg, Ok(())),
        ];
        for (name, v, server_outcome) in variants {
            assert_eq!(server(&e, v).map(|_| ()), server_outcome, "{name}");
            let sh = reply_over(&e, v, &e.server_identity, &e.server_identity);
            assert_eq!(err(client(&e, &fh, &secret, &sh)), BAD_SIG, "{name}");
        }

        // server_identity: another valid registry cert of the same id and key
        let mut si2 = e.server_identity.clone();
        si2.expires_at -= 1;
        si2.sign(&e.reg).unwrap();
        assert_eq!(si2.id, e.server_identity.id);
        assert_eq!(si2.pk, e.server_identity.pk);
        // S itself accepts serving under si2 ...
        full_respond(
            &fh,
            &e.w.cert,
            &e.w.srv,
            e.w.records.clone(),
            &si2,
            &e.w.trust,
            NOW,
            &mut OsRng,
        )
        .unwrap();
        // ... and a reply signed over si2 finishes only when si2 is what A receives
        let sh = reply_over(&e, &fh, &si2, &si2);
        client(&e, &fh, &secret, &sh).unwrap();
        // swapped in transit, either direction
        let sh = reply_over(&e, &fh, &si2, &e.server_identity);
        assert_eq!(err(client(&e, &fh, &secret, &sh)), BAD_SIG);
        let sh = reply_over(&e, &fh, &e.server_identity, &si2);
        assert_eq!(err(client(&e, &fh, &secret, &sh)), BAD_SIG);
    }

    // m15: same dh, nc and ns; only h differs (via ext) -> different keys and sids.
    #[test]
    fn same_dh_and_nonces_different_h_give_different_keys() {
        let e = env();
        let (fh, secret) = hello(&e);
        let run = |ext: Option<&[u8; 32]>| {
            respond_core(
                &fh.lite,
                Tier::Full,
                ext,
                &e.w.cert,
                &e.w.srv,
                e.w.records.clone(),
                &mut StdRng::seed_from_u64(9),
            )
            .unwrap()
        };
        let ext = ext_hash(&fh, &e.server_identity).unwrap();
        let (a, b, c) = (run(Some(&ext)), run(Some(&[0u8; 32])), run(None));
        // same server ephemeral and nonce, hence the same dh
        for o in [&b, &c] {
            assert_eq!((&o.0.ns, &o.0.epk_s), (&a.0.ns, &a.0.epk_s));
        }
        let all = [&a, &b, &c];
        for (i, p) in all.iter().enumerate() {
            for q in &all[i + 1..] {
                assert_ne!(p.2, q.2);
                assert_ne!(p.1.sid(), q.1.sid());
                assert_ne!(p.1.k_send(), q.1.k_send());
                assert_ne!(p.1.k_recv(), q.1.k_recv());
            }
        }
        // the honest one is what the client derives
        let sh = FullServerHello {
            lite: a.0.clone(),
            server_identity: e.server_identity.clone(),
        };
        let (_, cs) = client(&e, &fh, &secret, &sh).unwrap();
        assert_eq!(cs.lite().sid(), a.1.sid());
        assert_eq!(
            (cs.lite().k_send(), cs.lite().k_recv()),
            (a.1.k_recv(), a.1.k_send())
        );
    }

    // FULL T layout pinned byte for byte: "ext" sorts between "epk_s" and "hc".
    #[test]
    fn full_transcript_bytes_are_the_documented_layout() {
        let e = env();
        let (fh, _) = hello(&e);
        let (sh, _) = server(&e, &fh).unwrap();
        let hx = |v: serde_json::Value| to_hex(&sha256(&canon(&v).unwrap()));
        let ext = hx(json!({
            "agent_cert": fh.agent_cert,
            "user_cert": fh.user_cert,
            "delegation": fh.delegation,
            "server_identity": sh.server_identity,
        }));
        let t = format!(
            concat!(
                r#"{{"epk_s":"{}","ext":"{}","hc":"{}","#,
                r#""hello":{{"epk_c":"{}","nc":"{}","tiers_offered":["full"],"v":1}},"#,
                r#""ht":"{}","ns":"{}","tier":"full"}}"#
            ),
            sh.lite.epk_s,
            ext,
            hx(serde_json::to_value(&sh.lite.cert).unwrap()),
            fh.lite.epk_c,
            fh.lite.nc,
            hx(serde_json::to_value(&sh.lite.tool_records).unwrap()),
            sh.lite.ns,
        );
        assert_eq!(sha256(t.as_bytes()), bind(&fh, &sh));
    }

    // Cross-tag both directions, with a positive control on the same digest.
    #[test]
    fn sig_c_and_sig_s_bound_to_their_tags() {
        let e = env();
        let (fh, secret) = hello(&e);
        // sig_c: same digest H(h || H(ctx)); only the tag differs
        let sign_c = |tag: &str| {
            let (sh, p) = server(&e, &fh).unwrap();
            let (mut fin, _) = client(&e, &fh, &secret, &sh).unwrap();
            let mut m = bind(&fh, &sh).to_vec();
            m.extend_from_slice(&fin.ctx.hash());
            let d = to_hex(&sha256(&m));
            let body = typed_bytes(&json!({ "h": d }), tag).unwrap();
            let literal = format!("{{\"h\":\"{d}\",\"t\":\"{tag}\"}}");
            assert_eq!(body, literal.into_bytes());
            fin.sig_c = to_hex(&crypto::sign(&e.agent, &body));
            full_accept_finish(p, &fin).map(|_| ())
        };
        assert_eq!(sign_c(TAG_FIN), Ok(()));
        assert_eq!(sign_c(TAG_HS), Err(FullError::BadFinish));
        // sig_s: same h; only the tag differs
        let sign_s = |tag: &str| {
            let (mut sh, _) = server(&e, &fh).unwrap();
            let body = typed_bytes(&json!({"h": to_hex(&bind(&fh, &sh))}), tag).unwrap();
            sh.lite.sig_s = to_hex(&crypto::sign(&e.w.srv, &body));
            client(&e, &fh, &secret, &sh).map(|_| ())
        };
        assert_eq!(sign_s(TAG_HS), Ok(()));
        assert_eq!(sign_s(TAG_FIN), Err(BAD_SIG));
    }

    // Downgrade: a genuine LITE reply to a FULL-only hello stops at the tier check.
    #[test]
    fn lite_reply_to_full_only_hello_is_tier_not_offered() {
        let e = env();
        let (fh, secret) = hello(&e);
        assert_eq!(fh.lite.tiers_offered, vec![Tier::Full]);
        let (lite, _) = respond_with_tier(
            &fh.lite,
            Tier::Lite,
            &e.w.cert,
            &e.w.srv,
            e.w.records.clone(),
            &mut OsRng,
        )
        .unwrap();
        let sh = FullServerHello {
            lite,
            server_identity: e.server_identity.clone(),
        };
        assert_eq!(
            err(client(&e, &fh, &secret, &sh)),
            FullError::Lite(LiteError::TierNotOffered)
        );
    }

    // full_finish computes ext only for a Full reply. Server included ext, tier rewritten to
    // Lite (client skips ext): fails at sig_s, before NotFull, for both offer orders.
    #[test]
    fn full_reply_rewritten_to_lite_fails_closed_at_sig_s() {
        let e = env();
        for offered in [vec![Tier::Full, Tier::Lite], vec![Tier::Lite, Tier::Full]] {
            let (mut fh, secret) = hello(&e);
            fh.lite.tiers_offered = offered.clone();
            let (mut sh, _) = server(&e, &fh).unwrap();
            assert_eq!(sh.lite.tier, Tier::Full, "{offered:?}");
            sh.lite.tier = Tier::Lite;
            assert_eq!(err(client(&e, &fh, &secret, &sh)), BAD_SIG, "{offered:?}");
        }
    }

    // ... and the reverse: server skipped ext (LITE reply), tier rewritten to Full (client
    // includes ext): fails at sig_s.
    #[test]
    fn lite_reply_rewritten_to_full_fails_closed_at_sig_s() {
        let e = env();
        let (mut fh, secret) = hello(&e);
        fh.lite.tiers_offered = vec![Tier::Full, Tier::Lite];
        let (mut lite, _) = crate::lite::handshake::respond(
            &fh.lite,
            &e.w.cert,
            &e.w.srv,
            e.w.records.clone(),
            &[Tier::Lite],
            &mut OsRng,
        )
        .unwrap();
        lite.tier = Tier::Full;
        let sh = FullServerHello {
            lite,
            server_identity: e.server_identity.clone(),
        };
        assert_eq!(err(client(&e, &fh, &secret, &sh)), BAD_SIG);
    }

    // ext is not forgeable from the LITE path: a server signature over the LITE transcript
    // (no ext) even with tier Full never verifies as FULL, and a FULL transcript never
    // verifies on the no-ext path.
    #[test]
    fn lite_path_signature_never_verifies_as_full_and_back() {
        let e = env();
        let (fh, secret) = hello(&e);
        let (lite, _) = respond_with_tier(
            &fh.lite,
            Tier::Full,
            &e.w.cert,
            &e.w.srv,
            e.w.records.clone(),
            &mut OsRng,
        )
        .unwrap();
        let sh = FullServerHello {
            lite,
            server_identity: e.server_identity.clone(),
        };
        assert_eq!(err(client(&e, &fh, &secret, &sh)), BAD_SIG);
        // a genuine FULL reply: verifies with ext, never without
        let (sh, _) = server(&e, &fh).unwrap();
        let ext = ext_hash(&fh, &sh.server_identity).unwrap();
        let fin = |x: Option<&[u8; 32]>| {
            finish_core(
                &fh.lite,
                &secret,
                None,
                &sh.lite,
                &e.w.trust,
                &e.w.cert.server_id,
                &[],
                NOW,
                x,
            )
            .map(|(_, h)| h)
        };
        assert_eq!(fin(Some(&ext)), Ok(bind(&fh, &sh)));
        assert_eq!(fin(None), Err(LiteError::Core(CE::BadSignature)));
    }

    // No wire message can carry an "ext" member: the transcript's ext comes only from the
    // FULL certs, never from attacker-supplied JSON.
    #[test]
    fn ext_member_on_the_wire_is_rejected() {
        let e = env();
        let (fh, _) = hello(&e);
        let (sh, _) = server(&e, &fh).unwrap();
        let bad = LiteError::Malformed("bad handshake message");
        let with_ext = |v: serde_json::Value| {
            let mut v = v;
            v["ext"] = json!("00".repeat(32));
            canon(&v).unwrap()
        };
        let hv = serde_json::to_value(&fh.lite).unwrap();
        assert_eq!(Hello::parse(&with_ext(hv)).unwrap_err(), bad);
        let shv = serde_json::to_value(&sh.lite).unwrap();
        assert_eq!(ServerHello::parse(&with_ext(shv)).unwrap_err(), bad);
        let fhv = serde_json::to_value(&fh).unwrap();
        assert_eq!(
            FullHello::parse(&with_ext(fhv)).unwrap_err(),
            FullError::Lite(LiteError::Malformed("bad handshake message"))
        );
        let fshv = serde_json::to_value(&sh).unwrap();
        assert_eq!(
            FullServerHello::parse(&with_ext(fshv)).unwrap_err(),
            FullError::Lite(bad)
        );
    }
}

#[cfg(test)]
mod edge_tests_fw1_33 {
    use super::fixtures::*;
    use super::*;
    use crate::lite::session::LiteError;
    use rand::rngs::OsRng;

    const END: u64 = 170; // the minimum under test; every other input expires at 200

    fn call() -> serde_json::Value {
        json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo"}})
    }

    /// A FULL handshake where only `which` expires at END.
    fn pair_with(which: usize) -> (FullSession, FullSession) {
        let mut e = env();
        match which {
            0 => {
                e.w.cert.expires_at = END;
                e.w.cert.sign(&key(1)).unwrap();
            }
            1 => {
                e.server_identity.expires_at = END;
                e.server_identity.sign(&e.reg).unwrap();
            }
            2 => {
                e.agent_cert.expires_at = END;
                e.agent_cert.sign(&e.reg).unwrap();
            }
            3 => {
                e.user_cert.expires_at = END;
                e.user_cert.sign(&e.reg).unwrap();
            }
            _ => e.token = token(&e.user, &e.agent_cert, &["echo"], END),
        }
        let (fh, secret) = hello(&e);
        let (sh, pending) = server(&e, &fh).unwrap();
        let (fin, c) = client(&e, &fh, &secret, &sh).unwrap();
        (c, full_accept_finish(pending, &fin).unwrap())
    }

    // M8: not_after is the minimum of the five inputs; each one is the minimum in turn.
    // open and seal both refuse at now >= not_after, one tick earlier both work.
    #[test]
    fn not_after_is_the_minimum_of_the_five_inputs() {
        let expired = FullError::Lite(LiteError::SessionExpired);
        for which in 0..5 {
            let (mut c, mut s) = pair_with(which);
            assert_eq!(
                (c.lite().not_after(), s.lite().not_after()),
                (END, END),
                "input {which}"
            );
            let b = c.seal(&call(), END - 1, &mut OsRng).unwrap();
            assert_eq!(s.open(&b, END - 1).unwrap(), call(), "input {which}");
            let r = json!({"jsonrpc":"2.0","id":1,"result":{}});
            let b = s.seal(&r, END - 1, &mut OsRng).unwrap();
            assert_eq!(c.open(&b, END - 1).unwrap(), r, "input {which}");
            // at not_after: seal refused on both ends ...
            assert_eq!(
                err(c.seal(&call(), END, &mut OsRng)),
                expired,
                "input {which}"
            );
            assert_eq!(err(s.seal(&r, END, &mut OsRng)), expired, "input {which}");
            // ... and a message sealed in time is refused when opened at or after not_after
            let b = c.seal(&call(), END - 1, &mut OsRng).unwrap();
            assert_eq!(err(s.open(&b, END)), expired, "input {which}");
            assert_eq!(err(s.open(&b, END + 100)), expired, "input {which}");
            // refusal burned no nonce: still opens while the session lives
            assert_eq!(s.open(&b, END - 1).unwrap(), call(), "input {which}");
        }
    }

    fn err<T>(r: Result<T, FullError>) -> FullError {
        r.err().expect("expected an error")
    }

    // all inputs equal: the session ends at 200
    #[test]
    fn not_after_without_a_lower_input_is_200() {
        let (c, s) = full_pair();
        assert_eq!((c.lite().not_after(), s.lite().not_after()), (200, 200));
    }

    // m18: a core error reaches FullError by exactly one path, through LiteError::Core.
    #[test]
    fn core_errors_map_through_lite_error() {
        let e: FullError = CoreError::Expired.into();
        assert_eq!(e, FullError::Lite(LiteError::Core(CoreError::Expired)));
    }
}

#[cfg(test)]
mod edge_tests_fw1_33_tw {
    use super::fixtures::*;
    use super::*;
    use crate::lite::session::LiteError;
    use rand::rngs::OsRng;
    use serde_json::Value;

    const EXPIRED: FullError = FullError::Lite(LiteError::SessionExpired);

    fn call() -> Value {
        json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo"}})
    }

    fn fail<T: std::fmt::Debug>(r: Result<T, FullError>) -> FullError {
        r.expect_err("expected an error")
    }

    /// Set the five session-end inputs and re-sign each (cap cert, server identity, agent
    /// cert, user cert, delegation exp).
    fn set_ends(e: &mut Env, ends: [u64; 5]) {
        e.w.cert.expires_at = ends[0];
        e.w.cert.sign(&key(1)).unwrap();
        e.server_identity.expires_at = ends[1];
        e.server_identity.sign(&e.reg).unwrap();
        e.agent_cert.expires_at = ends[2];
        e.agent_cert.sign(&e.reg).unwrap();
        e.user_cert.expires_at = ends[3];
        e.user_cert.sign(&e.reg).unwrap();
        e.token = token(&e.user, &e.agent_cert, &["echo"], ends[4]);
    }

    fn handshake(e: &Env) -> (FullSession, FullSession) {
        let (fh, secret) = hello(e);
        let (sh, pending) = server(e, &fh).unwrap();
        let (fin, c) = client(e, &fh, &secret, &sh).unwrap();
        (c, full_accept_finish(pending, &fin).unwrap())
    }

    /// Seal at `now - 1` works both ways and opens; at `end` both seal and open refuse.
    fn assert_ends_at(c: &mut FullSession, s: &mut FullSession, end: u64, why: &str) {
        assert_eq!(
            (c.lite().not_after(), s.lite().not_after()),
            (end, end),
            "{why}"
        );
        let b = c.seal(&call(), end - 1, &mut OsRng).unwrap();
        assert_eq!(s.open(&b, end - 1).unwrap(), call(), "{why}");
        let r = json!({"jsonrpc":"2.0","id":1,"result":{}});
        let b = s.seal(&r, end - 1, &mut OsRng).unwrap();
        assert_eq!(c.open(&b, end - 1).unwrap(), r, "{why}");
        assert_eq!(fail(c.seal(&call(), end, &mut OsRng)), EXPIRED, "{why}");
        assert_eq!(fail(s.seal(&r, end, &mut OsRng)), EXPIRED, "{why}");
        let b = c.seal(&call(), end - 1, &mut OsRng).unwrap();
        assert_eq!(fail(s.open(&b, end)), EXPIRED, "{why}");
    }

    // M8: a delegation exp lower than every cert, one second after the handshake: the
    // session lives exactly one second (NOW works, NOW + 1 is refused).
    #[test]
    fn delegation_exp_just_after_the_handshake_bounds_the_session() {
        let mut e = env();
        set_ends(&mut e, [200, 200, 200, 200, NOW + 1]);
        let (mut c, mut s) = handshake(&e);
        assert_ends_at(&mut c, &mut s, NOW + 1, "delegation NOW+1");
    }

    // Order at the handshake: inputs already expired at handshake time are refused by the
    // handshake itself (the session never exists). The delegation at exp = NOW and the
    // agent/user certs at expires_at = NOW (and 0) are refused by full_respond.
    #[test]
    fn client_inputs_expired_at_handshake_are_refused_by_full_respond() {
        for end in [0, NOW] {
            let mut e = env();
            set_ends(&mut e, [200, 200, 200, 200, end]);
            let (fh, _) = hello(&e);
            assert_eq!(fail(server(&e, &fh)), FullError::DelegationExpired, "{end}");
            for which in [2, 3] {
                let mut e = env();
                let mut ends = [200; 5];
                ends[which] = end;
                set_ends(&mut e, ends);
                let (fh, _) = hello(&e);
                assert_eq!(
                    fail(server(&e, &fh)),
                    FullError::Lite(LiteError::Core(CoreError::Expired)),
                    "input {which} at {end}"
                );
            }
        }
    }

    // Order at the handshake for the server's own inputs: full_respond does not check its own
    // capability cert or identity, so the pending server session exists with not_after <= now
    // (dead on arrival); the client's full_finish refuses with Expired.
    #[test]
    fn server_inputs_expired_at_handshake_refused_by_the_client() {
        for which in [0, 1] {
            for end in [0, NOW] {
                let mut e = env();
                let mut ends = [200; 5];
                ends[which] = end;
                set_ends(&mut e, ends);
                let (fh, secret) = hello(&e);
                let (sh, pending) = server(&e, &fh).unwrap();
                assert_eq!(pending.session.not_after(), end, "input {which} at {end}");
                assert_eq!(
                    fail(client(&e, &fh, &secret, &sh)),
                    FullError::Lite(LiteError::Core(CoreError::Expired)),
                    "input {which} at {end}"
                );
            }
        }
    }

    // Equal expires_at across inputs: all five at 170, and a tie of two at the minimum.
    #[test]
    fn equal_expiries_across_inputs() {
        let mut e = env();
        set_ends(&mut e, [170; 5]);
        let (mut c, mut s) = handshake(&e);
        assert_ends_at(&mut c, &mut s, 170, "all equal");
        for (i, j) in [(0, 4), (1, 2), (2, 3), (3, 4)] {
            let mut e = env();
            let mut ends = [190; 5];
            (ends[i], ends[j]) = (170, 170);
            set_ends(&mut e, ends);
            let (mut c, mut s) = handshake(&e);
            assert_ends_at(&mut c, &mut s, 170, &format!("tie {i},{j}"));
        }
    }

    // Upper boundary: every input at u64::MAX gives not_after = u64::MAX (u64::MAX - 1 is the
    // last usable instant); a delegation at u64::MAX never raises the cert bound.
    #[test]
    fn u64_max_inputs() {
        let mut e = env();
        set_ends(&mut e, [u64::MAX; 5]);
        let (mut c, mut s) = handshake(&e);
        assert_eq!(
            (c.lite().not_after(), s.lite().not_after()),
            (u64::MAX, u64::MAX)
        );
        let m = u64::MAX - 1;
        let b = c.seal(&call(), m, &mut OsRng).unwrap();
        assert_eq!(s.open(&b, m).unwrap(), call());
        assert_eq!(fail(c.seal(&call(), u64::MAX, &mut OsRng)), EXPIRED);
        let b = c.seal(&call(), m, &mut OsRng).unwrap();
        assert_eq!(fail(s.open(&b, u64::MAX)), EXPIRED);
        let mut e = env();
        set_ends(&mut e, [200, 200, 200, 200, u64::MAX]);
        let (c, s) = handshake(&e);
        assert_eq!((c.lite().not_after(), s.lite().not_after()), (200, 200));
    }

    // P3 (proto-M8 restatement): a revoke ingested after the handshake does not end a live
    // session; it keeps working until not_after (200) and ends there. A new handshake after
    // the revoke is refused: agent or user revoked -> the server refuses; server identity
    // revoked -> the client refuses.
    #[test]
    fn revoke_ends_no_live_session_but_refuses_the_next_handshake() {
        for who in ["agent", "user", "server"] {
            let mut e = env();
            let (mut c, mut s) = handshake(&e);
            let id = match who {
                "agent" => e.agent_cert.id.clone(),
                "user" => e.user_cert.id.clone(),
                _ => e.server_identity.id.clone(),
            };
            e.w.trust.revoke(&id);
            assert!(e.w.trust.is_revoked(&id));
            // the live session: documented design, it ends at not_after, not at the revoke
            for now in [NOW, 199] {
                let b = c.seal(&call(), now, &mut OsRng).unwrap();
                assert_eq!(s.open(&b, now).unwrap(), call(), "{who} at {now}");
            }
            let b = c.seal(&call(), 199, &mut OsRng).unwrap();
            assert_eq!(fail(s.open(&b, 200)), EXPIRED, "{who}");
            assert_eq!(fail(c.seal(&call(), 200, &mut OsRng)), EXPIRED, "{who}");
            // the next handshake
            let revoked = FullError::Lite(LiteError::Core(CoreError::Revoked));
            let (fh, secret) = hello(&e);
            match who {
                "server" => {
                    let (sh, _) = server(&e, &fh).unwrap();
                    assert_eq!(fail(client(&e, &fh, &secret, &sh)), revoked, "{who}");
                }
                _ => assert_eq!(fail(server(&e, &fh)), revoked, "{who}"),
            }
        }
    }
}

#[cfg(test)]
mod edge_tests_fw1_36 {
    use super::fixtures::*;
    use super::*;

    fn pair_with_scope(scope: &[&str]) -> (FullSession, FullSession) {
        let e = env();
        let (mut fh, secret) = hello(&e);
        fh.delegation = vec![token(&e.user, &e.agent_cert, scope, 200)];
        let (sh, pending) = server(&e, &fh).unwrap();
        let (fin, c) = client(&e, &fh, &secret, &sh).unwrap();
        (c, full_accept_finish(pending, &fin).unwrap())
    }

    // M9: Debug prints the sid, the ctx and the directions, never key bytes (hex or array form).
    #[test]
    fn debug_output_redacts_key_material() {
        let (c, s) = full_pair();
        for side in [&c, &s] {
            let dbg = format!("{side:?}");
            let lite_dbg = format!("{:?}", side.lite());
            for k in [side.lite().k_send(), side.lite().k_recv()] {
                for text in [&dbg, &lite_dbg] {
                    assert!(!text.contains(&to_hex(k)), "hex key in {text}");
                    assert!(!text.contains(&format!("{k:?}")), "array key in {text}");
                    assert!(!text.to_lowercase().contains("k_send"), "{text}");
                }
            }
            assert!(dbg.contains(side.lite().sid()));
            assert!(lite_dbg.contains(side.lite().sid()));
            assert!(dbg.contains(&side.ctx().user_id));
        }
    }

    // M9: the getters return what the handshake set.
    #[test]
    fn getters_return_what_the_handshake_set() {
        let e = env();
        let (fh, secret) = hello(&e);
        let (sh, pending) = server(&e, &fh).unwrap();
        let (fin, c) = client(&e, &fh, &secret, &sh).unwrap();
        let s = full_accept_finish(pending, &fin).unwrap();
        let h = bind(&fh, &sh);
        for side in [&c, &s] {
            assert_eq!(side.lite().sid(), to_hex(&h[..16]));
            assert_eq!(side.ctx().sid, side.lite().sid());
            assert_eq!(side.server_id(), e.w.cert.server_id);
            assert_eq!(side.lite().server_id(), e.w.cert.server_id);
            assert_eq!(side.ctx().user_id, e.user_cert.id);
            assert_eq!(side.ctx().agent_id, e.agent_cert.id);
            assert_eq!(side.ctx_hash(), to_hex(&side.ctx().hash()));
            assert_eq!(side.lite().not_after(), 200);
        }
        assert_eq!(*c.ctx(), fin.ctx);
        assert_eq!(c.lite().k_send(), s.lite().k_recv());
    }

    // m2: scope matching is exact; "*" is a literal, not a wildcard.
    #[test]
    fn scope_is_an_exact_match() {
        let denied = Err(FullError::ScopeDenied);
        // empty scope list grants nothing
        let (c, s) = pair_with_scope(&[]);
        for side in [&c, &s] {
            assert_eq!(side.check_scope("echo"), denied);
        }
        // "*" does not grant "echo" (or anything else)
        let (c, s) = pair_with_scope(&["*"]);
        for side in [&c, &s] {
            for tool in ["echo", "rm", ""] {
                assert_eq!(side.check_scope(tool), denied, "{tool:?}");
            }
        }
        // case variants, prefixes, suffixes and padding of the one granted name
        let (c, s) = pair_with_scope(&["echo"]);
        for side in [&c, &s] {
            side.check_scope("echo").unwrap();
            for tool in [
                "Echo", "ECHO", "ech", "echo2", " echo", "echo ", "echo*", "*",
            ] {
                assert_eq!(side.check_scope(tool), denied, "{tool:?}");
            }
        }
        // a scope entry with a case or prefix variant does not grant the plain name
        for scope in ["Echo", "ech", "echo*", "ec*", " echo"] {
            let (c, _) = pair_with_scope(&[scope]);
            assert_eq!(c.check_scope("echo"), denied, "{scope:?}");
        }
    }
}

#[cfg(test)]
mod edge_tests_fw1_36_tw {
    use super::fixtures::*;
    use super::*;
    use crate::lite::session::edge_tests_fw1_36_tw::key_leak;

    fn pair_with_scope(scope: &[&str]) -> (FullSession, FullSession) {
        let e = env();
        let (mut fh, secret) = hello(&e);
        fh.delegation = vec![token(&e.user, &e.agent_cert, scope, 200)];
        let (sh, pending) = server(&e, &fh).unwrap();
        let (fin, c) = client(&e, &fh, &secret, &sh).unwrap();
        (c, full_accept_finish(pending, &fin).unwrap())
    }

    fn assert_no_leak(texts: &[String], keys: &[[u8; 32]; 2], why: &str) {
        for t in texts {
            for k in keys {
                assert_eq!(key_leak(t, k), None, "{why}: {t}");
            }
            assert!(!t.contains("k_send") && !t.contains("k_recv"), "{why}: {t}");
            assert!(!t.contains("replay"), "{why}: {t}");
        }
    }

    // M9: over several handshakes (fresh random keys each), neither PendingFull nor
    // FullSession, alone or nested in Option/Vec, prints the session keys in any form.
    #[test]
    fn full_debug_never_prints_key_bytes() {
        let e = env();
        for round in 0..8 {
            let (fh, secret) = hello(&e);
            let (sh, pending) = server(&e, &fh).unwrap();
            let keys = [*pending.session.k_send(), *pending.session.k_recv()];
            let why = format!("round {round}");
            assert_no_leak(
                &[
                    format!("{pending:?}"),
                    format!("{pending:#?}"),
                    format!("{:?}", Some(&pending)),
                ],
                &keys,
                &why,
            );
            let (fin, c) = client(&e, &fh, &secret, &sh).unwrap();
            let s = full_accept_finish(pending, &fin).unwrap();
            assert_eq!([*c.lite().k_recv(), *c.lite().k_send()], keys);
            assert_no_leak(
                &[
                    format!("{c:?}"),
                    format!("{s:#?}"),
                    format!("{:?}", Some(&c)),
                    format!("{:#?}", vec![&c, &s]),
                    format!("{:?}", (Some(&s), vec![Some(&c)])),
                ],
                &keys,
                &why,
            );
        }
    }

    // M9 (the replay window): after traffic, the FULL Debug carries none of the seen nonces.
    #[test]
    fn full_debug_never_prints_the_replay_window() {
        let (mut c, mut s) = full_pair();
        let m = serde_json::json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{}});
        let mut nonces = Vec::new();
        for _ in 0..4 {
            let b = c.seal(&m, NOW, &mut rand::rngs::OsRng).unwrap();
            let v: serde_json::Value = serde_json::from_slice(&b).unwrap();
            nonces.push(v["tmcp"]["nonce"].as_str().unwrap().to_owned());
            s.open(&b, NOW).unwrap();
        }
        for t in [format!("{s:?}"), format!("{s:#?}")] {
            for n in &nonces {
                assert!(!t.to_lowercase().contains(n), "nonce {n} in {t}");
            }
        }
    }

    // m2: exact match means no Unicode normalisation, no NUL or whitespace trimming, no
    // case folding and no confusable folding; "" is an ordinary name.
    #[test]
    fn scope_exact_match_unicode_nul_and_empty() {
        let denied = Err(FullError::ScopeDenied);
        let nfc = "caf\u{e9}";
        let nfd = "cafe\u{301}";
        let cases: [(&[&str], &[&str], &[&str]); 7] = [
            // (scope, granted, denied)
            (&[nfc], &[nfc], &[nfd, "cafe", "CAF\u{c9}"]),
            (&[nfd], &[nfd], &[nfc, "cafe"]),
            (
                &["echo"],
                &["echo"],
                &[
                    "echo\0",
                    "\0echo",
                    "echo\n",
                    "echo\t",
                    "echo\u{200b}",
                    "\u{feff}echo",
                    "\u{ff45}\u{ff43}\u{ff48}\u{ff4f}", // fullwidth
                    "\u{435}cho",                       // Cyrillic e
                    "",
                ],
            ),
            (&["echo\0"], &["echo\0"], &["echo", ""]),
            (&[""], &[""], &["echo", "*", " "]),
            (&["echo", ""], &["echo", ""], &["*", "rm"]),
            (&["*", ""], &["*", ""], &["echo", "rm"]),
        ];
        for (scope, granted, refused) in cases {
            let (c, s) = pair_with_scope(scope);
            for side in [&c, &s] {
                // the scope is the signed token's scope, verbatim: nothing added or folded
                let want: Vec<Vec<String>> = vec![scope.iter().map(|x| x.to_string()).collect()];
                assert_eq!(side.scopes(), want.as_slice(), "{scope:?}");
                for t in granted {
                    assert_eq!(side.check_scope(t), Ok(()), "{scope:?} grants {t:?}");
                }
                for t in refused {
                    assert_eq!(side.check_scope(t), denied, "{scope:?} denies {t:?}");
                }
            }
        }
    }

    // m2: with several scope lists a tool must be in every one; an empty list or a list
    // holding only "" vetoes every other name.
    #[test]
    fn scope_every_list_must_name_the_tool() {
        let e = env();
        let (fh, secret) = hello(&e);
        let s = |scopes: Vec<Vec<&str>>| {
            let (sh, pending) = server(&e, &fh).unwrap();
            let (fin, _) = client(&e, &fh, &secret, &sh).unwrap();
            let scopes = scopes
                .into_iter()
                .map(|l| l.into_iter().map(String::from).collect())
                .collect();
            FullSession::new(pending.session, fin.ctx, scopes)
        };
        let denied = Err(FullError::ScopeDenied);
        assert_eq!(s(vec![vec!["echo"], vec![""]]).check_scope("echo"), denied);
        assert_eq!(s(vec![vec!["echo"], vec![]]).check_scope("echo"), denied);
        assert_eq!(s(vec![vec!["*"], vec!["echo"]]).check_scope("echo"), denied);
        assert_eq!(
            s(vec![vec!["echo", ""], vec!["echo"]]).check_scope(""),
            denied
        );
        assert_eq!(s(vec![vec![]]).check_scope(""), denied);
        assert_eq!(s(vec![]).check_scope(""), denied);
        s(vec![vec!["echo", ""], vec!["echo"]])
            .check_scope("echo")
            .unwrap();
        s(vec![vec![""], vec![""]]).check_scope("").unwrap();
    }

    // M9: the public getters agree with the session; server_id is the capability cert's
    // server and ctx is the finished ctx, on both sides.
    #[test]
    fn public_getters_match_the_handshake() {
        let e = env();
        let (fh, secret) = hello(&e);
        let (sh, pending) = server(&e, &fh).unwrap();
        let (fin, c) = client(&e, &fh, &secret, &sh).unwrap();
        let s = full_accept_finish(pending, &fin).unwrap();
        for side in [&c, &s] {
            assert_eq!(side.server_id(), e.w.cert.server_id);
            assert_eq!(side.server_id(), side.lite().server_id());
            assert_eq!(side.ctx(), &fin.ctx);
            assert_eq!(side.ctx().sid, side.lite().sid());
        }
    }
}

// D2: the hybrid KEM in the FULL handshake (spec-pq §3): members in the nested `lite` objects,
// T = LITE T with ext, kem and ct; sig_s and sig_c cover the hybrid h.
#[cfg(test)]
mod kem_tests {
    use super::fixtures::*;
    use super::*;
    use crate::lite::handshake::transcript_hash;
    use crate::lite::session::LiteError;
    use rand::rngs::{OsRng, StdRng};
    use rand::SeedableRng;
    use tmcp_core::error::Error as CE;

    const HY: &str = "x25519-mlkem768";
    const BAD_SIG: FullError = FullError::Lite(LiteError::Core(CE::BadSignature));

    struct Hy {
        e: Env,
        fh: FullHello,
        secret: StaticSecret,
        seed: KemSeed,
        sh: FullServerHello,
        pending: PendingFull,
    }

    fn hy() -> Hy {
        let e = env();
        let (fh, secret, seed) = full_client_hello_hybrid(
            e.agent_cert.clone(),
            e.user_cert.clone(),
            vec![e.token.clone()],
            &mut OsRng,
        );
        let (sh, pending) = server(&e, &fh).unwrap();
        Hy {
            e,
            fh,
            secret,
            seed,
            sh,
            pending,
        }
    }

    fn fin(
        h: &Hy,
        fh: &FullHello,
        sh: &FullServerHello,
        seed: Option<&KemSeed>,
    ) -> Result<(Finish, FullSession), FullError> {
        full_finish_with_kem(
            fh,
            &h.secret,
            seed,
            sh,
            &h.e.w.trust,
            &h.e.w.cert.server_id,
            &["tools".into()],
            &h.e.agent,
            Risk::Low,
            NOW,
        )
    }

    fn err<T>(r: Result<T, FullError>) -> FullError {
        match r {
            Ok(_) => panic!("expected an error"),
            Err(e) => e,
        }
    }

    /// The transcript hash of the FULL reply, recomputed with or without its KEM members.
    fn h_of_reply(h: &Hy, with_kem: bool) -> [u8; 32] {
        let ext = ext_hash(&h.fh, &h.sh.server_identity).unwrap();
        let ct = h.sh.lite.ct.as_deref().unwrap();
        transcript_hash(
            &h.fh.lite,
            Tier::Full,
            &h.sh.lite.ns,
            &h.sh.lite.epk_s,
            &h.sh.lite.cert,
            &h.sh.lite.tool_records,
            Some(&ext),
            with_kem.then_some((HY, ct)),
        )
        .unwrap()
    }

    #[test]
    fn full_hybrid_round_trip_keys_match() {
        let h = hy();
        assert_eq!(h.fh.lite.tiers_offered, vec![Tier::Full]);
        assert_eq!(h.sh.lite.kem.as_deref(), Some(HY));
        assert!(h.sh.lite.ct.is_some());
        let (f, c) = fin(&h, &h.fh, &h.sh, Some(&h.seed)).unwrap();
        // sig_c covers the hybrid h
        let th = h_of_reply(&h, true);
        assert_eq!(f.sig_c, fin_sig(&h.e.agent, &th, &f.ctx).unwrap());
        assert_eq!(c.lite().sid(), to_hex(&th[..16]));
        let s = full_accept_finish(h.pending, &f).unwrap();
        assert_eq!(c.lite().sid(), s.lite().sid());
        assert_eq!(c.lite().k_send(), s.lite().k_recv());
        assert_eq!(c.lite().k_recv(), s.lite().k_send());
        assert_eq!(c.ctx_hash(), s.ctx_hash());
    }

    #[test]
    fn full_hybrid_and_classical_from_the_same_randomness_differ() {
        let e = env();
        let args = || {
            (
                e.agent_cert.clone(),
                e.user_cert.clone(),
                vec![e.token.clone()],
            )
        };
        let (a, b, c) = args();
        let (fc, sc) = full_client_hello(a, b, c, &mut StdRng::seed_from_u64(1));
        let (a, b, c) = args();
        let (fh, sh_, seed) = full_client_hello_hybrid(a, b, c, &mut StdRng::seed_from_u64(1));
        assert_eq!((&fc.lite.nc, &fc.lite.epk_c), (&fh.lite.nc, &fh.lite.epk_c));
        let id = &e.w.cert.server_id;
        let run = |hello: &FullHello, secret: &StaticSecret, seed: Option<&KemSeed>| {
            let mut rng = StdRng::seed_from_u64(2);
            let (sh, _) = full_respond(
                hello,
                &e.w.cert,
                &e.w.srv,
                e.w.records.clone(),
                &e.server_identity,
                &e.w.trust,
                NOW,
                &mut rng,
            )
            .unwrap();
            full_finish_with_kem(
                hello,
                secret,
                seed,
                &sh,
                &e.w.trust,
                id,
                &["tools".into()],
                &e.agent,
                Risk::Low,
                NOW,
            )
            .unwrap()
            .1
        };
        let (kc, kh) = (run(&fc, &sc, None), run(&fh, &sh_, Some(&seed)));
        assert_ne!(kc.lite().sid(), kh.lite().sid());
        assert_ne!(kc.lite().k_send(), kh.lite().k_send());
        assert_ne!(kc.lite().k_recv(), kh.lite().k_recv());
    }

    #[test]
    fn classical_full_messages_carry_no_kem_member() {
        let e = env();
        let (fh, secret) = hello(&e);
        let (sh, pending) = server(&e, &fh).unwrap();
        for j in [
            serde_json::to_string(&fh).unwrap(),
            serde_json::to_string(&sh).unwrap(),
        ] {
            assert!(!j.contains("kem") && !j.contains("ek_c") && !j.contains("\"ct\""));
        }
        let (f, _) = client(&e, &fh, &secret, &sh).unwrap();
        full_accept_finish(pending, &f).unwrap();
    }

    #[test]
    fn full_hybrid_ct_replaced_fails_at_sig_s() {
        let mut h = hy();
        let other = hy();
        assert_ne!(h.sh.lite.ct, other.sh.lite.ct);
        h.sh.lite.ct = other.sh.lite.ct.clone();
        assert_eq!(err(fin(&h, &h.fh, &h.sh, Some(&h.seed))), BAD_SIG);
    }

    #[test]
    fn full_hybrid_kem_members_removed_fail_at_sig_s() {
        let mut h = hy();
        h.sh.lite.kem = None;
        h.sh.lite.ct = None;
        assert_eq!(err(fin(&h, &h.fh, &h.sh, Some(&h.seed))), BAD_SIG);
    }

    #[test]
    fn full_hybrid_kem_rewritten_is_refused() {
        let mut h = hy();
        h.sh.lite.kem = Some("x25519".into());
        assert_eq!(
            err(fin(&h, &h.fh, &h.sh, Some(&h.seed))),
            FullError::Lite(LiteError::Malformed("kem member present for x25519"))
        );
        h.sh.lite.kem = None; // ct kept: a classical reply with a ct
        assert_eq!(
            err(fin(&h, &h.fh, &h.sh, Some(&h.seed))),
            FullError::Lite(LiteError::Core(CE::BadCt))
        );
    }

    #[test]
    fn full_hybrid_offer_changed_fails_at_sig_s() {
        let h = hy();
        let mut fh = h.fh.clone();
        fh.lite.kem = Some(vec!["x25519".into(), HY.into()]);
        // the reply still names an offered KEM, but the hello it signed differs
        assert_eq!(err(fin(&h, &fh, &h.sh, Some(&h.seed))), BAD_SIG);
    }

    #[test]
    fn full_hybrid_sig_c_over_a_classical_h_is_refused_by_the_server() {
        let h = hy();
        let (f, _) = fin(&h, &h.fh, &h.sh, Some(&h.seed)).unwrap();
        let classical = h_of_reply(&h, false);
        assert_ne!(classical, h_of_reply(&h, true));
        let forged = Finish {
            sig_c: fin_sig(&h.e.agent, &classical, &f.ctx).unwrap(),
            ctx: f.ctx.clone(),
        };
        assert_eq!(
            full_accept_finish(h.pending, &forged).err(),
            Some(FullError::BadFinish)
        );
    }

    #[test]
    fn full_hybrid_reply_without_a_seed_is_an_error_not_a_panic() {
        let h = hy();
        let missing = FullError::Lite(LiteError::Malformed("kem seed missing"));
        assert_eq!(err(fin(&h, &h.fh, &h.sh, None)), missing);
        assert_eq!(err(client(&h.e, &h.fh, &h.secret, &h.sh)), missing);
    }
}

// D2 edge tests (test writer, from the diff and spec-pq §3 only): FULL hello shape, T with
// ext/kem/ct recomputed independently, ext and offer tampering, finish replay across hybrid
// sessions, v1 delegation checks under the hybrid, and no panic on random kem/ct members.
#[cfg(test)]
mod edge_tests_d2_tw {
    use super::fixtures::*;
    use super::*;
    use crate::lite::handshake::sig_input;
    use crate::lite::session::LiteError;
    use proptest::prelude::*;
    use rand::rngs::{OsRng, StdRng};
    use rand::SeedableRng;
    use serde_json::Value;
    use tmcp_core::error::Error as CE;
    use tmcp_core::kem::CT_LEN;

    const HY: &str = "x25519-mlkem768";
    const BAD_SIG: FullError = FullError::Lite(LiteError::Core(CE::BadSignature));

    fn hy_hello(e: &Env) -> (FullHello, StaticSecret, KemSeed) {
        full_client_hello_hybrid(
            e.agent_cert.clone(),
            e.user_cert.clone(),
            vec![e.token.clone()],
            &mut OsRng,
        )
    }

    fn fin(
        e: &Env,
        fh: &FullHello,
        secret: &StaticSecret,
        seed: Option<&KemSeed>,
        sh: &FullServerHello,
    ) -> Result<(Finish, FullSession), FullError> {
        full_finish_with_kem(
            fh,
            secret,
            seed,
            sh,
            &e.w.trust,
            &e.w.cert.server_id,
            &["tools".into()],
            &e.agent,
            Risk::Low,
            NOW,
        )
    }

    fn err<T>(r: Result<T, FullError>) -> FullError {
        match r {
            Ok(_) => panic!("expected an error"),
            Err(e) => e,
        }
    }

    fn keys(o: &Value) -> Vec<String> {
        let mut k: Vec<String> = o.as_object().unwrap().keys().cloned().collect();
        k.sort();
        k
    }

    /// T and h written out from spec-pq §3 / v1 §5, without `transcript_hash` or `ext_hash`.
    fn my_h(fh: &FullHello, sh: &FullServerHello, hybrid: bool) -> [u8; 32] {
        let hj = |v: Value| to_hex(&sha256(&canon(&v).unwrap()));
        let ext = hj(json!({
            "agent_cert": serde_json::to_value(&fh.agent_cert).unwrap(),
            "user_cert": serde_json::to_value(&fh.user_cert).unwrap(),
            "delegation": serde_json::to_value(&fh.delegation).unwrap(),
            "server_identity": serde_json::to_value(&sh.server_identity).unwrap(),
        }));
        let mut t = json!({
            "hello": serde_json::to_value(&fh.lite).unwrap(),
            "tier": "full",
            "ns": sh.lite.ns,
            "epk_s": sh.lite.epk_s,
            "hc": hj(serde_json::to_value(&sh.lite.cert).unwrap()),
            "ht": hj(serde_json::to_value(&sh.lite.tool_records).unwrap()),
            "ext": ext,
        });
        if hybrid {
            t["kem"] = json!(HY);
            t["ct"] = json!(sh.lite.ct.clone().unwrap());
        }
        sha256(&canon(&t).unwrap())
    }

    fn hkdf32(salt: &[u8], ikm: &[u8], label: &[u8], h: &[u8; 32]) -> Vec<u8> {
        crypto::hkdf_sha256(salt, ikm, &[label, h.as_slice()].concat(), 32).unwrap()
    }

    fn salt_dh(fh: &FullHello, sh: &FullServerHello, secret: &StaticSecret) -> (Vec<u8>, [u8; 32]) {
        let epk_s: [u8; 32] = from_hex(&sh.lite.epk_s).unwrap().try_into().unwrap();
        let dh = crypto::x25519_shared(secret, &epk_s).unwrap();
        let salt = [
            from_hex(&fh.lite.nc).unwrap(),
            from_hex(&sh.lite.ns).unwrap(),
        ]
        .concat();
        (salt, dh)
    }

    // AC1: only tier `full` is offered; the hybrid members are in the nested `lite` objects.
    #[test]
    fn hybrid_full_hello_offers_only_full_with_members_nested() {
        let e = env();
        let (fh, _, seed) = hy_hello(&e);
        let j = serde_json::to_value(&fh).unwrap();
        assert_eq!(keys(&j), ["agent_cert", "delegation", "lite", "user_cert"]);
        assert_eq!(j["lite"]["tiers_offered"], json!(["full"]));
        assert_eq!(j["lite"]["kem"], json!([HY, "x25519"]));
        assert_eq!(j["lite"]["ek_c"], json!(to_hex(&seed.ek())));
        let (sh, _) = server(&e, &fh).unwrap();
        let s = serde_json::to_value(&sh).unwrap();
        assert_eq!(keys(&s), ["lite", "server_identity"]);
        assert_eq!(s["lite"]["tier"], json!("full"));
        assert_eq!(s["lite"]["kem"], json!(HY));
        assert_eq!(s["lite"]["ct"].as_str().unwrap().len(), 2 * CT_LEN);
        // the wire form parses back to the same messages
        assert_eq!(FullHello::parse(&canon(&j).unwrap()).unwrap(), fh);
        assert_eq!(FullServerHello::parse(&canon(&s).unwrap()).unwrap(), sh);
    }

    // AC1: classical FULL keeps exactly the v1 members and the v1 hello from the same RNG.
    #[test]
    fn classical_full_hello_has_exactly_the_v1_members() {
        let e = env();
        let (fh, _) = full_client_hello(
            e.agent_cert.clone(),
            e.user_cert.clone(),
            vec![e.token.clone()],
            &mut StdRng::seed_from_u64(9),
        );
        let j = serde_json::to_value(&fh).unwrap();
        assert_eq!(keys(&j["lite"]), ["epk_c", "nc", "tiers_offered", "v"]);
        assert_eq!(j["lite"]["tiers_offered"], json!(["full"]));
        let (lite, _) = client_hello(vec![Tier::Full], &mut StdRng::seed_from_u64(9));
        assert_eq!(fh.lite, lite);
        let (sh, _) = server(&e, &fh).unwrap();
        let s = serde_json::to_value(&sh).unwrap();
        assert_eq!(
            keys(&s["lite"]),
            ["cert", "epk_s", "ns", "sig_s", "tier", "tool_records"]
        );
    }

    // AC1 + AC2: the classical FULL h and keys are the v1 ones, recomputed by hand.
    #[test]
    fn classical_full_keys_recomputed_independently_match_v1() {
        let e = env();
        let (fh, secret) = hello(&e);
        let (sh, _) = server(&e, &fh).unwrap();
        let (_, c) = client(&e, &fh, &secret, &sh).unwrap();
        let h = my_h(&fh, &sh, false);
        assert_eq!(c.lite().sid(), to_hex(&h[..16]));
        let (salt, dh) = salt_dh(&fh, &sh, &secret);
        assert_eq!(
            c.lite().k_send().to_vec(),
            hkdf32(&salt, &dh, b"tmcp1 c2s", &h)
        );
        assert_eq!(
            c.lite().k_recv().to_vec(),
            hkdf32(&salt, &dh, b"tmcp1 s2c", &h)
        );
    }

    // AC2: T = LITE T + ext + kem + ct; keys = HKDF(nc||ns, ss_mlkem||dh, "tmcp1pq dir"||h).
    #[test]
    fn hybrid_full_keys_recomputed_independently_from_my_canon_of_t() {
        let e = env();
        let (fh, secret, seed) = hy_hello(&e);
        let (sh, pending) = server(&e, &fh).unwrap();
        let (f, c) = fin(&e, &fh, &secret, Some(&seed), &sh).unwrap();
        let h = my_h(&fh, &sh, true);
        assert_ne!(h, my_h(&fh, &sh, false));
        // sig_s covers the hybrid h
        let sig: [u8; 64] = from_hex(&sh.lite.sig_s).unwrap().try_into().unwrap();
        let spk = e.w.srv.verifying_key().to_bytes();
        crypto::verify(&spk, &sig_input(&h).unwrap(), &sig).unwrap();
        // sig_c covers the hybrid h
        assert_eq!(f.sig_c, fin_sig(&e.agent, &h, &f.ctx).unwrap());
        assert_eq!(c.lite().sid(), to_hex(&h[..16]));
        let (salt, dh) = salt_dh(&fh, &sh, &secret);
        let ct = from_hex(sh.lite.ct.as_deref().unwrap()).unwrap();
        let ss = seed.decaps(&ct).unwrap();
        let ikm = [ss.as_slice(), dh.as_slice()].concat();
        let c2s = hkdf32(&salt, &ikm, b"tmcp1pq c2s", &h);
        let s2c = hkdf32(&salt, &ikm, b"tmcp1pq s2c", &h);
        assert_eq!(c.lite().k_send().to_vec(), c2s);
        assert_eq!(c.lite().k_recv().to_vec(), s2c);
        // neither the classical labels nor the X25519-only ikm give these keys
        assert_ne!(c2s, hkdf32(&salt, &ikm, b"tmcp1 c2s", &h));
        assert_ne!(c2s, hkdf32(&salt, &dh, b"tmcp1pq c2s", &h));
        let s = full_accept_finish(pending, &f).unwrap();
        assert_eq!(s.lite().k_recv().to_vec(), c2s);
        assert_eq!(s.lite().k_send().to_vec(), s2c);
    }

    // AC2: ext is in the hybrid T: a swapped server identity (valid, same registry) fails sig_s.
    #[test]
    fn hybrid_full_server_identity_swapped_fails_at_sig_s() {
        let e = env();
        let (fh, secret, seed) = hy_hello(&e);
        let (mut sh, _) = server(&e, &fh).unwrap();
        sh.server_identity = id_cert(&e.reg, &key(6), IdentityKind::Server);
        assert_eq!(err(fin(&e, &fh, &secret, Some(&seed), &sh)), BAD_SIG);
    }

    // AC2: ext covers the client side too: delegation or user cert changed after the reply;
    // ek_c is in the hashed hello.
    #[test]
    fn hybrid_full_hello_members_changed_after_the_reply_fail_at_sig_s() {
        let e = env();
        let (fh, secret, seed) = hy_hello(&e);
        let (sh, _) = server(&e, &fh).unwrap();
        let mut a = fh.clone();
        a.delegation = vec![token(&e.user, &e.agent_cert, &["echo", "rm"], 200)];
        assert_eq!(err(fin(&e, &a, &secret, Some(&seed), &sh)), BAD_SIG);
        let mut b = fh.clone();
        b.user_cert = id_cert(&e.reg, &key(7), IdentityKind::User);
        assert_eq!(err(fin(&e, &b, &secret, Some(&seed), &sh)), BAD_SIG);
        let mut c = fh.clone();
        c.lite.ek_c = Some(to_hex(&KemSeed::generate(&mut OsRng).ek()));
        assert_eq!(err(fin(&e, &c, &secret, Some(&seed), &sh)), BAD_SIG);
    }

    // AC2 + AC4: the hybrid stripped from hello and reply in transit is caught at sig_s.
    #[test]
    fn hybrid_full_offer_stripped_in_transit_is_refused() {
        let e = env();
        let (fh, secret, seed) = hy_hello(&e);
        let (sh, _) = server(&e, &fh).unwrap();
        let mut stripped = fh.clone();
        stripped.lite.kem = None;
        stripped.lite.ek_c = None;
        // the reply names a KEM the (stripped) hello did not offer
        assert!(fin(&e, &stripped, &secret, Some(&seed), &sh).is_err());
        // reply stripped too: sig_s covers the original hybrid hello and the ct
        let mut sh2 = sh.clone();
        sh2.lite.kem = None;
        sh2.lite.ct = None;
        assert_eq!(err(fin(&e, &stripped, &secret, None, &sh2)), BAD_SIG);
        assert_eq!(err(fin(&e, &fh, &secret, Some(&seed), &sh2)), BAD_SIG);
    }

    // AC2: a finish of one hybrid session is refused in another (replay of sig_c).
    #[test]
    fn hybrid_finish_replayed_into_another_hybrid_session_is_refused() {
        let e = env();
        let (fh1, s1, k1) = hy_hello(&e);
        let (sh1, _) = server(&e, &fh1).unwrap();
        let (f1, _) = fin(&e, &fh1, &s1, Some(&k1), &sh1).unwrap();
        let (fh2, s2, k2) = hy_hello(&e);
        let (sh2, p2) = server(&e, &fh2).unwrap();
        let (f2, _) = fin(&e, &fh2, &s2, Some(&k2), &sh2).unwrap();
        assert_eq!(
            full_accept_finish(p2, &f1).err(),
            Some(FullError::BadFinish)
        );
        // session 2's own ctx, but sig_c over h of session 1
        let (sh2b, p2b) = server(&e, &fh2).unwrap();
        let (f2b, _) = fin(&e, &fh2, &s2, Some(&k2), &sh2b).unwrap();
        let forged = Finish {
            sig_c: fin_sig(&e.agent, &my_h(&fh1, &sh1, true), &f2b.ctx).unwrap(),
            ctx: f2b.ctx.clone(),
        };
        assert_eq!(
            full_accept_finish(p2b, &forged).err(),
            Some(FullError::BadFinish)
        );
        // and the finish of the first reply to hello 2 does not fit its second reply
        let (_, p2c) = server(&e, &fh2).unwrap();
        assert_eq!(
            full_accept_finish(p2c, &f2).err(),
            Some(FullError::BadFinish)
        );
    }

    // No v1 regression: the delegation checks run unchanged for a hybrid hello.
    #[test]
    fn hybrid_full_delegation_for_another_agent_still_fails_as_v1() {
        let e = env();
        let other = id_cert(&e.reg, &key(6), IdentityKind::Agent);
        let mk = |agent: &IdentityCert, d: Vec<DelegationToken>| {
            full_client_hello_hybrid(agent.clone(), e.user_cert.clone(), d, &mut OsRng).0
        };
        let me = &e.agent_cert;
        let cases = [
            (
                me,
                vec![token(&e.user, &other, &["echo"], 200)],
                FullError::WrongDelegate,
            ),
            // another agent presenting the user's token for us
            (&other, vec![e.token.clone()], FullError::WrongDelegate),
            (me, vec![], FullError::NoDelegation),
            (
                me,
                vec![e.token.clone(), e.token.clone()],
                FullError::MultiHopDelegation,
            ),
            (
                me,
                vec![token(&e.user, me, &["echo"], NOW)],
                FullError::DelegationExpired,
            ),
            (
                me,
                vec![token(&key(8), me, &["echo"], 200)],
                FullError::BrokenChain,
            ),
        ];
        for (agent, d, want) in cases {
            assert_eq!(err(server(&e, &mk(agent, d))), want);
        }
    }

    fn kem_member() -> impl Strategy<Value = Option<String>> {
        prop_oneof![
            Just(None),
            Just(Some(HY.to_string())),
            Just(Some("x25519".to_string())),
            Just(Some(String::new())),
            "[ -~]{0,24}".prop_map(Some),
        ]
    }

    fn hex_of(n: usize) -> impl Strategy<Value = Option<String>> {
        proptest::collection::vec(any::<u8>(), n).prop_map(|b| Some(to_hex(&b)))
    }

    fn ct_member() -> impl Strategy<Value = Option<String>> {
        prop_oneof![
            Just(None),
            Just(Some(String::new())),
            "[0-9a-f]{0,40}".prop_map(Some),
            "[ -~]{0,40}".prop_map(Some),
            // right size with random bytes, and off by one on both sides
            hex_of(CT_LEN),
            hex_of(CT_LEN - 1),
            hex_of(CT_LEN + 1),
        ]
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(48))]

        // Random kem/ct in the nested lite reply: an error, never a panic, never a session
        // unless the members are the server's own.
        #[test]
        fn full_finish_with_kem_never_panics_on_random_kem_ct(
            kem in kem_member(),
            ct in ct_member(),
            with_seed in any::<bool>(),
            hybrid_hello in any::<bool>(),
        ) {
            let e = env();
            let (fh, secret, seed) = if hybrid_hello {
                let (fh, s, k) = hy_hello(&e);
                (fh, s, Some(k))
            } else {
                let (fh, s) = hello(&e);
                (fh, s, None)
            };
            let (mut sh, _) = server(&e, &fh).unwrap();
            let orig = (sh.lite.kem.clone(), sh.lite.ct.clone());
            sh.lite.kem = kem;
            sh.lite.ct = ct;
            let unchanged = (sh.lite.kem.clone(), sh.lite.ct.clone()) == orig;
            let seed = if with_seed { seed.as_ref() } else { None };
            let r = fin(&e, &fh, &secret, seed, &sh);
            if !unchanged {
                prop_assert!(r.is_err());
            }
        }

        // Random kem list / ek_c in the nested lite hello: server and client never panic.
        #[test]
        fn full_hello_random_kem_offer_never_panics(
            names in proptest::option::of(proptest::collection::vec(
                kem_member().prop_map(Option::unwrap_or_default), 0..4)),
            ek in proptest::option::of(prop_oneof![
                "[0-9a-f]{0,64}".boxed(),
                hex_of(tmcp_core::kem::EK_LEN).prop_map(Option::unwrap).boxed(),
            ]),
        ) {
            let e = env();
            let (mut fh, secret, seed) = hy_hello(&e);
            fh.lite.kem = names;
            fh.lite.ek_c = ek;
            if let Ok((sh, _)) = server(&e, &fh) {
                let _ = fin(&e, &fh, &secret, Some(&seed), &sh);
                let _ = fin(&e, &fh, &secret, None, &sh);
            }
        }
    }
}

#[cfg(test)]
mod sig_alg_tests {
    use super::*;
    use crate::lite::session::LiteError;
    use rand::rngs::OsRng;
    use tmcp_core::canon::id_of_bytes;
    use tmcp_core::cert::{Alg, ALG_COMPOSITE};
    use tmcp_core::composite;
    use tmcp_core::error::Error as CE;

    const NOW: u64 = 150;
    const ML_DSA_SIG: usize = composite::SIGNATURE_LEN - 64;
    const BAD_SIG: FullError = FullError::Lite(LiteError::Core(CE::BadSignature));

    fn ed(seed: u8) -> CertSigner {
        CertSigner::Ed25519(Box::new(SigningKey::from_bytes(&[seed; 32])))
    }
    fn comp(seed: u8) -> CertSigner {
        CertSigner::Composite(Box::new(composite::SigningKey::from_bytes(&[seed; 64])))
    }
    fn alg_name(s: &CertSigner) -> Option<String> {
        (s.alg() == Alg::Composite).then(|| ALG_COMPOSITE.to_string())
    }
    fn ident(reg: &CertSigner, s: &CertSigner, kind: IdentityKind) -> IdentityCert {
        let pk = s.public_key_bytes();
        let mut c = IdentityCert {
            id: id_of_bytes(&pk),
            kind,
            pk: to_hex(&pk),
            registry: "reg".into(),
            issued_at: 100,
            expires_at: 200,
            alg: alg_name(s),
            wallet: None,
            sig: String::new(),
        };
        c.sign_with(reg, &mut OsRng).unwrap();
        c
    }

    struct Pq {
        srv: CertSigner,
        agent: CertSigner,
        cap: CapabilityCert,
        server_identity: IdentityCert,
        agent_cert: IdentityCert,
        user_cert: IdentityCert,
        token: DelegationToken,
        trust: TrustStore,
    }

    /// The registry and the CA are composite; each party's key has the given algorithm.
    fn pq(srv_c: bool, agent_c: bool, user_c: bool) -> Pq {
        let pick = |c: bool, seed: u8| if c { comp(seed) } else { ed(seed) };
        let reg = comp(10);
        let (srv, agent, user) = (pick(srv_c, 11), pick(agent_c, 12), pick(user_c, 13));
        let pk = srv.public_key_bytes();
        let mut cap = CapabilityCert {
            server_id: id_of_bytes(&pk),
            pk: to_hex(&pk),
            capabilities: vec!["tools".into()],
            issuer: "ca".into(),
            issued_at: 100,
            expires_at: 200,
            alg: alg_name(&srv),
            sig: String::new(),
        };
        cap.sign_with(&reg, &mut OsRng).unwrap();
        let agent_cert = ident(&reg, &agent, IdentityKind::Agent);
        let user_cert = ident(&reg, &user, IdentityKind::User);
        let mut token = DelegationToken {
            from: user_cert.id.clone(),
            to: agent_cert.id.clone(),
            scope: vec!["echo".into()],
            exp: 200,
            sig: String::new(),
        };
        token.sign_with(&user, &mut OsRng).unwrap();
        let mut trust = TrustStore::new();
        trust.add_issuer_key("ca", reg.verifying_key());
        trust.add_registry_key("reg", reg.verifying_key());
        Pq {
            server_identity: ident(&reg, &srv, IdentityKind::Server),
            srv,
            agent,
            cap,
            agent_cert,
            user_cert,
            token,
            trust,
        }
    }

    struct Run {
        fh: FullHello,
        secret: StaticSecret,
        seed: Option<KemSeed>,
        sh: FullServerHello,
        pending: PendingFull,
    }

    fn start(p: &Pq, srv_signer: &CertSigner, hybrid: bool) -> Result<Run, FullError> {
        let (a, u, d) = (
            p.agent_cert.clone(),
            p.user_cert.clone(),
            vec![p.token.clone()],
        );
        let (fh, secret, seed) = if hybrid {
            let (fh, secret, seed) = full_client_hello_hybrid(a, u, d, &mut OsRng);
            (fh, secret, Some(seed))
        } else {
            let (fh, secret) = full_client_hello(a, u, d, &mut OsRng);
            (fh, secret, None)
        };
        let (sh, pending) = full_respond_with_signer(
            &fh,
            &p.cap,
            srv_signer,
            vec![],
            &p.server_identity,
            &p.trust,
            NOW,
            false,
            None,
            &mut OsRng,
        )?;
        Ok(Run {
            fh,
            secret,
            seed,
            sh,
            pending,
        })
    }

    fn finish_run(
        p: &Pq,
        r: &Run,
        agent_signer: &CertSigner,
    ) -> Result<(Finish, FullSession), FullError> {
        full_finish_with_signer(
            &r.fh,
            &r.secret,
            r.seed.as_ref(),
            &r.sh,
            &p.trust,
            &p.cap.server_id,
            &["tools".into()],
            agent_signer,
            Risk::Low,
            NOW,
            &mut OsRng,
        )
    }

    /// A full round trip: both signatures have the length of their cert's algorithm and the
    /// server accepts the finish.
    fn round_trip(p: &Pq, hybrid: bool) -> FullServerHello {
        let r = start(p, &p.srv, hybrid).unwrap();
        let (fin, _) = finish_run(p, &r, &p.agent).unwrap();
        let want = |s: &CertSigner| match s.alg() {
            Alg::Ed25519 => 64,
            Alg::Composite => composite::SIGNATURE_LEN,
        };
        assert_eq!(from_hex(&r.sh.lite.sig_s).unwrap().len(), want(&p.srv));
        assert_eq!(from_hex(&fin.sig_c).unwrap().len(), want(&p.agent));
        full_accept_finish(r.pending, &fin).unwrap();
        r.sh
    }

    #[test]
    fn full_all_composite_round_trip() {
        round_trip(&pq(true, true, true), false);
    }

    #[test]
    fn full_mixed_composite_server_ed25519_agent_round_trip() {
        round_trip(&pq(true, false, false), false);
    }

    #[test]
    fn full_mixed_ed25519_server_composite_agent_and_user_round_trip() {
        round_trip(&pq(false, true, true), false);
    }

    #[test]
    fn full_hybrid_kem_with_composite_signatures_round_trip() {
        let sh = round_trip(&pq(true, true, true), true);
        assert!(sh.lite.ct.is_some());
    }

    #[test]
    fn composite_sig_s_stripped_to_ed25519_half_fails_at_the_client() {
        let p = pq(true, true, true);
        let mut r = start(&p, &p.srv, false).unwrap();
        let sig = from_hex(&r.sh.lite.sig_s).unwrap();
        r.sh.lite.sig_s = to_hex(&sig[ML_DSA_SIG..]);
        assert_eq!(finish_run(&p, &r, &p.agent).unwrap_err(), BAD_SIG);
    }

    #[test]
    fn composite_sig_c_stripped_to_ed25519_half_is_bad_finish() {
        let p = pq(true, true, true);
        let r = start(&p, &p.srv, false).unwrap();
        let (mut fin, _) = finish_run(&p, &r, &p.agent).unwrap();
        let sig = from_hex(&fin.sig_c).unwrap();
        fin.sig_c = to_hex(&sig[ML_DSA_SIG..]);
        assert_eq!(
            full_accept_finish(r.pending, &fin).unwrap_err(),
            FullError::BadFinish
        );
    }

    #[test]
    fn composite_sig_c_truncated_or_empty_is_bad_finish() {
        let p = pq(true, true, true);
        for keep in [0, 1, composite::SIGNATURE_LEN - 1] {
            let r = start(&p, &p.srv, false).unwrap();
            let (mut fin, _) = finish_run(&p, &r, &p.agent).unwrap();
            let sig = from_hex(&fin.sig_c).unwrap();
            fin.sig_c = to_hex(&sig[..keep]);
            assert_eq!(
                full_accept_finish(r.pending, &fin).unwrap_err(),
                FullError::BadFinish,
                "kept {keep}"
            );
        }
    }

    #[test]
    fn signer_alg_differing_from_cert_alg_is_refused() {
        // composite agent cert, Ed25519 agent signer: sig_c fails at the server
        let p = pq(true, true, true);
        let r = start(&p, &p.srv, false).unwrap();
        let (fin, _) = finish_run(&p, &r, &ed(12)).unwrap();
        assert_eq!(
            full_accept_finish(r.pending, &fin).unwrap_err(),
            FullError::BadFinish
        );
        // Ed25519 agent cert, composite agent signer
        let p = pq(true, false, true);
        let r = start(&p, &p.srv, false).unwrap();
        let (fin, _) = finish_run(&p, &r, &comp(12)).unwrap();
        assert_eq!(
            full_accept_finish(r.pending, &fin).unwrap_err(),
            FullError::BadFinish
        );
        // composite server cert, Ed25519 server signer: sig_s fails at the client
        let p = pq(true, true, true);
        let r = start(&p, &ed(11), false).unwrap();
        assert_eq!(finish_run(&p, &r, &p.agent).unwrap_err(), BAD_SIG);
    }

    #[test]
    fn ed25519_delegation_under_composite_user_cert_is_bad_delegation_sig() {
        let mut p = pq(true, true, true);
        p.token.sign(&SigningKey::from_bytes(&[13; 32])).unwrap();
        assert_eq!(
            start(&p, &p.srv, false).err(),
            Some(FullError::BadDelegationSig)
        );
    }

    #[test]
    fn composite_delegation_under_ed25519_user_cert_is_bad_delegation_sig() {
        let mut p = pq(true, true, false);
        p.token.sign_with(&comp(13), &mut OsRng).unwrap();
        assert_eq!(
            start(&p, &p.srv, false).err(),
            Some(FullError::BadDelegationSig)
        );
    }
}

// D3b-proto edge tests (test writer): composite sig_s / sig_c / delegation in FULL, from the
// diff and the AC only.
#[cfg(test)]
mod edge_tests_d3b_tw {
    use super::fixtures as fx;
    use super::*;
    use crate::lite::handshake::{sig_input, transcript_hash};
    use crate::lite::session::LiteError;
    use proptest::prelude::*;
    use rand::rngs::{OsRng, StdRng};
    use rand::SeedableRng;
    use tmcp_core::canon::{id_of_bytes, TAG_DELEG};
    use tmcp_core::cert::{Alg, ALG_COMPOSITE};
    use tmcp_core::composite;
    use tmcp_core::error::Error as CE;

    const NOW: u64 = 150;
    const HY: &str = "x25519-mlkem768";
    const COMP_LEN: usize = composite::SIGNATURE_LEN;
    const ML_DSA_LEN: usize = composite::SIGNATURE_LEN - 64;
    const BAD_SIG: FullError = FullError::Lite(LiteError::Core(CE::BadSignature));

    fn ed(seed: u8) -> CertSigner {
        CertSigner::Ed25519(Box::new(SigningKey::from_bytes(&[seed; 32])))
    }
    /// Composite key with ML-DSA seed `[m; 32]` and Ed25519 seed `[e; 32]`.
    fn comp2(m: u8, e: u8) -> CertSigner {
        let mut sk = [m; 64];
        sk[32..].copy_from_slice(&[e; 32]);
        CertSigner::Composite(Box::new(composite::SigningKey::from_bytes(&sk)))
    }
    fn comp(seed: u8) -> CertSigner {
        comp2(seed, seed)
    }
    fn alg_name(s: &CertSigner) -> Option<String> {
        (s.alg() == Alg::Composite).then(|| ALG_COMPOSITE.to_string())
    }
    fn ident(reg: &CertSigner, s: &CertSigner, kind: IdentityKind) -> IdentityCert {
        let pk = s.public_key_bytes();
        let mut c = IdentityCert {
            id: id_of_bytes(&pk),
            kind,
            pk: to_hex(&pk),
            registry: "reg".into(),
            issued_at: 100,
            expires_at: 200,
            alg: alg_name(s),
            wallet: None,
            sig: String::new(),
        };
        c.sign_with(reg, &mut OsRng).unwrap();
        c
    }

    struct Pq {
        srv: CertSigner,
        agent: CertSigner,
        user: CertSigner,
        cap: CapabilityCert,
        server_identity: IdentityCert,
        agent_cert: IdentityCert,
        user_cert: IdentityCert,
        token: DelegationToken,
        trust: TrustStore,
    }

    /// The CA and the registry are the composite key `comp(10)`.
    fn build(srv: CertSigner, agent: CertSigner, user: CertSigner) -> Pq {
        let reg = comp(10);
        let pk = srv.public_key_bytes();
        let mut cap = CapabilityCert {
            server_id: id_of_bytes(&pk),
            pk: to_hex(&pk),
            capabilities: vec!["tools".into()],
            issuer: "ca".into(),
            issued_at: 100,
            expires_at: 200,
            alg: alg_name(&srv),
            sig: String::new(),
        };
        cap.sign_with(&reg, &mut OsRng).unwrap();
        let agent_cert = ident(&reg, &agent, IdentityKind::Agent);
        let user_cert = ident(&reg, &user, IdentityKind::User);
        let mut token = DelegationToken {
            from: user_cert.id.clone(),
            to: agent_cert.id.clone(),
            scope: vec!["echo".into()],
            exp: 200,
            sig: String::new(),
        };
        token.sign_with(&user, &mut OsRng).unwrap();
        let mut trust = TrustStore::new();
        trust.add_issuer_key("ca", reg.verifying_key());
        trust.add_registry_key("reg", reg.verifying_key());
        Pq {
            server_identity: ident(&reg, &srv, IdentityKind::Server),
            srv,
            agent,
            user,
            cap,
            agent_cert,
            user_cert,
            token,
            trust,
        }
    }

    fn all_comp() -> Pq {
        build(comp(11), comp(12), comp(13))
    }

    struct Run {
        fh: FullHello,
        secret: StaticSecret,
        seed: Option<KemSeed>,
        sh: FullServerHello,
        pending: PendingFull,
    }

    fn hello(p: &Pq, hybrid: bool) -> (FullHello, StaticSecret, Option<KemSeed>) {
        let (a, u, d) = (
            p.agent_cert.clone(),
            p.user_cert.clone(),
            vec![p.token.clone()],
        );
        if hybrid {
            let (fh, s, k) = full_client_hello_hybrid(a, u, d, &mut OsRng);
            (fh, s, Some(k))
        } else {
            let (fh, s) = full_client_hello(a, u, d, &mut OsRng);
            (fh, s, None)
        }
    }

    fn respond_to(p: &Pq, fh: &FullHello) -> Result<(FullServerHello, PendingFull), FullError> {
        full_respond_with_signer(
            fh,
            &p.cap,
            &p.srv,
            vec![],
            &p.server_identity,
            &p.trust,
            NOW,
            false,
            None,
            &mut OsRng,
        )
    }

    fn start(p: &Pq, hybrid: bool) -> Run {
        let (fh, secret, seed) = hello(p, hybrid);
        let (sh, pending) = respond_to(p, &fh).unwrap();
        Run {
            fh,
            secret,
            seed,
            sh,
            pending,
        }
    }

    fn finish_run(
        p: &Pq,
        r: &Run,
        sh: &FullServerHello,
    ) -> Result<(Finish, FullSession), FullError> {
        full_finish_with_signer(
            &r.fh,
            &r.secret,
            r.seed.as_ref(),
            sh,
            &p.trust,
            &p.cap.server_id,
            &["tools".into()],
            &p.agent,
            Risk::Low,
            NOW,
            &mut OsRng,
        )
    }

    fn err<T>(r: Result<T, FullError>) -> FullError {
        match r {
            Ok(_) => panic!("expected an error"),
            Err(e) => e,
        }
    }

    /// h with `ext` and, if given, the hybrid `kem`/`ct`; `ext = None` gives the LITE h.
    fn h_with(fh: &FullHello, sh: &FullServerHello, ext: bool, pq: bool) -> [u8; 32] {
        let ext = ext.then(|| ext_hash(fh, &sh.server_identity).unwrap());
        let ct = sh.lite.ct.clone();
        transcript_hash(
            &fh.lite,
            sh.lite.tier,
            &sh.lite.ns,
            &sh.lite.epk_s,
            &sh.lite.cert,
            &sh.lite.tool_records,
            ext.as_ref(),
            if pq {
                Some((HY, ct.as_deref().unwrap()))
            } else {
                None
            },
        )
        .unwrap()
    }

    // ---- AC3 / AC5: v1 entry points, bytes and randomness unchanged ----

    /// All v1 FULL wire bytes for fixed seeds: hello, server hello, finish and one sealed
    /// message per side (the sealed messages pin both session keys).
    fn v1_full_wire() -> Vec<u8> {
        let e = fx::env();
        let (fh, secret) = full_client_hello(
            e.agent_cert.clone(),
            e.user_cert.clone(),
            vec![e.token.clone()],
            &mut StdRng::seed_from_u64(7),
        );
        let (sh, pending) = full_respond(
            &fh,
            &e.w.cert,
            &e.w.srv,
            e.w.records.clone(),
            &e.server_identity,
            &e.w.trust,
            NOW,
            &mut StdRng::seed_from_u64(8),
        )
        .unwrap();
        let (fin, mut client) = full_finish(
            &fh,
            &secret,
            &sh,
            &e.w.trust,
            &e.w.cert.server_id,
            &["tools".into()],
            &e.agent,
            Risk::Low,
            NOW,
        )
        .unwrap();
        let mut server = full_accept_finish(pending, &fin).unwrap();
        let mut out = serde_json::to_vec(&fh).unwrap();
        out.extend(serde_json::to_vec(&sh).unwrap());
        out.extend(serde_json::to_vec(&fin).unwrap());
        let m = json!({"jsonrpc": "2.0", "id": 1, "method": "ping"});
        out.extend(client.seal(&m, NOW, &mut StdRng::seed_from_u64(9)).unwrap());
        out.extend(
            server
                .seal(&m, NOW, &mut StdRng::seed_from_u64(10))
                .unwrap(),
        );
        out
    }

    // SHA-256 of `v1_full_wire()`, captured with the same function on main (= the d3c base
    // 5e03df1, identical under crates/) before D3b-proto.
    const GOLDEN_FULL: &str = "7f17a83317fe700c3952892365cbf0b5cff09ca711bab392073b896e75f7ba66";

    #[test]
    fn v1_full_wire_bytes_match_the_pre_d3b_golden() {
        assert_eq!(to_hex(&sha256(&v1_full_wire())), GOLDEN_FULL);
    }

    #[test]
    fn v1_full_wire_bytes_are_identical_across_two_runs_with_one_seed() {
        // full_finish_with_kem hands OsRng to an Ed25519 signer: it must not change any byte
        assert_eq!(v1_full_wire(), v1_full_wire());
    }

    #[test]
    fn v1_full_sig_s_and_sig_c_equal_the_plain_ed25519_formula() {
        let e = fx::env();
        let (fh, secret) = fx::hello(&e);
        let (sh, _) = fx::server(&e, &fh).unwrap();
        let (fin, _) = fx::client(&e, &fh, &secret, &sh).unwrap();
        let h = fx::bind(&fh, &sh);
        assert_eq!(
            sh.lite.sig_s,
            to_hex(&crypto::sign(&e.w.srv, &sig_input(&h).unwrap()))
        );
        let want_c = crypto::sign(&e.agent, &fin_input(&h, &fin.ctx).unwrap());
        assert_eq!(fin.sig_c, to_hex(&want_c));
    }

    #[test]
    fn v1_entry_points_equal_the_signer_entry_points_with_ed25519_signers() {
        let e = fx::env();
        let (fh, secret) = full_client_hello(
            e.agent_cert.clone(),
            e.user_cert.clone(),
            vec![e.token.clone()],
            &mut StdRng::seed_from_u64(1),
        );
        let resp = |signer: Option<&CertSigner>| {
            let mut rng = StdRng::seed_from_u64(2);
            let r = match signer {
                None => full_respond(
                    &fh,
                    &e.w.cert,
                    &e.w.srv,
                    e.w.records.clone(),
                    &e.server_identity,
                    &e.w.trust,
                    NOW,
                    &mut rng,
                ),
                Some(s) => full_respond_with_signer(
                    &fh,
                    &e.w.cert,
                    s,
                    e.w.records.clone(),
                    &e.server_identity,
                    &e.w.trust,
                    NOW,
                    false,
                    None,
                    &mut rng,
                ),
            };
            r.unwrap().0
        };
        let sh = resp(None);
        let srv_signer = ed25519_signer(&e.w.srv);
        assert_eq!(sh, resp(Some(&srv_signer)));
        let (a, _) = fx::client(&e, &fh, &secret, &sh).unwrap();
        let (b, _) = full_finish_with_signer(
            &fh,
            &secret,
            None,
            &sh,
            &e.w.trust,
            &e.w.cert.server_id,
            &["tools".into()],
            &ed25519_signer(&e.agent),
            Risk::Low,
            NOW,
            &mut StdRng::seed_from_u64(3),
        )
        .unwrap();
        assert_eq!(
            serde_json::to_vec(&a).unwrap(),
            serde_json::to_vec(&b).unwrap()
        );
    }

    // ---- AC1: which key and alg signs and verifies what ----

    #[test]
    fn all_composite_signatures_verify_under_each_cert_key_over_recomputed_bytes() {
        let p = all_comp();
        let r = start(&p, false);
        let (fin, _) = finish_run(&p, &r, &r.sh).unwrap();
        let h = h_with(&r.fh, &r.sh, true, false);
        let sig_s = from_hex(&r.sh.lite.sig_s).unwrap();
        let sig_c = from_hex(&fin.sig_c).unwrap();
        assert_eq!((sig_s.len(), sig_c.len()), (COMP_LEN, COMP_LEN));
        let cap_key = p.cap.verifying_key().unwrap();
        cap_key.verify(&sig_input(&h).unwrap(), &sig_s).unwrap();
        let agent_key = p.agent_cert.verifying_key().unwrap();
        agent_key
            .verify(&fin_input(&h, &fin.ctx).unwrap(), &sig_c)
            .unwrap();
        // each signature is bound to its own key: swapped keys do not verify
        assert!(agent_key.verify(&sig_input(&h).unwrap(), &sig_s).is_err());
        assert!(cap_key
            .verify(&fin_input(&h, &fin.ctx).unwrap(), &sig_c)
            .is_err());
        full_accept_finish(r.pending, &fin).unwrap();
    }

    #[test]
    fn composite_delegation_is_verified_over_typed_bytes_with_the_deleg_tag() {
        let base = all_comp();
        let tv = serde_json::to_value(&base.token).unwrap();
        let sign = |msg: &[u8]| to_hex(&base.user.sign(msg, &mut OsRng).unwrap());
        // control: the recomputed typed bytes with tmcp1/deleg are what the server checks
        let mut ok = all_comp();
        ok.token.sig = sign(&typed_bytes(&tv, TAG_DELEG).unwrap());
        respond_to(&ok, &hello(&ok, false).0).unwrap();
        // the same token without the tag, under another tag, or with the sig member kept
        let mut untagged = tv.clone();
        untagged.as_object_mut().unwrap().remove("sig");
        let mut with_sig_member = tv.clone();
        with_sig_member["t"] = json!(TAG_DELEG);
        for (what, msg) in [
            ("no tag", canon(&untagged).unwrap()),
            ("fin tag", typed_bytes(&tv, TAG_FIN).unwrap()),
            ("id tag", typed_bytes(&tv, "tmcp1/id").unwrap()),
            ("sig member kept", canon(&with_sig_member).unwrap()),
        ] {
            let mut p = all_comp();
            p.token.sig = sign(&msg);
            let e = err(respond_to(&p, &hello(&p, false).0));
            assert_eq!(e, FullError::BadDelegationSig, "{what}");
        }
    }

    #[test]
    fn composite_delegation_by_another_composite_key_is_bad_delegation_sig() {
        let mut p = all_comp();
        p.token.sign_with(&comp(14), &mut OsRng).unwrap();
        let e = err(respond_to(&p, &hello(&p, false).0));
        assert_eq!(e, FullError::BadDelegationSig);
    }

    // ---- AC2: composite lengths and halves (sig_c, delegation) ----

    #[test]
    fn composite_sig_c_wrong_lengths_and_lone_halves_are_bad_finish() {
        let p = all_comp();
        let r0 = start(&p, false);
        let (fin0, _) = finish_run(&p, &r0, &r0.sh).unwrap();
        let sig = from_hex(&fin0.sig_c).unwrap();
        let (mldsa, edh) = sig.split_at(ML_DSA_LEN);
        let cases: Vec<(&str, String)> = vec![
            ("ml-dsa half only", to_hex(mldsa)),
            ("one byte long", to_hex(&[&sig[..], &[0]].concat())),
            ("halves swapped", to_hex(&[edh, mldsa].concat())),
            (
                "zeroed ed25519 half",
                to_hex(&[mldsa, &[0; 64][..]].concat()),
            ),
            ("odd hex", format!("{}a", fin0.sig_c)),
            ("non hex", "zz".into()),
            ("empty", String::new()),
        ];
        for (what, bad) in cases {
            let r = start(&p, false);
            let (mut fin, _) = finish_run(&p, &r, &r.sh).unwrap();
            fin.sig_c = bad;
            let e = err(full_accept_finish(r.pending, &fin));
            assert_eq!(e, FullError::BadFinish, "{what}");
        }
    }

    #[test]
    fn ed25519_agent_cert_with_a_3373_byte_sig_c_is_bad_finish() {
        let p = build(comp(11), ed(12), comp(13));
        let r = start(&p, false);
        let (mut fin, _) = finish_run(&p, &r, &r.sh).unwrap();
        fin.sig_c = to_hex(&[0u8; COMP_LEN]);
        assert_eq!(
            err(full_accept_finish(r.pending, &fin)),
            FullError::BadFinish
        );
    }

    #[test]
    fn composite_delegation_sig_of_wrong_length_or_lone_half_is_bad_delegation_sig() {
        let base = all_comp();
        let sig = from_hex(&base.token.sig).unwrap();
        assert_eq!(sig.len(), COMP_LEN);
        let (mldsa, edh) = sig.split_at(ML_DSA_LEN);
        for (what, bad) in [
            ("ed25519 half only", to_hex(edh)),
            ("ml-dsa half only", to_hex(mldsa)),
            ("one byte short", to_hex(&sig[..COMP_LEN - 1])),
            ("one byte long", to_hex(&[&sig[..], &[0]].concat())),
            ("empty", String::new()),
            ("odd hex", format!("{}0", base.token.sig)),
        ] {
            let mut p = all_comp();
            p.token.sig = bad;
            let e = err(respond_to(&p, &hello(&p, false).0));
            assert_eq!(e, FullError::BadDelegationSig, "{what}");
        }
    }

    // ---- gaps: cross-session, cross-transcript ----

    #[test]
    fn composite_sig_s_over_the_non_hybrid_or_lite_h_of_the_same_session_fails() {
        let p = all_comp();
        let r = start(&p, true);
        assert!(r.sh.lite.ct.is_some());
        let resign = |h: [u8; 32]| {
            let mut sh = r.sh.clone();
            sh.lite.sig_s = to_hex(&p.srv.sign(&sig_input(&h).unwrap(), &mut OsRng).unwrap());
            sh
        };
        // control: a fresh composite signature over the right (hybrid, FULL) h is accepted
        finish_run(&p, &r, &resign(h_with(&r.fh, &r.sh, true, true))).unwrap();
        for (what, h) in [
            ("v1 non-hybrid h", h_with(&r.fh, &r.sh, true, false)),
            ("LITE hybrid h (no ext)", h_with(&r.fh, &r.sh, false, true)),
            ("LITE classical h", h_with(&r.fh, &r.sh, false, false)),
        ] {
            assert_eq!(err(finish_run(&p, &r, &resign(h))), BAD_SIG, "{what}");
        }
    }

    #[test]
    fn composite_sig_c_replayed_into_another_session_is_bad_finish() {
        let p = all_comp();
        let (a, b) = (start(&p, false), start(&p, false));
        let (fin_a, _) = finish_run(&p, &a, &a.sh).unwrap();
        let (fin_b, _) = finish_run(&p, &b, &b.sh).unwrap();
        // whole finish of session a into session b
        let b_pending = b.pending;
        assert_eq!(
            err(full_accept_finish(b_pending, &fin_a)),
            FullError::BadFinish
        );
        // a's sig_c with b's own context
        let c = start(&p, false);
        let (fin_c, _) = finish_run(&p, &c, &c.sh).unwrap();
        let spliced = Finish {
            ctx: fin_c.ctx.clone(),
            sig_c: fin_b.sig_c.clone(),
        };
        assert_eq!(
            err(full_accept_finish(c.pending, &spliced)),
            FullError::BadFinish
        );
    }

    #[test]
    fn composite_sig_c_mixing_halves_of_two_sessions_is_bad_finish() {
        let p = all_comp();
        let (a, b) = (start(&p, false), start(&p, false));
        let (fin_a, _) = finish_run(&p, &a, &a.sh).unwrap();
        let (fin_b, _) = finish_run(&p, &b, &b.sh).unwrap();
        let (sa, sb) = (
            from_hex(&fin_a.sig_c).unwrap(),
            from_hex(&fin_b.sig_c).unwrap(),
        );
        let mixed = Finish {
            ctx: fin_a.ctx.clone(),
            sig_c: to_hex(&[&sb[..ML_DSA_LEN], &sa[ML_DSA_LEN..]].concat()),
        };
        assert_eq!(
            err(full_accept_finish(a.pending, &mixed)),
            FullError::BadFinish
        );
    }

    // ---- gap: component-key reuse across certs ----

    #[test]
    fn composite_identity_cert_sharing_a_component_with_the_registry_is_self_signed() {
        // control for the reuse rule as implemented: agent Ed25519 half = registry's (comp(10))
        let p = build(comp(11), comp2(12, 10), comp(13));
        let e = err(respond_to(&p, &hello(&p, false).0));
        assert_eq!(e, FullError::Lite(LiteError::Core(CE::SelfSigned)));
    }

    #[test]
    fn composite_agent_cert_reusing_the_user_ed25519_key_is_rejected_before_signatures() {
        // RFC 10073 forbids reusing a component key in another key. The agent's composite
        // key carries the user's Ed25519 key as its Ed25519 half.
        for (what, agent, user) in [
            ("ed25519 user", comp2(12, 13), ed(13)),
            ("composite user, same ed25519 half", comp2(12, 13), comp(13)),
            ("composite user, same ml-dsa half", comp2(13, 12), comp(13)),
        ] {
            let mut p = build(comp(11), agent, user);
            // a garbage delegation signature: a rejection before signatures is not
            // BadDelegationSig
            p.token.sig = "00".into();
            let r = respond_to(&p, &hello(&p, false).0);
            match r {
                Ok(_) => panic!("{what}: accepted"),
                Err(e) => assert_eq!(e, FullError::SelfDelegation, "{what}"),
            }
        }
    }

    // ---- AC4: signer alg or key differs from the cert ----

    #[test]
    fn composite_cert_with_its_own_ed25519_half_as_signer_never_completes() {
        let p = all_comp();
        // server signs sig_s with the Ed25519 half of its composite cert key (seed 11)
        let mut q = all_comp();
        q.srv = ed(11);
        let r = start(&q, false);
        assert_eq!(err(finish_run(&p, &r, &r.sh)), BAD_SIG);
        // agent signs sig_c with the Ed25519 half of its composite cert key (seed 12)
        let mut q = all_comp();
        q.agent = ed(12);
        let r = start(&q, false);
        let (fin, _) = finish_run(&q, &r, &r.sh).unwrap();
        assert_eq!(
            err(full_accept_finish(r.pending, &fin)),
            FullError::BadFinish
        );
    }

    #[test]
    fn composite_signer_with_the_right_alg_but_another_key_never_completes() {
        let mut q = all_comp();
        q.srv = comp(21);
        let r = start(&q, false);
        assert_eq!(err(finish_run(&q, &r, &r.sh)), BAD_SIG);
        let mut q = all_comp();
        q.agent = comp(22);
        let r = start(&q, false);
        let (fin, _) = finish_run(&q, &r, &r.sh).unwrap();
        assert_eq!(
            err(full_accept_finish(r.pending, &fin)),
            FullError::BadFinish
        );
    }

    // ---- full PQ: hybrid KEM + all-composite ----

    #[test]
    fn full_pq_first_sealed_messages_open_and_keys_match_an_independent_recomputation() {
        let p = all_comp();
        let r = start(&p, true);
        let (fin, mut client) = finish_run(&p, &r, &r.sh).unwrap();
        let ct = from_hex(r.sh.lite.ct.as_deref().unwrap()).unwrap();
        let ss_mlkem = r.seed.as_ref().unwrap().decaps(&ct).unwrap();
        let epk_s: [u8; 32] = from_hex(&r.sh.lite.epk_s).unwrap().try_into().unwrap();
        let ss_x = crypto::x25519_shared(&r.secret, &epk_s).unwrap();
        let ikm = [ss_mlkem.as_slice(), ss_x.as_slice()].concat();
        let salt = [
            from_hex(&r.fh.lite.nc).unwrap(),
            from_hex(&r.sh.lite.ns).unwrap(),
        ]
        .concat();
        let h = h_with(&r.fh, &r.sh, true, true);
        let k = |info: &[u8]| {
            crypto::hkdf_sha256(&salt, &ikm, &[info, h.as_slice()].concat(), 32).unwrap()
        };
        let (c2s, s2c) = (k(b"tmcp1pq c2s"), k(b"tmcp1pq s2c"));
        let mut server = full_accept_finish(r.pending, &fin).unwrap();
        assert_eq!(client.lite().k_send().as_slice(), c2s.as_slice());
        assert_eq!(client.lite().k_recv().as_slice(), s2c.as_slice());
        assert_eq!(server.lite().k_recv().as_slice(), c2s.as_slice());
        assert_eq!(server.lite().k_send().as_slice(), s2c.as_slice());
        let m = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"});
        let up = client.seal(&m, NOW, &mut OsRng).unwrap();
        assert_eq!(server.open(&up, NOW).unwrap()["method"], "tools/list");
        let down = server.seal(
            &json!({"jsonrpc": "2.0", "id": 1, "result": {}}),
            NOW,
            &mut OsRng,
        );
        assert_eq!(client.open(&down.unwrap(), NOW).unwrap()["id"], 1);
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(16))]

        // AC2: random sig_s hex of any length under a composite cap cert: error, no panic.
        #[test]
        fn full_finish_with_signer_never_panics_on_random_sig_s(
            bytes in prop::collection::vec(any::<u8>(), 0..(2 * COMP_LEN)),
            odd in any::<bool>(),
        ) {
            let p = all_comp();
            let r = start(&p, false);
            let mut sh = r.sh.clone();
            sh.lite.sig_s = to_hex(&bytes);
            if odd {
                sh.lite.sig_s.push('f');
            }
            prop_assert!(finish_run(&p, &r, &sh).is_err());
        }

        // AC2: random sig_c hex of any length under a composite agent cert: BadFinish.
        #[test]
        fn full_accept_finish_never_panics_on_random_sig_c(
            bytes in prop::collection::vec(any::<u8>(), 0..(2 * COMP_LEN)),
            odd in any::<bool>(),
        ) {
            let p = all_comp();
            let r = start(&p, false);
            let (mut fin, _) = finish_run(&p, &r, &r.sh).unwrap();
            fin.sig_c = to_hex(&bytes);
            if odd {
                fin.sig_c.push('f');
            }
            prop_assert_eq!(err(full_accept_finish(r.pending, &fin)), FullError::BadFinish);
        }

        // AC2: random delegation sig under a composite user cert: BadDelegationSig.
        #[test]
        fn full_respond_with_signer_never_panics_on_random_delegation_sig(
            bytes in prop::collection::vec(any::<u8>(), 0..(2 * COMP_LEN)),
        ) {
            let mut p = all_comp();
            p.token.sig = to_hex(&bytes);
            let e = err(respond_to(&p, &hello(&p, false).0));
            prop_assert_eq!(e, FullError::BadDelegationSig);
        }
    }
}

/// D7b: the delegation step-up in the FULL handshake (spec-pq §5.2).
#[cfg(test)]
mod deleg_stepup_tests {
    use super::fixtures::*;
    use super::*;
    use crate::lite::session::LiteError;
    use k256::ecdsa::SigningKey as K1Key;
    use rand::rngs::OsRng;
    use sha3::{Digest, Keccak256};
    use tmcp_core::error::Result as CoreResult;
    use tmcp_core::wallet::eip191_hash;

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

    fn eth() -> (K1Key, String) {
        let k = K1Key::from_slice(&[0x42; 32]).unwrap();
        let pt = k.verifying_key().to_sec1_point(false);
        let h = Keccak256::digest(&pt.as_bytes()[1..]);
        (k, format!("eip155:1:0x{}", to_hex(&h[12..])))
    }

    fn sol() -> (SigningKey, String) {
        let k = key(7);
        let b58 = bs58::encode(k.verifying_key().to_bytes()).into_string();
        (k, format!("solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp:{b58}"))
    }

    fn eth_sign(k: &K1Key, msg: &[u8]) -> Vec<u8> {
        let (s, r) = k.sign_prehash_recoverable(&eip191_hash(msg));
        let mut v = s.to_bytes().to_vec();
        v.push(27 + r.to_byte());
        v
    }

    /// An env whose user cert (re-signed by the registry) carries `wallet`.
    fn wenv(wallet: Option<&str>) -> Env {
        let mut e = env();
        e.user_cert.wallet = wallet.map(Into::into);
        e.user_cert.sign(&e.reg).unwrap();
        e
    }

    fn respond(
        e: &Env,
        fh: &FullHello,
        required: bool,
        contract: Option<&dyn ContractVerifier>,
    ) -> Result<(FullServerHello, PendingFull), FullError> {
        full_respond_with_signer(
            fh,
            &e.w.cert,
            &ed25519_signer(&e.w.srv),
            e.w.records.clone(),
            &e.server_identity,
            &e.w.trust,
            NOW,
            required,
            contract,
            &mut OsRng,
        )
    }

    fn err<T>(r: Result<T, FullError>) -> FullError {
        r.err().expect("expected an error")
    }

    /// A hello with the wallet's step-up; `sign` gets the message bytes.
    fn stepup_hello(
        e: &Env,
        typ: &str,
        issued_at: u64,
        sign: impl Fn(&[u8]) -> Vec<u8>,
    ) -> (FullHello, StaticSecret) {
        let (mut fh, secret) = hello(e);
        let msg = fh.deleg_message(&e.w.cert.server_id, issued_at).unwrap();
        fh.attach_deleg_stepup(typ, issued_at, &sign(&msg));
        (fh, secret)
    }

    #[test]
    fn eip191_and_solana_stepups_are_accepted_end_to_end() {
        type Sign = Box<dyn Fn(&[u8]) -> Vec<u8>>;
        let cases: [(&str, String, Sign); 2] = [
            ("eip191", eth().1, Box::new(|m| eth_sign(&eth().0, m))),
            (
                "solana:ed25519",
                sol().1,
                Box::new(|m| crypto::sign(&sol().0, m).to_vec()),
            ),
        ];
        for (typ, wallet, sign) in cases {
            let e = wenv(Some(&wallet));
            let (fh, secret) = stepup_hello(&e, typ, NOW - 10, &sign);
            // over the wire and back
            let wire = canon(&serde_json::to_value(&fh).unwrap()).unwrap();
            let fh = FullHello::parse(&wire).unwrap();
            let (sh, pending) = respond(&e, &fh, true, None).expect(typ);
            let (fin, c) = client(&e, &fh, &secret, &sh).expect(typ);
            let s = full_accept_finish(pending, &fin).expect(typ);
            assert_eq!(
                s.wallet().map(Account::as_str),
                Some(wallet.as_str()),
                "{typ}"
            );
            assert_eq!(c.ctx(), s.ctx(), "{typ}");
            // issued_at == now is not in the future
            let (fh, _) = stepup_hello(&e, typ, NOW, &sign);
            respond(&e, &fh, true, None).expect(typ);
        }
    }

    #[test]
    fn eip1271_needs_the_contract_to_accept() {
        let e = wenv(Some(&eth().1));
        let (fh, _) = stepup_hello(&e, "eip1271", NOW - 1, |_| b"opaque".to_vec());
        respond(&e, &fh, true, Some(&Mock(true))).unwrap();
        assert_eq!(
            err(respond(&e, &fh, true, Some(&Mock(false)))),
            FullError::BadStepUp
        );
        assert_eq!(err(respond(&e, &fh, true, None)), FullError::BadStepUp);
    }

    #[test]
    fn required_but_absent_is_step_up_required_and_optional_when_not_required() {
        let e = wenv(Some(&eth().1));
        let (fh, _) = hello(&e);
        assert_eq!(err(respond(&e, &fh, true, None)), FullError::StepUpRequired);
        respond(&e, &fh, false, None).unwrap();
        // required, absent, no wallet: still StepUpRequired
        let e = wenv(None);
        let (fh, _) = hello(&e);
        assert_eq!(err(respond(&e, &fh, true, None)), FullError::StepUpRequired);
    }

    #[test]
    fn stepup_without_a_wallet_is_no_wallet_even_when_not_required() {
        let (ek, ew) = eth();
        let e = wenv(Some(&ew));
        let (mut fh, _) = stepup_hello(&e, "eip191", NOW - 1, |m| eth_sign(&ek, m));
        let e = wenv(None);
        fh.user_cert = e.user_cert.clone();
        assert_eq!(err(respond(&e, &fh, false, None)), FullError::NoWallet);
        assert_eq!(
            err(fh.deleg_message("x", 1).map(|_| ())),
            FullError::NoWallet
        );
    }

    #[test]
    fn wrong_signer_type_or_encoding_is_bad_stepup() {
        let (ek, ew) = eth();
        let e = wenv(Some(&ew));
        let other = K1Key::from_slice(&[0x43; 32]).unwrap();
        let bad: [(&str, Vec<u8>); 6] = [
            ("eip191", eth_sign(&other, b"x")),
            ("eip191", vec![0; 65]),
            ("eip191", vec![1; 3]),
            ("solana:ed25519", vec![0; 64]),
            ("eip712", eth_sign(&ek, b"x")),
            ("", vec![]),
        ];
        for (typ, sig) in bad {
            let (mut fh, _) = hello(&e);
            fh.attach_deleg_stepup(typ, NOW - 1, &sig);
            assert_eq!(
                err(respond(&e, &fh, true, None)),
                FullError::BadStepUp,
                "{typ}"
            );
        }
        // a hex-invalid signature is the same error
        let (mut fh, _) = hello(&e);
        fh.attach_deleg_stepup("eip191", NOW - 1, b"");
        if let Some(d) = fh.deleg_stepup.as_mut() {
            d.sig = "zz".into();
        }
        assert_eq!(err(respond(&e, &fh, true, None)), FullError::BadStepUp);
        // another key's valid signature over the right message
        let (fh, _) = stepup_hello(&e, "eip191", NOW - 1, |m| eth_sign(&other, m));
        assert_eq!(err(respond(&e, &fh, true, None)), FullError::BadStepUp);
    }

    #[test]
    fn token_scope_changed_after_signing_is_bad_stepup() {
        let (ek, ew) = eth();
        let e = wenv(Some(&ew));
        let (mut fh, _) = stepup_hello(&e, "eip191", NOW - 1, |m| eth_sign(&ek, m));
        // the user issues another, valid token for the same agent: the resource hash differs
        fh.delegation = vec![token(&e.user, &e.agent_cert, &["echo", "shell"], 200)];
        assert_eq!(err(respond(&e, &fh, true, None)), FullError::BadStepUp);
    }

    #[test]
    fn another_server_domain_or_nonce_is_bad_stepup() {
        let (ek, ew) = eth();
        let e = wenv(Some(&ew));
        let (mut fh, _) = hello(&e);
        let other = "00000000000000000000000000000000";
        let msg = fh.deleg_message(other, NOW - 1).unwrap();
        fh.attach_deleg_stepup("eip191", NOW - 1, &eth_sign(&ek, &msg));
        assert_eq!(err(respond(&e, &fh, true, None)), FullError::BadStepUp);
        // a step-up from one hello does not carry over to a hello with another nonce
        let (good, _) = stepup_hello(&e, "eip191", NOW - 1, |m| eth_sign(&ek, m));
        let (mut again, _) = hello(&e);
        again.deleg_stepup = good.deleg_stepup;
        assert_eq!(err(respond(&e, &again, true, None)), FullError::BadStepUp);
    }

    #[test]
    fn issued_at_in_the_future_or_not_before_exp_is_bad_stepup() {
        let (ek, ew) = eth();
        let e = wenv(Some(&ew));
        let exp = e.token.exp;
        for at in [NOW + 1, exp, exp + 1] {
            let (fh, _) = stepup_hello(&e, "eip191", at, |m| eth_sign(&ek, m));
            assert_eq!(
                err(respond(&e, &fh, true, None)),
                FullError::BadStepUp,
                "{at}"
            );
        }
        // from year 10000 the client cannot build the message; a forged value is refused too
        let (mut fh, _) = hello(&e);
        assert!(fh.deleg_message(&e.w.cert.server_id, u64::MAX).is_err());
        fh.attach_deleg_stepup("eip191", u64::MAX, &[0; 65]);
        assert_eq!(err(respond(&e, &fh, true, None)), FullError::BadStepUp);
        let (fh, _) = stepup_hello(&e, "eip191", 0, |m| eth_sign(&ek, m));
        respond(&e, &fh, true, None).unwrap();
    }

    #[test]
    fn stepup_removed_in_transit_fails_at_sig_s() {
        let (ek, ew) = eth();
        let e = wenv(Some(&ew));
        let (fh, secret) = stepup_hello(&e, "eip191", NOW - 1, |m| eth_sign(&ek, m));
        let mut stripped = fh.clone();
        stripped.deleg_stepup = None;
        // the server (not requiring it) answers the stripped hello; sig_s covers its ext
        let (sh, _) = respond(&e, &stripped, false, None).unwrap();
        assert_ne!(bind(&fh, &sh), bind(&stripped, &sh));
        assert_eq!(
            err(client(&e, &fh, &secret, &sh)),
            FullError::Lite(LiteError::Core(CoreError::BadSignature))
        );
        // and the reverse: a step-up added in transit
        let (plain, secret) = hello(&e);
        let (sh, _) = respond(&e, &fh, false, None).unwrap();
        assert!(client(&e, &plain, &secret, &sh).is_err());
    }

    #[test]
    fn v1_bytes_are_unchanged_without_a_stepup() {
        let e = env();
        let (fh, _) = hello(&e);
        assert!(serde_json::to_value(&fh)
            .unwrap()
            .get("deleg_stepup")
            .is_none());
        let (sh, _) = server(&e, &fh).unwrap();
        let v1_ext = h_of(&json!({
            "agent_cert": fh.agent_cert,
            "user_cert": fh.user_cert,
            "delegation": fh.delegation,
            "server_identity": sh.server_identity,
        }))
        .unwrap();
        assert_eq!(ext_hash(&fh, &sh.server_identity).unwrap(), v1_ext);
        // with a step-up the ext differs
        let mut with = fh.clone();
        with.attach_deleg_stepup("eip191", 1, &[0; 65]);
        assert_ne!(ext_hash(&with, &sh.server_identity).unwrap(), v1_ext);
        // wire: round trip; an unknown member is refused
        let wire = canon(&serde_json::to_value(&with).unwrap()).unwrap();
        assert_eq!(FullHello::parse(&wire).unwrap(), with);
        let mut v = serde_json::to_value(&with).unwrap();
        v["deleg_stepup"]["message"] = json!("x");
        assert!(FullHello::parse(&canon(&v).unwrap()).is_err());
    }
}

/// D7b test-writer: edge cases of the delegation step-up in the FULL handshake (spec-pq §5.2).
#[cfg(test)]
mod deleg_stepup_edge_tests {
    use super::fixtures::*;
    use super::*;
    use k256::ecdsa::SigningKey as K1Key;
    use proptest::prelude::*;
    use rand::rngs::OsRng;
    use sha3::{Digest, Keccak256};
    use tmcp_core::error::Result as CoreResult;
    use tmcp_core::wallet::eip191_hash;

    struct Yes;
    impl ContractVerifier for Yes {
        fn is_valid_signature(
            &self,
            _: u64,
            _: [u8; 20],
            _: [u8; 32],
            _: &[u8],
        ) -> CoreResult<bool> {
            Ok(true)
        }
    }

    fn eth_key() -> K1Key {
        K1Key::from_slice(&[0x42; 32]).unwrap()
    }
    /// `eip155:1:0x…` of [`eth_key`], address in lowercase hex.
    fn eth_wallet() -> String {
        let pt = eth_key().verifying_key().to_sec1_point(false);
        let h = Keccak256::digest(&pt.as_bytes()[1..]);
        format!("eip155:1:0x{}", to_hex(&h[12..]))
    }
    fn eth_sign(msg: &[u8]) -> Vec<u8> {
        let (s, r) = eth_key().sign_prehash_recoverable(&eip191_hash(msg));
        let mut v = s.to_bytes().to_vec();
        v.push(27 + r.to_byte());
        v
    }
    fn sol_key() -> SigningKey {
        key(7)
    }
    fn sol_wallet() -> String {
        let b58 = bs58::encode(sol_key().verifying_key().to_bytes()).into_string();
        format!("solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp:{b58}")
    }
    fn sol_sign(msg: &[u8]) -> Vec<u8> {
        crypto::sign(&sol_key(), msg).to_vec()
    }

    fn wenv(wallet: Option<&str>) -> Env {
        let mut e = env();
        e.user_cert.wallet = wallet.map(Into::into);
        e.user_cert.sign(&e.reg).unwrap();
        e
    }

    /// [`wenv`] with a token of `scope` (signed by the user, to the agent).
    fn wenv_scope(wallet: &str, scope: &[&str]) -> Env {
        let mut e = wenv(Some(wallet));
        e.token = token(&e.user, &e.agent_cert, scope, 200);
        e
    }

    fn respond(
        e: &Env,
        fh: &FullHello,
        required: bool,
        contract: Option<&dyn ContractVerifier>,
    ) -> Result<(FullServerHello, PendingFull), FullError> {
        full_respond_with_signer(
            fh,
            &e.w.cert,
            &ed25519_signer(&e.w.srv),
            e.w.records.clone(),
            &e.server_identity,
            &e.w.trust,
            NOW,
            required,
            contract,
            &mut OsRng,
        )
    }

    fn err<T>(r: Result<T, FullError>) -> FullError {
        r.err().expect("expected an error")
    }

    fn signed_hello(
        e: &Env,
        typ: &str,
        at: u64,
        sign: impl Fn(&[u8]) -> Vec<u8>,
    ) -> (FullHello, StaticSecret) {
        let (mut fh, secret) = hello(e);
        let msg = fh.deleg_message(&e.w.cert.server_id, at).unwrap();
        fh.attach_deleg_stepup(typ, at, &sign(&msg));
        (fh, secret)
    }

    /// The whole handshake to a server session.
    fn session(
        e: &Env,
        fh: &FullHello,
        secret: &StaticSecret,
        required: bool,
    ) -> Result<FullSession, FullError> {
        let (sh, pending) = respond(e, fh, required, None)?;
        let (fin, _) = client(e, fh, secret, &sh)?;
        full_accept_finish(pending, &fin)
    }

    /// Replay: the step-up of session A (completed) put into session B, same server, same
    /// token and user: B's nc differs, so the rebuilt bytes differ.
    #[test]
    fn stepup_of_session_a_replayed_into_session_b_is_bad_stepup() {
        for (wallet, typ, sign) in [
            (eth_wallet(), "eip191", eth_sign as fn(&[u8]) -> Vec<u8>),
            (sol_wallet(), "solana:ed25519", sol_sign),
        ] {
            let e = wenv(Some(&wallet));
            let (a, sa) = signed_hello(&e, typ, NOW - 5, sign);
            session(&e, &a, &sa, true).expect(typ);
            let (mut b, _) = hello(&e);
            assert_ne!(a.lite.nc, b.lite.nc);
            assert_eq!(a.delegation, b.delegation);
            b.deleg_stepup = a.deleg_stepup.clone();
            for required in [true, false] {
                assert_eq!(
                    err(respond(&e, &b, required, None)),
                    FullError::BadStepUp,
                    "{typ}"
                );
            }
        }
    }

    /// The user's wallet signed for a token to another agent; that step-up is attached to the
    /// hello carrying the token to this agent (same user, same nc, same server).
    #[test]
    fn stepup_for_a_token_to_another_agent_is_bad_stepup() {
        let e = wenv(Some(&eth_wallet()));
        let other_agent = id_cert(&e.reg, &key(9), IdentityKind::Agent);
        let other = token(&e.user, &other_agent, &["echo"], e.token.exp);
        assert_ne!(other.to, e.token.to);
        assert_eq!(other.scope, e.token.scope);
        let (mut fh, _) = hello(&e);
        let mut for_other = fh.clone();
        for_other.delegation = vec![other];
        let sid = &e.w.cert.server_id;
        let m_other = for_other.deleg_message(sid, NOW - 1).unwrap();
        assert_ne!(m_other, fh.deleg_message(sid, NOW - 1).unwrap());
        fh.attach_deleg_stepup("eip191", NOW - 1, &eth_sign(&m_other));
        for required in [true, false] {
            assert_eq!(err(respond(&e, &fh, required, None)), FullError::BadStepUp);
        }
    }

    /// An eip155 wallet with `solana:ed25519` and a Solana wallet with `eip191` / `eip1271`
    /// (even with an accepting contract), each with a signature valid in its own scheme.
    #[test]
    fn type_not_fitting_the_wallet_namespace_is_bad_stepup() {
        let e = wenv(Some(&eth_wallet()));
        let (fh, _) = signed_hello(&e, "solana:ed25519", NOW - 1, sol_sign);
        assert_eq!(
            err(respond(&e, &fh, false, Some(&Yes))),
            FullError::BadStepUp
        );
        let e = wenv(Some(&sol_wallet()));
        for typ in ["eip191", "eip1271"] {
            let (fh, _) = signed_hello(&e, typ, NOW - 1, eth_sign);
            assert_eq!(
                err(respond(&e, &fh, false, Some(&Yes))),
                FullError::BadStepUp,
                "{typ}"
            );
        }
    }

    /// A wallet that signed the text with `\r\n` line endings fails closed.
    #[test]
    fn crlf_reformatted_message_is_bad_stepup() {
        for (wallet, typ, sign) in [
            (
                sol_wallet(),
                "solana:ed25519",
                sol_sign as fn(&[u8]) -> Vec<u8>,
            ),
            (eth_wallet(), "eip191", eth_sign),
        ] {
            let e = wenv(Some(&wallet));
            let (fh, _) = signed_hello(&e, typ, NOW - 1, |m| {
                let crlf = String::from_utf8(m.to_vec()).unwrap().replace('\n', "\r\n");
                sign(crlf.as_bytes())
            });
            assert_eq!(
                err(respond(&e, &fh, true, None)),
                FullError::BadStepUp,
                "{typ}"
            );
        }
    }

    /// A step-up signed for the uppercase spelling of the server id (domain and URI) is refused:
    /// the server rebuilds with its canonical lowercase id. Server ids are lowercase hex, and a
    /// mixed-case id in a capability cert is refused by the client's trust check.
    #[test]
    fn stepup_for_an_uppercase_server_id_is_bad_stepup() {
        let e = wenv(Some(&eth_wallet()));
        let sid = &e.w.cert.server_id;
        assert_eq!(sid, &sid.to_ascii_lowercase());
        assert_ne!(sid, &sid.to_ascii_uppercase());
        let (mut fh, secret) = hello(&e);
        let m = fh
            .deleg_message(&sid.to_ascii_uppercase(), NOW - 1)
            .unwrap();
        fh.attach_deleg_stepup("eip191", NOW - 1, &eth_sign(&m));
        assert_eq!(err(respond(&e, &fh, true, None)), FullError::BadStepUp);
        // the client refuses a server whose capability cert spells the id in uppercase
        let (fh2, _) = hello(&e);
        let (mut sh, _) = respond(&e, &fh2, false, None).unwrap();
        sh.lite.cert.server_id = sid.to_ascii_uppercase();
        assert!(client(&e, &fh2, &secret, &sh).is_err());
    }

    /// Scope lists with an empty name and with 1000 names: no panic, the same message every
    /// time, and the step-up verifies end to end.
    #[test]
    fn empty_scope_name_and_a_thousand_names_end_to_end() {
        let names: Vec<String> = (0..1000).map(|i| format!("tool_{i}")).collect();
        let many: Vec<&str> = names.iter().map(String::as_str).collect();
        // a name the statement cannot carry: no message for the client, BadStepUp at the server
        for scope in [vec![""], vec!["", "echo"], vec!["a,b"], vec!["a b"]] {
            let e = wenv_scope(&eth_wallet(), &scope);
            let (mut fh, _) = hello(&e);
            assert!(fh.deleg_message(&e.w.cert.server_id, NOW - 1).is_err());
            fh.attach_deleg_stepup("eip191", NOW - 1, &[0; 65]);
            assert_eq!(err(respond(&e, &fh, false, None)), FullError::BadStepUp);
        }
        for scope in [vec![], vec!["echo"], many] {
            let e = wenv_scope(&eth_wallet(), &scope);
            let (fh, secret) = signed_hello(&e, "eip191", NOW - 1, eth_sign);
            let sid = &e.w.cert.server_id;
            assert_eq!(
                fh.deleg_message(sid, NOW - 1).unwrap(),
                fh.deleg_message(sid, NOW - 1).unwrap()
            );
            let s = session(&e, &fh, &secret, true).expect("step-up");
            assert_eq!(s.wallet().map(Account::as_str), Some(eth_wallet().as_str()));
        }
    }

    /// AC3 "checked even when not required": a good step-up is accepted (and the session gets
    /// the wallet), each broken one is refused with BadStepUp.
    #[test]
    fn not_required_good_is_accepted_broken_is_refused() {
        let e = wenv(Some(&eth_wallet()));
        let (fh, secret) = signed_hello(&e, "eip191", NOW - 1, eth_sign);
        let s = session(&e, &fh, &secret, false).unwrap();
        assert_eq!(s.wallet().map(Account::as_str), Some(eth_wallet().as_str()));
        type Breaker = Box<dyn Fn(&mut DelegStepUp)>;
        let broken: [Breaker; 6] = [
            Box::new(|d| {
                let mut b = from_hex(&d.sig).unwrap();
                b[0] ^= 1;
                d.sig = to_hex(&b);
            }),
            Box::new(|d| d.issued_at -= 1),
            Box::new(|d| d.issued_at = NOW + 1),
            Box::new(|d| d.typ = "eip1271".into()),
            Box::new(|d| d.sig.clear()),
            Box::new(|d| d.sig = format!("zz{}", &d.sig[2..])),
        ];
        for (i, f) in broken.iter().enumerate() {
            let mut bad = fh.clone();
            f(bad.deleg_stepup.as_mut().unwrap());
            assert_eq!(
                err(respond(&e, &bad, false, None)),
                FullError::BadStepUp,
                "case {i}"
            );
        }
    }

    /// Hex is lowercase only (canon `from_hex`): the same signature in uppercase hex is
    /// BadStepUp, so one step-up has one wire spelling.
    #[test]
    fn uppercase_hex_signature_is_bad_stepup() {
        let e = wenv(Some(&eth_wallet()));
        let (mut fh, _) = signed_hello(&e, "eip191", NOW - 1, eth_sign);
        let d = fh.deleg_stepup.as_mut().unwrap();
        d.sig = d.sig.to_ascii_uppercase();
        assert_eq!(err(respond(&e, &fh, true, None)), FullError::BadStepUp);
    }

    /// AC4: the cert wrote the address in uppercase hex; the server session holds the canonical
    /// (lowercase) account, and the step-up (message built from the address bytes) verifies.
    #[test]
    fn session_wallet_is_canonical_lowercase_for_an_uppercase_cert_address() {
        let lower = eth_wallet();
        let hexpart = lower.strip_prefix("eip155:1:0x").unwrap();
        for written in [
            format!("eip155:1:0x{}", hexpart.to_ascii_uppercase()),
            format!(
                "eip155:1:0x{}{}",
                &hexpart[..20].to_ascii_uppercase(),
                &hexpart[20..]
            ),
        ] {
            let e = wenv(Some(&written));
            assert_eq!(e.user_cert.wallet.as_deref(), Some(written.as_str()));
            let (fh, secret) = signed_hello(&e, "eip191", NOW - 1, eth_sign);
            let s = session(&e, &fh, &secret, true).expect(&written);
            assert_eq!(
                s.wallet().map(Account::as_str),
                Some(lower.as_str()),
                "{written}"
            );
            // the same without a step-up
            let (fh, secret) = hello(&e);
            let s = session(&e, &fh, &secret, false).unwrap();
            assert_eq!(
                s.wallet().map(Account::as_str),
                Some(lower.as_str()),
                "{written}"
            );
        }
    }

    /// No wallet in the cert and no step-up: the session has no wallet (v1 path unchanged).
    #[test]
    fn no_wallet_no_stepup_gives_a_session_without_wallet() {
        let e = wenv(None);
        let (fh, secret) = hello(&e);
        assert!(session(&e, &fh, &secret, false).unwrap().wallet().is_none());
    }

    /// `issued_at` boundaries: exp - 1 accepted when exp - 1 <= now; a token whose exp is
    /// now + 1 and issued_at == now passes (both limits from the inside).
    #[test]
    fn issued_at_inner_boundaries_are_accepted() {
        let mut e = wenv(Some(&eth_wallet()));
        e.token = token(&e.user, &e.agent_cert, &["echo"], NOW + 1);
        for at in [NOW, NOW - 1, 0] {
            let (fh, secret) = signed_hello(&e, "eip191", at, eth_sign);
            session(&e, &fh, &secret, true).unwrap_or_else(|x| panic!("{at}: {x:?}"));
        }
    }

    /// Wire: `"deleg_stepup": null` parses as absent (v1); wrong member types are refused at
    /// parse, never reach the server.
    #[test]
    fn wire_null_and_wrong_types() {
        let e = wenv(Some(&eth_wallet()));
        let (fh, _) = hello(&e);
        let mut v = serde_json::to_value(&fh).unwrap();
        v["deleg_stepup"] = serde_json::Value::Null;
        let parsed = FullHello::parse(&canon(&v).unwrap()).unwrap();
        assert!(parsed.deleg_stepup.is_none());
        respond(&e, &parsed, false, None).unwrap();
        assert_eq!(
            err(respond(&e, &parsed, true, None)),
            FullError::StepUpRequired
        );
        for bad in [
            json!({"type": "eip191", "issued_at": -1, "sig": "00"}),
            json!({"type": "eip191", "issued_at": 1.5, "sig": "00"}),
            json!({"type": "eip191", "issued_at": "1", "sig": "00"}),
            json!({"type": 1, "issued_at": 1, "sig": "00"}),
            json!({"type": "eip191", "issued_at": 1}),
            json!({"issued_at": 1, "sig": "00"}),
            json!({"type": "eip191", "issued_at": 1, "sig": null}),
            json!([]),
            json!("eip191"),
            json!({}),
        ] {
            let mut v = serde_json::to_value(&fh).unwrap();
            v["deleg_stepup"] = bad.clone();
            let Ok(wire) = canon(&v) else { continue };
            assert!(FullHello::parse(&wire).is_err(), "{bad}");
        }
    }

    fn arb_json() -> impl Strategy<Value = serde_json::Value> {
        let leaf = prop_oneof![
            Just(serde_json::Value::Null),
            any::<bool>().prop_map(serde_json::Value::from),
            any::<u64>().prop_map(serde_json::Value::from),
            any::<i64>().prop_map(serde_json::Value::from),
            ".{0,40}".prop_map(serde_json::Value::from),
            prop::collection::vec(any::<u8>(), 0..80)
                .prop_map(|b| serde_json::Value::from(to_hex(&b))),
        ];
        leaf.prop_recursive(2, 16, 4, |inner| {
            prop::collection::btree_map(
                prop_oneof![
                    Just("type".to_string()),
                    Just("issued_at".to_string()),
                    Just("sig".to_string()),
                    "[a-z_]{1,8}"
                ],
                inner,
                0..5,
            )
            .prop_map(|m| serde_json::Value::Object(m.into_iter().collect()))
        })
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(32))]

        /// Random deleg_stepup JSON (any shape) in a parsed hello: the server never panics;
        /// whatever parses is refused unless it is absent / null.
        #[test]
        fn full_respond_with_signer_never_panics_on_random_deleg_stepup_json(
            j in arb_json(),
            wallet in 0u8..3,
            required in any::<bool>(),
        ) {
            let w = [Some(eth_wallet()), Some(sol_wallet()), None][usize::from(wallet)].clone();
            let e = wenv(w.as_deref());
            let (fh, _) = hello(&e);
            let mut v = serde_json::to_value(&fh).unwrap();
            v["deleg_stepup"] = j;
            if let Ok(wire) = canon(&v) {
                if let Ok(fh) = FullHello::parse(&wire) {
                    let r = respond(&e, &fh, required, None);
                    if fh.deleg_stepup.is_some() {
                        let x = err(r);
                        prop_assert!(
                            matches!(x, FullError::BadStepUp | FullError::NoWallet),
                            "{:?}", x
                        );
                    }
                }
            }
        }

        /// Well-formed random step-ups (known and unknown types, any issued_at, any sig bytes):
        /// BadStepUp with a wallet, NoWallet without; never a panic, never accepted
        /// (`eip1271` with no contract).
        #[test]
        fn random_wellformed_stepups_are_refused(
            typ in prop_oneof![
                Just("eip191".to_string()),
                Just("eip1271".to_string()),
                Just("solana:ed25519".to_string()),
                ".{0,20}"
            ],
            at in any::<u64>(),
            sig in prop::collection::vec(any::<u8>(), 0..200),
            wallet in 0u8..3,
            required in any::<bool>(),
        ) {
            let w = [Some(eth_wallet()), Some(sol_wallet()), None][usize::from(wallet)].clone();
            let e = wenv(w.as_deref());
            let (mut fh, _) = hello(&e);
            fh.attach_deleg_stepup(&typ, at, &sig);
            let want = if w.is_some() { FullError::BadStepUp } else { FullError::NoWallet };
            prop_assert_eq!(err(respond(&e, &fh, required, None)), want);
        }
    }
}
