//! LITE handshake: ephemeral X25519 plus HKDF (spec §5).

use super::session::{check_hex16, LiteError, Session, DIR_C2S, DIR_S2C, VERSION};
use rand::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tmcp_core::canon::{
    canon, from_hex, id_of_bytes, parse_strict, sha256, to_hex, typed_bytes, INFO_C2S, INFO_S2C,
    TAG_HS,
};
use tmcp_core::cert::{Alg, CapabilityCert, CertSigner, ToolRecord, TrustStore};
use tmcp_core::crypto::{self, SigningKey, StaticSecret};
use tmcp_core::kem::{self, KemSeed};

/// A protocol tier, offered by the client and chosen by the server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Tier {
    /// The LITE tier: a MAC session over an ephemeral X25519 exchange, the server
    /// authenticated by its capability certificate.
    Lite,
    /// The FULL tier: LITE plus agent and user identities, delegation, security context,
    /// policy and audit.
    Full,
}

/// A key-exchange mode (TMCP-PQ spec §3), ordered by strength.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kem {
    /// Ephemeral X25519 only (v1).
    X25519,
    /// X25519 plus ML-KEM-768, combined by [`kem::combine`].
    X25519MlKem768,
}

impl Kem {
    /// Every mode this implementation supports, strongest first.
    const ALL: [Kem; 2] = [Kem::X25519MlKem768, Kem::X25519];

    /// The wire name.
    pub const fn name(self) -> &'static str {
        match self {
            Kem::X25519 => "x25519",
            Kem::X25519MlKem768 => "x25519-mlkem768",
        }
    }

    fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.name() == name)
    }
}

/// The client hello.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hello {
    /// Wire version ([`VERSION`]).
    pub v: u64,
    /// The tiers the client offers, in preference order.
    pub tiers_offered: Vec<Tier>,
    /// Hex client nonce (16 bytes).
    pub nc: String,
    /// Hex ephemeral X25519 public key of the client (32 bytes).
    pub epk_c: String,
    /// KEM names offered, in preference order; absent means `["x25519"]`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kem: Option<Vec<String>>,
    /// Hex ML-KEM-768 encapsulation key; present if and only if `x25519-mlkem768` is offered.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ek_c: Option<String>,
}

/// The server hello.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerHello {
    /// The server's capability certificate.
    pub cert: CapabilityCert,
    /// The server's signed tool records.
    pub tool_records: Vec<ToolRecord>,
    /// The tier the server chose.
    pub tier: Tier,
    /// Hex server nonce (16 bytes).
    pub ns: String,
    /// Hex ephemeral X25519 public key of the server (32 bytes).
    pub epk_s: String,
    /// Hex signature by the server key over the transcript hash.
    pub sig_s: String,
    /// The KEM the server chose; absent for `x25519`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kem: Option<String>,
    /// Hex ML-KEM-768 ciphertext; present only for the hybrid.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ct: Option<String>,
}

/// Parse a handshake wire message, rejecting duplicate JSON keys at any depth and unknown
/// members (the wire types are `deny_unknown_fields`). The one parser of LITE and FULL.
pub(crate) fn parse_wire<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, LiteError> {
    let v = parse_strict(bytes).map_err(|e| match e {
        tmcp_core::error::Error::DuplicateKey => LiteError::Malformed("duplicate key"),
        _ => LiteError::Malformed("not json"),
    })?;
    serde_json::from_value(v).map_err(|_| LiteError::Malformed("bad handshake message"))
}

impl Hello {
    /// Parse the wire bytes.
    ///
    /// # Errors
    /// [`LiteError::Malformed`] if the bytes are not JSON, repeat a key, or are not exactly this
    /// message (unknown or missing members).
    pub fn parse(bytes: &[u8]) -> Result<Self, LiteError> {
        parse_wire(bytes)
    }
}

impl ServerHello {
    /// Parse the wire bytes.
    ///
    /// # Errors
    /// [`LiteError::Malformed`] if the bytes are not JSON, repeat a key, or are not exactly this
    /// message (unknown or missing members).
    pub fn parse(bytes: &[u8]) -> Result<Self, LiteError> {
        parse_wire(bytes)
    }

    /// The KEM the reply names; no name means `x25519`.
    ///
    /// # Errors
    /// [`LiteError::KemNotOffered`] for an unknown name.
    pub fn chosen_kem(&self) -> Result<Kem, LiteError> {
        match self.kem.as_deref() {
            None => Ok(Kem::X25519),
            Some(n) => Kem::from_name(n).ok_or(LiteError::KemNotOffered),
        }
    }
}

fn rand16<R: RngCore>(rng: &mut R) -> String {
    let mut b = [0u8; 16];
    rng.fill_bytes(&mut b);
    to_hex(&b)
}

fn arr32(hex: &str) -> Result<[u8; 32], LiteError> {
    from_hex(hex)?
        .try_into()
        .map_err(|_| LiteError::Malformed("expected 32-byte hex"))
}

/// Build a hello; the returned secret is the client's ephemeral key for `finish`.
pub fn client_hello<R: RngCore + CryptoRng>(
    tiers_offered: Vec<Tier>,
    rng: &mut R,
) -> (Hello, StaticSecret) {
    let (secret, public) = crypto::x25519_keypair(rng);
    let hello = Hello {
        v: VERSION,
        tiers_offered,
        nc: rand16(rng),
        epk_c: to_hex(&public),
        kem: None,
        ek_c: None,
    };
    (hello, secret)
}

/// Like [`client_hello`] but offers `x25519-mlkem768`, then `x25519`. The caller keeps the
/// returned seed for [`finish_with_kem`] and drops it after.
pub fn client_hello_hybrid<R: RngCore + CryptoRng>(
    tiers_offered: Vec<Tier>,
    rng: &mut R,
) -> (Hello, StaticSecret, KemSeed) {
    let (mut hello, secret) = client_hello(tiers_offered, rng);
    let seed = KemSeed::generate(rng);
    hello.kem = Some(Kem::ALL.map(|k| k.name().to_string()).to_vec());
    hello.ek_c = Some(to_hex(&seed.ek()));
    (hello, secret, seed)
}

/// The offered KEMs of a hello: `kem` absent is `["x25519"]`; a present list is not empty,
/// has no repeat and only known names; `ek_c` is present iff the hybrid is offered.
fn parse_offer(hello: &Hello) -> Result<Vec<Kem>, LiteError> {
    let mut offer = Vec::new();
    match &hello.kem {
        None => offer.push(Kem::X25519),
        Some(names) => {
            for n in names {
                let k = Kem::from_name(n).ok_or(LiteError::BadKemOffer)?;
                if offer.contains(&k) {
                    return Err(LiteError::BadKemOffer);
                }
                offer.push(k);
            }
        }
    }
    if offer.is_empty() || offer.contains(&Kem::X25519MlKem768) != hello.ek_c.is_some() {
        return Err(LiteError::BadKemOffer);
    }
    Ok(offer)
}

/// h = H(T), the one transcript hash of both tiers:
/// T = canon({hello, tier, ns, epk_s, hc: H(canon(cap cert)), ht: H(canon(tool records)),
/// ext, kem, ct}), where `ext` (hex of the FULL extension hash, see full/handshake.rs) is
/// present only for FULL and absent for LITE, so the LITE transcript and sid do not depend on
/// it. `kem` = (chosen name, hex ct) is present only for the hybrid; v1 `T` is unchanged
/// without it.
#[allow(clippy::too_many_arguments)] // the 7 members of T plus the hybrid pair
pub(crate) fn transcript_hash(
    hello: &Hello,
    tier: Tier,
    ns: &str,
    epk_s: &str,
    cert: &CapabilityCert,
    records: &[ToolRecord],
    ext: Option<&[u8; 32]>,
    kem: Option<(&str, &str)>,
) -> Result<[u8; 32], LiteError> {
    let j = |e: serde_json::Error| LiteError::Core(tmcp_core::error::Error::Json(e.to_string()));
    let hc = sha256(&canon(&serde_json::to_value(cert).map_err(j)?)?);
    let ht = sha256(&canon(&serde_json::to_value(records).map_err(j)?)?);
    let mut t = json!({
        "hello": serde_json::to_value(hello).map_err(j)?,
        "tier": tier,
        "ns": ns,
        "epk_s": epk_s,
        "hc": to_hex(&hc),
        "ht": to_hex(&ht),
    });
    if let Some(ext) = ext {
        t["ext"] = json!(to_hex(ext));
    }
    if let Some((name, ct)) = kem {
        t["kem"] = json!(name);
        t["ct"] = json!(ct);
    }
    Ok(sha256(&canon(&t)?))
}

/// The bytes sig_s covers: `typed_bytes({"h": hex(h)}, TAG_HS)`.
pub(crate) fn sig_input(h: &[u8; 32]) -> Result<Vec<u8>, LiteError> {
    Ok(typed_bytes(&json!({"h": to_hex(h)}), TAG_HS)?)
}

/// Both session keys: HKDF(salt = nc || ns, ikm = dh, info = INFO_dir || h), so the keys are
/// bound to the whole transcript; with `ss_mlkem` (hybrid) they come from [`kem::combine`].
/// `sid` is the 128-bit prefix of `h`.
#[allow(clippy::too_many_arguments)]
fn session(
    h: &[u8; 32],
    nc: &str,
    ns: &str,
    dh: &[u8; 32],
    ss_mlkem: Option<&[u8; 32]>,
    server_id: &str,
    not_after: u64,
    is_client: bool,
) -> Result<Session, LiteError> {
    let mut salt = from_hex(nc)?;
    salt.extend(from_hex(ns)?);
    let k = |dir: &[u8]| -> Result<[u8; 32], LiteError> {
        let info = [dir, h.as_slice()].concat();
        crypto::hkdf_sha256(&salt, dh, &info, 32)?
            .try_into()
            .map_err(|_| LiteError::Malformed("hkdf length"))
    };
    let (c2s, s2c) = match ss_mlkem {
        None => (k(INFO_C2S)?, k(INFO_S2C)?),
        Some(ss) => kem::combine(ss, dh, &salt, h)?,
    };
    let (k_send, k_recv, dir_send, dir_recv) = if is_client {
        (c2s, s2c, DIR_C2S, DIR_S2C)
    } else {
        (s2c, c2s, DIR_S2C, DIR_C2S)
    };
    Ok(Session::new(
        to_hex(&h[..16]),
        (k_send, k_recv),
        (dir_send, dir_recv),
        server_id.to_string(),
        not_after,
    ))
}

/// Version check, then the first client-offered tier that is supported.
pub(crate) fn select_tier(hello: &Hello, supported: &[Tier]) -> Result<Tier, LiteError> {
    if hello.v != VERSION {
        return Err(LiteError::Malformed("unsupported version"));
    }
    hello
        .tiers_offered
        .iter()
        .copied()
        .find(|t| supported.contains(t))
        .ok_or(LiteError::NoCommonTier)
}

/// Server side: pick the first client-offered tier that is supported, sign the
/// transcript, derive the session. Rejects Tier::Full: FULL goes through `full_respond`.
///
/// # Errors
/// [`LiteError::Malformed`] for an unsupported version, a bad nonce or a key that is not 32
/// bytes; [`LiteError::NoCommonTier`]; [`LiteError::WrongTier`] if the tier selected is
/// FULL; [`LiteError::Core`] for a non-hex key, a degenerate shared secret or a transcript
/// that cannot be canonicalised.
pub fn respond<R: RngCore + CryptoRng>(
    hello: &Hello,
    cert: &CapabilityCert,
    sk_server: &SigningKey,
    tool_records: Vec<ToolRecord>,
    supported: &[Tier],
    rng: &mut R,
) -> Result<(ServerHello, Session), LiteError> {
    respond_with_signer(
        hello,
        cert,
        &ed25519_signer(sk_server),
        tool_records,
        supported,
        rng,
    )
}

/// [`respond`] with the server's cert key of either algorithm. `sig_s` is made with `signer`'s
/// algorithm. A signer whose algorithm differs from `cert`'s is not checked here: its `sig_s`
/// fails at the client, which verifies under the cert's algorithm.
///
/// # Errors
/// Those of [`respond`], and [`LiteError::Core`] if composite signing gives up.
pub fn respond_with_signer<R: RngCore + CryptoRng>(
    hello: &Hello,
    cert: &CapabilityCert,
    signer: &CertSigner,
    tool_records: Vec<ToolRecord>,
    supported: &[Tier],
    rng: &mut R,
) -> Result<(ServerHello, Session), LiteError> {
    let tier = select_tier(hello, supported)?;
    if tier == Tier::Full {
        return Err(LiteError::WrongTier { got: tier });
    }
    let (sh, sess, _) =
        respond_core_with_signer(hello, tier, None, cert, signer, tool_records, rng)?;
    Ok((sh, sess))
}

/// A v1 Ed25519 key as a [`CertSigner`].
pub(crate) fn ed25519_signer(sk: &SigningKey) -> CertSigner {
    CertSigner::Ed25519(Box::new(sk.clone()))
}

/// LITE transcript (no `ext`) for the already selected `tier`.
#[cfg(test)]
pub(crate) fn respond_with_tier<R: RngCore + CryptoRng>(
    hello: &Hello,
    tier: Tier,
    cert: &CapabilityCert,
    sk_server: &SigningKey,
    tool_records: Vec<ToolRecord>,
    rng: &mut R,
) -> Result<(ServerHello, Session), LiteError> {
    let (sh, sess, _) = respond_core(hello, tier, None, cert, sk_server, tool_records, rng)?;
    Ok((sh, sess))
}

/// Nonce and ephemeral key format of a hello; no key work.
pub(crate) fn check_hello_format(hello: &Hello) -> Result<(), LiteError> {
    check_hex16(&hello.nc, "nc")?;
    arr32(&hello.epk_c)?;
    Ok(())
}

/// Sign the transcript for the already selected `tier` (with the FULL `ext` hash, if any),
/// derive the server session and return h for the FULL finish.
#[cfg(test)]
pub(crate) fn respond_core<R: RngCore + CryptoRng>(
    hello: &Hello,
    tier: Tier,
    ext: Option<&[u8; 32]>,
    cert: &CapabilityCert,
    sk_server: &SigningKey,
    tool_records: Vec<ToolRecord>,
    rng: &mut R,
) -> Result<(ServerHello, Session, [u8; 32]), LiteError> {
    let signer = ed25519_signer(sk_server);
    respond_core_with_signer(hello, tier, ext, cert, &signer, tool_records, rng)
}

/// [`respond_core`] with the cert key of either algorithm.
pub(crate) fn respond_core_with_signer<R: RngCore + CryptoRng>(
    hello: &Hello,
    tier: Tier,
    ext: Option<&[u8; 32]>,
    cert: &CapabilityCert,
    signer: &CertSigner,
    tool_records: Vec<ToolRecord>,
    rng: &mut R,
) -> Result<(ServerHello, Session, [u8; 32]), LiteError> {
    check_hello_format(hello)?;
    let epk_c = arr32(&hello.epk_c)?;
    let chosen = *parse_offer(hello)?.first().ok_or(LiteError::BadKemOffer)?;
    let pq = match chosen {
        Kem::X25519 => None,
        Kem::X25519MlKem768 => {
            let ek = from_hex(hello.ek_c.as_deref().ok_or(LiteError::BadKemOffer)?)?;
            let (ct, ss) = kem::encaps(&ek, rng)?;
            Some((to_hex(&ct), ss))
        }
    };
    let (secret, public) = crypto::x25519_keypair(rng);
    let (ns, epk_s) = (rand16(rng), to_hex(&public));
    let h = transcript_hash(
        hello,
        tier,
        &ns,
        &epk_s,
        cert,
        &tool_records,
        ext,
        pq.as_ref().map(|(ct, _)| (chosen.name(), ct.as_str())),
    )?;
    let sig_s = to_hex(&signer.sign(&sig_input(&h)?, rng)?);
    let dh = crypto::x25519_shared(&secret, &epk_c)?;
    let sess = session(
        &h,
        &hello.nc,
        &ns,
        &dh,
        pq.as_ref().map(|(_, ss)| ss),
        &cert.server_id,
        cert.expires_at,
        false,
    )?;
    let sh = ServerHello {
        cert: cert.clone(),
        tool_records,
        tier,
        ns,
        epk_s,
        sig_s,
        kem: pq.is_some().then(|| chosen.name().to_string()),
        ct: pq.map(|(ct, _)| ct),
    };
    Ok((sh, sess, h))
}

/// Client side: verify the server hello and derive the session. `expected_server_id` is
/// required and compared exactly. Rejects Tier::Full: FULL goes through `full_finish`.
///
/// # Errors
/// [`LiteError::WrongTier`] for a FULL reply; [`LiteError::Core`] if the certificate, the
/// transcript signature or a tool record does not verify, for a non-hex key or signature,
/// or for a degenerate shared secret (`WeakSecret`); [`LiteError::ServerIdMismatch`];
/// [`LiteError::CapabilityOverclaim`]; [`LiteError::TierNotOffered`];
/// [`LiteError::Malformed`] for a bad nonce, a key or signature of the wrong length, or a
/// duplicate tool record name. A hybrid reply needs [`finish_with_kem`].
pub fn finish(
    hello: &Hello,
    client_secret: &StaticSecret,
    sh: &ServerHello,
    trust: &TrustStore,
    expected_server_id: &str,
    advertised_caps: &[String],
    now: u64,
) -> Result<Session, LiteError> {
    finish_with_kem(
        hello,
        client_secret,
        None,
        sh,
        trust,
        expected_server_id,
        advertised_caps,
        now,
    )
}

/// [`finish`] with the KEM seed of [`client_hello_hybrid`] (`None` for a classical hello).
///
/// # Errors
/// Those of [`finish`], and, before the transcript check: [`LiteError::BadKemOffer`] for a
/// malformed offer in `hello`; [`LiteError::KemNotOffered`] if the reply names a KEM that
/// `hello` did not offer; `Core(BadCt)` for a missing, unexpected or wrong-length `ct`;
/// [`LiteError::Malformed`] for a hybrid reply with no seed.
#[allow(clippy::too_many_arguments)]
pub fn finish_with_kem(
    hello: &Hello,
    client_secret: &StaticSecret,
    kem_seed: Option<&KemSeed>,
    sh: &ServerHello,
    trust: &TrustStore,
    expected_server_id: &str,
    advertised_caps: &[String],
    now: u64,
) -> Result<Session, LiteError> {
    if sh.tier == Tier::Full {
        return Err(LiteError::WrongTier { got: sh.tier });
    }
    let (session, _) = finish_core(
        hello,
        client_secret,
        kem_seed,
        sh,
        trust,
        expected_server_id,
        advertised_caps,
        now,
        None,
    )?;
    Ok(session)
}

/// `finish` for any tier, with the FULL `ext` hash if any; returns h for the FULL finish.
/// Only `full_finish` and `finish` call it.
#[allow(clippy::too_many_arguments)]
pub(crate) fn finish_core(
    hello: &Hello,
    client_secret: &StaticSecret,
    kem_seed: Option<&KemSeed>,
    sh: &ServerHello,
    trust: &TrustStore,
    expected_server_id: &str,
    advertised_caps: &[String],
    now: u64,
    ext: Option<&[u8; 32]>,
) -> Result<(Session, [u8; 32]), LiteError> {
    check_hex16(&sh.ns, "ns")?;
    trust.check_capability_cert(&sh.cert, now)?;
    if sh.cert.server_id != expected_server_id {
        return Err(LiteError::ServerIdMismatch);
    }
    if !advertised_caps
        .iter()
        .all(|c| sh.cert.capabilities.contains(c))
    {
        return Err(LiteError::CapabilityOverclaim);
    }
    if !hello.tiers_offered.contains(&sh.tier) {
        return Err(LiteError::TierNotOffered);
    }
    let chosen = sh.chosen_kem()?;
    if !parse_offer(hello)?.contains(&chosen) {
        return Err(LiteError::KemNotOffered);
    }
    if sh.kem.as_deref() == Some(Kem::X25519.name()) {
        return Err(LiteError::Malformed("kem member present for x25519"));
    }
    let pq = match (chosen, sh.ct.as_deref()) {
        (Kem::X25519, None) => None,
        (Kem::X25519, Some(_)) | (Kem::X25519MlKem768, None) => {
            return Err(tmcp_core::error::Error::BadCt.into())
        }
        (Kem::X25519MlKem768, Some(ct)) => {
            let seed = kem_seed.ok_or(LiteError::Malformed("kem seed missing"))?;
            Some((seed.decaps(&from_hex(ct)?)?, ct))
        }
    };
    let key = sh.cert.verifying_key()?;
    debug_assert_eq!(sh.cert.server_id, id_of_bytes(key.as_bytes()));
    let h = transcript_hash(
        hello,
        sh.tier,
        &sh.ns,
        &sh.epk_s,
        &sh.cert,
        &sh.tool_records,
        ext,
        pq.map(|(_, ct)| (chosen.name(), ct)),
    )?;
    let sig = from_hex(&sh.sig_s)?;
    // v1 keeps its malformed-length error; a composite cert's wrong-length sig_s is BadSignature
    if key.alg() == Alg::Ed25519 && sig.len() != 64 {
        return Err(LiteError::Malformed("sig_s length"));
    }
    key.verify(&sig_input(&h)?, &sig)?;
    let mut names = std::collections::HashSet::new();
    for r in &sh.tool_records {
        if !names.insert(r.name.as_str()) {
            return Err(LiteError::Malformed("duplicate tool record name"));
        }
        r.check_signed_by(&sh.cert)?;
    }
    let dh = crypto::x25519_shared(client_secret, &arr32(&sh.epk_s)?)?;
    let session = session(
        &h,
        &hello.nc,
        &sh.ns,
        &dh,
        pq.as_ref().map(|(ss, _)| ss),
        &sh.cert.server_id,
        sh.cert.expires_at,
        true,
    )?;
    Ok((session, h))
}

#[cfg(test)]
pub(crate) mod fixtures {
    use super::*;
    use rand::rngs::OsRng;
    pub(crate) use tmcp_core::canon::id_of;
    use tmcp_core::cert::{OutputLevel, Risk};

    pub const NOW: u64 = 150;

    pub fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    pub struct World {
        pub srv: SigningKey,
        pub trust: TrustStore,
        pub cert: CapabilityCert,
        pub records: Vec<ToolRecord>,
    }

    pub fn world() -> World {
        let (ca, srv) = (key(1), key(2));
        let spk = srv.verifying_key().to_bytes();
        let mut trust = TrustStore::new();
        trust.add_issuer("ca", ca.verifying_key().to_bytes());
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
        World {
            srv,
            trust,
            cert,
            records: vec![rec],
        }
    }

    /// (client, server) sessions from a fresh handshake.
    pub fn pair() -> (Session, Session) {
        let w = world();
        let (hello, secret) = client_hello(vec![Tier::Lite], &mut OsRng);
        let (sh, server) = respond(
            &hello,
            &w.cert,
            &w.srv,
            w.records.clone(),
            &[Tier::Lite],
            &mut OsRng,
        )
        .unwrap();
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
        (client, server)
    }
}

#[cfg(test)]
mod tests {
    use super::fixtures::*;
    use super::*;
    use rand::rngs::OsRng;
    use serde_json::Value;
    use tmcp_core::error::Error as CE;

    struct Run {
        w: World,
        hello: Hello,
        secret: StaticSecret,
        sh: ServerHello,
    }

    fn run(tiers: Vec<Tier>, supported: &[Tier]) -> Run {
        let w = world();
        let (hello, secret) = client_hello(tiers, &mut OsRng);
        let (sh, _) = respond(
            &hello,
            &w.cert,
            &w.srv,
            w.records.clone(),
            supported,
            &mut OsRng,
        )
        .unwrap();
        Run {
            w,
            hello,
            secret,
            sh,
        }
    }

    fn fin(r: &Run, id: Option<&str>, caps: &[String], now: u64) -> Result<Session, LiteError> {
        let id = id.unwrap_or(&r.w.cert.server_id);
        finish(&r.hello, &r.secret, &r.sh, &r.w.trust, id, caps, now)
    }

    fn lite() -> Run {
        run(vec![Tier::Lite], &[Tier::Lite])
    }

    #[test]
    fn full_handshake_both_directions() {
        let (mut c, mut s) = pair();
        assert_eq!(c.sid(), s.sid());
        assert_eq!(c.sid().len(), 32);
        assert_eq!(c.k_send(), s.k_recv());
        assert_eq!(c.k_recv(), s.k_send());
        assert_ne!(c.k_send(), c.k_recv());
        let req = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"a":1}});
        let b = c.seal(&req, NOW, &mut OsRng).unwrap();
        assert_eq!(s.open(&b, NOW).unwrap(), req);
        let res = json!({"jsonrpc":"2.0","id":1,"result":{"ok":true}});
        let b = s.seal(&res, NOW + 1, &mut OsRng).unwrap();
        assert_eq!(c.open(&b, NOW + 1).unwrap(), res);
    }

    #[test]
    fn sealed_jsonrpc_message_and_sampling_origin() {
        let (mut c, mut s) = pair();
        let m = json!({"jsonrpc":"2.0","id":3,"method":"sampling/createMessage","params":{}});
        let b = s.seal(&m, NOW, &mut OsRng).unwrap();
        let v: Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(v["tmcp"]["origin"], json!(s.server_id()));
        assert!(c.open(&b, NOW).is_ok());
        let b = s
            .seal(&json!({"jsonrpc":"2.0","method":"x"}), NOW, &mut OsRng)
            .unwrap();
        let v: Value = serde_json::from_slice(&b).unwrap();
        assert!(v["tmcp"].get("origin").is_none());
    }

    #[test]
    fn expected_id_match_and_mismatch() {
        let r = lite();
        assert!(fin(&r, Some(&r.w.cert.server_id), &[], NOW).is_ok());
        assert_eq!(
            fin(&r, Some("00000000000000000000000000000000"), &[], NOW).unwrap_err(),
            LiteError::ServerIdMismatch
        );
    }

    #[test]
    fn expired_not_yet_valid_revoked_unknown_issuer() {
        let r = lite();
        assert_eq!(fin(&r, None, &[], 200).unwrap_err(), CE::Expired.into());
        assert_eq!(fin(&r, None, &[], 99).unwrap_err(), CE::NotYetValid.into());
        let mut r2 = lite();
        r2.w.trust.revoke(&r2.w.cert.server_id);
        assert_eq!(fin(&r2, None, &[], NOW).unwrap_err(), CE::Revoked.into());
        let mut r3 = lite();
        r3.w.trust = TrustStore::new();
        assert_eq!(
            fin(&r3, None, &[], NOW).unwrap_err(),
            CE::UnknownIssuer.into()
        );
    }

    #[test]
    fn capability_overclaim_and_subset() {
        let r = lite();
        assert!(fin(&r, None, &["tools".into(), "sampling".into()], NOW).is_ok());
        assert_eq!(
            fin(&r, None, &["tools".into(), "admin".into()], NOW).unwrap_err(),
            LiteError::CapabilityOverclaim
        );
    }

    #[test]
    fn bad_sig_s_and_tampered_fields() {
        let mut r = lite();
        let mut sig = from_hex(&r.sh.sig_s).unwrap();
        sig[0] ^= 1;
        r.sh.sig_s = to_hex(&sig);
        assert_eq!(
            fin(&r, None, &[], NOW).unwrap_err(),
            CE::BadSignature.into()
        );
        r.sh.sig_s = "zz".into();
        assert!(fin(&r, None, &[], NOW).is_err());
        let mut r = lite();
        r.sh.ns = to_hex(&[7u8; 16]);
        assert_eq!(
            fin(&r, None, &[], NOW).unwrap_err(),
            CE::BadSignature.into()
        );
        let mut r = lite();
        r.sh.epk_s = to_hex(&[9u8; 32]);
        assert_eq!(
            fin(&r, None, &[], NOW).unwrap_err(),
            CE::BadSignature.into()
        );
    }

    #[test]
    fn untagged_signature_rejected() {
        let r = lite();
        let h = transcript_hash(
            &r.hello,
            r.sh.tier,
            &r.sh.ns,
            &r.sh.epk_s,
            &r.sh.cert,
            &r.sh.tool_records,
            None,
            None,
        )
        .unwrap();
        let mut sh = r.sh.clone();
        sh.sig_s = to_hex(&crypto::sign(&r.w.srv, &h));
        let r2 = Run { sh, ..r };
        assert_eq!(
            fin(&r2, None, &[], NOW).unwrap_err(),
            CE::BadSignature.into()
        );
    }

    #[test]
    fn tool_record_mismatch() {
        let (hello, secret) = client_hello(vec![Tier::Lite], &mut OsRng);
        // signed by the wrong key
        let mut w = world();
        w.records[0].sign(&key(5)).unwrap();
        let (sh, _) = respond(
            &hello,
            &w.cert,
            &w.srv,
            w.records.clone(),
            &[Tier::Lite],
            &mut OsRng,
        )
        .unwrap();
        let e = finish(&hello, &secret, &sh, &w.trust, &w.cert.server_id, &[], NOW).unwrap_err();
        assert_eq!(e, CE::BadSignature.into());
        // right key, other server
        let mut w = world();
        w.records[0].server_id = "other".into();
        w.records[0].sign(&w.srv).unwrap();
        let (sh, _) = respond(
            &hello,
            &w.cert,
            &w.srv,
            w.records.clone(),
            &[Tier::Lite],
            &mut OsRng,
        )
        .unwrap();
        let e = finish(&hello, &secret, &sh, &w.trust, &w.cert.server_id, &[], NOW).unwrap_err();
        assert_eq!(e, CE::ServerMismatch.into());
        // record changed after the transcript was signed
        let mut r = lite();
        r.sh.tool_records[0].name = "evil".into();
        assert_eq!(
            fin(&r, None, &[], NOW).unwrap_err(),
            CE::BadSignature.into()
        );
    }

    #[test]
    fn tier_not_offered_and_no_common_tier() {
        let mut r = lite();
        r.hello.tiers_offered = vec![Tier::Full];
        assert_eq!(
            fin(&r, None, &[], NOW).unwrap_err(),
            LiteError::TierNotOffered
        );
        let w = world();
        let (hello, _) = client_hello(vec![Tier::Full], &mut OsRng);
        let e = respond(&hello, &w.cert, &w.srv, vec![], &[Tier::Lite], &mut OsRng).unwrap_err();
        assert_eq!(e, LiteError::NoCommonTier);
        let (hello, _) = client_hello(vec![], &mut OsRng);
        assert!(respond(&hello, &w.cert, &w.srv, vec![], &[Tier::Lite], &mut OsRng).is_err());
    }

    #[test]
    fn wire_parse_rejects_duplicate_keys_at_any_depth() {
        let (hello, _) = client_hello(vec![Tier::Lite], &mut OsRng);
        let text = serde_json::to_string(&hello).unwrap();
        assert_eq!(Hello::parse(text.as_bytes()).unwrap(), hello);
        let dup = format!("{},\"v\":2}}", &text[..text.len() - 1]);
        assert_eq!(
            Hello::parse(dup.as_bytes()).unwrap_err(),
            LiteError::Malformed("duplicate key")
        );
        let r = lite();
        let text = serde_json::to_string(&r.sh).unwrap();
        assert_eq!(ServerHello::parse(text.as_bytes()).unwrap(), r.sh);
        // duplicate inside the nested cert
        let nested = text.replacen("\"capabilities\"", "\"issuer\":\"x\",\"capabilities\"", 1);
        assert_eq!(
            ServerHello::parse(nested.as_bytes()).unwrap_err(),
            LiteError::Malformed("duplicate key")
        );
        assert!(ServerHello::parse(b"{}").is_err());
    }

    #[test]
    fn empty_tool_records_and_bad_hello() {
        let w = world();
        let (mut hello, secret) = client_hello(vec![Tier::Lite], &mut OsRng);
        let (sh, _) = respond(&hello, &w.cert, &w.srv, vec![], &[Tier::Lite], &mut OsRng).unwrap();
        assert!(finish(&hello, &secret, &sh, &w.trust, &w.cert.server_id, &[], NOW).is_ok());
        hello.epk_c = "00".into();
        assert!(respond(&hello, &w.cert, &w.srv, vec![], &[Tier::Lite], &mut OsRng).is_err());
        hello.epk_c = to_hex(&[0u8; 32]);
        assert!(respond(&hello, &w.cert, &w.srv, vec![], &[Tier::Lite], &mut OsRng).is_err());
        hello.epk_c = to_hex(&[1u8; 32]);
        hello.v = 2;
        assert!(respond(&hello, &w.cert, &w.srv, vec![], &[Tier::Lite], &mut OsRng).is_err());
    }
}

#[cfg(test)]
mod edge_tests {
    use super::fixtures::*;
    use super::*;
    use rand::rngs::OsRng;
    use serde_json::Value;
    use tmcp_core::cert::{OutputLevel, Risk};
    use tmcp_core::error::Error as CE;

    fn respond_w(
        w: &World,
        hello: &Hello,
        recs: Vec<ToolRecord>,
    ) -> Result<ServerHello, LiteError> {
        respond(hello, &w.cert, &w.srv, recs, &[Tier::Lite], &mut OsRng).map(|(sh, _)| sh)
    }

    fn fin(
        w: &World,
        hello: &Hello,
        secret: &StaticSecret,
        sh: &ServerHello,
    ) -> Result<Session, LiteError> {
        finish(hello, secret, sh, &w.trust, &w.cert.server_id, &[], NOW)
    }

    /// Re-sign `sh` with `sk` for `hello`, as a malicious but key-holding server would.
    fn resign(hello: &Hello, sh: &mut ServerHello, sk: &SigningKey) {
        let h = transcript_hash(
            hello,
            sh.tier,
            &sh.ns,
            &sh.epk_s,
            &sh.cert,
            &sh.tool_records,
            None,
            None,
        )
        .unwrap();
        sh.sig_s = to_hex(&crypto::sign(sk, &sig_input(&h).unwrap()));
    }

    fn record(w: &World, name: &str) -> ToolRecord {
        let mut r = ToolRecord {
            server_id: w.cert.server_id.clone(),
            name: name.into(),
            version: "1".into(),
            def_hash: "00".into(),
            output_level: OutputLevel::Public,
            risk: Risk::Low,
            sig: String::new(),
        };
        r.sign(&w.srv).unwrap();
        r
    }

    /// A second, independently trusted server B (key 3) in the same trust store.
    fn server_b(w: &World) -> (SigningKey, CapabilityCert) {
        let sk = key(3);
        let pk = sk.verifying_key().to_bytes();
        let mut cert = CapabilityCert {
            server_id: id_of(&pk),
            pk: to_hex(&pk),
            capabilities: vec!["tools".into()],
            issuer: "ca".into(),
            issued_at: 100,
            expires_at: 200,
            alg: None,
            sig: String::new(),
        };
        cert.sign(&key(1)).unwrap();
        assert!(w.trust.check_capability_cert(&cert, NOW).is_ok());
        (sk, cert)
    }

    // --- hello / tier negotiation ---

    #[test]
    fn empty_tiers_offered_is_no_common_tier() {
        let w = world();
        let (hello, _) = client_hello(vec![], &mut OsRng);
        assert_eq!(
            respond_w(&w, &hello, vec![]).unwrap_err(),
            LiteError::NoCommonTier
        );
    }

    #[test]
    fn empty_supported_is_no_common_tier() {
        let w = world();
        let (hello, _) = client_hello(vec![Tier::Lite, Tier::Full], &mut OsRng);
        let e = respond(&hello, &w.cert, &w.srv, vec![], &[], &mut OsRng).unwrap_err();
        assert_eq!(e, LiteError::NoCommonTier);
    }

    #[test]
    fn duplicate_tiers_offered_still_work() {
        let w = world();
        let (hello, secret) = client_hello(vec![Tier::Lite, Tier::Lite], &mut OsRng);
        let sh = respond_w(&w, &hello, w.records.clone()).unwrap();
        assert_eq!(sh.tier, Tier::Lite);
        assert!(fin(&w, &hello, &secret, &sh).is_ok());
    }

    #[test]
    fn first_client_offered_supported_tier_wins() {
        let w = world();
        let (hello, _) = client_hello(vec![Tier::Full, Tier::Lite], &mut OsRng);
        let both = [Tier::Lite, Tier::Full];
        assert_eq!(select_tier(&hello, &both), Ok(Tier::Full));
        // the public LITE respond picks the same tier and then refuses it
        assert_eq!(
            respond(&hello, &w.cert, &w.srv, vec![], &both, &mut OsRng).unwrap_err(),
            LiteError::WrongTier { got: Tier::Full }
        );
        // only FULL supported: same refusal; only LITE supported: LITE is chosen
        assert_eq!(
            respond(&hello, &w.cert, &w.srv, vec![], &[Tier::Full], &mut OsRng).unwrap_err(),
            LiteError::WrongTier { got: Tier::Full }
        );
        let (sh, _) = respond(&hello, &w.cert, &w.srv, vec![], &[Tier::Lite], &mut OsRng).unwrap();
        assert_eq!(sh.tier, Tier::Lite);
    }

    #[test]
    fn lite_respond_rejects_full_before_any_key_work() {
        let w = world();
        let (mut hello, _) = client_hello(vec![Tier::Full], &mut OsRng);
        hello.epk_c = "00".into(); // would fail in arr32 if key work came first
        assert_eq!(
            respond(&hello, &w.cert, &w.srv, vec![], &[Tier::Full], &mut OsRng).unwrap_err(),
            LiteError::WrongTier { got: Tier::Full }
        );
        // version and no-common-tier checks still come first
        hello.v = 2;
        assert_eq!(
            respond(&hello, &w.cert, &w.srv, vec![], &[Tier::Full], &mut OsRng).unwrap_err(),
            LiteError::Malformed("unsupported version")
        );
        hello.v = VERSION;
        assert_eq!(
            respond(&hello, &w.cert, &w.srv, vec![], &[Tier::Lite], &mut OsRng).unwrap_err(),
            LiteError::NoCommonTier
        );
    }

    #[test]
    fn lite_finish_rejects_full_before_any_other_check() {
        let w = world();
        let (hello, secret) = client_hello(vec![Tier::Full], &mut OsRng);
        let tier = select_tier(&hello, &[Tier::Full]).unwrap();
        let (mut sh, _) =
            respond_with_tier(&hello, tier, &w.cert, &w.srv, w.records.clone(), &mut OsRng)
                .unwrap();
        let id = w.cert.server_id.clone();
        // the internal path accepts a genuine FULL reply ...
        assert!(finish_core(&hello, &secret, None, &sh, &w.trust, &id, &[], NOW, None).is_ok());
        // ... the public one never does, whatever else is wrong with the reply
        assert_eq!(
            finish(&hello, &secret, &sh, &w.trust, &id, &[], NOW).unwrap_err(),
            LiteError::WrongTier { got: Tier::Full }
        );
        sh.sig_s = to_hex(&[0u8; 64]);
        sh.ns = "zz".into();
        assert_eq!(
            finish(&hello, &secret, &sh, &w.trust, "", &[], NOW + 1000).unwrap_err(),
            LiteError::WrongTier { got: Tier::Full }
        );
    }

    #[test]
    fn unknown_or_miscased_tier_string_rejected_by_serde() {
        let base =
            |t: &str| format!(r#"{{"v":1,"tiers_offered":["lite","{t}"],"nc":"00","epk_c":"00"}}"#);
        assert!(serde_json::from_str::<Hello>(&base("lite")).is_ok());
        assert!(serde_json::from_str::<Hello>(&base("full")).is_ok());
        for bad in ["ultra", "LITE", "Lite", "", "full "] {
            assert!(
                serde_json::from_str::<Hello>(&base(bad)).is_err(),
                "{bad:?}"
            );
        }
        for bad in [
            r#"{"v":1,"tiers_offered":"lite","nc":"00","epk_c":"00"}"#,
            r#"{"v":1,"nc":"00","epk_c":"00"}"#,
            r#"{"v":-1,"tiers_offered":[],"nc":"00","epk_c":"00"}"#,
            r#"{"v":1,"tiers_offered":[null],"nc":"00","epk_c":"00"}"#,
            r#"{"v":1,"tiers_offered":[],"nc":null,"epk_c":"00"}"#,
        ] {
            assert!(serde_json::from_str::<Hello>(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn hello_version_boundaries() {
        let w = world();
        for v in [0, 2, u64::MAX] {
            let (mut hello, _) = client_hello(vec![Tier::Lite], &mut OsRng);
            hello.v = v;
            assert_eq!(
                respond_w(&w, &hello, vec![]).unwrap_err(),
                LiteError::Malformed("unsupported version")
            );
        }
    }

    #[test]
    fn downgrade_by_rewriting_tiers_offered_breaks_sig_s() {
        let w = world();
        let (hello, secret) = client_hello(vec![Tier::Full, Tier::Lite], &mut OsRng);
        // attacker strips Full before the server sees the hello
        let mut tampered = hello.clone();
        tampered.tiers_offered = vec![Tier::Lite];
        let (sh, _) = respond(
            &tampered,
            &w.cert,
            &w.srv,
            w.records.clone(),
            &[Tier::Lite, Tier::Full],
            &mut OsRng,
        )
        .unwrap();
        assert_eq!(sh.tier, Tier::Lite);
        assert_eq!(
            fin(&w, &hello, &secret, &sh).unwrap_err(),
            CE::BadSignature.into()
        );
        // reordering alone (same set) also changes the transcript
        let mut reordered = hello.clone();
        reordered.tiers_offered = vec![Tier::Lite, Tier::Full];
        let (sh, _) = respond(
            &reordered,
            &w.cert,
            &w.srv,
            w.records.clone(),
            &[Tier::Lite, Tier::Full],
            &mut OsRng,
        )
        .unwrap();
        assert_eq!(
            fin(&w, &hello, &secret, &sh).unwrap_err(),
            CE::BadSignature.into()
        );
    }

    #[test]
    fn server_choosing_unoffered_tier_rejected_even_if_signed() {
        let w = world();
        let (hello, secret) = client_hello(vec![Tier::Lite], &mut OsRng);
        let mut sh = respond_w(&w, &hello, w.records.clone()).unwrap();
        sh.tier = Tier::Full;
        resign(&hello, &mut sh, &w.srv);
        // the public LITE finish refuses Full outright; the tier-offered check is the
        // internal one that full_finish uses
        assert_eq!(
            fin(&w, &hello, &secret, &sh).unwrap_err(),
            LiteError::WrongTier { got: Tier::Full }
        );
        assert_eq!(
            finish_core(
                &hello,
                &secret,
                None,
                &sh,
                &w.trust,
                &w.cert.server_id,
                &[],
                NOW,
                None
            )
            .unwrap_err(),
            LiteError::TierNotOffered
        );
    }

    #[test]
    fn hello_field_tamper_in_transit_breaks_sig_s() {
        let w = world();
        let (hello, secret) = client_hello(vec![Tier::Lite], &mut OsRng);
        let sh = respond_w(&w, &hello, w.records.clone()).unwrap();
        // the client's own view differs from what the server signed
        let mut h3 = hello.clone();
        h3.nc = to_hex(&[0xab; 16]);
        assert_eq!(
            fin(&w, &h3, &secret, &sh).unwrap_err(),
            CE::BadSignature.into()
        );
        // same bytes, different hex case: the transcript binds the string
        let mut h2 = hello.clone();
        h2.nc = "AB".repeat(16);
        let mut sh2 = sh.clone();
        let mut signed = hello.clone();
        signed.nc = "ab".repeat(16);
        resign(&signed, &mut sh2, &w.srv);
        assert_eq!(
            fin(&w, &h2, &secret, &sh2).unwrap_err(),
            CE::BadSignature.into()
        );
        let (_, other_pub) = crypto::x25519_keypair(&mut OsRng);
        let mut h4 = hello.clone();
        h4.epk_c = to_hex(&other_pub);
        assert_eq!(
            fin(&w, &h4, &secret, &sh).unwrap_err(),
            CE::BadSignature.into()
        );
        let mut h5 = hello;
        h5.v = 2;
        assert_eq!(
            fin(&w, &h5, &secret, &sh).unwrap_err(),
            CE::BadSignature.into()
        );
    }

    // --- nonces and ephemeral keys ---

    #[test]
    fn nc_not_hex_rejected() {
        let w = world();
        let (mut hello, _) = client_hello(vec![Tier::Lite], &mut OsRng);
        hello.nc = "zz".into();
        assert!(matches!(
            respond_w(&w, &hello, vec![]),
            Err(LiteError::Malformed("nc"))
        ));
        hello.nc = "abc".into();
        assert!(matches!(
            respond_w(&w, &hello, vec![]),
            Err(LiteError::Malformed("nc"))
        ));
    }

    #[test]
    fn nc_empty_or_odd_size_rejected() {
        // nc must be exactly 16 bytes (ADR-023): other sizes are rejected, no panic.
        let w = world();
        for nc in [String::new(), to_hex(&[5u8; 1]), to_hex(&[5u8; 64])] {
            let (mut hello, _) = client_hello(vec![Tier::Lite], &mut OsRng);
            hello.nc = nc;
            assert_eq!(
                respond(&hello, &w.cert, &w.srv, vec![], &[Tier::Lite], &mut OsRng).unwrap_err(),
                LiteError::Malformed("nc")
            );
        }
    }

    #[test]
    fn ns_not_hex_rejected_by_client() {
        let w = world();
        let (hello, secret) = client_hello(vec![Tier::Lite], &mut OsRng);
        let mut sh = respond_w(&w, &hello, vec![]).unwrap();
        sh.ns = "xyz!".into();
        resign(&hello, &mut sh, &w.srv);
        assert!(matches!(
            fin(&w, &hello, &secret, &sh),
            Err(LiteError::Malformed("ns"))
        ));
    }

    #[test]
    fn nonces_are_16_bytes_and_fresh() {
        let w = world();
        let (hello, _) = client_hello(vec![Tier::Lite], &mut OsRng);
        let (hello2, _) = client_hello(vec![Tier::Lite], &mut OsRng);
        assert_eq!(hello.nc.len(), 32);
        assert_ne!(hello.nc, hello2.nc);
        assert_ne!(hello.epk_c, hello2.epk_c);
        let a = respond_w(&w, &hello, vec![]).unwrap();
        let b = respond_w(&w, &hello, vec![]).unwrap();
        assert_eq!(a.ns.len(), 32);
        assert_ne!(a.ns, b.ns);
        assert_ne!(a.epk_s, b.epk_s);
    }

    #[test]
    fn epk_wrong_length_rejected() {
        let w = world();
        for bad in [String::new(), to_hex(&[9u8; 31]), to_hex(&[9u8; 33])] {
            let (mut hello, _) = client_hello(vec![Tier::Lite], &mut OsRng);
            hello.epk_c = bad.clone();
            assert_eq!(
                respond_w(&w, &hello, vec![]).unwrap_err(),
                LiteError::Malformed("expected 32-byte hex")
            );
            let (hello, secret) = client_hello(vec![Tier::Lite], &mut OsRng);
            let mut sh = respond_w(&w, &hello, vec![]).unwrap();
            sh.epk_s = bad;
            resign(&hello, &mut sh, &w.srv);
            assert_eq!(
                fin(&w, &hello, &secret, &sh).unwrap_err(),
                LiteError::Malformed("expected 32-byte hex")
            );
        }
    }

    #[test]
    fn sig_s_wrong_length_or_zero_rejected() {
        let w = world();
        let (hello, secret) = client_hello(vec![Tier::Lite], &mut OsRng);
        let good = respond_w(&w, &hello, vec![]).unwrap();
        for bad in [String::new(), to_hex(&[1u8; 63]), to_hex(&[1u8; 65])] {
            let mut sh = good.clone();
            sh.sig_s = bad;
            assert_eq!(
                fin(&w, &hello, &secret, &sh).unwrap_err(),
                LiteError::Malformed("sig_s length")
            );
        }
        let mut sh = good;
        sh.sig_s = to_hex(&[0u8; 64]);
        assert!(fin(&w, &hello, &secret, &sh).is_err());
    }

    // --- replay / identity ---

    #[test]
    fn server_hello_replayed_into_new_client_session_rejected() {
        let w = world();
        let (hello1, _) = client_hello(vec![Tier::Lite], &mut OsRng);
        let sh1 = respond_w(&w, &hello1, w.records.clone()).unwrap();
        let (hello2, secret2) = client_hello(vec![Tier::Lite], &mut OsRng);
        assert_eq!(
            fin(&w, &hello2, &secret2, &sh1).unwrap_err(),
            CE::BadSignature.into()
        );
        // same epk_c but a different nc is still a different transcript
        let mut hello3 = hello1.clone();
        hello3.nc = to_hex(&[0x11; 16]);
        assert_ne!(hello3.nc, hello1.nc);
        assert_eq!(
            fin(&w, &hello3, &secret2, &sh1).unwrap_err(),
            CE::BadSignature.into()
        );
    }

    #[test]
    fn genuine_server_b_rejected_when_a_expected() {
        let w = world();
        let (sk_b, cert_b) = server_b(&w);
        let (hello, secret) = client_hello(vec![Tier::Lite], &mut OsRng);
        let (sh, _) = respond(&hello, &cert_b, &sk_b, vec![], &[Tier::Lite], &mut OsRng).unwrap();
        let with = |id: &str| finish(&hello, &secret, &sh, &w.trust, id, &[], NOW);
        // B is valid on its own
        assert!(with(&cert_b.server_id).is_ok());
        assert_eq!(
            with(&w.cert.server_id).unwrap_err(),
            LiteError::ServerIdMismatch
        );
        // empty expected id is not a wildcard
        assert_eq!(with("").unwrap_err(), LiteError::ServerIdMismatch);
        // compared exactly, no case folding
        assert_eq!(
            with(&cert_b.server_id.to_uppercase()).unwrap_err(),
            LiteError::ServerIdMismatch
        );
    }

    #[test]
    fn cert_a_with_sig_by_b_rejected() {
        let w = world();
        let (sk_b, _) = server_b(&w);
        let (hello, secret) = client_hello(vec![Tier::Lite], &mut OsRng);
        let (sh, _) = respond(&hello, &w.cert, &sk_b, vec![], &[Tier::Lite], &mut OsRng).unwrap();
        assert_eq!(
            fin(&w, &hello, &secret, &sh).unwrap_err(),
            CE::BadSignature.into()
        );
    }

    #[test]
    fn cert_server_id_not_id_of_pk_rejected() {
        let mut w = world();
        let (_, cert_b) = server_b(&w);
        w.cert.server_id = cert_b.server_id.clone();
        w.cert.sign(&key(1)).unwrap();
        let (hello, secret) = client_hello(vec![Tier::Lite], &mut OsRng);
        let sh = respond_w(&w, &hello, vec![]).unwrap();
        assert_eq!(
            fin(&w, &hello, &secret, &sh).unwrap_err(),
            CE::IdMismatch.into()
        );
    }

    #[test]
    fn cert_validity_window_boundaries() {
        let w = world();
        let (hello, secret) = client_hello(vec![Tier::Lite], &mut OsRng);
        let sh = respond_w(&w, &hello, vec![]).unwrap();
        let at = |now| finish(&hello, &secret, &sh, &w.trust, &w.cert.server_id, &[], now);
        assert!(at(100).is_ok());
        assert!(at(199).is_ok());
        assert_eq!(at(99).unwrap_err(), CE::NotYetValid.into());
        assert_eq!(at(200).unwrap_err(), CE::Expired.into());
        assert_eq!(at(0).unwrap_err(), CE::NotYetValid.into());
        assert_eq!(at(u64::MAX).unwrap_err(), CE::Expired.into());
    }

    #[test]
    fn revoking_another_id_does_not_affect_server() {
        let mut w = world();
        let (_, cert_b) = server_b(&w);
        w.trust.revoke(&cert_b.server_id);
        let (hello, secret) = client_hello(vec![Tier::Lite], &mut OsRng);
        let sh = respond_w(&w, &hello, vec![]).unwrap();
        assert!(fin(&w, &hello, &secret, &sh).is_ok());
    }

    #[test]
    fn cert_capability_tamper_breaks_cert_sig() {
        let w = world();
        let (hello, secret) = client_hello(vec![Tier::Lite], &mut OsRng);
        let mut sh = respond_w(&w, &hello, vec![]).unwrap();
        sh.cert.capabilities.push("admin".into());
        resign(&hello, &mut sh, &w.srv);
        assert_eq!(
            finish(
                &hello,
                &secret,
                &sh,
                &w.trust,
                &w.cert.server_id,
                &["admin".into()],
                NOW
            )
            .unwrap_err(),
            CE::BadSignature.into()
        );
    }

    #[test]
    fn capability_subset_edges() {
        let w = world();
        let (hello, secret) = client_hello(vec![Tier::Lite], &mut OsRng);
        let sh = respond_w(&w, &hello, vec![]).unwrap();
        let caps = |c: &[&str]| {
            let c: Vec<String> = c.iter().map(|s| s.to_string()).collect();
            finish(&hello, &secret, &sh, &w.trust, &w.cert.server_id, &c, NOW)
        };
        assert!(caps(&[]).is_ok());
        assert!(caps(&["tools", "tools"]).is_ok());
        for bad in [
            &["Tools"][..],
            &[""][..],
            &["tools "][..],
            &["sampling", "x"][..],
        ] {
            assert_eq!(
                caps(bad).unwrap_err(),
                LiteError::CapabilityOverclaim,
                "{bad:?}"
            );
        }
    }

    // --- tool records binding ---

    #[test]
    fn swapping_or_editing_tool_record_list_breaks_sig_s() {
        let w = world();
        let recs = vec![record(&w, "a"), record(&w, "b")];
        let (hello, secret) = client_hello(vec![Tier::Lite], &mut OsRng);
        let good = respond_w(&w, &hello, recs).unwrap();
        assert!(fin(&w, &hello, &secret, &good).is_ok());
        let mut sh = good.clone();
        sh.tool_records.reverse();
        assert_eq!(
            fin(&w, &hello, &secret, &sh).unwrap_err(),
            CE::BadSignature.into()
        );
        let mut sh = good.clone();
        sh.tool_records.pop();
        assert_eq!(
            fin(&w, &hello, &secret, &sh).unwrap_err(),
            CE::BadSignature.into()
        );
        let mut sh = good.clone();
        sh.tool_records.clear();
        assert_eq!(
            fin(&w, &hello, &secret, &sh).unwrap_err(),
            CE::BadSignature.into()
        );
        let mut sh = good;
        let dup = sh.tool_records[0].clone();
        sh.tool_records.push(dup);
        assert_eq!(
            fin(&w, &hello, &secret, &sh).unwrap_err(),
            CE::BadSignature.into()
        );
    }

    #[test]
    fn tool_record_added_to_empty_set_breaks_sig_s() {
        let w = world();
        let (hello, secret) = client_hello(vec![Tier::Lite], &mut OsRng);
        let mut sh = respond_w(&w, &hello, vec![]).unwrap();
        assert!(fin(&w, &hello, &secret, &sh).is_ok());
        sh.tool_records.push(record(&w, "late"));
        assert_eq!(
            fin(&w, &hello, &secret, &sh).unwrap_err(),
            CE::BadSignature.into()
        );
    }

    #[test]
    fn unsigned_tool_record_rejected_even_with_valid_sig_s() {
        let w = world();
        let mut r = record(&w, "x");
        r.sig = String::new();
        let (hello, secret) = client_hello(vec![Tier::Lite], &mut OsRng);
        let sh = respond_w(&w, &hello, vec![r]).unwrap();
        assert!(fin(&w, &hello, &secret, &sh).is_err());
    }

    #[test]
    fn bad_second_record_after_good_first_rejected() {
        let w = world();
        let mut bad = record(&w, "b");
        bad.sign(&key(9)).unwrap();
        let (hello, secret) = client_hello(vec![Tier::Lite], &mut OsRng);
        let sh = respond_w(&w, &hello, vec![record(&w, "a"), bad]).unwrap();
        assert_eq!(
            fin(&w, &hello, &secret, &sh).unwrap_err(),
            CE::BadSignature.into()
        );
    }

    // --- wire form / derived session ---

    #[test]
    fn server_hello_survives_json_roundtrip_with_reordered_fields() {
        let w = world();
        let (hello, secret) = client_hello(vec![Tier::Lite], &mut OsRng);
        let sh = respond_w(&w, &hello, w.records.clone()).unwrap();
        let v = serde_json::to_value(&sh).unwrap();
        let obj = v.as_object().unwrap();
        let mut keys: Vec<&String> = obj.keys().collect();
        keys.reverse();
        let parts: Vec<String> = keys
            .iter()
            .map(|k| format!("{}:{}", serde_json::to_string(k).unwrap(), obj[*k]))
            .collect();
        let text = format!("{{ {} }}", parts.join(" ,\n "));
        let sh2: ServerHello = serde_json::from_str(&text).unwrap();
        let hello2: Hello = serde_json::from_value(serde_json::to_value(&hello).unwrap()).unwrap();
        assert!(fin(&w, &hello2, &secret, &sh2).is_ok());
        let wire: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(wire["tier"], json!("lite"));
    }

    #[test]
    fn session_keys_mirrored_and_derived_per_spec() {
        let w = world();
        let (hello, secret) = client_hello(vec![Tier::Lite], &mut OsRng);
        let (sh, s) = respond(
            &hello,
            &w.cert,
            &w.srv,
            w.records.clone(),
            &[Tier::Lite],
            &mut OsRng,
        )
        .unwrap();
        let c = fin(&w, &hello, &secret, &sh).unwrap();
        let h = transcript_hash(
            &hello,
            sh.tier,
            &sh.ns,
            &sh.epk_s,
            &sh.cert,
            &sh.tool_records,
            None,
            None,
        )
        .unwrap();
        assert_eq!(c.sid(), to_hex(&h[..16]));
        assert_eq!(s.sid(), c.sid());
        assert_eq!((c.k_send(), c.k_recv()), (s.k_recv(), s.k_send()));
        assert_ne!(c.k_send(), c.k_recv());
        assert_eq!((c.dir_send(), c.dir_recv()), (DIR_C2S, DIR_S2C));
        assert_eq!((s.dir_send(), s.dir_recv()), (DIR_S2C, DIR_C2S));
        assert_eq!(c.server_id(), w.cert.server_id);
        assert_eq!(s.server_id(), w.cert.server_id);
        let mut salt = from_hex(&hello.nc).unwrap();
        salt.extend(from_hex(&sh.ns).unwrap());
        let dh = crypto::x25519_shared(&secret, &arr32(&sh.epk_s).unwrap()).unwrap();
        let info = |dir: &[u8]| [dir, h.as_slice()].concat();
        assert_eq!(
            crypto::hkdf_sha256(&salt, &dh, &info(b"tmcp1 c2s"), 32).unwrap(),
            c.k_send().to_vec()
        );
        assert_eq!(
            crypto::hkdf_sha256(&salt, &dh, &info(b"tmcp1 s2c"), 32).unwrap(),
            c.k_recv().to_vec()
        );
        // salt order matters: ns || nc gives different keys
        let mut rev = from_hex(&sh.ns).unwrap();
        rev.extend(from_hex(&hello.nc).unwrap());
        assert_ne!(
            crypto::hkdf_sha256(&rev, &dh, &info(b"tmcp1 c2s"), 32).unwrap(),
            c.k_send().to_vec()
        );
    }

    #[test]
    fn signature_under_other_type_tag_rejected() {
        let w = world();
        let (hello, secret) = client_hello(vec![Tier::Lite], &mut OsRng);
        let mut sh = respond_w(&w, &hello, vec![]).unwrap();
        let h = transcript_hash(
            &hello,
            sh.tier,
            &sh.ns,
            &sh.epk_s,
            &sh.cert,
            &sh.tool_records,
            None,
            None,
        )
        .unwrap();
        let other = canon(&json!({"t": "tmcp1/tool", "h": to_hex(&h)})).unwrap();
        sh.sig_s = to_hex(&crypto::sign(&w.srv, &other));
        assert_eq!(
            fin(&w, &hello, &secret, &sh).unwrap_err(),
            CE::BadSignature.into()
        );
    }

    #[test]
    fn two_handshakes_give_distinct_sids_and_keys() {
        let (c1, _) = pair();
        let (c2, _) = pair();
        assert_ne!(c1.sid(), c2.sid());
        assert_ne!(c1.k_send(), c2.k_send());
    }
}

#[cfg(test)]
mod edge_tests_adr023 {
    use super::fixtures::*;
    use super::*;
    use rand::rngs::OsRng;

    fn resign(hello: &Hello, sh: &mut ServerHello, sk: &SigningKey) {
        let h = transcript_hash(
            hello,
            sh.tier,
            &sh.ns,
            &sh.epk_s,
            &sh.cert,
            &sh.tool_records,
            None,
            None,
        )
        .unwrap();
        sh.sig_s = to_hex(&crypto::sign(sk, &sig_input(&h).unwrap()));
    }

    fn run() -> (World, Hello, StaticSecret, ServerHello) {
        let w = world();
        let (hello, secret) = client_hello(vec![Tier::Lite], &mut OsRng);
        let (sh, _) = respond(
            &hello,
            &w.cert,
            &w.srv,
            w.records.clone(),
            &[Tier::Lite],
            &mut OsRng,
        )
        .unwrap();
        (w, hello, secret, sh)
    }

    #[test]
    fn parse_accepts_serde_wire_form() {
        let (w, hello, secret, sh) = run();
        let h2 = Hello::parse(&serde_json::to_vec(&hello).unwrap()).unwrap();
        assert_eq!(h2, hello);
        let sh2 = ServerHello::parse(&serde_json::to_vec_pretty(&sh).unwrap()).unwrap();
        assert_eq!(sh2, sh);
        assert!(finish(&h2, &secret, &sh2, &w.trust, &w.cert.server_id, &[], NOW).is_ok());
    }

    #[test]
    fn parse_rejects_duplicate_keys() {
        let (_, hello, _, sh) = run();
        let ht = serde_json::to_string(&hello).unwrap();
        let dups = [
            format!("{},\"nc\":\"{}\"}}", &ht[..ht.len() - 1], hello.nc),
            format!("{},\"\\u006ec\":\"{}\"}}", &ht[..ht.len() - 1], hello.nc),
            format!("{},\"tiers_offered\":[]}}", &ht[..ht.len() - 1]),
        ];
        for d in dups {
            assert_eq!(
                Hello::parse(d.as_bytes()),
                Err(LiteError::Malformed("duplicate key")),
                "{d}"
            );
        }
        let st = serde_json::to_string(&sh).unwrap();
        let pk = format!("\"pk\":\"{}\"", sh.cert.pk);
        let name = format!("\"name\":\"{}\"", sh.tool_records[0].name);
        for d in [
            st.replacen(&pk, &format!("{pk},{pk}"), 1),
            st.replacen(&name, &format!("{name},{name}"), 1),
            format!("{},\"sig_s\":\"{}\"}}", &st[..st.len() - 1], sh.sig_s),
        ] {
            assert_ne!(d, st);
            assert_eq!(
                ServerHello::parse(d.as_bytes()),
                Err(LiteError::Malformed("duplicate key")),
                "{d}"
            );
        }
    }

    #[test]
    fn parse_rejects_bad_json_and_bad_shape() {
        for bad in [&b""[..], &b"{"[..], &b"[]{}"[..], &b"\xff"[..]] {
            assert_eq!(Hello::parse(bad), Err(LiteError::Malformed("not json")));
            assert_eq!(
                ServerHello::parse(bad),
                Err(LiteError::Malformed("not json"))
            );
        }
        for bad in [
            &b"{}"[..],
            &b"[]"[..],
            &b"null"[..],
            &br#"{"v":1,"tiers_offered":["x"],"nc":"","epk_c":""}"#[..],
        ] {
            assert_eq!(
                Hello::parse(bad),
                Err(LiteError::Malformed("bad handshake message"))
            );
            assert_eq!(
                ServerHello::parse(bad),
                Err(LiteError::Malformed("bad handshake message"))
            );
        }
    }

    #[test]
    fn nc_length_and_case_rejected_by_server() {
        let w = world();
        for nc in [
            to_hex(&[7u8; 15]),
            to_hex(&[7u8; 17]),
            "AB".repeat(16),
            format!("{}F", &"f".repeat(31)),
            format!("{}g", &"0".repeat(31)),
        ] {
            let (mut hello, _) = client_hello(vec![Tier::Lite], &mut OsRng);
            hello.nc = nc.clone();
            assert_eq!(
                respond(&hello, &w.cert, &w.srv, vec![], &[Tier::Lite], &mut OsRng).unwrap_err(),
                LiteError::Malformed("nc"),
                "{nc}"
            );
        }
        let (mut hello, _) = client_hello(vec![Tier::Lite], &mut OsRng);
        hello.nc = to_hex(&[7u8; 16]);
        assert!(respond(&hello, &w.cert, &w.srv, vec![], &[Tier::Lite], &mut OsRng).is_ok());
    }

    #[test]
    fn ns_length_and_case_rejected_by_client_even_if_signed() {
        for ns in [
            to_hex(&[7u8; 15]),
            to_hex(&[7u8; 17]),
            "AB".repeat(16),
            String::new(),
        ] {
            let (w, hello, secret, mut sh) = run();
            sh.ns = ns.clone();
            resign(&hello, &mut sh, &w.srv);
            assert_eq!(
                finish(&hello, &secret, &sh, &w.trust, &w.cert.server_id, &[], NOW).unwrap_err(),
                LiteError::Malformed("ns"),
                "{ns}"
            );
        }
        // a valid 16-byte lowercase ns that was not signed still fails on sig_s
        let (w, hello, secret, mut sh) = run();
        sh.ns = to_hex(&[7u8; 16]);
        assert_eq!(
            finish(&hello, &secret, &sh, &w.trust, &w.cert.server_id, &[], NOW).unwrap_err(),
            tmcp_core::error::Error::BadSignature.into()
        );
    }
}

#[cfg(test)]
pub(crate) mod edge_tests_fw1_02 {
    use super::fixtures::*;
    use super::*;
    use rand::rngs::OsRng;
    use tmcp_core::error::Error as CE;

    /// All 14 small-order encodings: 0, 1, p-1, both order-8 points, p, p+1,
    /// each also with bit 255 set (masked by X25519).
    pub(crate) fn small_order_points() -> Vec<[u8; 32]> {
        let h = |s: &str| -> [u8; 32] { from_hex(s).unwrap().try_into().unwrap() };
        let mut one = [0u8; 32];
        one[0] = 1;
        let mut pm1 = [0xffu8; 32];
        pm1[0] = 0xec;
        pm1[31] = 0x7f;
        let mut p = pm1;
        p[0] = 0xed;
        let mut pp1 = pm1;
        pp1[0] = 0xee;
        let base = [
            [0u8; 32],
            one,
            pm1,
            h("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"),
            h("5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157"),
            p,
            pp1,
        ];
        let mut v = base.to_vec();
        v.extend(base.iter().map(|u| {
            let mut u = *u;
            u[31] |= 0x80;
            u
        }));
        v
    }

    /// Re-sign `sh` for `hello` (test helper, also used by FULL tests).
    pub(crate) fn resign(hello: &Hello, sh: &mut ServerHello, sk: &SigningKey) {
        let h = transcript_hash(
            hello,
            sh.tier,
            &sh.ns,
            &sh.epk_s,
            &sh.cert,
            &sh.tool_records,
            None,
            None,
        )
        .unwrap();
        sh.sig_s = to_hex(&crypto::sign(sk, &sig_input(&h).unwrap()));
    }

    fn respond_w(w: &World, hello: &Hello) -> Result<(ServerHello, Session), LiteError> {
        respond(
            hello,
            &w.cert,
            &w.srv,
            w.records.clone(),
            &[Tier::Lite],
            &mut OsRng,
        )
    }

    // AC M3: LITE still completes with StaticSecret end to end; keys mirror.
    #[test]
    fn lite_handshake_derives_mirrored_keys() {
        let (c, s) = pair();
        assert_eq!(c.sid(), s.sid());
        assert_eq!(c.k_send(), s.k_recv());
        assert_eq!(c.k_recv(), s.k_send());
        assert_ne!(c.k_send(), c.k_recv());
    }

    // AC m2: every small-order epk_c -> server rejects with WeakSecret.
    #[test]
    fn every_small_order_epk_c_rejected_by_server() {
        let w = world();
        for pt in small_order_points() {
            let (mut hello, _) = client_hello(vec![Tier::Lite], &mut OsRng);
            hello.epk_c = to_hex(&pt);
            assert_eq!(
                respond_w(&w, &hello).unwrap_err(),
                LiteError::Core(CE::WeakSecret),
                "{}",
                hello.epk_c
            );
        }
    }

    // AC m2: every small-order epk_s, validly signed, -> client rejects with WeakSecret.
    #[test]
    fn every_small_order_epk_s_rejected_by_client() {
        let w = world();
        for pt in small_order_points() {
            let (hello, secret) = client_hello(vec![Tier::Lite], &mut OsRng);
            let (mut sh, _) = respond_w(&w, &hello).unwrap();
            sh.epk_s = to_hex(&pt);
            resign(&hello, &mut sh, &w.srv);
            assert_eq!(
                finish(&hello, &secret, &sh, &w.trust, &w.cert.server_id, &[], NOW).unwrap_err(),
                LiteError::Core(CE::WeakSecret),
                "{}",
                sh.epk_s
            );
        }
    }

    // Boundary: the all-0xFF epk_c (u = 18 after masking) is accepted by the server.
    #[test]
    fn all_ff_epk_c_accepted_by_server() {
        let w = world();
        let (mut hello, _) = client_hello(vec![Tier::Lite], &mut OsRng);
        hello.epk_c = "ff".repeat(32);
        assert!(respond_w(&w, &hello).is_ok());
    }
}

#[cfg(test)]
mod edge_tests_fw1_03 {
    use super::edge_tests_fw1_02::resign;
    use super::fixtures::*;
    use super::*;
    use rand::rngs::OsRng;
    use tmcp_core::error::Error as CE;

    const BAD_HEX: LiteError = LiteError::Core(CE::Hex("non-hex character"));

    fn up(s: &str) -> String {
        let u = s.to_uppercase();
        assert_ne!(u, s, "test needs a hex letter in {s}");
        u
    }

    fn respond_w(w: &World, hello: &Hello) -> Result<(ServerHello, Session), LiteError> {
        respond(
            hello,
            &w.cert,
            &w.srv,
            w.records.clone(),
            &[Tier::Lite],
            &mut OsRng,
        )
    }

    fn fin(w: &World, hello: &Hello, secret: &StaticSecret, sh: &ServerHello) -> LiteError {
        finish(hello, secret, sh, &w.trust, &w.cert.server_id, &[], NOW).unwrap_err()
    }

    // AC core-n1: every hex wire field of the LITE handshake rejects upper case.

    #[test]
    fn uppercase_epk_c_rejected_by_respond() {
        let w = world();
        let (mut hello, _) = client_hello(vec![Tier::Lite], &mut OsRng);
        hello.epk_c = up(&hello.epk_c);
        assert_eq!(respond_w(&w, &hello).unwrap_err(), BAD_HEX);
    }

    #[test]
    fn uppercase_nc_rejected_by_respond() {
        let w = world();
        let (mut hello, _) = client_hello(vec![Tier::Lite], &mut OsRng);
        hello.nc = up(&hello.nc);
        assert_eq!(
            respond_w(&w, &hello).unwrap_err(),
            LiteError::Malformed("nc")
        );
    }

    #[test]
    fn uppercase_sig_s_rejected_by_finish() {
        let w = world();
        let (hello, secret) = client_hello(vec![Tier::Lite], &mut OsRng);
        let (mut sh, _) = respond_w(&w, &hello).unwrap();
        sh.sig_s = up(&sh.sig_s);
        assert_eq!(fin(&w, &hello, &secret, &sh), BAD_HEX);
    }

    #[test]
    fn uppercase_epk_s_rejected_even_when_resigned() {
        let w = world();
        let (hello, secret) = client_hello(vec![Tier::Lite], &mut OsRng);
        let (mut sh, _) = respond_w(&w, &hello).unwrap();
        sh.epk_s = up(&sh.epk_s);
        // unsigned edit: the transcript changes, signature fails
        assert_eq!(
            fin(&w, &hello, &secret, &sh),
            LiteError::Core(CE::BadSignature)
        );
        // a key-holding server signing the uppercase form still cannot get it decoded
        resign(&hello, &mut sh, &w.srv);
        assert_eq!(fin(&w, &hello, &secret, &sh), BAD_HEX);
    }

    #[test]
    fn uppercase_ns_rejected_by_finish_even_when_resigned() {
        let w = world();
        let (hello, secret) = client_hello(vec![Tier::Lite], &mut OsRng);
        let (mut sh, _) = respond_w(&w, &hello).unwrap();
        sh.ns = up(&sh.ns);
        resign(&hello, &mut sh, &w.srv);
        assert_eq!(fin(&w, &hello, &secret, &sh), LiteError::Malformed("ns"));
    }

    #[test]
    fn uppercase_cert_pk_and_tool_sig_rejected_by_finish() {
        let w = world();
        let (hello, secret) = client_hello(vec![Tier::Lite], &mut OsRng);
        let (good, _) = respond_w(&w, &hello).unwrap();
        let mut sh = good.clone();
        sh.cert.pk = up(&sh.cert.pk);
        assert_eq!(fin(&w, &hello, &secret, &sh), BAD_HEX);
        let mut sh = good.clone();
        sh.cert.sig = up(&sh.cert.sig);
        assert_eq!(fin(&w, &hello, &secret, &sh), BAD_HEX);
        let mut sh = good;
        sh.tool_records[0].sig = up(&sh.tool_records[0].sig);
        resign(&hello, &mut sh, &w.srv);
        assert_eq!(fin(&w, &hello, &secret, &sh), BAD_HEX);
    }
}

#[cfg(test)]
pub(crate) mod edge_tests_fw1_30 {
    use super::fixtures::*;
    use super::*;
    use rand::rngs::OsRng;

    /// An RNG that fails the test if any key material is drawn from it.
    struct NoDraw;
    impl RngCore for NoDraw {
        fn next_u32(&mut self) -> u32 {
            panic!("rng used: key work happened before the tier check")
        }
        fn next_u64(&mut self) -> u64 {
            panic!("rng used: key work happened before the tier check")
        }
        fn fill_bytes(&mut self, _: &mut [u8]) {
            panic!("rng used: key work happened before the tier check")
        }
        fn try_fill_bytes(&mut self, _: &mut [u8]) -> Result<(), rand::Error> {
            panic!("rng used: key work happened before the tier check")
        }
    }
    impl CryptoRng for NoDraw {}

    fn respond_no_draw(w: &World, offered: Vec<Tier>, supported: &[Tier]) -> LiteError {
        let (hello, _) = client_hello(offered, &mut OsRng);
        respond(&hello, &w.cert, &w.srv, vec![], supported, &mut NoDraw).unwrap_err()
    }

    // AC M4: public respond refuses Full before drawing any randomness (no keypair made).
    #[test]
    fn lite_respond_full_rejected_without_touching_the_rng() {
        let w = world();
        let (l, f) = (Tier::Lite, Tier::Full);
        assert_eq!(
            respond_no_draw(&w, vec![f], &[f]),
            LiteError::WrongTier { got: Tier::Full }
        );
        assert_eq!(
            respond_no_draw(&w, vec![f], &[l, f]),
            LiteError::WrongTier { got: Tier::Full }
        );
        // client prefers LITE, server only does FULL: still refused, never downgraded
        assert_eq!(
            respond_no_draw(&w, vec![l, f], &[f]),
            LiteError::WrongTier { got: Tier::Full }
        );
        // client prefers FULL, server supports both: FULL selected, then refused
        assert_eq!(
            respond_no_draw(&w, vec![f, l], &[f, l]),
            LiteError::WrongTier { got: Tier::Full }
        );
        // Full-only hello to a LITE-only server: no common tier, also before key work
        assert_eq!(respond_no_draw(&w, vec![f], &[l]), LiteError::NoCommonTier);
        assert_eq!(
            respond_no_draw(&w, vec![], &[l, f]),
            LiteError::NoCommonTier
        );
        assert_eq!(respond_no_draw(&w, vec![f], &[]), LiteError::NoCommonTier);
    }

    // The client's order wins: [Lite, Full] offered to a both-tier server gets LITE.
    #[test]
    fn lite_respond_client_preferring_lite_gets_lite_from_both_tier_server() {
        let w = world();
        let (hello, secret) = client_hello(vec![Tier::Lite, Tier::Full], &mut OsRng);
        let (sh, _) = respond(
            &hello,
            &w.cert,
            &w.srv,
            vec![],
            &[Tier::Full, Tier::Lite],
            &mut OsRng,
        )
        .unwrap();
        assert_eq!(sh.tier, Tier::Lite);
        assert!(finish(&hello, &secret, &sh, &w.trust, &w.cert.server_id, &[], NOW).is_ok());
    }

    // AC M4: a client that offered [Lite, Full] rejects a validly signed Full reply.
    #[test]
    fn lite_finish_rejects_genuine_full_reply_when_both_offered() {
        let w = world();
        for offered in [vec![Tier::Lite, Tier::Full], vec![Tier::Full, Tier::Lite]] {
            let (hello, secret) = client_hello(offered, &mut OsRng);
            let (sh, _) =
                respond_with_tier(&hello, Tier::Full, &w.cert, &w.srv, vec![], &mut OsRng).unwrap();
            let id = w.cert.server_id.clone();
            // the reply is genuine: the internal any-tier path accepts it
            assert!(finish_core(&hello, &secret, None, &sh, &w.trust, &id, &[], NOW, None).is_ok());
            assert_eq!(
                finish(&hello, &secret, &sh, &w.trust, &id, &[], NOW).unwrap_err(),
                LiteError::WrongTier { got: Tier::Full }
            );
        }
    }

    // A client that offered only [Lite] and receives a validly signed Full reply:
    // LiteError::WrongTier { got: Tier::Full } is reached first, TierNotOffered is the inner check.
    #[test]
    fn lite_only_client_receiving_signed_full_reply() {
        let w = world();
        let (hello, secret) = client_hello(vec![Tier::Lite], &mut OsRng);
        let (sh, _) =
            respond_with_tier(&hello, Tier::Full, &w.cert, &w.srv, vec![], &mut OsRng).unwrap();
        let id = w.cert.server_id.clone();
        assert_eq!(
            finish(&hello, &secret, &sh, &w.trust, &id, &[], NOW).unwrap_err(),
            LiteError::WrongTier { got: Tier::Full }
        );
        assert_eq!(
            finish_core(&hello, &secret, None, &sh, &w.trust, &id, &[], NOW, None).unwrap_err(),
            LiteError::TierNotOffered
        );
    }

    fn id_variants(id: &str, other: &str) -> Vec<String> {
        // one letter upper-cased, the rest unchanged
        let at = id
            .find(|c: char| c.is_ascii_lowercase())
            .expect("id has a letter");
        let mut flip = id.to_string();
        flip.replace_range(at..at + 1, &id[at..at + 1].to_ascii_uppercase());
        let v = vec![
            String::new(),
            " ".into(),
            "\t\n".into(),
            format!(" {id}"),
            format!("{id} "),
            format!("{id}\n"),
            id[..id.len() - 1].to_string(),
            id[..1].to_string(),
            format!("{id}0"),
            format!("{id}{id}"),
            other.to_string(),
            id.to_uppercase(),
            flip,
        ];
        for s in &v {
            assert_ne!(s, id, "variant equals the real id");
        }
        v
    }

    fn other_certified_id(w: &World) -> String {
        let sk = key(7);
        let pk = sk.verifying_key().to_bytes();
        let mut cert = w.cert.clone();
        cert.server_id = id_of(&pk);
        cert.pk = to_hex(&pk);
        cert.sig = String::new();
        cert.sign(&key(1)).unwrap();
        assert!(w.trust.check_capability_cert(&cert, NOW).is_ok());
        cert.server_id
    }

    // AC M10: the expected id is required and compared byte for byte.
    #[test]
    fn lite_finish_expected_server_id_is_exact() {
        let w = world();
        let (hello, secret) = client_hello(vec![Tier::Lite], &mut OsRng);
        let (sh, _) = respond(&hello, &w.cert, &w.srv, vec![], &[Tier::Lite], &mut OsRng).unwrap();
        let id = w.cert.server_id.clone();
        assert!(id.chars().any(|c| c.is_ascii_lowercase()), "{id}");
        let with = |e: &str| finish(&hello, &secret, &sh, &w.trust, e, &[], NOW);
        assert!(with(&id).is_ok());
        for bad in id_variants(&id, &other_certified_id(&w)) {
            assert_eq!(
                with(&bad).unwrap_err(),
                LiteError::ServerIdMismatch,
                "{bad:?}"
            );
        }
    }

    /// The wrong-id variants, shared with the FULL tests.
    pub(crate) fn variants_for(id: &str, w: &World) -> Vec<String> {
        id_variants(id, &other_certified_id(w))
    }
}

#[cfg(test)]
mod edge_tests_fw1_31 {
    use super::fixtures::*;
    use super::*;
    use rand::rngs::OsRng;
    use serde_json::Value;
    use tmcp_core::cert::{OutputLevel, Risk};

    fn rec(w: &World, name: &str, def_hash: &str) -> ToolRecord {
        let mut r = ToolRecord {
            server_id: w.cert.server_id.clone(),
            name: name.into(),
            version: "1".into(),
            def_hash: def_hash.into(),
            output_level: OutputLevel::Public,
            risk: Risk::Low,
            sig: String::new(),
        };
        r.sign(&w.srv).unwrap();
        r
    }

    fn finish_with(w: &World, records: Vec<ToolRecord>) -> Result<Session, LiteError> {
        let (hello, secret) = client_hello(vec![Tier::Lite], &mut OsRng);
        let (sh, _) = respond(&hello, &w.cert, &w.srv, records, &[Tier::Lite], &mut OsRng).unwrap();
        finish(&hello, &secret, &sh, &w.trust, &w.cert.server_id, &[], NOW)
    }

    // M3 part: duplicate tool record names are rejected (same and different def_hash).
    #[test]
    fn duplicate_tool_record_names_rejected() {
        let w = world();
        let dup = LiteError::Malformed("duplicate tool record name");
        for (a, b) in [("00", "00"), ("00", "11")] {
            let recs = vec![rec(&w, "echo", a), rec(&w, "echo", b)];
            assert_eq!(finish_with(&w, recs).unwrap_err(), dup, "{a} {b}");
        }
        // a duplicate later in the list; distinct names and the empty list stay fine
        let recs = vec![rec(&w, "a", "00"), rec(&w, "b", "00"), rec(&w, "a", "00")];
        assert_eq!(finish_with(&w, recs).unwrap_err(), dup);
        assert!(finish_with(&w, vec![rec(&w, "a", "00"), rec(&w, "b", "00")]).is_ok());
        assert!(finish_with(&w, vec![]).is_ok());
    }

    // m13: unknown members are rejected on Hello and ServerHello (top level and nested cert).
    #[test]
    fn unknown_member_rejected_on_hello_and_server_hello() {
        let w = world();
        let (hello, _secret) = client_hello(vec![Tier::Lite], &mut OsRng);
        let (sh, _) = respond(&hello, &w.cert, &w.srv, vec![], &[Tier::Lite], &mut OsRng).unwrap();
        let bad = LiteError::Malformed("bad handshake message");
        let v = serde_json::to_value(&hello).unwrap();
        assert!(Hello::parse(&canon(&v).unwrap()).is_ok());
        let mut x = v;
        x["x"] = serde_json::json!(1);
        assert_eq!(Hello::parse(&canon(&x).unwrap()).unwrap_err(), bad);
        let v: Value = serde_json::to_value(&sh).unwrap();
        assert!(ServerHello::parse(&canon(&v).unwrap()).is_ok());
        let mut x = v.clone();
        x["x"] = serde_json::json!(1);
        assert_eq!(ServerHello::parse(&canon(&x).unwrap()).unwrap_err(), bad);
        let mut x = v;
        x["cert"]["x"] = serde_json::json!(1);
        assert_eq!(ServerHello::parse(&canon(&x).unwrap()).unwrap_err(), bad);
    }

    fn finish_names(w: &World, names: &[&str]) -> Result<Session, LiteError> {
        finish_with(w, names.iter().map(|n| rec(w, n, "00")).collect())
    }

    // Names are distinct iff their bytes differ: case, trailing space and NFC vs NFD are
    // different names (no case folding or normalisation); exact repeats, empty included, fail.
    #[test]
    fn duplicate_tool_names_are_byte_equality() {
        let w = world();
        let dup = LiteError::Malformed("duplicate tool record name");
        for pair in [
            ["echo", "Echo"],
            ["echo", "echo "],
            ["\u{e9}", "e\u{301}"],
            ["", " "],
        ] {
            assert!(finish_names(&w, &pair).is_ok(), "{pair:?}");
        }
        for name in ["", "e\u{301}", "echo "] {
            assert_eq!(
                finish_names(&w, &[name, name]).unwrap_err(),
                dup,
                "{name:?}"
            );
        }
        assert!(finish_names(&w, &[""]).is_ok());
    }

    // The duplicate check runs before the per-record signature check of that record.
    #[test]
    fn duplicate_name_reported_before_record_signature() {
        let w = world();
        let mut bad = rec(&w, "echo", "00");
        bad.sig = "00".repeat(64);
        assert_eq!(
            finish_with(&w, vec![rec(&w, "echo", "00"), bad]).unwrap_err(),
            LiteError::Malformed("duplicate tool record name")
        );
    }
}

#[cfg(test)]
mod edge_tests_fw1_32 {
    use super::fixtures::*;
    use super::*;
    use rand::rngs::OsRng;
    use tmcp_core::canon::TAG_FIN;

    /// A fixed hello and server hello, so the transcript hash is a constant.
    fn fixed() -> (World, Hello, ServerHello) {
        let w = world();
        let hello = Hello {
            v: VERSION,
            tiers_offered: vec![Tier::Lite],
            nc: "11".repeat(16),
            epk_c: "22".repeat(32),
            kem: None,
            ek_c: None,
        };
        let sh = ServerHello {
            cert: w.cert.clone(),
            tool_records: w.records.clone(),
            tier: Tier::Lite,
            ns: "33".repeat(16),
            epk_s: "44".repeat(32),
            sig_s: String::new(),
            kem: None,
            ct: None,
        };
        (w, hello, sh)
    }

    // (5) LITE T and sid are exactly the pre-FW1-32 formula: no `ext` member for LITE.
    #[test]
    fn lite_transcript_and_sid_equal_the_old_formula() {
        let (_, hello, sh) = fixed();
        let hc = sha256(&canon(&serde_json::to_value(&sh.cert).unwrap()).unwrap());
        let ht = sha256(&canon(&serde_json::to_value(&sh.tool_records).unwrap()).unwrap());
        let old_t = json!({
            "hello": serde_json::to_value(&hello).unwrap(),
            "tier": "lite",
            "ns": sh.ns,
            "epk_s": sh.epk_s,
            "hc": to_hex(&hc),
            "ht": to_hex(&ht),
        });
        let old_h = sha256(&canon(&old_t).unwrap());
        let h = transcript_hash(
            &hello,
            Tier::Lite,
            &sh.ns,
            &sh.epk_s,
            &sh.cert,
            &sh.tool_records,
            None,
            None,
        )
        .unwrap();
        assert_eq!(h, old_h);
        assert_eq!(to_hex(&h[..16]), to_hex(&old_h[..16]));
        assert_eq!(
            to_hex(&h),
            "cfe01d16f8fae02096b9549dde887a960f506ef9c4707b398b5dca032d13df1b"
        );
        // FULL adds the ext member and so changes h; a different ext changes it again
        let (e1, e2) = ([1u8; 32], [2u8; 32]);
        let t = |e: Option<&[u8; 32]>| {
            transcript_hash(
                &hello,
                Tier::Lite,
                &sh.ns,
                &sh.epk_s,
                &sh.cert,
                &sh.tool_records,
                e,
                None,
            )
            .unwrap()
        };
        assert_ne!(t(Some(&e1)), h);
        assert_ne!(t(Some(&e1)), t(Some(&e2)));
    }

    // (5b) the sig_s body is unchanged by the typed_bytes switch.
    #[test]
    fn sig_s_body_equals_the_old_encoding() {
        let h = [7u8; 32];
        assert_eq!(
            sig_input(&h).unwrap(),
            canon(&json!({"t": "tmcp1/hs", "h": to_hex(&h)})).unwrap()
        );
    }

    // (4) keys are bound to h: the same dh and nonces with another h give other keys.
    #[test]
    fn keys_differ_when_the_transcript_hash_differs() {
        let dh = [9u8; 32];
        let (nc, ns) = ("11".repeat(16), "33".repeat(16));
        let s = |h: [u8; 32], client: bool| {
            session(&h, &nc, &ns, &dh, None, "srv", u64::MAX, client).unwrap()
        };
        let (a, b) = (s([1u8; 32], true), s([2u8; 32], true));
        assert_ne!(a.k_send(), b.k_send());
        assert_ne!(a.k_recv(), b.k_recv());
        assert_ne!(a.sid(), b.sid());
        // same h: mirrored and stable
        let (c, srv) = (s([1u8; 32], true), s([1u8; 32], false));
        assert_eq!((c.k_send(), c.k_recv()), (a.k_send(), a.k_recv()));
        assert_eq!((c.k_send(), c.k_recv()), (srv.k_recv(), srv.k_send()));
        // two h sharing the sid prefix (first 16 bytes) still give different keys
        let mut h2 = [1u8; 32];
        h2[31] = 0;
        let d = s(h2, true);
        assert_eq!(d.sid(), a.sid());
        assert_ne!(d.k_send(), a.k_send());
    }

    // (6) sig_s is bound to TAG_HS: a signature of the same h under TAG_FIN is refused.
    #[test]
    fn sig_s_under_the_fin_tag_refused() {
        let w = world();
        let (hello, secret) = client_hello(vec![Tier::Lite], &mut OsRng);
        let (mut sh, _) =
            respond(&hello, &w.cert, &w.srv, vec![], &[Tier::Lite], &mut OsRng).unwrap();
        let h = transcript_hash(
            &hello,
            sh.tier,
            &sh.ns,
            &sh.epk_s,
            &sh.cert,
            &sh.tool_records,
            None,
            None,
        )
        .unwrap();
        let id = w.cert.server_id.clone();
        assert!(finish(&hello, &secret, &sh, &w.trust, &id, &[], NOW).is_ok());
        let wrong = typed_bytes(&json!({"h": to_hex(&h)}), TAG_FIN).unwrap();
        sh.sig_s = to_hex(&crypto::sign(&w.srv, &wrong));
        assert_eq!(
            finish(&hello, &secret, &sh, &w.trust, &id, &[], NOW).unwrap_err(),
            tmcp_core::error::Error::BadSignature.into()
        );
    }

    // (7) LITE end to end: both sides derive the HKDF(nc||ns, dh, INFO || h) keys.
    #[test]
    fn lite_keys_are_hkdf_with_info_and_transcript_hash() {
        let w = world();
        let (hello, secret) = client_hello(vec![Tier::Lite], &mut OsRng);
        let (sh, s) = respond(
            &hello,
            &w.cert,
            &w.srv,
            w.records.clone(),
            &[Tier::Lite],
            &mut OsRng,
        )
        .unwrap();
        let c = finish(&hello, &secret, &sh, &w.trust, &w.cert.server_id, &[], NOW).unwrap();
        let h = transcript_hash(
            &hello,
            sh.tier,
            &sh.ns,
            &sh.epk_s,
            &sh.cert,
            &sh.tool_records,
            None,
            None,
        )
        .unwrap();
        let mut salt = from_hex(&hello.nc).unwrap();
        salt.extend(from_hex(&sh.ns).unwrap());
        let dh = crypto::x25519_shared(&secret, &arr32(&sh.epk_s).unwrap()).unwrap();
        let k = |dir: &[u8]| {
            crypto::hkdf_sha256(&salt, &dh, &[dir, h.as_slice()].concat(), 32).unwrap()
        };
        assert_eq!(c.k_send().to_vec(), k(INFO_C2S));
        assert_eq!(c.k_recv().to_vec(), k(INFO_S2C));
        assert_eq!(
            (s.k_send().to_vec(), s.k_recv().to_vec()),
            (k(INFO_S2C), k(INFO_C2S))
        );
    }
}

/// FW1-32 test-writer cases: the LITE transcript bytes pinned independently of
/// `transcript_hash` (hand-written canonical JSON), the sig_s body bytes, and the no-ext
/// LITE path refusing a FULL transcript.
#[cfg(test)]
mod edge_tests_fw1_32_tw {
    use super::fixtures::*;
    use super::*;
    use rand::rngs::OsRng;

    fn hx<T: Serialize>(t: &T) -> String {
        to_hex(&sha256(&canon(&serde_json::to_value(t).unwrap()).unwrap()))
    }

    // LITE T is the pre-FW1-32 byte string: six members, no "ext"; h and sid pinned to the
    // golden of the old formula.
    #[test]
    fn lite_transcript_bytes_and_sid_match_a_hand_written_golden() {
        let w = world();
        let hello = Hello {
            v: VERSION,
            tiers_offered: vec![Tier::Lite],
            nc: "11".repeat(16),
            epk_c: "22".repeat(32),
            kem: None,
            ek_c: None,
        };
        let (ns, epk_s) = ("33".repeat(16), "44".repeat(32));
        let t = format!(
            concat!(
                "{{\"epk_s\":\"{}\",\"hc\":\"{}\",",
                "\"hello\":{{\"epk_c\":\"{}\",\"nc\":\"{}\",\"tiers_offered\":[\"lite\"],\"v\":1}},",
                "\"ht\":\"{}\",\"ns\":\"{}\",\"tier\":\"lite\"}}"
            ),
            epk_s,
            hx(&w.cert),
            hello.epk_c,
            hello.nc,
            hx(&w.records),
            ns,
        );
        let h = transcript_hash(
            &hello,
            Tier::Lite,
            &ns,
            &epk_s,
            &w.cert,
            &w.records,
            None,
            None,
        )
        .unwrap();
        assert_eq!(sha256(t.as_bytes()), h);
        assert_eq!(
            to_hex(&h),
            "cfe01d16f8fae02096b9549dde887a960f506ef9c4707b398b5dca032d13df1b"
        );
        // empty tool records and both tiers offered: still no "ext" member
        let hello2 = Hello {
            tiers_offered: vec![Tier::Full, Tier::Lite],
            ..hello
        };
        let t2 = format!(
            concat!(
                "{{\"epk_s\":\"{}\",\"hc\":\"{}\",",
                "\"hello\":{{\"epk_c\":\"{}\",\"nc\":\"{}\",\"tiers_offered\":[\"full\",\"lite\"],\"v\":1}},",
                "\"ht\":\"{}\",\"ns\":\"{}\",\"tier\":\"lite\"}}"
            ),
            epk_s,
            hx(&w.cert),
            hello2.epk_c,
            hello2.nc,
            hx(&Vec::<ToolRecord>::new()),
            ns,
        );
        let h2 =
            transcript_hash(&hello2, Tier::Lite, &ns, &epk_s, &w.cert, &[], None, None).unwrap();
        assert_eq!(sha256(t2.as_bytes()), h2);
        // the session id is the 128-bit prefix, as 32 lowercase hex chars
        let s = session(&h, &hello2.nc, &ns, &[5u8; 32], None, "x", u64::MAX, true).unwrap();
        assert_eq!(s.sid(), "cfe01d16f8fae02096b9549dde887a96");
    }

    // sig_s body bytes are exactly {"h":hex(h),"t":"tmcp1/hs"} (the old encoding).
    #[test]
    fn sig_s_body_is_the_exact_old_byte_string() {
        for h in [[0u8; 32], [0xffu8; 32], [7u8; 32]] {
            let want = format!("{{\"h\":\"{}\",\"t\":\"tmcp1/hs\"}}", to_hex(&h));
            assert_eq!(sig_input(&h).unwrap(), want.into_bytes());
        }
    }

    // A transcript signed with an ext (FULL) never verifies on the public LITE path nor on
    // the no-ext core path, even with the tier set to Lite.
    #[test]
    fn ext_signed_transcript_refused_without_ext() {
        let w = world();
        let (hello, secret) = client_hello(vec![Tier::Lite], &mut OsRng);
        let ext = [0xabu8; 32];
        let (sh, _, _) = respond_core(
            &hello,
            Tier::Lite,
            Some(&ext),
            &w.cert,
            &w.srv,
            vec![],
            &mut OsRng,
        )
        .unwrap();
        let id = w.cert.server_id.clone();
        assert_eq!(
            finish(&hello, &secret, &sh, &w.trust, &id, &[], NOW).unwrap_err(),
            tmcp_core::error::Error::BadSignature.into()
        );
        // control: the same reply verifies when the verifier binds the same ext
        assert!(finish_core(
            &hello,
            &secret,
            None,
            &sh,
            &w.trust,
            &id,
            &[],
            NOW,
            Some(&ext)
        )
        .is_ok());
        // and not with another ext
        assert_eq!(
            finish_core(
                &hello,
                &secret,
                None,
                &sh,
                &w.trust,
                &id,
                &[],
                NOW,
                Some(&[0u8; 32])
            )
            .unwrap_err(),
            tmcp_core::error::Error::BadSignature.into()
        );
    }
}

#[cfg(test)]
mod edge_tests_fw1_33 {
    use super::fixtures::*;
    use super::*;
    use rand::rngs::OsRng;

    // M8, LITE: not_after is the capability cert's expires_at (200 in the fixture world).
    #[test]
    fn lite_not_after_is_the_cap_cert_expiry() {
        let (mut c, mut s) = pair();
        assert_eq!((c.not_after(), s.not_after()), (200, 200));
        let m = json!({"jsonrpc":"2.0","method":"n"});
        let b = c.seal(&m, 199, &mut OsRng).unwrap();
        assert_eq!(s.open(&b, 199).unwrap(), m);
        assert_eq!(c.seal(&m, 200, &mut OsRng), Err(LiteError::SessionExpired));
        assert_eq!(s.seal(&m, 201, &mut OsRng), Err(LiteError::SessionExpired));
        let b = c.seal(&m, 199, &mut OsRng).unwrap();
        assert_eq!(s.open(&b, 200), Err(LiteError::SessionExpired));
        // not burned: the same message opens before the end
        assert_eq!(s.open(&b, 199).unwrap(), m);
    }

    // The wrong-tier refusal is a typed variant that names the tier.
    #[test]
    fn full_on_the_lite_path_is_a_typed_wrong_tier() {
        let w = world();
        let (hello, secret) = client_hello(vec![Tier::Full], &mut OsRng);
        let r = respond(&hello, &w.cert, &w.srv, vec![], &[Tier::Full], &mut OsRng);
        assert!(matches!(r, Err(LiteError::WrongTier { got: Tier::Full })));
        let tier = select_tier(&hello, &[Tier::Full]).unwrap();
        let (sh, _) = respond_with_tier(&hello, tier, &w.cert, &w.srv, vec![], &mut OsRng).unwrap();
        let r = finish(&hello, &secret, &sh, &w.trust, &w.cert.server_id, &[], NOW);
        assert!(matches!(r, Err(LiteError::WrongTier { got: Tier::Full })));
    }
}

#[cfg(test)]
mod edge_tests_fw1_33_tw {
    use super::fixtures::*;
    use super::*;
    use rand::rngs::OsRng;
    use tmcp_core::error::Error as CE;

    fn note() -> serde_json::Value {
        json!({"jsonrpc":"2.0","method":"n"})
    }

    /// LITE handshake in world `w` at `now`: (server session, client result).
    fn lite(w: &World, now: u64) -> (Session, Result<Session, LiteError>) {
        let (hello, secret) = client_hello(vec![Tier::Lite], &mut OsRng);
        let (sh, s) = respond(
            &hello,
            &w.cert,
            &w.srv,
            w.records.clone(),
            &[Tier::Lite],
            &mut OsRng,
        )
        .unwrap();
        let c = finish(&hello, &secret, &sh, &w.trust, &w.cert.server_id, &[], now);
        (s, c)
    }

    fn world_ending(end: u64) -> World {
        let mut w = world();
        w.cert.expires_at = end;
        w.cert.sign(&key(1)).unwrap();
        // tool records name the cert's server id, which did not change
        w
    }

    // M8 LITE: not_after is the capability cert's expires_at, whatever it is: one second
    // after the handshake (NOW + 1) and u64::MAX; seal/open refuse exactly at it.
    #[test]
    fn lite_not_after_follows_the_cap_cert_only() {
        for end in [NOW + 1, 170, u64::MAX] {
            let w = world_ending(end);
            let (mut s, c) = lite(&w, NOW);
            let mut c = c.unwrap();
            assert_eq!((c.not_after(), s.not_after()), (end, end));
            let b = c.seal(&note(), end - 1, &mut OsRng).unwrap();
            assert_eq!(s.open(&b, end - 1).unwrap(), note(), "{end}");
            assert_eq!(
                c.seal(&note(), end, &mut OsRng),
                Err(LiteError::SessionExpired)
            );
            let b = s.seal(&note(), end - 1, &mut OsRng).unwrap();
            assert_eq!(c.open(&b, end), Err(LiteError::SessionExpired), "{end}");
        }
    }

    // Order at the handshake: a cap cert already expired at handshake time (expires_at = NOW
    // or 0) is refused by the client's finish (Expired). The server's respond does not check
    // its own cert, so its session exists but is dead on arrival (not_after <= now).
    #[test]
    fn expired_cap_cert_at_handshake() {
        for end in [0, NOW] {
            let w = world_ending(end);
            let (mut s, c) = lite(&w, NOW);
            assert_eq!(c.unwrap_err(), LiteError::Core(CE::Expired), "{end}");
            assert_eq!(s.not_after(), end);
            assert_eq!(
                s.seal(&note(), NOW, &mut OsRng),
                Err(LiteError::SessionExpired)
            );
        }
    }

    // P3 LITE: a revoke ingested after the handshake leaves the live session working until
    // not_after (documented design); the next handshake against the same trust store is
    // refused with Revoked.
    #[test]
    fn revoke_ends_no_live_session_but_refuses_the_next_handshake() {
        let mut w = world();
        let (mut s, c) = lite(&w, NOW);
        let mut c = c.unwrap();
        w.trust.revoke(&w.cert.server_id.clone());
        for now in [NOW, 199] {
            let b = c.seal(&note(), now, &mut OsRng).unwrap();
            assert_eq!(s.open(&b, now).unwrap(), note(), "{now}");
            let b = s.seal(&note(), now, &mut OsRng).unwrap();
            assert_eq!(c.open(&b, now).unwrap(), note(), "{now}");
        }
        assert_eq!(
            c.seal(&note(), 200, &mut OsRng),
            Err(LiteError::SessionExpired)
        );
        let (_, again) = lite(&w, NOW);
        assert_eq!(again.unwrap_err(), LiteError::Core(CE::Revoked));
    }

    // WrongTier carries the tier; matched by variant and field, its message names it, and
    // it is no longer a Malformed refusal.
    #[test]
    fn wrong_tier_is_a_typed_variant() {
        let w = world();
        let (hello, _) = client_hello(vec![Tier::Full], &mut OsRng);
        let e = respond(&hello, &w.cert, &w.srv, vec![], &[Tier::Full], &mut OsRng).unwrap_err();
        assert!(matches!(e, LiteError::WrongTier { got: Tier::Full }));
        assert!(!matches!(e, LiteError::Malformed(_)));
        assert!(e.to_string().contains("Full"), "{e}");
        // a LITE choice is never WrongTier
        let (hello, _) = client_hello(vec![Tier::Lite], &mut OsRng);
        assert!(respond(&hello, &w.cert, &w.srv, vec![], &[Tier::Lite], &mut OsRng).is_ok());
    }
}

#[cfg(test)]
mod pq_tests {
    use super::fixtures::*;
    use super::*;
    use rand::rngs::{OsRng, StdRng};
    use rand::SeedableRng;
    use tmcp_core::error::Error as CE;

    struct Hy {
        w: World,
        hello: Hello,
        secret: StaticSecret,
        seed: KemSeed,
        sh: ServerHello,
        srv: Session,
    }

    fn hy() -> Hy {
        let w = world();
        let (hello, secret, seed) = client_hello_hybrid(vec![Tier::Lite], &mut OsRng);
        let (sh, srv) = respond(
            &hello,
            &w.cert,
            &w.srv,
            w.records.clone(),
            &[Tier::Lite],
            &mut OsRng,
        )
        .unwrap();
        Hy {
            w,
            hello,
            secret,
            seed,
            sh,
            srv,
        }
    }

    fn fin(h: &Hy, hello: &Hello, sh: &ServerHello) -> Result<Session, LiteError> {
        let id = &h.w.cert.server_id;
        finish_with_kem(
            hello,
            &h.secret,
            Some(&h.seed),
            sh,
            &h.w.trust,
            id,
            &[],
            NOW,
        )
    }

    fn fin_err(h: &Hy, hello: &Hello, sh: &ServerHello) -> LiteError {
        fin(h, hello, sh).err().unwrap()
    }

    fn respond_to(w: &World, hello: &Hello) -> Result<(ServerHello, Session), LiteError> {
        respond(hello, &w.cert, &w.srv, vec![], &[Tier::Lite], &mut OsRng)
    }

    /// A hybrid hello with its `kem` list replaced and, if given, its `ek_c` replaced.
    fn with_offer(kem: Option<&[&str]>, ek_c: Option<String>) -> Hello {
        let (mut hello, _, _) = client_hello_hybrid(vec![Tier::Lite], &mut OsRng);
        hello.kem = kem.map(|k| k.iter().map(|s| s.to_string()).collect());
        if ek_c.is_some() {
            hello.ek_c = ek_c;
        }
        hello
    }

    fn fresh_ek() -> String {
        to_hex(&KemSeed::generate(&mut OsRng).ek())
    }

    const HY: &str = "x25519-mlkem768";

    #[test]
    fn hybrid_round_trip_keys_match_and_use_the_combiner() {
        let h = hy();
        assert_eq!(
            h.hello.kem.as_deref(),
            Some(&[HY.to_string(), "x25519".to_string()][..])
        );
        assert_eq!(h.sh.kem.as_deref(), Some(HY));
        assert_eq!(h.sh.ct.as_ref().map(String::len), Some(2 * kem::CT_LEN));
        let c = fin(&h, &h.hello, &h.sh).unwrap();
        assert_eq!(c.sid(), h.srv.sid());
        assert_eq!((c.k_send(), c.k_recv()), (h.srv.k_recv(), h.srv.k_send()));
        let ct = h.sh.ct.as_deref().unwrap();
        let t = transcript_hash(
            &h.hello,
            Tier::Lite,
            &h.sh.ns,
            &h.sh.epk_s,
            &h.sh.cert,
            &h.sh.tool_records,
            None,
            Some((HY, ct)),
        )
        .unwrap();
        assert_eq!(c.sid(), to_hex(&t[..16]));
        let ss = h.seed.decaps(&from_hex(ct).unwrap()).unwrap();
        let dh = crypto::x25519_shared(&h.secret, &arr32(&h.sh.epk_s).unwrap()).unwrap();
        let mut salt = from_hex(&h.hello.nc).unwrap();
        salt.extend(from_hex(&h.sh.ns).unwrap());
        let (c2s, s2c) = kem::combine(&ss, &dh, &salt, &t).unwrap();
        assert_eq!((c.k_send(), c.k_recv()), (&c2s, &s2c));
        // the X25519-only derivation over the same transcript gives other keys
        let info = [INFO_C2S, t.as_slice()].concat();
        let classical = crypto::hkdf_sha256(&salt, &dh, &info, 32).unwrap();
        assert_ne!(classical, c.k_send().to_vec());
    }

    #[test]
    fn hybrid_and_classical_runs_from_the_same_randomness_differ() {
        let w = world();
        let (hc, sc) = client_hello(vec![Tier::Lite], &mut StdRng::seed_from_u64(1));
        let (hh, sh_, seed) = client_hello_hybrid(vec![Tier::Lite], &mut StdRng::seed_from_u64(1));
        // same nonce and X25519 key; only the KEM members differ
        assert_eq!((&hc.nc, &hc.epk_c), (&hh.nc, &hh.epk_c));
        let reply = |hello: &Hello| {
            let mut rng = StdRng::seed_from_u64(2);
            respond(hello, &w.cert, &w.srv, vec![], &[Tier::Lite], &mut rng).unwrap()
        };
        let ((shc, _), (shh, _)) = (reply(&hc), reply(&hh));
        let id = &w.cert.server_id;
        let kc = finish(&hc, &sc, &shc, &w.trust, id, &[], NOW).unwrap();
        let kh = finish_with_kem(&hh, &sh_, Some(&seed), &shh, &w.trust, id, &[], NOW).unwrap();
        assert_ne!(kc.sid(), kh.sid());
        assert_ne!(kc.k_send(), kh.k_send());
        assert_ne!(kc.k_recv(), kh.k_recv());
    }

    #[test]
    fn classical_hello_and_reply_carry_no_kem_member() {
        let w = world();
        let (hello, secret) = client_hello(vec![Tier::Lite], &mut OsRng);
        let (sh, _) = respond_to(&w, &hello).unwrap();
        for j in [
            serde_json::to_string(&hello).unwrap(),
            serde_json::to_string(&sh).unwrap(),
        ] {
            assert!(!j.contains("kem") && !j.contains("ek_c") && !j.contains("\"ct\""));
        }
        assert_eq!((sh.kem.as_ref(), sh.ct.as_ref()), (None, None));
        assert!(finish(&hello, &secret, &sh, &w.trust, &w.cert.server_id, &[], NOW).is_ok());
        // an explicit ["x25519"] offer is a classical run
        let mut h2 = hello.clone();
        h2.kem = Some(vec!["x25519".into()]);
        let (sh2, _) = respond_to(&w, &h2).unwrap();
        assert_eq!((sh2.kem.as_ref(), sh2.ct.as_ref()), (None, None));
    }

    #[test]
    fn hybrid_wire_forms_round_trip() {
        let h = hy();
        let hb = serde_json::to_vec(&h.hello).unwrap();
        assert_eq!(Hello::parse(&hb).unwrap(), h.hello);
        let sb = serde_json::to_vec(&h.sh).unwrap();
        assert_eq!(ServerHello::parse(&sb).unwrap(), h.sh);
    }

    #[test]
    fn bad_kem_offer_forms() {
        let w = world();
        let mut no_ek = with_offer(Some(&[HY]), None);
        no_ek.ek_c = None;
        let cases = [
            with_offer(Some(&[]), None),
            with_offer(Some(&[HY, HY]), None),
            with_offer(Some(&["x25519", "x25519"]), None),
            with_offer(Some(&["x25519", "rot13"]), None),
            with_offer(Some(&[""]), None),
            with_offer(Some(&["X25519"]), None),
            // hybrid offered without ek_c
            no_ek,
            // ek_c present but the hybrid not offered (explicit and absent kem)
            with_offer(Some(&["x25519"]), None),
            with_offer(None, None),
        ];
        for (i, hello) in cases.iter().enumerate() {
            assert_eq!(
                respond_to(&w, hello).unwrap_err(),
                LiteError::BadKemOffer,
                "case {i}"
            );
        }
    }

    #[test]
    fn kem_offer_is_checked_after_the_v1_checks() {
        let w = world();
        let mut hello = with_offer(Some(&[]), None);
        hello.nc = "zz".into();
        assert!(matches!(
            respond_to(&w, &hello),
            Err(LiteError::Malformed(_))
        ));
        let mut hello = with_offer(Some(&[]), None);
        hello.v = 2;
        assert_eq!(
            respond_to(&w, &hello).unwrap_err(),
            LiteError::Malformed("unsupported version")
        );
    }

    #[test]
    fn first_offered_kem_wins() {
        let w = world();
        let mut hello = with_offer(Some(&["x25519", HY]), None);
        let (sh, _) = respond_to(&w, &hello).unwrap();
        assert_eq!((sh.kem, sh.ct), (None, None));
        hello.kem = Some(vec![HY.into(), "x25519".into()]);
        let (sh, _) = respond_to(&w, &hello).unwrap();
        assert_eq!(sh.kem.as_deref(), Some(HY));
    }

    #[test]
    fn bad_ek_rejected_by_the_server() {
        let w = world();
        let ek = fresh_ek();
        for bad in [
            ek[..ek.len() - 2].to_string(),
            format!("{ek}00"),
            String::new(),
            "ff".repeat(kem::EK_LEN),
        ] {
            let hello = with_offer(Some(&[HY]), Some(bad));
            assert_eq!(
                respond_to(&w, &hello).unwrap_err(),
                LiteError::Core(CE::BadEk)
            );
        }
        for bad in ["zz".to_string(), fresh_ek().to_uppercase()] {
            let hello = with_offer(Some(&[HY]), Some(bad));
            assert!(matches!(respond_to(&w, &hello), Err(LiteError::Core(_))));
        }
    }

    #[test]
    fn bad_ct_rejected_by_the_client() {
        let h = hy();
        let ct = h.sh.ct.clone().unwrap();
        for bad in [
            Some(ct[..ct.len() - 2].to_string()),
            Some(format!("{ct}00")),
            Some(String::new()),
            None,
        ] {
            let sh = ServerHello {
                ct: bad,
                ..h.sh.clone()
            };
            assert_eq!(fin_err(&h, &h.hello, &sh), LiteError::Core(CE::BadCt));
        }
        // a classical reply must not carry a ct
        let sh = ServerHello {
            kem: None,
            ..h.sh.clone()
        };
        assert_eq!(fin_err(&h, &h.hello, &sh), LiteError::Core(CE::BadCt));
    }

    #[test]
    fn kem_not_offered() {
        let h = hy();
        // a hybrid reply to a classical-only hello (no kem members, and ["x25519"])
        let (mut classical, _) = client_hello(vec![Tier::Lite], &mut OsRng);
        let id = &h.w.cert.server_id;
        let r = finish(&classical, &h.secret, &h.sh, &h.w.trust, id, &[], NOW);
        assert_eq!(r.err(), Some(LiteError::KemNotOffered));
        classical.kem = Some(vec!["x25519".into()]);
        assert_eq!(
            fin(&h, &classical, &h.sh).err(),
            Some(LiteError::KemNotOffered)
        );
        // an unknown name in the reply
        let sh = ServerHello {
            kem: Some("rot13".into()),
            ..h.sh.clone()
        };
        assert_eq!(fin_err(&h, &h.hello, &sh), LiteError::KemNotOffered);
        // a hybrid reply without the seed
        let r = finish(&h.hello, &h.secret, &h.sh, &h.w.trust, id, &[], NOW);
        assert_eq!(r.err(), Some(LiteError::Malformed("kem seed missing")));
    }

    #[test]
    fn replaced_ct_fails_at_sig_s() {
        let h = hy();
        let ek = from_hex(h.hello.ek_c.as_deref().unwrap()).unwrap();
        let (ct, _) = kem::encaps(&ek, &mut OsRng).unwrap();
        let sh = ServerHello {
            ct: Some(to_hex(&ct)),
            ..h.sh.clone()
        };
        assert_eq!(fin_err(&h, &h.hello, &sh), CE::BadSignature.into());
    }

    #[test]
    fn kem_rewritten_to_x25519_fails_at_sig_s() {
        let h = hy();
        let sh = ServerHello {
            kem: None,
            ct: None,
            ..h.sh.clone()
        };
        assert_eq!(fin_err(&h, &h.hello, &sh), CE::BadSignature.into());
        // an explicit "x25519" is refused before the signature check
        let sh = ServerHello {
            kem: Some("x25519".into()),
            ..sh
        };
        assert_eq!(
            fin_err(&h, &h.hello, &sh),
            LiteError::Malformed("kem member present for x25519")
        );
    }

    #[test]
    fn offer_changed_in_transit_fails_at_sig_s() {
        let h = hy();
        let mut changed = h.hello.clone();
        changed.kem = Some(vec![HY.into()]);
        assert_eq!(
            fin(&h, &changed, &h.sh).err(),
            Some(CE::BadSignature.into())
        );
    }
}

// D1b edge tests (test writer): spec-pq §3 AC1-AC4 from the diff and AC only.
#[cfg(test)]
mod pq_edge_tests_tw {
    use super::fixtures::*;
    use super::*;
    use hmac::{Hmac, Mac};
    use proptest::prelude::*;
    use rand::rngs::OsRng;
    use serde_json::Value;
    use sha2::{Digest, Sha256};
    use tmcp_core::error::Error as CE;

    const HY: &str = "x25519-mlkem768";

    fn reply(w: &World, hello: &Hello) -> Result<(ServerHello, Session), LiteError> {
        respond(hello, &w.cert, &w.srv, vec![], &[Tier::Lite], &mut OsRng)
    }

    fn fin(
        w: &World,
        hello: &Hello,
        secret: &StaticSecret,
        seed: Option<&KemSeed>,
        sh: &ServerHello,
    ) -> Result<Session, LiteError> {
        let id = &w.cert.server_id;
        finish_with_kem(hello, secret, seed, sh, &w.trust, id, &[], NOW)
    }

    fn zero_ek() -> String {
        "00".repeat(kem::EK_LEN)
    }

    fn assert_mac_fails(c: &mut Session, s: &mut Session) {
        let m = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{}});
        let b = c.seal(&m, NOW, &mut OsRng).unwrap();
        assert_eq!(s.open(&b, NOW), Err(LiteError::Core(CE::BadMac)));
        let b = s.seal(&m, NOW, &mut OsRng).unwrap();
        assert_eq!(c.open(&b, NOW), Err(LiteError::Core(CE::BadMac)));
    }

    // AC1 (gap): for x25519 both ServerHello members are ABSENT, so a classical reply that
    // names "x25519" explicitly is not the v1 message and must not be accepted.
    #[test]
    fn explicit_x25519_kem_in_a_classical_reply_is_rejected() {
        let w = world();
        let (hello, secret) = client_hello(vec![Tier::Lite], &mut OsRng);
        let (mut sh, _) = reply(&w, &hello).unwrap();
        sh.kem = Some("x25519".into());
        assert!(
            fin(&w, &hello, &secret, None, &sh).is_err(),
            "spec §3.1: kem must be absent for x25519"
        );
        // same with a hybrid hello that the server answered classically
        let (mut hh, hs, seed) = client_hello_hybrid(vec![Tier::Lite], &mut OsRng);
        hh.kem = Some(vec!["x25519".into(), HY.into()]);
        let (mut sh, _) = reply(&w, &hh).unwrap();
        sh.kem = Some("x25519".into());
        assert!(fin(&w, &hh, &hs, Some(&seed), &sh).is_err());
    }

    // AC1/AC4: a classical reply carrying a ct is BadCt, whatever the ct.
    #[test]
    fn classical_reply_with_a_ct_member_is_bad_ct() {
        let w = world();
        let (hello, secret) = client_hello(vec![Tier::Lite], &mut OsRng);
        let (sh, _) = reply(&w, &hello).unwrap();
        for ct in [String::new(), "00".repeat(kem::CT_LEN), "zz".to_string()] {
            let bad = ServerHello {
                ct: Some(ct),
                ..sh.clone()
            };
            assert_eq!(
                fin(&w, &hello, &secret, None, &bad).unwrap_err(),
                LiteError::Core(CE::BadCt)
            );
        }
        // control: the untouched reply finishes
        assert!(fin(&w, &hello, &secret, None, &sh).is_ok());
    }

    // AC1: `kem: null` on the wire. serde reads null as absent; the run is then a plain
    // classical run on both sides (T is computed from the parsed struct, which drops null).
    #[test]
    fn kem_null_is_read_as_absent_and_gives_a_classical_run() {
        let w = world();
        let (hello, secret) = client_hello(vec![Tier::Lite], &mut OsRng);
        let mut v = serde_json::to_value(&hello).unwrap();
        v["kem"] = Value::Null;
        v["ek_c"] = Value::Null;
        let parsed = Hello::parse(v.to_string().as_bytes()).unwrap();
        assert_eq!(parsed, hello);
        let (sh, _) = reply(&w, &parsed).unwrap();
        let mut sv = serde_json::to_value(&sh).unwrap();
        sv["kem"] = Value::Null;
        sv["ct"] = Value::Null;
        let sh2 = ServerHello::parse(sv.to_string().as_bytes()).unwrap();
        assert_eq!(sh2, sh);
        assert!(fin(&w, &hello, &secret, None, &sh2).is_ok());
        // null kem with an ek_c is still "x25519 only + ek_c": BadKemOffer
        let mut v = serde_json::to_value(&hello).unwrap();
        v["kem"] = Value::Null;
        v["ek_c"] = json!(to_hex(&KemSeed::generate(&mut OsRng).ek()));
        let parsed = Hello::parse(v.to_string().as_bytes()).unwrap();
        assert_eq!(reply(&w, &parsed).unwrap_err(), LiteError::BadKemOffer);
    }

    // AC2: ["x25519"] (explicit or by absence) with an ek_c is BadKemOffer, even for an ek_c
    // that would pass the modulus check (all-zero) and before the v1 X25519 step.
    #[test]
    fn x25519_only_offer_with_ek_c_is_bad_kem_offer() {
        let w = world();
        let (mut hello, _) = client_hello(vec![Tier::Lite], &mut OsRng);
        for kem in [Some(vec!["x25519".to_string()]), None] {
            for ek in [zero_ek(), to_hex(&KemSeed::generate(&mut OsRng).ek())] {
                hello.kem = kem.clone();
                hello.ek_c = Some(ek);
                assert_eq!(reply(&w, &hello).unwrap_err(), LiteError::BadKemOffer);
                hello.epk_c = "00".repeat(32);
                assert_eq!(reply(&w, &hello).unwrap_err(), LiteError::BadKemOffer);
            }
        }
    }

    // AC2: preference order is the client's; ["x25519", hybrid] gives a classical session
    // that both sides agree on, and the client finishes with or without its seed.
    #[test]
    fn x25519_first_offer_gives_a_consistent_classical_session() {
        let w = world();
        let (mut hello, secret, seed) = client_hello_hybrid(vec![Tier::Lite], &mut OsRng);
        hello.kem = Some(vec!["x25519".into(), HY.into()]);
        let (sh, mut srv) = reply(&w, &hello).unwrap();
        assert_eq!((sh.kem.as_ref(), sh.ct.as_ref()), (None, None));
        assert_eq!(sh.chosen_kem(), Ok(Kem::X25519));
        let mut c = fin(&w, &hello, &secret, Some(&seed), &sh).unwrap();
        assert_eq!(c.sid(), srv.sid());
        assert_eq!((c.k_send(), c.k_recv()), (srv.k_recv(), srv.k_send()));
        let c2 = fin(&w, &hello, &secret, None, &sh).unwrap();
        assert_eq!(c2.k_send(), c.k_send());
        let m = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{}});
        let b = c.seal(&m, NOW, &mut OsRng).unwrap();
        assert_eq!(srv.open(&b, NOW).unwrap(), m);
    }

    // AC2: server order v/tier/nc/epk_c format -> kem form -> BadEk -> X25519 (WeakSecret).
    #[test]
    fn server_check_order() {
        let w = world();
        let (base, _, _) = client_hello_hybrid(vec![Tier::Lite], &mut OsRng);
        let low = "00".repeat(32); // low-order X25519 point: WeakSecret at the X25519 step
                                   // bad form wins over a bad ek_c and a weak epk_c
        let mut h = base.clone();
        h.kem = Some(vec![HY.into(), HY.into()]);
        h.ek_c = Some("ff".repeat(kem::EK_LEN));
        h.epk_c = low.clone();
        assert_eq!(reply(&w, &h).unwrap_err(), LiteError::BadKemOffer);
        // a bad ek_c wins over a weak epk_c
        let mut h = base.clone();
        h.ek_c = Some("ff".repeat(kem::EK_LEN));
        h.epk_c = low.clone();
        assert_eq!(reply(&w, &h).unwrap_err(), LiteError::Core(CE::BadEk));
        // a short ek_c too
        h.ek_c = Some("00".repeat(kem::EK_LEN - 1));
        assert_eq!(reply(&w, &h).unwrap_err(), LiteError::Core(CE::BadEk));
        // a good ek_c reaches the X25519 step
        let mut h = base.clone();
        h.epk_c = low;
        assert_eq!(reply(&w, &h).unwrap_err(), LiteError::Core(CE::WeakSecret));
        // a bad epk_c format wins over a bad offer
        let mut h = base.clone();
        h.kem = Some(vec![]);
        h.epk_c = "00".repeat(31);
        assert!(matches!(reply(&w, &h), Err(LiteError::Malformed(_))));
    }

    // AC2 boundary: an ek_c whose first coefficient is q-1 passes; q fails (BadEk).
    #[test]
    fn ek_modulus_boundary() {
        let w = world();
        let (mut h, _, _) = client_hello_hybrid(vec![Tier::Lite], &mut OsRng);
        // first 12-bit coefficient = bytes[0] | (bytes[1] & 0x0f) << 8
        let mut ek = vec![0u8; kem::EK_LEN];
        let set = |ek: &mut Vec<u8>, c: u16| {
            ek[0] = (c & 0xff) as u8;
            ek[1] = (c >> 8) as u8;
        };
        set(&mut ek, 3328); // q - 1
        h.ek_c = Some(to_hex(&ek));
        assert!(reply(&w, &h).is_ok());
        set(&mut ek, 3329); // q
        h.ek_c = Some(to_hex(&ek));
        assert_eq!(reply(&w, &h).unwrap_err(), LiteError::Core(CE::BadEk));
    }

    // AC4: client order KemNotOffered -> BadCt -> decaps -> sig_s.
    #[test]
    fn client_check_order() {
        let w = world();
        let (hello, secret, seed) = client_hello_hybrid(vec![Tier::Lite], &mut OsRng);
        let (sh, _) = reply(&w, &hello).unwrap();
        let bad_sig = "00".repeat(64);
        // unknown kem + bad ct + bad sig -> KemNotOffered
        let r = ServerHello {
            kem: Some("rot13".into()),
            ct: Some("00".into()),
            sig_s: bad_sig.clone(),
            ..sh.clone()
        };
        assert_eq!(
            fin(&w, &hello, &secret, Some(&seed), &r).unwrap_err(),
            LiteError::KemNotOffered
        );
        // hybrid reply to a classical-only hello, with a bad ct -> KemNotOffered
        let (classical, cs) = client_hello(vec![Tier::Lite], &mut OsRng);
        let r = ServerHello {
            ct: Some("00".into()),
            ..sh.clone()
        };
        assert_eq!(
            fin(&w, &classical, &cs, None, &r).unwrap_err(),
            LiteError::KemNotOffered
        );
        // ct one byte short or long + bad sig -> BadCt
        for ct in ["00".repeat(kem::CT_LEN - 1), "00".repeat(kem::CT_LEN + 1)] {
            let r = ServerHello {
                ct: Some(ct),
                sig_s: bad_sig.clone(),
                ..sh.clone()
            };
            assert_eq!(
                fin(&w, &hello, &secret, Some(&seed), &r).unwrap_err(),
                LiteError::Core(CE::BadCt)
            );
        }
        // a well-sized wrong ct decapsulates (implicit rejection) and fails at sig_s
        let r = ServerHello {
            ct: Some("00".repeat(kem::CT_LEN)),
            ..sh.clone()
        };
        assert_eq!(
            fin(&w, &hello, &secret, Some(&seed), &r).unwrap_err(),
            CE::BadSignature.into()
        );
        // a non-hex ct of the right length is an error, not a panic
        let r = ServerHello {
            ct: Some("zz".repeat(kem::CT_LEN)),
            ..sh
        };
        assert!(fin(&w, &hello, &secret, Some(&seed), &r).is_err());
    }

    // Gap: an all-zero ek_c passes the FIPS 203 modulus check. Nobody holds its dk, so the
    // handshake completes (same hello, valid sig, same sid) but the keys differ and the first
    // message fails its MAC on either side: no panic, no silent agreement.
    #[test]
    fn all_zero_ek_c_completes_the_handshake_but_keys_differ() {
        let w = world();
        let (mut hello, secret, seed) = client_hello_hybrid(vec![Tier::Lite], &mut OsRng);
        hello.ek_c = Some(zero_ek());
        let (sh, mut srv) = reply(&w, &hello).unwrap();
        assert_eq!(sh.kem.as_deref(), Some(HY));
        assert_eq!(sh.ct.as_ref().map(String::len), Some(2 * kem::CT_LEN));
        let mut c = fin(&w, &hello, &secret, Some(&seed), &sh).unwrap();
        assert_eq!(c.sid(), srv.sid());
        assert_ne!(c.k_send(), srv.k_recv());
        assert_ne!(c.k_recv(), srv.k_send());
        assert_mac_fails(&mut c, &mut srv);
    }

    // Gap: an ek_c from another seed than the one the client holds: the reply verifies
    // (T is the same), decaps returns the implicit-rejection secret, keys differ, MAC fails.
    #[test]
    fn ek_c_of_another_seed_fails_at_the_first_mac_not_with_a_panic() {
        let w = world();
        let (mut hello, secret, seed) = client_hello_hybrid(vec![Tier::Lite], &mut OsRng);
        let other = KemSeed::generate(&mut OsRng);
        hello.ek_c = Some(to_hex(&other.ek()));
        let (sh, mut srv) = reply(&w, &hello).unwrap();
        let mut c = fin(&w, &hello, &secret, Some(&seed), &sh).unwrap();
        assert_eq!(c.sid(), srv.sid());
        assert_ne!(c.k_send(), srv.k_recv());
        assert_mac_fails(&mut c, &mut srv);
        // control: the matching seed agrees
        let c2 = fin(&w, &hello, &secret, Some(&other), &sh).unwrap();
        assert_eq!(c2.k_send(), srv.k_recv());
    }

    fn hkdf32(salt: &[u8], ikm: &[u8], info: &[u8]) -> Vec<u8> {
        let mut m = <Hmac<Sha256> as Mac>::new_from_slice(salt).unwrap();
        m.update(ikm);
        let prk = m.finalize().into_bytes();
        let mut m = <Hmac<Sha256> as Mac>::new_from_slice(&prk).unwrap();
        m.update(info);
        m.update(&[1u8]);
        m.finalize().into_bytes().to_vec()
    }

    fn hexd(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    // AC3: an independent recomputation of the hybrid keys: our own canonical bytes of T
    // (sorted keys, no spaces), SHA-256 and HKDF from the hmac/sha2 crates, the info labels
    // spelled out, ikm = ss_mlkem || ss_x25519 (RFC 10024 order).
    #[test]
    fn hybrid_keys_match_an_independent_recomputation() {
        let w = world();
        let (hello, secret, seed) = client_hello_hybrid(vec![Tier::Lite], &mut OsRng);
        let (sh, srv) = respond(
            &hello,
            &w.cert,
            &w.srv,
            w.records.clone(),
            &[Tier::Lite],
            &mut OsRng,
        )
        .unwrap();
        let c = fin(&w, &hello, &secret, Some(&seed), &sh).unwrap();
        let hx = |v: Value| hexd(&Sha256::digest(canon(&v).unwrap()));
        let ct = sh.ct.clone().unwrap();
        let t = format!(
            concat!(
                "{{\"ct\":\"{}\",\"epk_s\":\"{}\",\"hc\":\"{}\",",
                "\"hello\":{{\"ek_c\":\"{}\",\"epk_c\":\"{}\",",
                "\"kem\":[\"x25519-mlkem768\",\"x25519\"],\"nc\":\"{}\",",
                "\"tiers_offered\":[\"lite\"],\"v\":1}},",
                "\"ht\":\"{}\",\"kem\":\"x25519-mlkem768\",\"ns\":\"{}\",\"tier\":\"lite\"}}"
            ),
            ct,
            sh.epk_s,
            hx(serde_json::to_value(&w.cert).unwrap()),
            hello.ek_c.as_deref().unwrap(),
            hello.epk_c,
            hello.nc,
            hx(serde_json::to_value(&w.records).unwrap()),
            sh.ns,
        );
        let h = Sha256::digest(t.as_bytes());
        assert_eq!(c.sid(), hexd(&h[..16]));
        assert_eq!(srv.sid(), c.sid());
        let ss_k = seed.decaps(&from_hex(&ct).unwrap()).unwrap();
        let epk_s: [u8; 32] = from_hex(&sh.epk_s).unwrap().try_into().unwrap();
        let ss_x = secret
            .diffie_hellman(&x25519_dalek::PublicKey::from(epk_s))
            .to_bytes();
        let salt = [from_hex(&hello.nc).unwrap(), from_hex(&sh.ns).unwrap()].concat();
        let ikm = [ss_k.as_slice(), ss_x.as_slice()].concat();
        let c2s = hkdf32(&salt, &ikm, &[b"tmcp1pq c2s".as_slice(), &h].concat());
        let s2c = hkdf32(&salt, &ikm, &[b"tmcp1pq s2c".as_slice(), &h].concat());
        assert_eq!(c.k_send().to_vec(), c2s);
        assert_eq!(c.k_recv().to_vec(), s2c);
        assert_eq!(srv.k_recv().to_vec(), c2s);
        // the swapped ikm order, the v1 label and the v1 ikm give other keys
        let swapped = [ss_x.as_slice(), ss_k.as_slice()].concat();
        let pq_info = [b"tmcp1pq c2s".as_slice(), &h].concat();
        let v1_info = [b"tmcp1 c2s".as_slice(), &h].concat();
        assert_ne!(hkdf32(&salt, &swapped, &pq_info), c2s);
        assert_ne!(hkdf32(&salt, &ss_x, &v1_info), c2s);
        assert_ne!(hkdf32(&salt, &ikm, &v1_info), c2s);
    }

    // AC3: hybrid keys differ from the classical keys of the same transcript hash.
    #[test]
    fn hybrid_keys_differ_from_classical_keys_of_the_same_transcript() {
        let (h, nc, ns) = ([7u8; 32], "11".repeat(16), "33".repeat(16));
        let dh = [9u8; 32];
        let c = session(&h, &nc, &ns, &dh, None, "s", u64::MAX, true).unwrap();
        let p = session(&h, &nc, &ns, &dh, Some(&[0u8; 32]), "s", u64::MAX, true).unwrap();
        assert_eq!(c.sid(), p.sid());
        assert_ne!(c.k_send(), p.k_send());
        assert_ne!(c.k_recv(), p.k_recv());
        // and the ML-KEM secret matters
        let q = session(&h, &nc, &ns, &dh, Some(&[1u8; 32]), "s", u64::MAX, true).unwrap();
        assert_ne!(p.k_send(), q.k_send());
    }

    // AC1: very large unknown members are refused by deny_unknown_fields, at both messages;
    // a huge kem list of repeats is BadKemOffer.
    #[test]
    fn very_large_unknown_members_are_rejected() {
        let w = world();
        let (hello, _, _) = client_hello_hybrid(vec![Tier::Lite], &mut OsRng);
        let big = "a".repeat(1 << 20);
        let mut v = serde_json::to_value(&hello).unwrap();
        v["pad"] = json!(big);
        assert_eq!(
            Hello::parse(v.to_string().as_bytes()).unwrap_err(),
            LiteError::Malformed("bad handshake message")
        );
        let mut v = serde_json::to_value(&hello).unwrap();
        v["kem_ext"] = json!(vec![big.clone(); 4]);
        assert!(Hello::parse(v.to_string().as_bytes()).is_err());
        let (sh, _) = reply(&w, &hello).unwrap();
        let mut sv = serde_json::to_value(&sh).unwrap();
        sv["ct2"] = json!(big);
        assert_eq!(
            ServerHello::parse(sv.to_string().as_bytes()).unwrap_err(),
            LiteError::Malformed("bad handshake message")
        );
        let mut h = hello.clone();
        h.kem = Some(vec!["x25519".to_string(); 100_000]);
        assert_eq!(reply(&w, &h).unwrap_err(), LiteError::BadKemOffer);
    }

    fn name() -> impl Strategy<Value = String> {
        prop_oneof![
            Just("x25519".to_string()),
            Just(HY.to_string()),
            "[a-zA-Z0-9-]{0,20}",
        ]
    }

    fn hexs(len: impl Strategy<Value = usize>) -> impl Strategy<Value = String> {
        len.prop_flat_map(|n| proptest::collection::vec(any::<u8>(), n))
            .prop_map(|b| hexd(&b))
    }

    fn opt_hex(exact: usize) -> impl Strategy<Value = Option<String>> {
        proptest::option::of(prop_oneof![
            hexs(Just(exact)),
            hexs(0usize..1300),
            "[0-9a-fA-Fz]{0,64}",
        ])
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]

        // AC2: respond never panics on random kem lists / ek_c; any success is well formed.
        #[test]
        fn respond_never_panics_on_random_offers(
            kem in proptest::option::of(proptest::collection::vec(name(), 0..5)),
            ek_c in opt_hex(kem::EK_LEN),
        ) {
            let w = world();
            let (mut hello, _) = client_hello(vec![Tier::Lite], &mut OsRng);
            hello.kem = kem;
            hello.ek_c = ek_c;
            if let Ok((sh, _)) = reply(&w, &hello) {
                match sh.kem.as_deref() {
                    None => prop_assert!(sh.ct.is_none()),
                    Some(k) => {
                        prop_assert_eq!(k, HY);
                        prop_assert_eq!(sh.ct.as_ref().map(String::len), Some(2 * kem::CT_LEN));
                    }
                }
            }
        }

        // AC4: finish never panics on a random reply kem / ct, and any change of them fails.
        #[test]
        fn finish_never_panics_and_rejects_any_kem_or_ct_change(
            kem in proptest::option::of(name()),
            ct in opt_hex(kem::CT_LEN),
        ) {
            let w = world();
            let (hello, secret, seed) = client_hello_hybrid(vec![Tier::Lite], &mut OsRng);
            let (sh, _) = reply(&w, &hello).unwrap();
            let changed = kem != sh.kem || ct != sh.ct;
            let r = ServerHello { kem, ct, ..sh };
            let res = fin(&w, &hello, &secret, Some(&seed), &r);
            prop_assert_eq!(res.is_err(), changed);
        }
    }
}

#[cfg(test)]
mod sig_alg_tests {
    use super::*;
    use rand::rngs::OsRng;
    use tmcp_core::canon::id_of_bytes;
    use tmcp_core::cert::ALG_COMPOSITE;
    use tmcp_core::composite;
    use tmcp_core::error::Error as CE;

    const NOW: u64 = 150;
    const ML_DSA_SIG: usize = composite::SIGNATURE_LEN - 64;

    fn ed(seed: u8) -> CertSigner {
        CertSigner::Ed25519(Box::new(SigningKey::from_bytes(&[seed; 32])))
    }
    fn comp(seed: u8) -> CertSigner {
        CertSigner::Composite(Box::new(composite::SigningKey::from_bytes(&[seed; 64])))
    }

    /// A capability cert for `srv`, issued by `ca`; the trust store holds `ca`'s key.
    fn setup(ca: &CertSigner, srv: &CertSigner) -> (CapabilityCert, TrustStore) {
        let pk = srv.public_key_bytes();
        let mut cert = CapabilityCert {
            server_id: id_of_bytes(&pk),
            pk: to_hex(&pk),
            capabilities: vec!["tools".into()],
            issuer: "ca".into(),
            issued_at: 100,
            expires_at: 200,
            alg: (srv.alg() == Alg::Composite).then(|| ALG_COMPOSITE.to_string()),
            sig: String::new(),
        };
        cert.sign_with(ca, &mut OsRng).unwrap();
        let mut trust = TrustStore::new();
        trust.add_issuer_key("ca", ca.verifying_key());
        (cert, trust)
    }

    /// Handshake with `signer` as the server's key; `tamper` edits the reply in transit.
    fn run(
        signer: &CertSigner,
        cert: &CapabilityCert,
        trust: &TrustStore,
        tamper: impl FnOnce(&mut ServerHello),
    ) -> Result<ServerHello, LiteError> {
        let (hello, secret) = client_hello(vec![Tier::Lite], &mut OsRng);
        let (mut sh, _) =
            respond_with_signer(&hello, cert, signer, vec![], &[Tier::Lite], &mut OsRng).unwrap();
        tamper(&mut sh);
        finish(&hello, &secret, &sh, trust, &cert.server_id, &[], NOW).map(|_| sh)
    }

    fn sig_len(sh: &ServerHello) -> usize {
        from_hex(&sh.sig_s).unwrap().len()
    }

    #[test]
    fn composite_cert_and_issuer_handshake_verifies() {
        let (ca, srv) = (comp(1), comp(2));
        let (cert, trust) = setup(&ca, &srv);
        let sh = run(&srv, &cert, &trust, |_| {}).unwrap();
        assert_eq!(sig_len(&sh), composite::SIGNATURE_LEN);
    }

    #[test]
    fn ed25519_cert_under_composite_issuer_signs_64_bytes() {
        let (ca, srv) = (comp(1), ed(2));
        let (cert, trust) = setup(&ca, &srv);
        let sh = run(&srv, &cert, &trust, |_| {}).unwrap();
        assert_eq!(sig_len(&sh), 64);
    }

    #[test]
    fn composite_sig_s_stripped_to_ed25519_half_is_bad_signature() {
        let (ca, srv) = (comp(1), comp(2));
        let (cert, trust) = setup(&ca, &srv);
        let err = run(&srv, &cert, &trust, |sh| {
            let sig = from_hex(&sh.sig_s).unwrap();
            sh.sig_s = to_hex(&sig[ML_DSA_SIG..]);
        })
        .unwrap_err();
        assert_eq!(err, LiteError::Core(CE::BadSignature));
    }

    #[test]
    fn composite_sig_s_truncated_or_empty_is_bad_signature() {
        let (ca, srv) = (comp(1), comp(2));
        let (cert, trust) = setup(&ca, &srv);
        for keep in [0, 1, composite::SIGNATURE_LEN - 1] {
            let err = run(&srv, &cert, &trust, |sh| {
                let sig = from_hex(&sh.sig_s).unwrap();
                sh.sig_s = to_hex(&sig[..keep]);
            })
            .unwrap_err();
            assert_eq!(err, LiteError::Core(CE::BadSignature), "kept {keep}");
        }
    }

    #[test]
    fn signer_alg_differing_from_cert_alg_is_refused_at_the_client() {
        // composite cert, Ed25519 signer: a 64-byte sig_s fails under the composite key
        let (ca, srv) = (comp(1), comp(2));
        let (cert, trust) = setup(&ca, &srv);
        let err = run(&ed(9), &cert, &trust, |_| {}).unwrap_err();
        assert_eq!(err, LiteError::Core(CE::BadSignature));
        // Ed25519 cert, composite signer: a 3373-byte sig_s is not an Ed25519 signature
        let (ca, srv) = (ed(3), ed(4));
        let (cert, trust) = setup(&ca, &srv);
        let err = run(&comp(9), &cert, &trust, |_| {}).unwrap_err();
        assert_eq!(err, LiteError::Malformed("sig_s length"));
    }
}

// D3b-proto edge tests (test writer): composite sig_s, from the diff and the AC only.
#[cfg(test)]
mod edge_tests_d3b_tw {
    use super::fixtures::*;
    use super::*;
    use proptest::prelude::*;
    use rand::rngs::{OsRng, StdRng};
    use rand::{RngCore, SeedableRng};
    use tmcp_core::cert::ALG_COMPOSITE;
    use tmcp_core::composite;
    use tmcp_core::error::Error as CE;

    const COMP_LEN: usize = composite::SIGNATURE_LEN;
    const ML_DSA_LEN: usize = composite::SIGNATURE_LEN - 64;

    fn ed(seed: u8) -> CertSigner {
        CertSigner::Ed25519(Box::new(SigningKey::from_bytes(&[seed; 32])))
    }
    fn comp(seed: u8) -> CertSigner {
        CertSigner::Composite(Box::new(composite::SigningKey::from_bytes(&[seed; 64])))
    }

    /// A capability cert for `srv` issued by `ca` ("ca" in the returned trust store).
    fn setup(ca: &CertSigner, srv: &CertSigner) -> (CapabilityCert, TrustStore) {
        let pk = srv.public_key_bytes();
        let mut cert = CapabilityCert {
            server_id: id_of_bytes(&pk),
            pk: to_hex(&pk),
            capabilities: vec!["tools".into()],
            issuer: "ca".into(),
            issued_at: 100,
            expires_at: 200,
            alg: (srv.alg() == Alg::Composite).then(|| ALG_COMPOSITE.to_string()),
            sig: String::new(),
        };
        cert.sign_with(ca, &mut OsRng).unwrap();
        let mut trust = TrustStore::new();
        trust.add_issuer_key("ca", ca.verifying_key());
        (cert, trust)
    }

    struct Hs {
        hello: Hello,
        secret: StaticSecret,
        sh: ServerHello,
    }

    fn hs(signer: &CertSigner, cert: &CapabilityCert) -> Hs {
        let (hello, secret) = client_hello(vec![Tier::Lite], &mut OsRng);
        let (sh, _) =
            respond_with_signer(&hello, cert, signer, vec![], &[Tier::Lite], &mut OsRng).unwrap();
        Hs { hello, secret, sh }
    }

    fn fin(h: &Hs, cert: &CapabilityCert, trust: &TrustStore) -> Result<Session, LiteError> {
        finish(&h.hello, &h.secret, &h.sh, trust, &cert.server_id, &[], NOW)
    }

    /// h recomputed from the messages (LITE, classical).
    fn h_of(h: &Hs) -> [u8; 32] {
        transcript_hash(
            &h.hello,
            h.sh.tier,
            &h.sh.ns,
            &h.sh.epk_s,
            &h.sh.cert,
            &h.sh.tool_records,
            None,
            None,
        )
        .unwrap()
    }

    fn comp_world() -> (CertSigner, CapabilityCert, TrustStore) {
        let srv = comp(2);
        let (cert, trust) = setup(&comp(1), &srv);
        (srv, cert, trust)
    }

    fn with_sig(h: &Hs, sig: &[u8]) -> Hs {
        Hs {
            hello: h.hello.clone(),
            secret: h.secret.clone(),
            sh: ServerHello {
                sig_s: to_hex(sig),
                ..h.sh.clone()
            },
        }
    }

    // ---- AC3 / AC5: v1 bytes unchanged and deterministic ----

    /// All v1 LITE wire bytes for fixed seeds: hello, server hello and one sealed message per
    /// side (the sealed messages pin both session keys).
    fn v1_lite_wire() -> Vec<u8> {
        let w = world();
        let (hello, secret) = client_hello(vec![Tier::Lite], &mut StdRng::seed_from_u64(7));
        let (sh, mut server) = respond(
            &hello,
            &w.cert,
            &w.srv,
            w.records.clone(),
            &[Tier::Lite],
            &mut StdRng::seed_from_u64(8),
        )
        .unwrap();
        let mut client = finish(
            &hello,
            &secret,
            &sh,
            &w.trust,
            &w.cert.server_id,
            &["tools".into()],
            NOW,
        )
        .unwrap();
        let mut out = serde_json::to_vec(&hello).unwrap();
        out.extend(serde_json::to_vec(&sh).unwrap());
        let m = json!({"jsonrpc": "2.0", "id": 1, "method": "ping"});
        out.extend(client.seal(&m, NOW, &mut StdRng::seed_from_u64(9)).unwrap());
        out.extend(
            server
                .seal(&m, NOW, &mut StdRng::seed_from_u64(10))
                .unwrap(),
        );
        out
    }

    // SHA-256 of `v1_lite_wire()`, captured with the same function on main (= the d3c base
    // 5e03df1, identical under crates/) before D3b-proto.
    const GOLDEN_LITE: &str = "7fe4d92e4d1a1e467392e82e8254849c662dc6b687d64414a41b3639aa2f701c";

    #[test]
    fn v1_lite_wire_bytes_match_the_pre_d3b_golden() {
        assert_eq!(to_hex(&sha256(&v1_lite_wire())), GOLDEN_LITE);
    }

    #[test]
    fn v1_lite_wire_bytes_are_identical_across_two_runs_with_one_seed() {
        assert_eq!(v1_lite_wire(), v1_lite_wire());
    }

    #[test]
    fn v1_respond_equals_respond_with_an_ed25519_signer_byte_for_byte() {
        let w = world();
        let (hello, _) = client_hello(vec![Tier::Lite], &mut StdRng::seed_from_u64(3));
        let (a, _) = respond(
            &hello,
            &w.cert,
            &w.srv,
            w.records.clone(),
            &[Tier::Lite],
            &mut StdRng::seed_from_u64(4),
        )
        .unwrap();
        let (b, _) = respond_with_signer(
            &hello,
            &w.cert,
            &ed25519_signer(&w.srv),
            w.records.clone(),
            &[Tier::Lite],
            &mut StdRng::seed_from_u64(4),
        )
        .unwrap();
        assert_eq!(
            serde_json::to_vec(&a).unwrap(),
            serde_json::to_vec(&b).unwrap()
        );
    }

    #[test]
    fn v1_sig_s_equals_the_plain_ed25519_signature_over_typed_h() {
        let w = world();
        let (hello, secret) = client_hello(vec![Tier::Lite], &mut OsRng);
        let (sh, _) = respond(&hello, &w.cert, &w.srv, vec![], &[Tier::Lite], &mut OsRng).unwrap();
        let h = h_of(&Hs {
            hello,
            secret,
            sh: sh.clone(),
        });
        assert_eq!(
            sh.sig_s,
            to_hex(&crypto::sign(&w.srv, &sig_input(&h).unwrap()))
        );
    }

    #[test]
    fn v1_cert_sig_s_of_wrong_length_keeps_the_malformed_length_error() {
        let w = world();
        let (hello, secret) = client_hello(vec![Tier::Lite], &mut OsRng);
        let (sh, _) = respond(&hello, &w.cert, &w.srv, vec![], &[Tier::Lite], &mut OsRng).unwrap();
        let sig = from_hex(&sh.sig_s).unwrap();
        let long = [sig.clone(), vec![0]].concat();
        let comp_len = vec![0u8; COMP_LEN];
        for bad in [&sig[..63], long.as_slice(), &[][..], comp_len.as_slice()] {
            let mut sh2 = sh.clone();
            sh2.sig_s = to_hex(bad);
            let id = &w.cert.server_id;
            let err = finish(&hello, &secret, &sh2, &w.trust, id, &[], NOW).unwrap_err();
            assert_eq!(
                err,
                LiteError::Malformed("sig_s length"),
                "len {}",
                bad.len()
            );
        }
    }

    #[test]
    fn ed25519_signer_under_ed25519_cert_never_draws_from_the_rng() {
        // AC5: the v1 path consumes the same randomness as before the change.
        let w = world();
        let (hello, _) = client_hello(vec![Tier::Lite], &mut OsRng);
        let mut r1 = StdRng::seed_from_u64(5);
        respond(&hello, &w.cert, &w.srv, vec![], &[Tier::Lite], &mut r1).unwrap();
        let mut r2 = StdRng::seed_from_u64(5);
        respond_with_signer(&hello, &w.cert, &ed(2), vec![], &[Tier::Lite], &mut r2).unwrap();
        assert_eq!(r1.next_u64(), r2.next_u64());
    }

    // ---- AC1: sig_s under the cert's key and alg ----

    #[test]
    fn composite_sig_s_verifies_under_cert_verifying_key_over_recomputed_typed_h() {
        let (srv, cert, trust) = comp_world();
        let h = hs(&srv, &cert);
        fin(&h, &cert, &trust).unwrap();
        let sig = from_hex(&h.sh.sig_s).unwrap();
        assert_eq!(sig.len(), COMP_LEN);
        let msg = sig_input(&h_of(&h)).unwrap();
        cert.verifying_key().unwrap().verify(&msg, &sig).unwrap();
        composite::verify(&from_hex(&cert.pk).unwrap(), &msg, &sig).unwrap();
    }

    #[test]
    fn composite_ed25519_half_is_not_a_plain_ed25519_signature_over_typed_h() {
        // A composite key never signs with one of its parts alone (spec-pq §4): the Ed25519
        // half signs M', so it cannot pass as a v1 sig_s under the same Ed25519 key.
        let (srv, cert, _) = comp_world();
        let h = hs(&srv, &cert);
        let sig = from_hex(&h.sh.sig_s).unwrap();
        let pk = from_hex(&cert.pk).unwrap();
        let ed_pk: [u8; 32] = pk[pk.len() - 32..].try_into().unwrap();
        let ed_sig: [u8; 64] = sig[ML_DSA_LEN..].try_into().unwrap();
        let msg = sig_input(&h_of(&h)).unwrap();
        assert!(crypto::verify(&ed_pk, &msg, &ed_sig).is_err());
    }

    #[test]
    fn composite_sig_s_by_another_composite_key_is_bad_signature() {
        let (_, cert, trust) = comp_world();
        let h = hs(&comp(7), &cert);
        assert_eq!(
            fin(&h, &cert, &trust).unwrap_err(),
            LiteError::Core(CE::BadSignature)
        );
    }

    #[test]
    fn composite_sig_s_replayed_from_another_session_is_bad_signature() {
        let (srv, cert, trust) = comp_world();
        let (a, b) = (hs(&srv, &cert), hs(&srv, &cert));
        let replay = with_sig(&b, &from_hex(&a.sh.sig_s).unwrap());
        assert_eq!(
            fin(&replay, &cert, &trust).unwrap_err(),
            LiteError::Core(CE::BadSignature)
        );
    }

    // ---- AC2: composite lengths and halves ----

    #[test]
    fn composite_sig_s_wrong_lengths_and_lone_halves_are_bad_signature() {
        let (srv, cert, trust) = comp_world();
        let h = hs(&srv, &cert);
        let sig = from_hex(&h.sh.sig_s).unwrap();
        let (mldsa, edh) = sig.split_at(ML_DSA_LEN);
        let cases: Vec<(&str, Vec<u8>)> = vec![
            ("ml-dsa half only", mldsa.to_vec()),
            ("one byte short", sig[..COMP_LEN - 1].to_vec()),
            ("one byte long", [&sig[..], &[0]].concat()),
            ("doubled", [&sig[..], &sig[..]].concat()),
            ("ed25519 half twice", [edh, edh].concat()),
            ("halves swapped", [edh, mldsa].concat()),
            (
                "zeroed ml-dsa half",
                [&vec![0; ML_DSA_LEN][..], edh].concat(),
            ),
            ("zeroed ed25519 half", [mldsa, &[0; 64][..]].concat()),
        ];
        for (what, bad) in cases {
            let err = fin(&with_sig(&h, &bad), &cert, &trust).unwrap_err();
            assert_eq!(err, LiteError::Core(CE::BadSignature), "{what}");
        }
    }

    #[test]
    fn composite_sig_s_with_one_bit_flipped_in_either_half_is_bad_signature() {
        let (srv, cert, trust) = comp_world();
        let h = hs(&srv, &cert);
        let sig = from_hex(&h.sh.sig_s).unwrap();
        for i in [0, ML_DSA_LEN - 1, ML_DSA_LEN, COMP_LEN - 1] {
            let mut bad = sig.clone();
            bad[i] ^= 1;
            let err = fin(&with_sig(&h, &bad), &cert, &trust).unwrap_err();
            assert_eq!(err, LiteError::Core(CE::BadSignature), "byte {i}");
        }
    }

    #[test]
    fn composite_sig_s_mixing_halves_of_two_valid_sessions_is_bad_signature() {
        let (srv, cert, trust) = comp_world();
        let (a, b) = (hs(&srv, &cert), hs(&srv, &cert));
        let (sa, sb) = (
            from_hex(&a.sh.sig_s).unwrap(),
            from_hex(&b.sh.sig_s).unwrap(),
        );
        for mixed in [
            [&sb[..ML_DSA_LEN], &sa[ML_DSA_LEN..]].concat(),
            [&sa[..ML_DSA_LEN], &sb[ML_DSA_LEN..]].concat(),
        ] {
            let err = fin(&with_sig(&a, &mixed), &cert, &trust).unwrap_err();
            assert_eq!(err, LiteError::Core(CE::BadSignature));
        }
    }

    #[test]
    fn composite_cert_sig_s_odd_or_non_hex_is_an_error_not_a_panic() {
        let (srv, cert, trust) = comp_world();
        let h = hs(&srv, &cert);
        for bad in ["0", "zz", "ABCD", &h.sh.sig_s[1..]] {
            let mut h2 = with_sig(&h, &[]);
            h2.sh.sig_s = bad.to_string();
            assert!(fin(&h2, &cert, &trust).is_err(), "{bad:.8}");
        }
    }

    // ---- AC4: a signer whose alg differs from the cert's ----

    #[test]
    fn composite_cert_with_an_ed25519_signer_of_its_own_ed25519_half_is_refused() {
        // The signer is the very Ed25519 component of the composite cert key: still refused.
        let ed_half = SigningKey::from_bytes(&[2; 32]);
        let (_, cert, trust) = comp_world();
        let h = hs(&CertSigner::Ed25519(Box::new(ed_half)), &cert);
        assert_eq!(
            fin(&h, &cert, &trust).unwrap_err(),
            LiteError::Core(CE::BadSignature)
        );
    }

    // ---- full PQ (LITE tier): hybrid KEM + composite cert ----

    #[test]
    fn hybrid_kem_with_composite_cert_round_trips_and_sig_s_covers_kem_ct() {
        let (srv, cert, trust) = comp_world();
        let (hello, secret, seed) = client_hello_hybrid(vec![Tier::Lite], &mut OsRng);
        let (sh, mut server) =
            respond_with_signer(&hello, &cert, &srv, vec![], &[Tier::Lite], &mut OsRng).unwrap();
        assert!(sh.ct.is_some());
        let id = &cert.server_id;
        let mut client =
            finish_with_kem(&hello, &secret, Some(&seed), &sh, &trust, id, &[], NOW).unwrap();
        assert_eq!(client.k_send(), server.k_recv());
        assert_eq!(client.k_recv(), server.k_send());
        let m = json!({"jsonrpc": "2.0", "id": 1, "method": "ping"});
        let sealed = client.seal(&m, NOW, &mut OsRng).unwrap();
        assert_eq!(server.open(&sealed, NOW).unwrap()["method"], "ping");
        // a valid composite signature over the classical h (no kem/ct) of this session fails
        let h_classical = transcript_hash(
            &hello,
            sh.tier,
            &sh.ns,
            &sh.epk_s,
            &sh.cert,
            &sh.tool_records,
            None,
            None,
        )
        .unwrap();
        let mut sh2 = sh.clone();
        sh2.sig_s = to_hex(
            &srv.sign(&sig_input(&h_classical).unwrap(), &mut OsRng)
                .unwrap(),
        );
        let err = finish_with_kem(&hello, &secret, Some(&seed), &sh2, &trust, id, &[], NOW);
        assert_eq!(err.unwrap_err(), LiteError::Core(CE::BadSignature));
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(32))]

        // AC2: any sig_s hex of any length under a composite cert is an error, never a panic.
        #[test]
        fn finish_never_panics_on_random_sig_s_under_a_composite_cert(
            bytes in prop::collection::vec(any::<u8>(), 0..(2 * COMP_LEN)),
            odd in any::<bool>(),
        ) {
            let (srv, cert, trust) = comp_world();
            let h = hs(&srv, &cert);
            let mut h2 = with_sig(&h, &bytes);
            if odd {
                h2.sh.sig_s.push('a');
            }
            prop_assert!(fin(&h2, &cert, &trust).is_err());
        }

        // Same for an Ed25519 cert reached through respond_with_signer.
        #[test]
        fn finish_never_panics_on_random_sig_s_under_an_ed25519_cert(
            bytes in prop::collection::vec(any::<u8>(), 0..(2 * COMP_LEN)),
        ) {
            let srv = ed(2);
            let (cert, trust) = setup(&comp(1), &srv);
            let h = hs(&srv, &cert);
            prop_assert!(fin(&with_sig(&h, &bytes), &cert, &trust).is_err());
        }
    }
}
