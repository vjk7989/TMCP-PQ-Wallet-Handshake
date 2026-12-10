//! Signed certificates and the client trust store.

#[cfg(test)]
use crate::canon::id_of;
use crate::canon::{
    canon, from_hex, id_of_bytes, sha256, to_hex, typed_bytes, TAG_CAP, TAG_DELEG, TAG_ID, TAG_TOOL,
};
use crate::composite;
use crate::crypto::{self, SigningKey};
use crate::error::{Error, Result};
use crate::wallet::Account;
use rand::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize};
#[cfg(test)]
use serde_json::json;
use serde_json::Value;
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilityCert {
    pub server_id: String,
    pub pk: String,
    pub capabilities: Vec<String>,
    pub issuer: String,
    pub issued_at: u64,
    pub expires_at: u64,
    /// Signature algorithm of `pk` (spec-pq §4): absent or `ed25519`, or `mldsa65-ed25519`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alg: Option<String>,
    pub sig: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum IdentityKind {
    User,
    Agent,
    Tool,
    Server,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityCert {
    pub id: String,
    pub kind: IdentityKind,
    pub pk: String,
    pub registry: String,
    pub issued_at: u64,
    pub expires_at: u64,
    /// Signature algorithm of `pk` (spec-pq §4): absent or `ed25519`, or `mldsa65-ed25519`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alg: Option<String>,
    /// CAIP-10 wallet account of a user (spec-pq §5.1); checked with `Account::parse`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wallet: Option<String>,
    pub sig: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OutputLevel {
    Public,
    Internal,
    Secret,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Risk {
    Low,
    Medium,
    High,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolRecord {
    pub server_id: String,
    pub name: String,
    pub version: String,
    pub def_hash: String,
    pub output_level: OutputLevel,
    pub risk: Risk,
    pub sig: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationToken {
    pub from: String,
    pub to: String,
    pub scope: Vec<String>,
    pub exp: u64,
    pub sig: String,
}

/// The bytes a record's signature covers (see [`typed_bytes`]).
fn body<T: Serialize>(t: &T, tag: &str) -> Result<Vec<u8>> {
    typed_bytes(
        &serde_json::to_value(t).map_err(|e| Error::Json(e.to_string()))?,
        tag,
    )
}

/// Name of the v1 algorithm (the default when `alg` is absent).
pub const ALG_ED25519: &str = "ed25519";
/// Name of the composite ML-DSA-65 + Ed25519 algorithm (spec-pq §4).
pub const ALG_COMPOSITE: &str = "mldsa65-ed25519";

/// A signature algorithm for cert keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Alg {
    Ed25519,
    Composite,
}

impl Alg {
    /// `None` and `ed25519` are v1; `mldsa65-ed25519` is the composite.
    ///
    /// # Errors
    /// [`Error::BadAlg`] for any other name.
    pub fn parse(name: Option<&str>) -> Result<Self> {
        match name {
            None | Some(ALG_ED25519) => Ok(Self::Ed25519),
            Some(ALG_COMPOSITE) => Ok(Self::Composite),
            Some(_) => Err(Error::BadAlg),
        }
    }

    fn public_key_len(self) -> usize {
        match self {
            Self::Ed25519 => 32,
            Self::Composite => composite::PUBLIC_KEY_LEN,
        }
    }
}

/// A public key with its algorithm.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyingKey {
    alg: Alg,
    bytes: Vec<u8>,
}

impl VerifyingKey {
    /// # Errors
    /// [`Error::BadKey`] if `bytes` has the wrong length for `alg`.
    pub fn new(alg: Alg, bytes: &[u8]) -> Result<Self> {
        if bytes.len() != alg.public_key_len() {
            return Err(Error::BadKey);
        }
        Ok(Self {
            alg,
            bytes: bytes.to_vec(),
        })
    }

    pub(crate) fn ed25519(pk: [u8; 32]) -> Self {
        Self {
            alg: Alg::Ed25519,
            bytes: pk.to_vec(),
        }
    }

    /// Whether the two keys share a component key: the same Ed25519 key (the whole key or the
    /// Ed25519 half of a composite), or the same ML-DSA half when both are composite. RFC 10073
    /// (sections 3.1 and 5.3) forbids reusing a component key in another key.
    pub fn shares_component(&self, other: &Self) -> bool {
        const ED: usize = 32;
        let ed = |k: &Self| k.bytes[k.bytes.len() - ED..].to_vec();
        let mldsa_shared = self.alg == Alg::Composite
            && other.alg == Alg::Composite
            && self.bytes[..self.bytes.len() - ED] == other.bytes[..other.bytes.len() - ED];
        ed(self) == ed(other) || mldsa_shared
    }

    pub fn alg(&self) -> Alg {
        self.alg
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Verify `sig` over `msg` with this key's algorithm.
    ///
    /// # Errors
    /// [`Error::BadSignature`] (also for a wrong-length signature), [`Error::BadKey`].
    pub fn verify(&self, msg: &[u8], sig: &[u8]) -> Result<()> {
        match self.alg {
            Alg::Ed25519 => {
                let sig: &[u8; 64] = sig.try_into().map_err(|_| Error::BadSignature)?;
                let pk: &[u8; 32] = self
                    .bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| Error::BadKey)?;
                crypto::verify(pk, msg, sig)
            }
            Alg::Composite => composite::verify(&self.bytes, msg, sig),
        }
    }
}

/// A private cert key of either algorithm.
pub enum CertSigner {
    Ed25519(Box<SigningKey>),
    Composite(Box<composite::SigningKey>),
}

impl CertSigner {
    pub fn alg(&self) -> Alg {
        match self {
            Self::Ed25519(_) => Alg::Ed25519,
            Self::Composite(_) => Alg::Composite,
        }
    }

    /// The public key bytes (32 for Ed25519, 1984 for the composite).
    pub fn public_key_bytes(&self) -> Vec<u8> {
        match self {
            Self::Ed25519(sk) => sk.verifying_key().to_bytes().to_vec(),
            Self::Composite(sk) => sk.public_key().to_vec(),
        }
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        VerifyingKey {
            alg: self.alg(),
            bytes: self.public_key_bytes(),
        }
    }

    /// Sign `msg` with this key's algorithm. `rng` is used only by the composite.
    ///
    /// # Errors
    /// [`Error::BadSignature`] if composite signing gives up (see [`composite::SigningKey::sign`]).
    pub fn sign<R: RngCore + CryptoRng>(&self, msg: &[u8], rng: &mut R) -> Result<Vec<u8>> {
        match self {
            Self::Ed25519(sk) => Ok(crypto::sign(sk, msg).to_vec()),
            Self::Composite(sk) => Ok(sk.sign(msg, rng)?.to_vec()),
        }
    }
}

fn sign_body_with<T: Serialize, R: RngCore + CryptoRng>(
    t: &T,
    tag: &str,
    signer: &CertSigner,
    rng: &mut R,
) -> Result<String> {
    Ok(to_hex(&signer.sign(&body(t, tag)?, rng)?))
}

fn verify_body_with<T: Serialize>(t: &T, tag: &str, sig: &str, key: &VerifyingKey) -> Result<()> {
    key.verify(&body(t, tag)?, &from_hex(sig)?)
}

/// The key of a cert: `alg` (absent = v1) and hex `pk`.
fn cert_key(alg: Option<&str>, pk: &str) -> Result<VerifyingKey> {
    VerifyingKey::new(Alg::parse(alg)?, &from_hex(pk)?)
}

fn sign_body<T: Serialize>(t: &T, tag: &str, sk: &SigningKey) -> Result<String> {
    Ok(to_hex(&crypto::sign(sk, &body(t, tag)?)))
}

fn verify_body<T: Serialize>(t: &T, tag: &str, sig: &str, pk: &[u8; 32]) -> Result<()> {
    verify_body_with(t, tag, sig, &VerifyingKey::ed25519(*pk))
}

impl CapabilityCert {
    /// Sign in place (sets `sig`).
    ///
    /// # Errors
    /// Never fails for these record types (the error path is serialization, see
    /// [`typed_bytes`]).
    pub fn sign(&mut self, sk: &SigningKey) -> Result<()> {
        self.sig = sign_body(self, TAG_CAP, sk)?;
        Ok(())
    }
    /// Verify `sig` under `issuer_pk` (see [`crypto::verify`]).
    ///
    /// # Errors
    /// [`Error::BadSignature`] (also for a wrong-length or tampered signature), [`Error::BadKey`],
    /// [`Error::Hex`].
    pub fn verify(&self, issuer_pk: &[u8; 32]) -> Result<()> {
        verify_body(self, TAG_CAP, &self.sig, issuer_pk)
    }
    /// Sign in place with `signer`'s algorithm (sets `sig`).
    ///
    /// # Errors
    /// Only a composite signing failure (see [`CertSigner::sign`]).
    pub fn sign_with<R: RngCore + CryptoRng>(
        &mut self,
        signer: &CertSigner,
        rng: &mut R,
    ) -> Result<()> {
        self.sig = sign_body_with(self, TAG_CAP, signer, rng)?;
        Ok(())
    }
    /// Verify `sig` under `key`, whatever its algorithm.
    ///
    /// # Errors
    /// As [`VerifyingKey::verify`], plus [`Error::Hex`].
    pub fn verify_with(&self, key: &VerifyingKey) -> Result<()> {
        verify_body_with(self, TAG_CAP, &self.sig, key)
    }
    /// The key in `pk`, with the algorithm in `alg`.
    ///
    /// # Errors
    /// [`Error::BadAlg`], [`Error::Hex`], [`Error::BadKey`] (wrong length for the algorithm).
    pub fn verifying_key(&self) -> Result<VerifyingKey> {
        cert_key(self.alg.as_deref(), &self.pk)
    }
}

impl IdentityCert {
    /// Sign in place (sets `sig`).
    ///
    /// # Errors
    /// Never fails for these record types (the error path is serialization, see
    /// [`typed_bytes`]).
    pub fn sign(&mut self, sk: &SigningKey) -> Result<()> {
        self.sig = sign_body(self, TAG_ID, sk)?;
        Ok(())
    }
    /// Verify `sig` under `registry_pk` (see [`crypto::verify`]).
    ///
    /// # Errors
    /// [`Error::BadSignature`] (also for a wrong-length or tampered signature), [`Error::BadKey`],
    /// [`Error::Hex`].
    pub fn verify(&self, registry_pk: &[u8; 32]) -> Result<()> {
        verify_body(self, TAG_ID, &self.sig, registry_pk)
    }
    /// Sign in place with `signer`'s algorithm (sets `sig`).
    ///
    /// # Errors
    /// Only a composite signing failure (see [`CertSigner::sign`]).
    pub fn sign_with<R: RngCore + CryptoRng>(
        &mut self,
        signer: &CertSigner,
        rng: &mut R,
    ) -> Result<()> {
        self.sig = sign_body_with(self, TAG_ID, signer, rng)?;
        Ok(())
    }
    /// Verify `sig` under `key`, whatever its algorithm.
    ///
    /// # Errors
    /// As [`VerifyingKey::verify`], plus [`Error::Hex`].
    pub fn verify_with(&self, key: &VerifyingKey) -> Result<()> {
        verify_body_with(self, TAG_ID, &self.sig, key)
    }
    /// The key in `pk`, with the algorithm in `alg`.
    ///
    /// # Errors
    /// [`Error::BadAlg`], [`Error::Hex`], [`Error::BadKey`] (wrong length for the algorithm).
    pub fn verifying_key(&self) -> Result<VerifyingKey> {
        cert_key(self.alg.as_deref(), &self.pk)
    }
}

impl ToolRecord {
    /// Sign in place (sets `sig`).
    ///
    /// # Errors
    /// Never fails for these record types (the error path is serialization, see
    /// [`typed_bytes`]).
    pub fn sign(&mut self, sk: &SigningKey) -> Result<()> {
        self.sig = sign_body(self, TAG_TOOL, sk)?;
        Ok(())
    }
    /// Verify `sig` under `server_pk` (see [`crypto::verify`]).
    ///
    /// # Errors
    /// [`Error::BadSignature`] (also for a wrong-length or tampered signature), [`Error::BadKey`],
    /// [`Error::Hex`].
    pub fn verify(&self, server_pk: &[u8; 32]) -> Result<()> {
        verify_body(self, TAG_TOOL, &self.sig, server_pk)
    }
    /// Sign in place with `signer`'s algorithm (sets `sig`).
    ///
    /// # Errors
    /// Only a composite signing failure (see [`CertSigner::sign`]).
    pub fn sign_with<R: RngCore + CryptoRng>(
        &mut self,
        signer: &CertSigner,
        rng: &mut R,
    ) -> Result<()> {
        self.sig = sign_body_with(self, TAG_TOOL, signer, rng)?;
        Ok(())
    }
    /// Verify `sig` under `key`, whatever its algorithm.
    ///
    /// # Errors
    /// As [`VerifyingKey::verify`], plus [`Error::Hex`].
    pub fn verify_with(&self, key: &VerifyingKey) -> Result<()> {
        verify_body_with(self, TAG_TOOL, &self.sig, key)
    }
}

impl ToolRecord {
    /// Verify against the key of the (already checked) capability cert of the server this
    /// record names.
    ///
    /// # Errors
    /// [`Error::BadSignature`] (or a key error) if the signature does not verify under
    /// `cert.pk` under `cert.alg`, [`Error::ServerMismatch`] if the record names another server.
    pub fn check_signed_by(&self, cert: &CapabilityCert) -> Result<()> {
        self.verify_with(&cert.verifying_key()?)?;
        if self.server_id != cert.server_id {
            return Err(Error::ServerMismatch);
        }
        Ok(())
    }
}

impl DelegationToken {
    /// Sign in place (sets `sig`).
    ///
    /// # Errors
    /// Never fails for these record types (the error path is serialization, see
    /// [`typed_bytes`]).
    pub fn sign(&mut self, sk: &SigningKey) -> Result<()> {
        self.sig = sign_body(self, TAG_DELEG, sk)?;
        Ok(())
    }
    /// Verify `sig` under `from_pk` (see [`crypto::verify`]).
    ///
    /// # Errors
    /// [`Error::BadSignature`] (also for a wrong-length or tampered signature), [`Error::BadKey`],
    /// [`Error::Hex`].
    pub fn verify(&self, from_pk: &[u8; 32]) -> Result<()> {
        verify_body(self, TAG_DELEG, &self.sig, from_pk)
    }
    /// Sign in place with `signer`'s algorithm (sets `sig`).
    ///
    /// # Errors
    /// Only a composite signing failure (see [`CertSigner::sign`]).
    pub fn sign_with<R: RngCore + CryptoRng>(
        &mut self,
        signer: &CertSigner,
        rng: &mut R,
    ) -> Result<()> {
        self.sig = sign_body_with(self, TAG_DELEG, signer, rng)?;
        Ok(())
    }
    /// Verify `sig` under `key`, whatever its algorithm.
    ///
    /// # Errors
    /// As [`VerifyingKey::verify`], plus [`Error::Hex`].
    pub fn verify_with(&self, key: &VerifyingKey) -> Result<()> {
        verify_body_with(self, TAG_DELEG, &self.sig, key)
    }
}

/// hex(H(canon(tool))) over the whole tool object.
///
/// # Errors
/// A [`canon`] error (e.g. a float anywhere in `tool`).
pub fn def_hash_of(tool: &Value) -> Result<String> {
    Ok(to_hex(&sha256(&canon(tool)?)))
}

/// Test shorthand: the hash of `{name, description, inputSchema}`.
#[cfg(test)]
fn def_hash3(name: &str, description: &str, input_schema: &Value) -> Result<String> {
    def_hash_of(&json!({"name": name, "description": description, "inputSchema": input_schema}))
}

/// Capability-issuer roots and identity-registry roots (several of each allowed: federation)
/// and one revoked-subject set.
#[derive(Debug, Default)]
pub struct TrustStore {
    issuers: HashMap<String, VerifyingKey>,
    registries: HashMap<String, VerifyingKey>,
    revoked: HashSet<String>,
}

impl TrustStore {
    /// An empty store: trusts nothing.
    pub fn new() -> Self {
        Self::default()
    }

    /// Trust `pk` as capability issuer `name` (replaces an earlier key of that name).
    pub fn add_issuer(&mut self, name: &str, pk: [u8; 32]) {
        self.add_issuer_key(name, VerifyingKey::ed25519(pk));
    }

    /// As [`Self::add_issuer`] for a key of any algorithm (it signs certs with that algorithm).
    pub fn add_issuer_key(&mut self, name: &str, key: VerifyingKey) {
        self.issuers.insert(name.to_string(), key);
    }

    /// Identity-registry roots. Separate from capability-cert issuers: an issuer key cannot
    /// mint identity certs and a registry key cannot mint capability certs.
    pub fn add_registry(&mut self, name: &str, pk: [u8; 32]) {
        self.add_registry_key(name, VerifyingKey::ed25519(pk));
    }

    /// As [`Self::add_registry`] for a key of any algorithm.
    pub fn add_registry_key(&mut self, name: &str, key: VerifyingKey) {
        self.registries.insert(name.to_string(), key);
    }

    /// Mark subject `id` revoked.
    pub fn revoke(&mut self, id: &str) {
        self.revoked.insert(id.to_string());
    }

    /// Whether `id` was revoked.
    pub fn is_revoked(&self, id: &str) -> bool {
        self.revoked.contains(id)
    }

    fn check_window(issued_at: u64, expires_at: u64, now: u64) -> Result<()> {
        if now >= expires_at {
            return Err(Error::Expired);
        }
        if issued_at > now {
            return Err(Error::NotYetValid);
        }
        Ok(())
    }

    /// Check a capability cert at time `now`. Checks run in this order and the first failure
    /// is returned: issuer known, self-signed heuristic (this step parses the subject `pk`, so a
    /// malformed one reports [`Error::Hex`] or [`Error::BadKey`] before the signature is
    /// checked), signature, id binding, validity window (`Expired` before `NotYetValid`),
    /// revocation.
    ///
    /// # Errors
    /// The matching [`Error`] variant for the failed check.
    pub fn check_capability_cert(&self, c: &CapabilityCert, now: u64) -> Result<()> {
        let ipk = self.issuers.get(&c.issuer).ok_or(Error::UnknownIssuer)?;
        // Heuristic: catches a cert signed by its own key, or whose issuer name is its own id.
        // A subject that shares a component key with the issuer key is also refused (RFC 10073
        // forbids component-key reuse). It cannot detect a self-signed cert under another issuer name (that key would have
        // to be in the store, i.e. trusted by configuration).
        let pk = c.verifying_key()?;
        if pk.shares_component(ipk) || c.issuer == c.server_id {
            return Err(Error::SelfSigned);
        }
        c.verify_with(ipk)?;
        if c.server_id != id_of_bytes(&pk.bytes) {
            return Err(Error::IdMismatch);
        }
        Self::check_window(c.issued_at, c.expires_at, now)?;
        if self.is_revoked(&c.server_id) {
            return Err(Error::Revoked);
        }
        Ok(())
    }

    /// Check an identity cert at time `now`; same order as [`Self::check_capability_cert`].
    ///
    /// # Errors
    /// The matching [`Error`] variant for the failed check.
    pub fn check_identity_cert(&self, c: &IdentityCert, now: u64) -> Result<()> {
        let rpk = self
            .registries
            .get(&c.registry)
            .ok_or(Error::UnknownIssuer)?;
        let pk = c.verifying_key()?;
        // Same heuristic as in `check_capability_cert`.
        if pk.shares_component(rpk) || c.registry == c.id {
            return Err(Error::SelfSigned);
        }
        c.verify_with(rpk)?;
        if c.id != id_of_bytes(&pk.bytes) {
            return Err(Error::IdMismatch);
        }
        if let Some(w) = &c.wallet {
            Account::parse(w)?;
        }
        Self::check_window(c.issued_at, c.expires_at, now)?;
        if self.is_revoked(&c.id) {
            return Err(Error::Revoked);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }
    fn pk(sk: &SigningKey) -> [u8; 32] {
        sk.verifying_key().to_bytes()
    }

    fn setup() -> (TrustStore, SigningKey, SigningKey) {
        let (ca, srv) = (key(1), key(2));
        let mut ts = TrustStore::new();
        ts.add_issuer("ca", pk(&ca));
        ts.add_registry("ca", pk(&ca));
        (ts, ca, srv)
    }

    fn cap(ca: &SigningKey, srv: &SigningKey) -> CapabilityCert {
        let mut c = CapabilityCert {
            server_id: id_of(&pk(srv)),
            pk: to_hex(&pk(srv)),
            capabilities: vec!["tools".into()],
            issuer: "ca".into(),
            issued_at: 100,
            expires_at: 200,
            alg: None,
            sig: String::new(),
        };
        c.sign(ca).unwrap();
        c
    }

    #[test]
    fn capability_ok_and_empty_capabilities() {
        let (ts, ca, srv) = setup();
        let mut c = cap(&ca, &srv);
        assert!(ts.check_capability_cert(&c, 150).is_ok());
        c.capabilities.clear();
        c.sign(&ca).unwrap();
        assert!(ts.check_capability_cert(&c, 150).is_ok());
    }

    #[test]
    fn capability_unknown_issuer() {
        let (ts, ca, srv) = setup();
        let mut c = cap(&ca, &srv);
        c.issuer = "other".into();
        c.sign(&ca).unwrap();
        assert_eq!(ts.check_capability_cert(&c, 150), Err(Error::UnknownIssuer));
    }

    #[test]
    fn capability_tampered_and_wrong_key() {
        let (ts, ca, srv) = setup();
        let mut c = cap(&ca, &srv);
        c.capabilities.push("admin".into());
        assert_eq!(ts.check_capability_cert(&c, 150), Err(Error::BadSignature));
        let mut d = cap(&ca, &srv);
        d.sign(&srv).unwrap();
        assert_eq!(ts.check_capability_cert(&d, 150), Err(Error::BadSignature));
        let mut e = cap(&ca, &srv);
        e.sig = "zz".into();
        assert!(ts.check_capability_cert(&e, 150).is_err());
    }

    #[test]
    fn capability_self_signed() {
        let (mut ts, _ca, srv) = setup();
        ts.add_issuer("me", pk(&srv));
        let mut c = cap(&srv, &srv);
        c.issuer = "me".into();
        c.sign(&srv).unwrap();
        assert_eq!(ts.check_capability_cert(&c, 150), Err(Error::SelfSigned));
        // issuer name equal to server id
        let mut ts2 = TrustStore::new();
        let other = key(9);
        let mut c2 = cap(&other, &srv);
        ts2.add_issuer(&c2.server_id, pk(&other));
        c2.issuer = c2.server_id.clone();
        c2.sign(&other).unwrap();
        assert_eq!(ts2.check_capability_cert(&c2, 150), Err(Error::SelfSigned));
    }

    #[test]
    fn capability_expiry_boundaries() {
        let (ts, ca, srv) = setup();
        let c = cap(&ca, &srv);
        assert!(ts.check_capability_cert(&c, 199).is_ok());
        assert_eq!(ts.check_capability_cert(&c, 200), Err(Error::Expired));
        assert_eq!(ts.check_capability_cert(&c, 201), Err(Error::Expired));
        assert!(ts.check_capability_cert(&c, 100).is_ok());
        assert_eq!(ts.check_capability_cert(&c, 99), Err(Error::NotYetValid));
    }

    #[test]
    fn capability_revoked() {
        let (mut ts, ca, srv) = setup();
        let c = cap(&ca, &srv);
        assert!(!ts.is_revoked(&c.server_id));
        ts.revoke(&c.server_id);
        assert!(ts.is_revoked(&c.server_id));
        assert_eq!(ts.check_capability_cert(&c, 150), Err(Error::Revoked));
    }

    #[test]
    fn federation_two_issuers() {
        let (mut ts, ca, srv) = setup();
        let ca2 = key(3);
        ts.add_issuer("ca2", pk(&ca2));
        let mut c = cap(&ca, &srv);
        c.issuer = "ca2".into();
        c.sign(&ca2).unwrap();
        assert!(ts.check_capability_cert(&c, 150).is_ok());
        assert!(ts.check_capability_cert(&cap(&ca, &srv), 150).is_ok());
    }

    fn ident(reg: &SigningKey, user: &SigningKey) -> IdentityCert {
        let mut c = IdentityCert {
            id: id_of(&pk(user)),
            kind: IdentityKind::Agent,
            pk: to_hex(&pk(user)),
            registry: "ca".into(),
            issued_at: 10,
            expires_at: 20,
            alg: None,
            wallet: None,
            sig: String::new(),
        };
        c.sign(reg).unwrap();
        c
    }

    #[test]
    fn identity_wallet_is_checked_with_caip10_and_stays_out_of_v1_bytes() {
        let (ts, ca, user) = setup();
        let plain = ident(&ca, &user);
        assert!(!serde_json::to_string(&plain).unwrap().contains("wallet"));
        let w = "eip155:1:0xAbCdEf0123456789abcdef0123456789ABCDEF01";
        let mut c = ident(&ca, &user);
        c.wallet = Some(w.into());
        c.sign(&ca).unwrap();
        assert!(ts.check_identity_cert(&c, 15).is_ok());
        assert_ne!(c.sig, plain.sig);
        for bad in [
            "",
            "eip155:1",
            "cosmos:1:abc",
            "eip155:1:0x12",
            "solana:x:1111",
        ] {
            let mut c = ident(&ca, &user);
            c.wallet = Some(bad.into());
            c.sign(&ca).unwrap();
            assert_eq!(
                ts.check_identity_cert(&c, 15),
                Err(Error::UnsupportedChain),
                "{bad}"
            );
        }
        let v = serde_json::to_value(&c).unwrap();
        assert_eq!(serde_json::from_value::<IdentityCert>(v).unwrap(), c);
    }

    /// D7a / AC1: `wallet` is covered by the signature.
    #[test]
    fn identity_wallet_tamper_breaks_sig_and_is_checked_after_it() {
        let (ts, ca, user) = setup();
        let w = "eip155:1:0xabcdef0123456789abcdef0123456789abcdef01";
        let mut c = ident(&ca, &user);
        c.wallet = Some(w.into());
        c.sign(&ca).unwrap();
        assert!(ts.check_identity_cert(&c, 15).is_ok());
        let upper = "eip155:1:0xABCDEF0123456789ABCDEF0123456789ABCDEF01";
        let other = "eip155:137:0xabcdef0123456789abcdef0123456789abcdef01";
        for t in [Some(upper), Some(other), Some(""), Some("junk"), None] {
            let mut bad = c.clone();
            bad.wallet = t.map(Into::into);
            assert_eq!(
                ts.check_identity_cert(&bad, 15),
                Err(Error::BadSignature),
                "{t:?}"
            );
        }
        // adding a wallet to a signed v1 cert breaks it too
        let mut added = ident(&ca, &user);
        added.wallet = Some(w.into());
        assert_eq!(ts.check_identity_cert(&added, 15), Err(Error::BadSignature));
        // a bad wallet is reported before the validity window
        let mut late = ident(&ca, &user);
        late.wallet = Some("cosmos:1:abc".into());
        late.sign(&ca).unwrap();
        assert_eq!(
            ts.check_identity_cert(&late, 99),
            Err(Error::UnsupportedChain)
        );
    }

    /// D7a / AC1: absent `wallet` gives the v1 bytes: a v1 JSON cert (no member) and one with
    /// `"wallet": null` verify with the very same signature as the struct with `None`.
    #[test]
    fn identity_absent_wallet_is_byte_identical_to_v1() {
        let (ts, ca, user) = setup();
        let c = ident(&ca, &user);
        let v1 = json!({
            "id": c.id, "kind": "agent", "pk": c.pk, "registry": "ca",
            "issued_at": 10, "expires_at": 20, "sig": c.sig,
        });
        let parsed: IdentityCert = serde_json::from_value(v1.clone()).unwrap();
        assert_eq!(parsed, c);
        assert_eq!(serde_json::to_value(&parsed).unwrap(), v1);
        assert!(ts.check_identity_cert(&parsed, 15).is_ok());
        let mut with_null = v1.clone();
        with_null["wallet"] = Value::Null;
        let parsed: IdentityCert = serde_json::from_value(with_null).unwrap();
        assert_eq!(parsed.wallet, None);
        assert!(ts.check_identity_cert(&parsed, 15).is_ok());
        assert_eq!(body(&parsed, TAG_ID).unwrap(), body(&c, TAG_ID).unwrap());
        // a wallet changes the signed bytes
        let mut w = c.clone();
        w.wallet = Some("eip155:1:0xabcdef0123456789abcdef0123456789abcdef01".into());
        assert_ne!(body(&w, TAG_ID).unwrap(), body(&c, TAG_ID).unwrap());
    }

    /// D7a / AC1: only `eip155` and `solana` are accepted; boundary forms of each.
    #[test]
    fn identity_wallet_namespace_and_form_boundaries() {
        let (ts, ca, user) = setup();
        let sol = bs58::encode(pk(&user)).into_string();
        let ok = [
            "eip155:1:0xabcdef0123456789abcdef0123456789abcdef01".to_string(),
            "eip155:1:0xABCDEF0123456789ABCDEF0123456789ABCDEF01".to_string(),
            "eip155:18446744073709551615:0x0000000000000000000000000000000000000000".to_string(),
            format!("solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp:{sol}"),
        ];
        let bad = [
            "eip155:0:0xabcdef0123456789abcdef0123456789abcdef01".to_string(),
            "eip155:01:0xabcdef0123456789abcdef0123456789abcdef01".to_string(),
            "eip155:18446744073709551616:0xabcdef0123456789abcdef0123456789abcdef01".to_string(),
            "eip155:1:0xabcdef0123456789abcdef0123456789abcdef0".to_string(),
            "eip155:1:0xabcdef0123456789abcdef0123456789abcdef012".to_string(),
            "eip155:1:abcdef0123456789abcdef0123456789abcdef0123".to_string(),
            "eip155:1:0xgbcdef0123456789abcdef0123456789abcdef01".to_string(),
            "EIP155:1:0xabcdef0123456789abcdef0123456789abcdef01".to_string(),
            "eip155:1:0xabcdef0123456789abcdef0123456789abcdef01:x".to_string(),
            "bip122:000000000019d6689c085ae165831e93:128Lkh3S7CkDTBZ8W7BbpsN3YYizJMp8p6"
                .to_string(),
            format!("solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp:{}", &sol[1..]),
            format!("solana::{sol}"),
            "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp:0OIl".to_string(),
            "eip155:1:0x\u{0661}bcdef0123456789abcdef0123456789abcde".to_string(),
        ];
        for (w, want) in ok
            .iter()
            .map(|w| (w, Ok(())))
            .chain(bad.iter().map(|w| (w, Err(Error::UnsupportedChain))))
        {
            let mut c = ident(&ca, &user);
            c.wallet = Some(w.clone());
            c.sign(&ca).unwrap();
            assert_eq!(ts.check_identity_cert(&c, 15), want, "{w}");
        }
    }

    #[test]
    fn identity_checks() {
        let (mut ts, ca, user) = setup();
        let c = ident(&ca, &user);
        assert!(ts.check_identity_cert(&c, 15).is_ok());
        assert_eq!(ts.check_identity_cert(&c, 20), Err(Error::Expired));
        assert_eq!(ts.check_identity_cert(&c, 9), Err(Error::NotYetValid));
        let mut bad = ident(&ca, &user);
        bad.id = id_of(&pk(&key(7)));
        bad.sign(&ca).unwrap();
        assert_eq!(ts.check_identity_cert(&bad, 15), Err(Error::IdMismatch));
        let mut unk = ident(&ca, &user);
        unk.registry = "nope".into();
        assert_eq!(ts.check_identity_cert(&unk, 15), Err(Error::UnknownIssuer));
        ts.add_registry("me", pk(&user));
        let mut selfs = ident(&user, &user);
        selfs.registry = "me".into();
        selfs.sign(&user).unwrap();
        assert_eq!(ts.check_identity_cert(&selfs, 15), Err(Error::SelfSigned));
        ts.revoke(&c.id);
        assert_eq!(ts.check_identity_cert(&c, 15), Err(Error::Revoked));
    }

    #[test]
    fn issuers_and_registries_are_separate_pools() {
        let (ca, srv) = (key(1), key(2));
        let mut only_issuer = TrustStore::new();
        only_issuer.add_issuer("ca", pk(&ca));
        assert_eq!(
            only_issuer.check_identity_cert(&ident(&ca, &srv), 15),
            Err(Error::UnknownIssuer)
        );
        let mut only_registry = TrustStore::new();
        only_registry.add_registry("ca", pk(&ca));
        assert_eq!(
            only_registry.check_capability_cert(&cap(&ca, &srv), 150),
            Err(Error::UnknownIssuer)
        );
        assert!(only_registry
            .check_identity_cert(&ident(&ca, &srv), 15)
            .is_ok());
    }

    #[test]
    fn identity_kind_serialises_lowercase() {
        let (_ts, ca, user) = setup();
        let v = serde_json::to_value(ident(&ca, &user)).unwrap();
        assert_eq!(v["kind"], "agent");
    }

    fn tool(srv: &SigningKey, schema: &Value) -> ToolRecord {
        let mut r = ToolRecord {
            server_id: id_of(&pk(srv)),
            name: "echo".into(),
            version: "1".into(),
            def_hash: def_hash3("echo", "says", schema).unwrap(),
            output_level: OutputLevel::Public,
            risk: Risk::Low,
            sig: String::new(),
        };
        r.sign(srv).unwrap();
        r
    }

    #[test]
    fn tool_record_checks() {
        let (_ts, ca, srv) = setup();
        let cert = cap(&ca, &srv);
        let schema = json!({"type": "object"});
        let r = tool(&srv, &schema);
        assert!(r.check_signed_by(&cert).is_ok());
        let mut forged = r.clone();
        forged.risk = Risk::High;
        assert_eq!(forged.check_signed_by(&cert), Err(Error::BadSignature));
        let mut other = r.clone();
        other.server_id = "x".into();
        other.sign(&srv).unwrap();
        assert_eq!(other.check_signed_by(&cert), Err(Error::ServerMismatch));
        let wrong = tool(&key(5), &schema);
        assert_eq!(wrong.check_signed_by(&cert), Err(Error::BadSignature));
    }

    #[test]
    fn def_hash_is_stable_and_key_order_independent() {
        let a = def_hash3("n", "d", &json!({"a": 1, "b": 2})).unwrap();
        let b = def_hash3("n", "d", &json!({"b": 2, "a": 1})).unwrap();
        assert_eq!(a, b);
        assert_eq!(a.len(), 64);
        assert_ne!(a, def_hash3("n", "", &json!({"a": 1, "b": 2})).unwrap());
    }

    #[test]
    fn delegation_sign_verify_empty_scope() {
        let user = key(4);
        let mut t = DelegationToken {
            from: id_of(&pk(&user)),
            to: "agent".into(),
            scope: vec![],
            exp: 50,
            sig: String::new(),
        };
        t.sign(&user).unwrap();
        assert!(t.verify(&pk(&user)).is_ok());
        t.scope.push("x".into());
        assert!(t.verify(&pk(&user)).is_err());
        assert!(t.verify(&pk(&key(6))).is_err());
    }

    #[test]
    fn capability_server_id_must_match_pk() {
        let (ts, ca, srv) = setup();
        let mut c = cap(&ca, &srv);
        c.server_id = id_of(&pk(&key(8)));
        c.sign(&ca).unwrap();
        assert_eq!(ts.check_capability_cert(&c, 150), Err(Error::IdMismatch));
    }

    #[test]
    fn revoking_id_of_pk_rejects_cert() {
        let (mut ts, ca, srv) = setup();
        ts.revoke(&id_of(&pk(&srv)));
        assert_eq!(
            ts.check_capability_cert(&cap(&ca, &srv), 150),
            Err(Error::Revoked)
        );
    }

    #[test]
    fn signature_is_typed() {
        let (ts, ca, srv) = setup();
        let mut c = cap(&ca, &srv);
        let mut v = serde_json::to_value(&c).unwrap();
        v.as_object_mut().unwrap().remove("sig");
        // signed without a type tag
        let untagged = crypto::sign(&ca, &canon(&v).unwrap());
        c.sig = to_hex(&untagged);
        assert_eq!(ts.check_capability_cert(&c, 150), Err(Error::BadSignature));
        // signed with another record type's tag
        v["t"] = json!(TAG_ID);
        c.sig = to_hex(&crypto::sign(&ca, &canon(&v).unwrap()));
        assert_eq!(ts.check_capability_cert(&c, 150), Err(Error::BadSignature));
        // correct tag verifies
        v["t"] = json!(TAG_CAP);
        c.sig = to_hex(&crypto::sign(&ca, &canon(&v).unwrap()));
        assert!(ts.check_capability_cert(&c, 150).is_ok());
    }
}

#[cfg(test)]
mod edge_tests {
    use super::*;

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }
    fn pk(sk: &SigningKey) -> [u8; 32] {
        sk.verifying_key().to_bytes()
    }

    fn store(roots: &[(&str, &SigningKey)]) -> TrustStore {
        let mut ts = TrustStore::new();
        for (n, k) in roots {
            ts.add_issuer(n, pk(k));
            ts.add_registry(n, pk(k));
        }
        ts
    }

    fn cap_with(issuer: &str, signer: &SigningKey, srv: &SigningKey) -> CapabilityCert {
        let mut c = CapabilityCert {
            server_id: id_of(&pk(srv)),
            pk: to_hex(&pk(srv)),
            capabilities: vec!["tools".into(), "prompts".into()],
            issuer: issuer.into(),
            issued_at: 100,
            expires_at: 200,
            alg: None,
            sig: String::new(),
        };
        c.sign(signer).unwrap();
        c
    }

    fn ident_with(registry: &str, signer: &SigningKey, user: &SigningKey) -> IdentityCert {
        let mut c = IdentityCert {
            id: id_of(&pk(user)),
            kind: IdentityKind::User,
            pk: to_hex(&pk(user)),
            registry: registry.into(),
            issued_at: 10,
            expires_at: 20,
            alg: None,
            wallet: None,
            sig: String::new(),
        };
        c.sign(signer).unwrap();
        c
    }

    fn tool_rec(srv: &SigningKey, schema: &Value) -> ToolRecord {
        let mut r = ToolRecord {
            server_id: id_of(&pk(srv)),
            name: "echo".into(),
            version: "1".into(),
            def_hash: def_hash3("echo", "says", schema).unwrap(),
            output_level: OutputLevel::Internal,
            risk: Risk::Medium,
            sig: String::new(),
        };
        r.sign(srv).unwrap();
        r
    }

    fn deleg(from: &SigningKey) -> DelegationToken {
        let mut t = DelegationToken {
            from: id_of(&pk(from)),
            to: "agent".into(),
            scope: vec!["a".into(), "b".into()],
            exp: 50,
            sig: String::new(),
        };
        t.sign(from).unwrap();
        t
    }

    type Mut<T> = Box<dyn Fn(&mut T)>;

    // --- AC: each record is signed over canon(record without sig); any field change breaks it ---

    #[test]
    fn capability_every_field_change_breaks_sig() {
        let (ca, srv) = (key(1), key(2));
        let ts = store(&[("ca", &ca)]);
        let base = cap_with("ca", &ca, &srv);
        assert!(ts.check_capability_cert(&base, 150).is_ok());
        let muts: Vec<Mut<CapabilityCert>> = vec![
            Box::new(|c| c.server_id.push('0')),
            Box::new(|c| c.pk = to_hex(&pk(&key(3)))),
            Box::new(|c| c.capabilities.push("x".into())),
            Box::new(|c| {
                c.capabilities.pop();
            }),
            Box::new(|c| c.capabilities[0] = "tool".into()),
            Box::new(|c| c.issued_at += 1),
            Box::new(|c| c.expires_at += 1),
            Box::new(|c| c.expires_at -= 1),
        ];
        for (i, m) in muts.iter().enumerate() {
            let mut c = base.clone();
            m(&mut c);
            assert_eq!(c.verify(&pk(&ca)), Err(Error::BadSignature), "mutation {i}");
            assert_eq!(
                ts.check_capability_cert(&c, 150),
                Err(Error::BadSignature),
                "mutation {i}"
            );
        }
        // issuer field: rename to a second root holding the same key -> sig must still break
        let mut ts2 = store(&[("ca", &ca)]);
        ts2.add_issuer("ca-alias", pk(&ca));
        let mut c = base.clone();
        c.issuer = "ca-alias".into();
        assert_eq!(ts2.check_capability_cert(&c, 150), Err(Error::BadSignature));
    }

    #[test]
    fn capability_reordered_list_breaks_sig() {
        let (ca, srv) = (key(1), key(2));
        let ts = store(&[("ca", &ca)]);
        let mut c = cap_with("ca", &ca, &srv);
        c.capabilities.reverse();
        assert_eq!(ts.check_capability_cert(&c, 150), Err(Error::BadSignature));
    }

    #[test]
    fn identity_every_field_change_breaks_sig() {
        let (reg, user) = (key(1), key(2));
        let base = ident_with("ca", &reg, &user);
        assert!(base.verify(&pk(&reg)).is_ok());
        let muts: Vec<Mut<IdentityCert>> = vec![
            Box::new(|c| c.id = id_of(&pk(&key(3)))),
            Box::new(|c| c.kind = IdentityKind::Agent),
            Box::new(|c| c.kind = IdentityKind::Tool),
            Box::new(|c| c.kind = IdentityKind::Server),
            Box::new(|c| c.pk = to_hex(&pk(&key(3)))),
            Box::new(|c| c.registry = "cb".into()),
            Box::new(|c| c.issued_at = 0),
            Box::new(|c| c.expires_at = u64::MAX),
        ];
        for (i, m) in muts.iter().enumerate() {
            let mut c = base.clone();
            m(&mut c);
            assert_eq!(
                c.verify(&pk(&reg)),
                Err(Error::BadSignature),
                "mutation {i}"
            );
        }
    }

    #[test]
    fn tool_record_every_field_change_breaks_sig() {
        let srv = key(2);
        let schema = json!({"type": "object"});
        let base = tool_rec(&srv, &schema);
        assert!(base.verify(&pk(&srv)).is_ok());
        let muts: Vec<Mut<ToolRecord>> = vec![
            Box::new(|r| r.server_id.push('0')),
            Box::new(|r| r.name = "echo2".into()),
            Box::new(|r| r.version = "2".into()),
            Box::new(|r| r.def_hash = def_hash3("echo", "other", &json!({})).unwrap()),
            Box::new(|r| r.output_level = OutputLevel::Public),
            Box::new(|r| r.output_level = OutputLevel::Secret),
            Box::new(|r| r.risk = Risk::Low),
            Box::new(|r| r.risk = Risk::High),
        ];
        for (i, m) in muts.iter().enumerate() {
            let mut r = base.clone();
            m(&mut r);
            assert_eq!(
                r.verify(&pk(&srv)),
                Err(Error::BadSignature),
                "mutation {i}"
            );
        }
    }

    #[test]
    fn delegation_every_field_change_breaks_sig() {
        let user = key(4);
        let base = deleg(&user);
        assert!(base.verify(&pk(&user)).is_ok());
        let muts: Vec<Mut<DelegationToken>> = vec![
            Box::new(|t| t.from = id_of(&pk(&key(5)))),
            Box::new(|t| t.to = "agent2".into()),
            Box::new(|t| t.scope.reverse()),
            Box::new(|t| t.scope.clear()),
            Box::new(|t| t.exp = 51),
            Box::new(|t| t.exp = 0),
        ];
        for (i, m) in muts.iter().enumerate() {
            let mut t = base.clone();
            m(&mut t);
            assert_eq!(
                t.verify(&pk(&user)),
                Err(Error::BadSignature),
                "mutation {i}"
            );
        }
    }

    #[test]
    fn sig_field_is_excluded_from_signed_body() {
        // Re-signing with a junk sig present yields the same deterministic sig.
        let (ca, srv) = (key(1), key(2));
        let c = cap_with("ca", &ca, &srv);
        let mut d = c.clone();
        d.sig = "ff".repeat(64);
        d.sign(&ca).unwrap();
        assert_eq!(c.sig, d.sig);
        assert_eq!(c.sig.len(), 128);
    }

    #[test]
    fn signature_from_other_record_type_rejected() {
        let k = key(1);
        let srv = key(2);
        let cap = cap_with("ca", &k, &srv);
        let id = ident_with("ca", &k, &srv);
        let tr = tool_rec(&k, &json!({}));
        let dt = deleg(&k);
        let sigs = [&cap.sig, &id.sig, &tr.sig, &dt.sig];
        for (i, s) in sigs.iter().enumerate() {
            if i != 0 {
                let mut c = cap.clone();
                c.sig = (*s).clone();
                assert_eq!(c.verify(&pk(&k)), Err(Error::BadSignature));
            }
            if i != 1 {
                let mut c = id.clone();
                c.sig = (*s).clone();
                assert_eq!(c.verify(&pk(&k)), Err(Error::BadSignature));
            }
            if i != 2 {
                let mut c = tr.clone();
                c.sig = (*s).clone();
                assert_eq!(c.verify(&pk(&k)), Err(Error::BadSignature));
            }
            if i != 3 {
                let mut c = dt.clone();
                c.sig = (*s).clone();
                assert_eq!(c.verify(&pk(&k)), Err(Error::BadSignature));
            }
        }
    }

    // --- AC: unknown issuer / federation ---

    #[test]
    fn empty_trust_store_rejects_everything() {
        let (ca, srv) = (key(1), key(2));
        let ts = TrustStore::new();
        assert_eq!(
            ts.check_capability_cert(&cap_with("ca", &ca, &srv), 150),
            Err(Error::UnknownIssuer)
        );
        assert_eq!(
            ts.check_identity_cert(&ident_with("ca", &ca, &srv), 15),
            Err(Error::UnknownIssuer)
        );
        // empty issuer name is just another unknown name
        assert_eq!(
            ts.check_capability_cert(&cap_with("", &ca, &srv), 150),
            Err(Error::UnknownIssuer)
        );
    }

    #[test]
    fn issuer_name_is_case_sensitive() {
        let (ca, srv) = (key(1), key(2));
        let ts = store(&[("ca", &ca)]);
        assert_eq!(
            ts.check_capability_cert(&cap_with("CA", &ca, &srv), 150),
            Err(Error::UnknownIssuer)
        );
    }

    #[test]
    fn issuer_keys_swapped_between_two_roots() {
        let (a, b, srv) = (key(1), key(3), key(2));
        let ts = store(&[("a", &a), ("b", &b)]);
        // each root signs its own cert: ok
        assert!(ts
            .check_capability_cert(&cap_with("a", &a, &srv), 150)
            .is_ok());
        assert!(ts
            .check_capability_cert(&cap_with("b", &b, &srv), 150)
            .is_ok());
        // signed by A but naming B, and vice versa
        assert_eq!(
            ts.check_capability_cert(&cap_with("b", &a, &srv), 150),
            Err(Error::BadSignature)
        );
        assert_eq!(
            ts.check_capability_cert(&cap_with("a", &b, &srv), 150),
            Err(Error::BadSignature)
        );
        assert_eq!(
            ts.check_identity_cert(&ident_with("b", &a, &srv), 15),
            Err(Error::BadSignature)
        );
        // store with the keys swapped under the names rejects the originals
        let swapped = store(&[("a", &b), ("b", &a)]);
        assert_eq!(
            swapped.check_capability_cert(&cap_with("a", &a, &srv), 150),
            Err(Error::BadSignature)
        );
    }

    #[test]
    fn re_adding_issuer_replaces_its_key() {
        let (old, new, srv) = (key(1), key(3), key(2));
        let mut ts = store(&[("ca", &old)]);
        ts.add_issuer("ca", pk(&new));
        assert_eq!(
            ts.check_capability_cert(&cap_with("ca", &old, &srv), 150),
            Err(Error::BadSignature)
        );
        assert!(ts
            .check_capability_cert(&cap_with("ca", &new, &srv), 150)
            .is_ok());
    }

    // --- AC: self-signed ---

    #[test]
    fn identity_self_signed_by_registry_name_equal_to_id() {
        let (reg, user) = (key(1), key(2));
        let uid = id_of(&pk(&user));
        let ts = store(&[(uid.as_str(), &reg)]);
        let c = ident_with(&uid, &reg, &user);
        assert_eq!(ts.check_identity_cert(&c, 15), Err(Error::SelfSigned));
    }

    #[test]
    fn self_signed_rejected_inside_and_outside_window() {
        let srv = key(2);
        let ts = store(&[("me", &srv)]);
        let c = cap_with("me", &srv, &srv);
        assert_eq!(ts.check_capability_cert(&c, 150), Err(Error::SelfSigned));
        assert!(ts.check_capability_cert(&c, 10_000).is_err());
    }

    // --- AC: expiry boundary and validity window ---

    #[test]
    fn identity_expiry_boundary_both_sides() {
        let (reg, user) = (key(1), key(2));
        let ts = store(&[("ca", &reg)]);
        let c = ident_with("ca", &reg, &user);
        assert!(ts.check_identity_cert(&c, 19).is_ok());
        assert_eq!(ts.check_identity_cert(&c, 20), Err(Error::Expired));
        assert!(ts.check_identity_cert(&c, 10).is_ok());
        assert_eq!(ts.check_identity_cert(&c, 9), Err(Error::NotYetValid));
    }

    #[test]
    fn issued_in_future_rejected() {
        let (ca, srv) = (key(1), key(2));
        let ts = store(&[("ca", &ca)]);
        let c = cap_with("ca", &ca, &srv);
        assert_eq!(ts.check_capability_cert(&c, 0), Err(Error::NotYetValid));
    }

    #[test]
    fn expires_before_or_at_issue_is_never_valid() {
        let (ca, srv) = (key(1), key(2));
        let ts = store(&[("ca", &ca)]);
        for (iss, exp) in [(100u64, 50u64), (100, 100), (100, 99)] {
            let mut c = cap_with("ca", &ca, &srv);
            c.issued_at = iss;
            c.expires_at = exp;
            c.sign(&ca).unwrap();
            for now in [0, 49, 50, 99, 100, 101, u64::MAX] {
                assert!(
                    ts.check_capability_cert(&c, now).is_err(),
                    "iss={iss} exp={exp} now={now} accepted"
                );
            }
        }
    }

    #[test]
    fn extreme_times_no_overflow() {
        let (ca, srv) = (key(1), key(2));
        let ts = store(&[("ca", &ca)]);
        let mut c = cap_with("ca", &ca, &srv);
        c.issued_at = 0;
        c.expires_at = u64::MAX;
        c.sign(&ca).unwrap();
        assert!(ts.check_capability_cert(&c, 0).is_ok());
        assert!(ts.check_capability_cert(&c, u64::MAX - 1).is_ok());
        assert_eq!(ts.check_capability_cert(&c, u64::MAX), Err(Error::Expired));
        let mut z = cap_with("ca", &ca, &srv);
        z.issued_at = 0;
        z.expires_at = 0;
        z.sign(&ca).unwrap();
        assert_eq!(ts.check_capability_cert(&z, 0), Err(Error::Expired));
    }

    // --- AC: id != id(pk) ---

    #[test]
    fn identity_id_mismatch_variants() {
        let (reg, user) = (key(1), key(2));
        let ts = store(&[("ca", &reg)]);
        let full = to_hex(&sha256(&pk(&user)));
        for bad in [
            String::new(),
            full.clone(),                     // whole hash, not the first 16 bytes
            full[..30].to_string(),           // truncated
            id_of(&pk(&user)).to_uppercase(), // spec: lowercase hex
            to_hex(&pk(&user)),               // the pk itself
        ] {
            let mut c = ident_with("ca", &reg, &user);
            c.id = bad.clone();
            c.sign(&reg).unwrap();
            assert_eq!(
                ts.check_identity_cert(&c, 15),
                Err(Error::IdMismatch),
                "id={bad}"
            );
        }
    }

    // --- AC: revoked ---

    #[test]
    fn revoke_unknown_and_empty_ids_is_harmless() {
        let (ca, srv) = (key(1), key(2));
        let mut ts = store(&[("ca", &ca)]);
        ts.revoke("not-present");
        ts.revoke("");
        ts.revoke("not-present"); // twice
        assert!(ts.is_revoked(""));
        assert!(!ts.is_revoked("NOT-PRESENT"));
        assert!(ts
            .check_capability_cert(&cap_with("ca", &ca, &srv), 150)
            .is_ok());
        assert!(ts
            .check_identity_cert(&ident_with("ca", &ca, &srv), 15)
            .is_ok());
    }

    #[test]
    fn revocation_is_per_subject() {
        let (ca, s1, s2) = (key(1), key(2), key(3));
        let mut ts = store(&[("ca", &ca)]);
        ts.revoke(&id_of(&pk(&s1)));
        assert_eq!(
            ts.check_capability_cert(&cap_with("ca", &ca, &s1), 150),
            Err(Error::Revoked)
        );
        assert_eq!(
            ts.check_identity_cert(&ident_with("ca", &ca, &s1), 15),
            Err(Error::Revoked)
        );
        assert!(ts
            .check_capability_cert(&cap_with("ca", &ca, &s2), 150)
            .is_ok());
        // revoking the issuer root's name does not revoke subjects it signed
        ts.revoke("ca");
        assert!(ts
            .check_capability_cert(&cap_with("ca", &ca, &s2), 150)
            .is_ok());
    }

    // --- malformed hex: error, never panic ---

    #[test]
    fn malformed_pk_and_sig_are_errors_not_panics() {
        let (ca, srv) = (key(1), key(2));
        let ts = store(&[("ca", &ca)]);
        let short = "00".repeat(31);
        let long = "00".repeat(33);
        let nonhex = "g0".repeat(32);
        let bad_hex: [&str; 9] = [
            "",
            "0",
            "zz",
            "\u{20ac}",
            "\u{e9}\u{e9}",
            "00",
            &short,
            &long,
            &nonhex,
        ];
        for h in bad_hex {
            let mut c = cap_with("ca", &ca, &srv);
            c.pk = h.to_string();
            c.sign(&ca).unwrap();
            assert!(ts.check_capability_cert(&c, 150).is_err(), "pk={h:?}");
            let mut c = cap_with("ca", &ca, &srv);
            c.sig = h.to_string();
            assert!(ts.check_capability_cert(&c, 150).is_err(), "sig={h:?}");
            let mut i = ident_with("ca", &ca, &srv);
            i.pk = h.to_string();
            i.sign(&ca).unwrap();
            assert!(ts.check_identity_cert(&i, 15).is_err(), "ident pk={h:?}");
            let mut i = ident_with("ca", &ca, &srv);
            i.sig = h.to_string();
            assert!(ts.check_identity_cert(&i, 15).is_err(), "ident sig={h:?}");
            let mut cert = cap_with("ca", &ca, &srv);
            cert.pk = h.to_string();
            let r = tool_rec(&srv, &json!({}));
            assert!(r.check_signed_by(&cert).is_err(), "tool cert pk={h:?}");
            let mut r = tool_rec(&srv, &json!({}));
            r.sig = h.to_string();
            let cert = cap_with("ca", &ca, &srv);
            assert!(r.check_signed_by(&cert).is_err(), "tool sig={h:?}");
            let mut t = deleg(&srv);
            t.sig = h.to_string();
            assert!(t.verify(&pk(&srv)).is_err(), "deleg sig={h:?}");
        }
    }

    #[test]
    fn all_zero_signature_rejected() {
        let (ca, srv) = (key(1), key(2));
        let ts = store(&[("ca", &ca)]);
        let mut c = cap_with("ca", &ca, &srv);
        c.sig = "00".repeat(64);
        assert!(ts.check_capability_cert(&c, 150).is_err());
    }

    #[test]
    fn recased_hex_fields_are_rejected() {
        let (ca, srv) = (key(1), key(2));
        let ts = store(&[("ca", &ca)]);
        let mut c = cap_with("ca", &ca, &srv);
        c.pk = c.pk.to_uppercase();
        assert_eq!(
            ts.check_capability_cert(&c, 150),
            Err(Error::Hex("non-hex character"))
        );
        let mut i = ident_with("ca", &ca, &srv);
        i.pk = i.pk.to_uppercase();
        assert_eq!(
            ts.check_identity_cert(&i, 15),
            Err(Error::Hex("non-hex character"))
        );
    }

    #[test]
    fn uppercase_sig_hex_is_rejected() {
        // from_hex is lowercase-only, so a re-cased signature does not decode.
        let (ca, srv) = (key(1), key(2));
        let ts = store(&[("ca", &ca)]);
        let mut c = cap_with("ca", &ca, &srv);
        c.sig = c.sig.to_uppercase();
        assert_eq!(
            ts.check_capability_cert(&c, 150),
            Err(Error::Hex("non-hex character"))
        );
    }

    // --- AC: def_hash ---

    #[test]
    fn def_hash_canonical_over_nested_key_order() {
        let a = json!({"type": "object", "properties": {"x": {"type": "string", "description": "d"}, "a": {"type": "integer"}}, "required": ["x"]});
        let b = json!({"required": ["x"], "properties": {"a": {"type": "integer"}, "x": {"description": "d", "type": "string"}}, "type": "object"});
        assert_eq!(
            def_hash3("t", "d", &a).unwrap(),
            def_hash3("t", "d", &b).unwrap()
        );
        // array order is significant
        let c = json!({"type": "object", "required": ["x", "y"]});
        let d = json!({"type": "object", "required": ["y", "x"]});
        assert_ne!(
            def_hash3("t", "d", &c).unwrap(),
            def_hash3("t", "d", &d).unwrap()
        );
    }

    #[test]
    fn def_hash_matches_spec_formula() {
        let schema = json!({"b": 1, "a": [true, null]});
        let expect = to_hex(&sha256(
            br#"{"description":"desc","inputSchema":{"a":[true,null],"b":1},"name":"nm"}"#,
        ));
        assert_eq!(def_hash3("nm", "desc", &schema).unwrap(), expect);
    }

    #[test]
    fn def_hash_empty_and_null_inputs() {
        let h = def_hash3("", "", &Value::Null).unwrap();
        assert_eq!(h.len(), 64);
        assert_ne!(h, def_hash3("", "", &json!({})).unwrap());
        assert_ne!(h, def_hash3("", "", &json!("")).unwrap());
        // float in schema: error, not panic
        assert_eq!(def_hash3("n", "d", &json!({"x": 1.5})), Err(Error::Float));
    }

    #[test]
    fn tool_record_signed_by_issuer_not_server_rejected() {
        let (ca, srv) = (key(1), key(2));
        let cert = cap_with("ca", &ca, &srv);
        let schema = json!({});
        let mut r = tool_rec(&srv, &schema);
        r.sign(&ca).unwrap();
        assert_eq!(r.check_signed_by(&cert), Err(Error::BadSignature));
    }

    #[test]
    fn unknown_fields_are_rejected_on_all_signed_records() {
        let (ca, srv) = (key(1), key(2));
        let values = [
            serde_json::to_value(cap_with("ca", &ca, &srv)).unwrap(),
            serde_json::to_value(ident_with("ca", &ca, &srv)).unwrap(),
            serde_json::to_value(tool_rec(&srv, &json!({}))).unwrap(),
            serde_json::to_value(deleg(&srv)).unwrap(),
        ];
        for mut v in values {
            assert!(v.as_object().is_some());
            v["extra"] = json!(1);
            let r = (
                serde_json::from_value::<CapabilityCert>(v.clone()).is_err(),
                serde_json::from_value::<IdentityCert>(v.clone()).is_err(),
                serde_json::from_value::<ToolRecord>(v.clone()).is_err(),
                serde_json::from_value::<DelegationToken>(v).is_err(),
            );
            assert_eq!(r, (true, true, true, true));
        }
    }

    #[test]
    fn wrong_length_signature_is_bad_signature() {
        let (ca, srv) = (key(1), key(2));
        let mut c = cap_with("ca", &ca, &srv);
        c.sig = "00".repeat(63);
        assert_eq!(c.verify(&pk(&ca)), Err(Error::BadSignature));
    }
}

/// FW1-01 (core-m1..m4): typed signing bodies are byte-identical to the pre-change layout,
/// `ToolRecord::check_signed_by`, wrong-length signatures, unknown fields, duplicate keys.
#[cfg(test)]
mod edge_tests_fw1_01 {
    use super::*;
    use crate::canon::parse_strict;

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }
    fn pk(sk: &SigningKey) -> [u8; 32] {
        sk.verifying_key().to_bytes()
    }

    fn cap(signer: &SigningKey, srv: &SigningKey) -> CapabilityCert {
        let mut c = CapabilityCert {
            server_id: id_of(&pk(srv)),
            pk: to_hex(&pk(srv)),
            capabilities: vec!["tools".into(), "prompts".into()],
            issuer: "ca".into(),
            issued_at: 100,
            expires_at: 200,
            alg: None,
            sig: String::new(),
        };
        c.sign(signer).unwrap();
        c
    }
    fn ident(signer: &SigningKey, user: &SigningKey) -> IdentityCert {
        let mut c = IdentityCert {
            id: id_of(&pk(user)),
            kind: IdentityKind::Agent,
            pk: to_hex(&pk(user)),
            registry: "reg".into(),
            issued_at: 10,
            expires_at: 20,
            alg: None,
            wallet: None,
            sig: String::new(),
        };
        c.sign(signer).unwrap();
        c
    }
    fn tool(srv: &SigningKey) -> ToolRecord {
        let mut r = ToolRecord {
            server_id: id_of(&pk(srv)),
            name: "echo".into(),
            version: "1".into(),
            def_hash: "ab".repeat(32),
            output_level: OutputLevel::Secret,
            risk: Risk::High,
            sig: String::new(),
        };
        r.sign(srv).unwrap();
        r
    }
    fn deleg(from: &SigningKey) -> DelegationToken {
        let mut t = DelegationToken {
            from: id_of(&pk(from)),
            to: "agent".into(),
            scope: vec!["b".into(), "a".into()],
            exp: 50,
            sig: String::new(),
        };
        t.sign(from).unwrap();
        t
    }

    // --- golden: the bytes every record signature covers did not change ---

    #[test]
    fn golden_signed_bodies_match_pre_change_layout() {
        let (ca, srv) = (key(1), key(2));
        let (sid, spk) = (id_of(&pk(&srv)), to_hex(&pk(&srv)));

        let c = cap(&ca, &srv);
        let gold = format!(
            r#"{{"capabilities":["tools","prompts"],"expires_at":200,"issued_at":100,"issuer":"ca","pk":"{spk}","server_id":"{sid}","t":"tmcp1/cap"}}"#
        );
        assert_eq!(body(&c, TAG_CAP).unwrap(), gold.as_bytes());
        // a signature made over the frozen bytes (the old code path) still verifies
        let mut c2 = c.clone();
        c2.sig = to_hex(&crypto::sign(&ca, gold.as_bytes()));
        assert_eq!(c2.sig, c.sig);
        c2.verify(&pk(&ca)).unwrap();

        let i = ident(&ca, &srv);
        let gold = format!(
            r#"{{"expires_at":20,"id":"{sid}","issued_at":10,"kind":"agent","pk":"{spk}","registry":"reg","t":"tmcp1/id"}}"#
        );
        assert_eq!(body(&i, TAG_ID).unwrap(), gold.as_bytes());
        let mut i2 = i.clone();
        i2.sig = to_hex(&crypto::sign(&ca, gold.as_bytes()));
        assert_eq!(i2.sig, i.sig);
        i2.verify(&pk(&ca)).unwrap();

        let r = tool(&srv);
        let dh = "ab".repeat(32);
        let gold = format!(
            r#"{{"def_hash":"{dh}","name":"echo","output_level":"secret","risk":"high","server_id":"{sid}","t":"tmcp1/tool","version":"1"}}"#
        );
        assert_eq!(body(&r, TAG_TOOL).unwrap(), gold.as_bytes());
        let mut r2 = r.clone();
        r2.sig = to_hex(&crypto::sign(&srv, gold.as_bytes()));
        assert_eq!(r2.sig, r.sig);
        r2.verify(&pk(&srv)).unwrap();

        let t = deleg(&srv);
        let gold = format!(
            r#"{{"exp":50,"from":"{sid}","scope":["b","a"],"t":"tmcp1/deleg","to":"agent"}}"#
        );
        assert_eq!(body(&t, TAG_DELEG).unwrap(), gold.as_bytes());
        let mut t2 = t.clone();
        t2.sig = to_hex(&crypto::sign(&srv, gold.as_bytes()));
        assert_eq!(t2.sig, t.sig);
        t2.verify(&pk(&srv)).unwrap();
    }

    #[test]
    fn record_sig_is_not_covered_by_its_body() {
        let (ca, srv) = (key(1), key(2));
        let mut c = cap(&ca, &srv);
        let before = body(&c, TAG_CAP).unwrap();
        c.sig = "zz".into();
        assert_eq!(body(&c, TAG_CAP).unwrap(), before);
    }

    // --- check_signed_by ---

    #[test]
    fn check_signed_by_accepts_matching_server() {
        let (ca, srv) = (key(1), key(2));
        assert_eq!(tool(&srv).check_signed_by(&cap(&ca, &srv)), Ok(()));
    }

    #[test]
    fn check_signed_by_right_pk_wrong_server_id() {
        let (ca, srv) = (key(1), key(2));
        // record names another server, signed with the cert's key
        let mut r = tool(&srv);
        r.server_id = id_of(&pk(&key(9)));
        r.sign(&srv).unwrap();
        assert_eq!(
            r.check_signed_by(&cap(&ca, &srv)),
            Err(Error::ServerMismatch)
        );
        // empty server id in the record
        r.server_id = String::new();
        r.sign(&srv).unwrap();
        assert_eq!(
            r.check_signed_by(&cap(&ca, &srv)),
            Err(Error::ServerMismatch)
        );
        // cert names another server while its pk signed the record
        let mut cert = cap(&ca, &srv);
        cert.server_id = "other".into();
        assert_eq!(
            tool(&srv).check_signed_by(&cert),
            Err(Error::ServerMismatch)
        );
        // server id compared exactly (no case folding)
        let mut r = tool(&srv);
        r.server_id = r.server_id.to_uppercase();
        r.sign(&srv).unwrap();
        assert_eq!(
            r.check_signed_by(&cap(&ca, &srv)),
            Err(Error::ServerMismatch)
        );
    }

    #[test]
    fn check_signed_by_wrong_pk_is_bad_signature_before_server_check() {
        let (ca, srv, other) = (key(1), key(2), key(3));
        let r = tool(&srv);
        // cert pk swapped to another valid key, server id left as the record's
        let mut cert = cap(&ca, &srv);
        cert.pk = to_hex(&pk(&other));
        assert_eq!(r.check_signed_by(&cert), Err(Error::BadSignature));
        // wrong key AND wrong server: the signature failure wins
        let mut r2 = tool(&other);
        r2.server_id = "x".into();
        r2.sign(&other).unwrap();
        assert_eq!(
            r2.check_signed_by(&cap(&ca, &srv)),
            Err(Error::BadSignature)
        );
    }

    #[test]
    fn check_signed_by_tampered_fields_rejected() {
        let (ca, srv) = (key(1), key(2));
        let cert = cap(&ca, &srv);
        type Mut = Box<dyn Fn(&mut ToolRecord)>;
        let muts: Vec<Mut> = vec![
            Box::new(|r| r.name.push('x')),
            Box::new(|r| r.version = "2".into()),
            Box::new(|r| r.def_hash = "cd".repeat(32)),
            Box::new(|r| r.output_level = OutputLevel::Public),
            Box::new(|r| r.risk = Risk::Low),
        ];
        for (i, m) in muts.iter().enumerate() {
            let mut r = tool(&srv);
            m(&mut r);
            assert_eq!(
                r.check_signed_by(&cert),
                Err(Error::BadSignature),
                "mut {i}"
            );
        }
        // tampered server_id (unsigned change) also fails the signature first
        let mut r = tool(&srv);
        r.server_id = "x".into();
        assert_eq!(r.check_signed_by(&cert), Err(Error::BadSignature));
    }

    #[test]
    fn check_signed_by_bad_cert_pk_is_error() {
        let (ca, srv) = (key(1), key(2));
        let r = tool(&srv);
        for h in ["", "00", "0"] {
            let mut cert = cap(&ca, &srv);
            cert.pk = h.into();
            let e = r.check_signed_by(&cert);
            assert!(e.is_err(), "pk={h:?}");
            assert_ne!(e, Err(Error::ServerMismatch), "pk={h:?}");
        }
    }

    // --- wrong-length signature -> BadSignature (was BadKey) ---

    #[test]
    fn wrong_length_signature_is_bad_signature_on_every_record() {
        let (ca, srv) = (key(1), key(2));
        let cert = cap(&ca, &srv);
        for n in [0usize, 1, 32, 63, 65, 128] {
            let s = "00".repeat(n);
            let mut c = cap(&ca, &srv);
            c.sig = s.clone();
            assert_eq!(c.verify(&pk(&ca)), Err(Error::BadSignature), "cap len {n}");
            let mut i = ident(&ca, &srv);
            i.sig = s.clone();
            assert_eq!(i.verify(&pk(&ca)), Err(Error::BadSignature), "id len {n}");
            let mut r = tool(&srv);
            r.sig = s.clone();
            assert_eq!(
                r.verify(&pk(&srv)),
                Err(Error::BadSignature),
                "tool len {n}"
            );
            assert_eq!(
                r.check_signed_by(&cert),
                Err(Error::BadSignature),
                "chk len {n}"
            );
            let mut t = deleg(&srv);
            t.sig = s;
            assert_eq!(
                t.verify(&pk(&srv)),
                Err(Error::BadSignature),
                "deleg len {n}"
            );
        }
        // a real signature truncated / extended by one byte
        let r = tool(&srv);
        let mut short = r.clone();
        short.sig.truncate(126);
        assert_eq!(short.check_signed_by(&cert), Err(Error::BadSignature));
        let mut long = r.clone();
        long.sig.push_str("00");
        assert_eq!(long.check_signed_by(&cert), Err(Error::BadSignature));
        // odd hex length is still a hex error, not a length error
        let mut odd = r;
        odd.sig.push('0');
        assert!(matches!(odd.check_signed_by(&cert), Err(Error::Hex(_))));
    }

    // --- deny_unknown_fields ---

    fn values() -> [Value; 4] {
        let (ca, srv) = (key(1), key(2));
        [
            serde_json::to_value(cap(&ca, &srv)).unwrap(),
            serde_json::to_value(ident(&ca, &srv)).unwrap(),
            serde_json::to_value(tool(&srv)).unwrap(),
            serde_json::to_value(deleg(&srv)).unwrap(),
        ]
    }

    fn parse_as(i: usize, v: Value) -> std::result::Result<(), serde_json::Error> {
        match i {
            0 => serde_json::from_value::<CapabilityCert>(v).map(drop),
            1 => serde_json::from_value::<IdentityCert>(v).map(drop),
            2 => serde_json::from_value::<ToolRecord>(v).map(drop),
            _ => serde_json::from_value::<DelegationToken>(v).map(drop),
        }
    }

    #[test]
    fn records_round_trip_without_extra_fields() {
        for (i, v) in values().into_iter().enumerate() {
            parse_as(i, v).unwrap_or_else(|e| panic!("record {i}: {e}"));
        }
    }

    #[test]
    fn unknown_top_level_field_rejected_on_each_record() {
        for name in ["extra", "t", "Sig", "SIG", "", "server_id "] {
            for (i, mut v) in values().into_iter().enumerate() {
                v[name] = json!(null);
                let e = parse_as(i, v).expect_err(&format!("record {i} field {name:?}"));
                assert!(e.to_string().contains("unknown field"), "record {i}: {e}");
            }
        }
    }

    #[test]
    fn unknown_field_rejected_from_wire_bytes_too() {
        let (ca, srv) = (key(1), key(2));
        let mut s = serde_json::to_string(&cap(&ca, &srv)).unwrap();
        s.insert_str(1, r#""note":"hi","#);
        let v = parse_strict(s.as_bytes()).unwrap();
        assert!(serde_json::from_value::<CapabilityCert>(v).is_err());
    }

    #[test]
    fn unknown_fields_in_an_enclosing_value_are_not_the_records_concern() {
        // Only the four record types deny unknown fields; a record nested in an
        // untyped envelope with extra siblings still deserializes from its own member.
        let (ca, srv) = (key(1), key(2));
        let env = json!({"cert": cap(&ca, &srv), "extra": 1});
        let c: CapabilityCert = serde_json::from_value(env["cert"].clone()).unwrap();
        assert_eq!(c, cap(&ca, &srv));
    }

    #[test]
    fn missing_or_mistyped_field_is_a_data_error_not_unknown_field() {
        for (i, v) in values().into_iter().enumerate() {
            let mut m = v.clone();
            m.as_object_mut().unwrap().remove("sig");
            let e = parse_as(i, m).expect_err("missing sig");
            assert!(e.to_string().contains("missing field"), "record {i}: {e}");
            let mut w = v;
            w["sig"] = json!(1);
            let e = parse_as(i, w).expect_err("sig wrong type");
            assert!(!e.to_string().contains("unknown field"), "record {i}: {e}");
        }
    }

    // --- duplicate keys in record JSON ---

    #[test]
    fn duplicate_key_in_record_rejected_top_level_and_nested() {
        let (ca, srv) = (key(1), key(2));
        let s = serde_json::to_string(&cap(&ca, &srv)).unwrap();
        let top = s.replacen('{', r#"{"issuer":"evil","#, 1);
        assert_eq!(parse_strict(top.as_bytes()), Err(Error::DuplicateKey));
        let nested = format!(r#"{{"cert":{top}}}"#);
        assert_eq!(parse_strict(nested.as_bytes()), Err(Error::DuplicateKey));
        let in_array = format!(r#"[{s},{top}]"#);
        assert_eq!(parse_strict(in_array.as_bytes()), Err(Error::DuplicateKey));
        // same record twice side by side is not a duplicate key
        assert!(parse_strict(format!("[{s},{s}]").as_bytes()).is_ok());
    }

    #[test]
    fn wrong_type_in_record_is_not_reported_as_duplicate_key() {
        let (ca, srv) = (key(1), key(2));
        let mut v = serde_json::to_value(cap(&ca, &srv)).unwrap();
        v["issued_at"] = json!("100");
        let bytes = serde_json::to_vec(&v).unwrap();
        // parsing succeeds (no duplicate); the type error surfaces only in typed decoding
        let parsed = parse_strict(&bytes).unwrap();
        let e = serde_json::from_value::<CapabilityCert>(parsed).unwrap_err();
        assert_eq!(e.classify(), serde_json::error::Category::Data);
        // and a syntax error in record bytes is Json, not DuplicateKey
        let mut cut = serde_json::to_vec(&cap(&ca, &srv)).unwrap();
        cut.pop();
        assert!(matches!(parse_strict(&cut), Err(Error::Json(_))));
    }

    #[test]
    fn def_hash_covers_the_whole_tool_object() {
        let a = json!({"name": "t", "meta": {"x": 1, "y": [1, {"p": 1, "q": 2}]}});
        let b = json!({"meta": {"y": [1, {"q": 2, "p": 1}], "x": 1}, "name": "t"});
        assert_eq!(def_hash_of(&a).unwrap(), def_hash_of(&b).unwrap());
        let mut extra = a.clone();
        extra["annotations"] = json!({});
        assert_ne!(def_hash_of(&a).unwrap(), def_hash_of(&extra).unwrap());
    }
}

#[cfg(test)]
mod edge_tests_fw1_02 {
    use super::*;
    use serde_json::json;

    /// Fixed 3-field tool; canonical bytes and digest written out by hand.
    const GOLDEN_CANON: &str = r#"{"description":"says hi","inputSchema":{"properties":{"x":{"type":"string"}},"required":["x"],"type":"object"},"name":"echo"}"#;
    const GOLDEN_HASH: &str = "71bdd97f01decb88d2c95e20d76e338e909dde6bc67573f5698a2f8ccbcc2593";

    fn golden_tool() -> Value {
        json!({"name": "echo", "description": "says hi",
               "inputSchema": {"type": "object", "properties": {"x": {"type": "string"}}, "required": ["x"]}})
    }

    // AC M4 golden: hex(sha256(canon(tool))), digest computed outside the crate.
    #[test]
    fn def_hash_golden_three_field_tool() {
        use sha2::{Digest, Sha256};
        assert_eq!(canon(&golden_tool()).unwrap(), GOLDEN_CANON.as_bytes());
        let independent = to_hex(&Sha256::digest(GOLDEN_CANON.as_bytes()));
        assert_eq!(independent, GOLDEN_HASH);
        assert_eq!(def_hash_of(&golden_tool()).unwrap(), GOLDEN_HASH);
        // same tool with the fields in another order
        let reordered = json!({"inputSchema": {"required": ["x"], "type": "object",
                                "properties": {"x": {"type": "string"}}},
                               "description": "says hi", "name": "echo"});
        assert_eq!(def_hash_of(&reordered).unwrap(), GOLDEN_HASH);
    }

    // Empty / null / non-object inputs: any JSON value hashes (no shape check in core).
    #[test]
    fn def_hash_of_empty_null_array_string_hash_their_canon_bytes() {
        assert_eq!(
            def_hash_of(&json!({})).unwrap(),
            "44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"
        );
        assert_eq!(
            def_hash_of(&Value::Null).unwrap(),
            "74234e98afe7498fb5daf1f36ac2d78acc339464f950703b8c019892f982b90b"
        );
        let all = [
            json!({}),
            Value::Null,
            json!([]),
            json!(""),
            json!("{}"),
            json!([{}]),
        ];
        let hashes: HashSet<String> = all.iter().map(|v| def_hash_of(v).unwrap()).collect();
        assert_eq!(hashes.len(), all.len(), "distinct values must not collide");
        for v in &all {
            assert_eq!(def_hash_of(v).unwrap(), to_hex(&sha256(&canon(v).unwrap())));
        }
    }

    // Nested arrays of objects: key order inside the objects is irrelevant, array order is not.
    #[test]
    fn def_hash_of_nested_arrays_with_reordered_objects() {
        let a = json!({"name": "t", "x": [[{"b": 1, "a": [{"d": 2, "c": 3}]}], {"z": null, "y": true}]});
        let b = json!({"x": [[{"a": [{"c": 3, "d": 2}], "b": 1}], {"y": true, "z": null}], "name": "t"});
        assert_eq!(def_hash_of(&a).unwrap(), def_hash_of(&b).unwrap());
        let swapped = json!({"name": "t", "x": [{"z": null, "y": true}, [{"b": 1, "a": [{"d": 2, "c": 3}]}]]});
        assert_ne!(def_hash_of(&a).unwrap(), def_hash_of(&swapped).unwrap());
    }

    // Unicode keys sort by UTF-8 bytes (not RFC 8785 UTF-16 order): U+FFFF before U+1F600.
    #[test]
    fn def_hash_of_unicode_keys_sorted_by_utf8_bytes() {
        let v = json!({"\u{1F600}": 4, "\u{FFFF}": 3, "\u{e9}": 1, "z": 2});
        let w = json!({"z": 2, "\u{e9}": 1, "\u{FFFF}": 3, "\u{1F600}": 4});
        assert_eq!(
            canon(&v).unwrap(),
            "{\"z\":2,\"\u{e9}\":1,\"\u{FFFF}\":3,\"\u{1F600}\":4}".as_bytes()
        );
        let want = "85dd900fd37da08279329894ad8a19a16bc61957fc57ce262cc8642059426eca";
        assert_eq!(def_hash_of(&v).unwrap(), want);
        assert_eq!(def_hash_of(&w).unwrap(), want);
    }

    // Rejection path: a float anywhere (top level, nested object, inside an array) -> Error::Float.
    #[test]
    fn def_hash_of_float_anywhere_is_an_error() {
        for v in [
            json!(1.5),
            json!({"name": "t", "v": 0.0}),
            json!({"name": "t", "inputSchema": {"properties": {"x": {"maximum": 1e3}}}}),
            json!([1, [2, {"a": -0.5}]]),
            json!({"annotations": {"weights": [1, 2, 3.25]}}),
        ] {
            assert_eq!(def_hash_of(&v), Err(Error::Float), "{v}");
        }
        // integers at the i64/u64 limits are fine
        assert!(def_hash_of(&json!({"a": i64::MIN, "b": u64::MAX})).is_ok());
    }

    // Whole object: any extra field (even empty) changes the hash; dropping one does too.
    #[test]
    fn def_hash_of_extra_or_missing_field_changes_hash() {
        let base = def_hash_of(&golden_tool()).unwrap();
        for k in ["annotations", "outputSchema", "title"] {
            let mut t = golden_tool();
            t[k] = json!({});
            assert_ne!(def_hash_of(&t).unwrap(), base, "{k}");
            t[k] = Value::Null;
            assert_ne!(def_hash_of(&t).unwrap(), base, "{k} null");
        }
        let mut t = golden_tool();
        t.as_object_mut().unwrap().remove("description");
        assert_ne!(def_hash_of(&t).unwrap(), base);
    }
}

#[cfg(test)]
mod edge_tests_fw1_04 {
    use super::*;

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }
    fn pk(sk: &SigningKey) -> [u8; 32] {
        sk.verifying_key().to_bytes()
    }

    // Doc: checks run in the order issuer known, self-signed, signature, id binding,
    // validity window, revocation; the first failure is returned. Start from a cert that
    // fails every check and repair one at a time.
    #[test]
    fn capability_check_order_first_failure_wins() {
        let (ca, srv, other) = (key(1), key(2), key(3));
        let mut c = CapabilityCert {
            server_id: id_of(&pk(&other)),
            pk: to_hex(&pk(&srv)),
            capabilities: vec![],
            issuer: "ca".into(),
            issued_at: 100,
            expires_at: 200,
            alg: None,
            sig: String::new(),
        };
        c.sign(&other).unwrap();
        let now = 200; // expired
        let mut ts = TrustStore::new();
        ts.revoke(&id_of(&pk(&srv)));
        ts.revoke(&c.server_id);
        assert_eq!(ts.check_capability_cert(&c, now), Err(Error::UnknownIssuer));
        ts.add_issuer("ca", pk(&srv));
        assert_eq!(ts.check_capability_cert(&c, now), Err(Error::SelfSigned));
        ts.add_issuer("ca", pk(&ca));
        assert_eq!(ts.check_capability_cert(&c, now), Err(Error::BadSignature));
        c.sign(&ca).unwrap();
        assert_eq!(ts.check_capability_cert(&c, now), Err(Error::IdMismatch));
        c.server_id = id_of(&pk(&srv));
        c.sign(&ca).unwrap();
        assert_eq!(ts.check_capability_cert(&c, now), Err(Error::Expired));
        assert_eq!(ts.check_capability_cert(&c, 99), Err(Error::NotYetValid));
        assert_eq!(ts.check_capability_cert(&c, 150), Err(Error::Revoked));
        let mut fresh = TrustStore::new();
        fresh.add_issuer("ca", pk(&ca));
        assert_eq!(fresh.check_capability_cert(&c, 150), Ok(()));
    }

    // Same order for identity certs.
    #[test]
    fn identity_check_order_first_failure_wins() {
        let (reg, user, other) = (key(1), key(2), key(3));
        let mut c = IdentityCert {
            id: id_of(&pk(&other)),
            kind: IdentityKind::User,
            pk: to_hex(&pk(&user)),
            registry: "reg".into(),
            issued_at: 10,
            expires_at: 20,
            alg: None,
            wallet: None,
            sig: String::new(),
        };
        c.sign(&other).unwrap();
        let now = 20;
        let mut ts = TrustStore::new();
        ts.revoke(&id_of(&pk(&user)));
        ts.revoke(&c.id);
        assert_eq!(ts.check_identity_cert(&c, now), Err(Error::UnknownIssuer));
        ts.add_registry("reg", pk(&user));
        assert_eq!(ts.check_identity_cert(&c, now), Err(Error::SelfSigned));
        ts.add_registry("reg", pk(&reg));
        assert_eq!(ts.check_identity_cert(&c, now), Err(Error::BadSignature));
        c.sign(&reg).unwrap();
        assert_eq!(ts.check_identity_cert(&c, now), Err(Error::IdMismatch));
        c.id = id_of(&pk(&user));
        c.sign(&reg).unwrap();
        assert_eq!(ts.check_identity_cert(&c, now), Err(Error::Expired));
        assert_eq!(ts.check_identity_cert(&c, 9), Err(Error::NotYetValid));
        assert_eq!(ts.check_identity_cert(&c, 15), Err(Error::Revoked));
    }

    // A malformed subject pk fails inside the self-signed step (Hex / BadKey), before the
    // signature is checked.
    #[test]
    fn malformed_subject_pk_fails_before_signature() {
        let ca = key(1);
        let mut ts = TrustStore::new();
        ts.add_issuer("ca", pk(&ca));
        let mut c = CapabilityCert {
            server_id: "x".into(),
            pk: "zz".into(),
            capabilities: vec![],
            issuer: "ca".into(),
            issued_at: 0,
            expires_at: 1,
            alg: None,
            sig: "00".into(),
        };
        assert_eq!(
            ts.check_capability_cert(&c, 0),
            Err(Error::Hex("non-hex character"))
        );
        c.pk = "00".into();
        assert_eq!(ts.check_capability_cert(&c, 0), Err(Error::BadKey));
    }

    // Doc "# Errors" on verify: wrong-length signature is BadSignature, non-hex is Hex,
    // a non-point issuer key is BadKey.
    #[test]
    fn verify_error_variants() {
        let (ca, srv) = (key(1), key(2));
        let mut d = DelegationToken {
            from: id_of(&pk(&ca)),
            to: id_of(&pk(&srv)),
            scope: vec![],
            exp: 1,
            sig: String::new(),
        };
        d.sign(&ca).unwrap();
        assert_eq!(d.verify(&pk(&ca)), Ok(()));
        let mut short = d.clone();
        short.sig.truncate(126);
        assert_eq!(short.verify(&pk(&ca)), Err(Error::BadSignature));
        let mut odd = d.clone();
        odd.sig.pop();
        assert_eq!(odd.verify(&pk(&ca)), Err(Error::Hex("odd length")));
        let mut id = [0u8; 32];
        id[0] = 1; // identity point: weak
        assert_eq!(d.verify(&id), Err(Error::BadKey));
    }
}

#[cfg(test)]
mod composite_cert_tests {
    use super::*;
    use rand::rngs::OsRng;

    fn ed(seed: u8) -> CertSigner {
        CertSigner::Ed25519(Box::new(SigningKey::from_bytes(&[seed; 32])))
    }
    fn comp(seed: u8) -> CertSigner {
        CertSigner::Composite(Box::new(composite::SigningKey::from_bytes(&[seed; 64])))
    }
    fn alg_name(s: &CertSigner) -> Option<String> {
        match s.alg() {
            Alg::Ed25519 => None,
            Alg::Composite => Some(ALG_COMPOSITE.into()),
        }
    }
    fn hex_len(h: &str) -> usize {
        from_hex(h).unwrap().len()
    }

    fn cap(issuer: &CertSigner, subject: &CertSigner) -> CapabilityCert {
        let pk = subject.public_key_bytes();
        let mut c = CapabilityCert {
            server_id: id_of_bytes(&pk),
            pk: to_hex(&pk),
            capabilities: vec!["tools".into()],
            issuer: "ca".into(),
            issued_at: 100,
            expires_at: 200,
            alg: alg_name(subject),
            sig: String::new(),
        };
        c.sign_with(issuer, &mut OsRng).unwrap();
        c
    }

    fn ident(registry: &CertSigner, subject: &CertSigner) -> IdentityCert {
        let pk = subject.public_key_bytes();
        let mut c = IdentityCert {
            id: id_of_bytes(&pk),
            kind: IdentityKind::User,
            pk: to_hex(&pk),
            registry: "reg".into(),
            issued_at: 100,
            expires_at: 200,
            alg: alg_name(subject),
            wallet: None,
            sig: String::new(),
        };
        c.sign_with(registry, &mut OsRng).unwrap();
        c
    }

    fn store(issuer: &CertSigner) -> TrustStore {
        let mut ts = TrustStore::new();
        ts.add_issuer_key("ca", issuer.verifying_key());
        ts.add_registry_key("reg", issuer.verifying_key());
        ts
    }

    fn tool(srv: &CertSigner) -> ToolRecord {
        let mut t = ToolRecord {
            server_id: id_of_bytes(&srv.public_key_bytes()),
            name: "t".into(),
            version: "1".into(),
            def_hash: "00".repeat(32),
            output_level: OutputLevel::Public,
            risk: Risk::Low,
            sig: String::new(),
        };
        t.sign_with(srv, &mut OsRng).unwrap();
        t
    }

    #[test]
    fn alg_member_serialisation() {
        let c = cap(&ed(1), &ed(2));
        assert!(!serde_json::to_string(&c).unwrap().contains("alg"));
        let c = cap(&comp(1), &comp(2));
        assert!(serde_json::to_string(&c)
            .unwrap()
            .contains(r#""alg":"mldsa65-ed25519""#));
    }

    #[test]
    fn composite_capability_cert_under_composite_issuer() {
        let (ca, srv) = (comp(1), comp(2));
        let c = cap(&ca, &srv);
        assert_eq!(hex_len(&c.pk), composite::PUBLIC_KEY_LEN);
        assert_eq!(hex_len(&c.sig), composite::SIGNATURE_LEN);
        store(&ca).check_capability_cert(&c, 150).unwrap();
    }

    #[test]
    fn composite_subject_under_ed25519_issuer_and_reverse() {
        let c = cap(&ed(1), &comp(2));
        assert_eq!(hex_len(&c.sig), 64);
        store(&ed(1)).check_capability_cert(&c, 150).unwrap();
        let c = cap(&comp(1), &ed(2));
        assert_eq!(c.alg, None);
        assert_eq!(hex_len(&c.sig), composite::SIGNATURE_LEN);
        store(&comp(1)).check_capability_cert(&c, 150).unwrap();
        // the issuer's algorithm decides how the signature is read
        assert_eq!(
            store(&ed(1)).check_capability_cert(&c, 150),
            Err(Error::BadSignature)
        );
    }

    #[test]
    fn composite_identity_cert_under_both_registry_algs() {
        for reg in [ed(1), comp(1)] {
            let c = ident(&reg, &comp(2));
            store(&reg).check_identity_cert(&c, 150).unwrap();
        }
    }

    #[test]
    fn unknown_alg_is_bad_alg() {
        for a in ["ed448", "ED25519", "", "mldsa65-ed25519 "] {
            let mut c = cap(&ed(1), &ed(2));
            c.alg = Some(a.into());
            c.sign_with(&ed(1), &mut OsRng).unwrap();
            assert_eq!(
                store(&ed(1)).check_capability_cert(&c, 150),
                Err(Error::BadAlg),
                "{a:?}"
            );
            assert_eq!(c.verifying_key(), Err(Error::BadAlg));
        }
        assert_eq!(Alg::parse(Some("ed25519")), Ok(Alg::Ed25519));
    }

    #[test]
    fn composite_alg_with_short_pk_is_bad_key() {
        let mut c = cap(&ed(1), &ed(2));
        c.alg = Some(ALG_COMPOSITE.into());
        c.sign_with(&ed(1), &mut OsRng).unwrap();
        assert_eq!(
            store(&ed(1)).check_capability_cert(&c, 150),
            Err(Error::BadKey)
        );
        // and an Ed25519 cert with a composite-length pk
        let mut c = cap(&ed(1), &comp(2));
        c.alg = None;
        assert_eq!(c.verifying_key(), Err(Error::BadKey));
    }

    #[test]
    fn composite_cert_with_partial_sig_is_bad_signature() {
        let (ca, srv) = (comp(1), comp(2));
        let mut c = cap(&ca, &srv);
        let sig = from_hex(&c.sig).unwrap();
        c.sig = to_hex(&sig[composite::SIGNATURE_LEN - 64..]);
        assert_eq!(
            store(&ca).check_capability_cert(&c, 150),
            Err(Error::BadSignature)
        );
        c.sig = to_hex(&sig[..composite::SIGNATURE_LEN - 64]);
        assert_eq!(
            store(&ca).check_capability_cert(&c, 150),
            Err(Error::BadSignature)
        );
    }

    #[test]
    fn alg_is_inside_the_signed_body() {
        let (ca, srv) = (ed(1), comp(2));
        let c = cap(&ca, &srv);
        let ts = store(&ca);
        ts.check_capability_cert(&c, 150).unwrap();
        let mut removed = c.clone();
        removed.alg = None;
        assert!(ts.check_capability_cert(&removed, 150).is_err());
        let mut changed = c.clone();
        changed.alg = Some(ALG_ED25519.into());
        assert!(ts.check_capability_cert(&changed, 150).is_err());
        let i = ident(&ca, &srv);
        let mut removed = i.clone();
        removed.alg = None;
        assert!(ts.check_identity_cert(&removed, 150).is_err());
        // a v1 cert that gains an explicit alg member no longer verifies
        let mut v1 = cap(&ca, &ed(3));
        v1.alg = Some(ALG_ED25519.into());
        assert_eq!(ts.check_capability_cert(&v1, 150), Err(Error::BadSignature));
    }

    #[test]
    fn composite_id_mismatch() {
        let (ca, srv) = (ed(1), comp(2));
        let mut c = cap(&ca, &srv);
        c.server_id = id_of_bytes(&comp(3).public_key_bytes());
        c.sign_with(&ca, &mut OsRng).unwrap();
        assert_eq!(
            store(&ca).check_capability_cert(&c, 150),
            Err(Error::IdMismatch)
        );
        // the id covers all 1984 bytes, not only the Ed25519 half
        let pk = srv.public_key_bytes();
        assert_ne!(id_of_bytes(&pk), id_of_bytes(&pk[pk.len() - 32..]));
    }

    #[test]
    fn tool_record_signed_by_composite_server_key() {
        let (ca, srv) = (ed(1), comp(2));
        let cert = cap(&ca, &srv);
        let t = tool(&srv);
        assert_eq!(hex_len(&t.sig), composite::SIGNATURE_LEN);
        t.check_signed_by(&cert).unwrap();
        let mut bad = t.clone();
        bad.name = "u".into();
        assert_eq!(bad.check_signed_by(&cert), Err(Error::BadSignature));
        // a plain Ed25519 signature by the Ed25519 half (its seed is the last 32 bytes of
        // the private key, here all 2s) does not pass
        let mut forged = t.clone();
        forged
            .sign_with(
                &CertSigner::Ed25519(Box::new(SigningKey::from_bytes(&[2; 32]))),
                &mut OsRng,
            )
            .unwrap();
        assert_eq!(hex_len(&forged.sig), 64);
        assert_eq!(forged.check_signed_by(&cert), Err(Error::BadSignature));
    }

    #[test]
    fn tool_record_alg_mixups_fail() {
        let cert_c = cap(&ed(1), &comp(2));
        let cert_e = cap(&ed(1), &ed(2));
        let t_e = tool(&ed(2));
        let t_c = tool(&comp(2));
        t_e.check_signed_by(&cert_e).unwrap();
        assert_eq!(t_e.check_signed_by(&cert_c), Err(Error::BadSignature));
        assert_eq!(t_c.check_signed_by(&cert_e), Err(Error::BadSignature));
    }

    #[test]
    fn delegation_token_signed_by_composite_user_key() {
        let (reg, user) = (ed(1), comp(2));
        let cert = ident(&reg, &user);
        let key = cert.verifying_key().unwrap();
        let mut d = DelegationToken {
            from: cert.id.clone(),
            to: "agent".into(),
            scope: vec!["a".into()],
            exp: 500,
            sig: String::new(),
        };
        d.sign_with(&user, &mut OsRng).unwrap();
        d.verify_with(&key).unwrap();
        // an Ed25519 key cannot verify a composite signature
        assert_eq!(
            d.verify_with(&ed(2).verifying_key()),
            Err(Error::BadSignature)
        );
        d.exp = 501;
        assert_eq!(d.verify_with(&key), Err(Error::BadSignature));
    }

    #[test]
    fn verifying_key_length_checks() {
        assert_eq!(
            VerifyingKey::new(Alg::Ed25519, &[0; 31]),
            Err(Error::BadKey)
        );
        assert_eq!(
            VerifyingKey::new(Alg::Composite, &[0; 32]),
            Err(Error::BadKey)
        );
        assert_eq!(VerifyingKey::new(Alg::Composite, &[]), Err(Error::BadKey));
        let k = VerifyingKey::new(Alg::Ed25519, &[0; 32]).unwrap();
        assert_eq!(k.verify(b"m", &[]), Err(Error::BadSignature));
    }
}

#[cfg(test)]
mod edge_tests_d3b {
    //! D3b edge cases (spec-pq §4): composite halves, cross-alg key confusion, `alg` spelling,
    //! `alg: null`, frozen v1 bodies, length boundaries, no-panic properties.
    use super::*;
    use proptest::prelude::*;
    use rand::rngs::OsRng;

    const MLDSA_PK: usize = 1952;
    const MLDSA_SIG: usize = 3309;

    fn ed(seed: u8) -> CertSigner {
        CertSigner::Ed25519(Box::new(SigningKey::from_bytes(&[seed; 32])))
    }
    /// Composite key whose Ed25519 seed equals `ed(seed)`'s (RFC 10073 sk = mldsaSeed || edSeed).
    fn comp(seed: u8) -> CertSigner {
        CertSigner::Composite(Box::new(composite::SigningKey::from_bytes(&[seed; 64])))
    }
    fn alg_of(s: &CertSigner) -> Option<String> {
        match s.alg() {
            Alg::Ed25519 => None,
            Alg::Composite => Some(ALG_COMPOSITE.into()),
        }
    }
    fn ed_half(s: &CertSigner) -> [u8; 32] {
        s.public_key_bytes()[MLDSA_PK..].try_into().unwrap()
    }

    fn cap(issuer: &CertSigner, subject: &CertSigner) -> CapabilityCert {
        let pk = subject.public_key_bytes();
        let mut c = CapabilityCert {
            server_id: id_of_bytes(&pk),
            pk: to_hex(&pk),
            capabilities: vec!["tools".into()],
            issuer: "ca".into(),
            issued_at: 100,
            expires_at: 200,
            alg: alg_of(subject),
            sig: String::new(),
        };
        c.sign_with(issuer, &mut OsRng).unwrap();
        c
    }

    fn ident(registry: &CertSigner, subject: &CertSigner) -> IdentityCert {
        let pk = subject.public_key_bytes();
        let mut c = IdentityCert {
            id: id_of_bytes(&pk),
            kind: IdentityKind::User,
            pk: to_hex(&pk),
            registry: "reg".into(),
            issued_at: 100,
            expires_at: 200,
            alg: alg_of(subject),
            wallet: None,
            sig: String::new(),
        };
        c.sign_with(registry, &mut OsRng).unwrap();
        c
    }

    fn store_key(key: VerifyingKey) -> TrustStore {
        let mut ts = TrustStore::new();
        ts.add_issuer_key("ca", key.clone());
        ts.add_registry_key("reg", key);
        ts
    }
    fn store(issuer: &CertSigner) -> TrustStore {
        store_key(issuer.verifying_key())
    }

    fn tool(srv: &CertSigner) -> ToolRecord {
        let mut t = ToolRecord {
            server_id: id_of_bytes(&srv.public_key_bytes()),
            name: "t".into(),
            version: "1".into(),
            def_hash: "00".repeat(32),
            output_level: OutputLevel::Public,
            risk: Risk::Low,
            sig: String::new(),
        };
        t.sign_with(srv, &mut OsRng).unwrap();
        t
    }

    fn sig_bytes(h: &str) -> Vec<u8> {
        from_hex(h).unwrap()
    }

    // ---- AC2/AC4: each half of the composite issuer signature is required ----

    #[test]
    fn composite_issuer_sig_valid_ed_half_garbage_mldsa_half_is_bad_signature() {
        let (ca, srv) = (comp(1), comp(2));
        let ts = store(&ca);
        let c = cap(&ca, &srv);
        ts.check_capability_cert(&c, 150).unwrap();
        let sig = sig_bytes(&c.sig);
        for fill in [0x00u8, 0xff, 0x5a] {
            let mut s = sig.clone();
            s[..MLDSA_SIG].fill(fill);
            let mut bad = c.clone();
            bad.sig = to_hex(&s);
            assert_eq!(
                ts.check_capability_cert(&bad, 150),
                Err(Error::BadSignature),
                "fill {fill:#x}"
            );
        }
        // one flipped bit in the ML-DSA half, Ed half untouched
        let mut s = sig.clone();
        s[MLDSA_SIG / 2] ^= 1;
        let mut bad = c.clone();
        bad.sig = to_hex(&s);
        assert_eq!(
            ts.check_capability_cert(&bad, 150),
            Err(Error::BadSignature)
        );
    }

    #[test]
    fn composite_issuer_sig_valid_mldsa_half_garbage_ed_half_is_bad_signature() {
        let (ca, srv) = (comp(1), comp(2));
        let ts = store(&ca);
        let c = cap(&ca, &srv);
        let sig = sig_bytes(&c.sig);
        for fill in [0x00u8, 0xff, 0x5a] {
            let mut s = sig.clone();
            s[MLDSA_SIG..].fill(fill);
            let mut bad = c.clone();
            bad.sig = to_hex(&s);
            assert_eq!(
                ts.check_capability_cert(&bad, 150),
                Err(Error::BadSignature),
                "fill {fill:#x}"
            );
        }
        // a valid plain Ed25519 signature over the v1 body by the same Ed key (not over M')
        let ed_sk = SigningKey::from_bytes(&[1; 32]);
        let mut s = sig.clone();
        s[MLDSA_SIG..].copy_from_slice(&crypto::sign(&ed_sk, &body(&c, TAG_CAP).unwrap()));
        let mut bad = c.clone();
        bad.sig = to_hex(&s);
        assert_eq!(
            ts.check_capability_cert(&bad, 150),
            Err(Error::BadSignature)
        );
    }

    #[test]
    fn composite_identity_sig_half_garbage_is_bad_signature() {
        let (reg, user) = (comp(1), comp(2));
        let ts = store(&reg);
        let c = ident(&reg, &user);
        ts.check_identity_cert(&c, 150).unwrap();
        let sig = sig_bytes(&c.sig);
        for range in [0..MLDSA_SIG, MLDSA_SIG..composite::SIGNATURE_LEN] {
            let mut s = sig.clone();
            s[range.clone()].fill(0);
            let mut bad = c.clone();
            bad.sig = to_hex(&s);
            assert_eq!(
                ts.check_identity_cert(&bad, 150),
                Err(Error::BadSignature),
                "{range:?}"
            );
        }
    }

    #[test]
    fn composite_sig_halves_spliced_from_two_certs_is_bad_signature() {
        let ca = comp(1);
        let ts = store(&ca);
        let a = cap(&ca, &comp(2));
        let b = cap(&ca, &comp(3));
        let (sa, sb) = (sig_bytes(&a.sig), sig_bytes(&b.sig));
        // ML-DSA half of a's signature + Ed half of b's (each valid over its own cert)
        let mut s = sa[..MLDSA_SIG].to_vec();
        s.extend_from_slice(&sb[MLDSA_SIG..]);
        let mut x = a.clone();
        x.sig = to_hex(&s);
        assert_eq!(ts.check_capability_cert(&x, 150), Err(Error::BadSignature));
        let mut y = b.clone();
        y.sig = to_hex(&s);
        assert_eq!(ts.check_capability_cert(&y, 150), Err(Error::BadSignature));
    }

    // ---- key confusion across algorithms ----

    #[test]
    fn helper_comp_and_ed_share_the_ed25519_component() {
        // precondition for the confusion tests below
        assert_eq!(ed_half(&comp(1)).to_vec(), ed(1).public_key_bytes());
    }

    #[test]
    fn composite_cert_against_store_with_only_issuer_ed_half_does_not_verify() {
        let (ca, srv) = (comp(1), comp(2));
        let c = cap(&ca, &srv);
        let ts = store_key(VerifyingKey::new(Alg::Ed25519, &ed_half(&ca)).unwrap());
        assert_eq!(ts.check_capability_cert(&c, 150), Err(Error::BadSignature));
        // stripping attack: keep only the Ed half of the composite signature
        let mut stripped = c.clone();
        stripped.sig = to_hex(&sig_bytes(&c.sig)[MLDSA_SIG..]);
        assert_eq!(
            ts.check_capability_cert(&stripped, 150),
            Err(Error::BadSignature)
        );
        // the same for an identity cert
        let i = ident(&ca, &srv);
        assert_eq!(ts.check_identity_cert(&i, 150), Err(Error::BadSignature));
        let mut stripped = i.clone();
        stripped.sig = to_hex(&sig_bytes(&i.sig)[MLDSA_SIG..]);
        assert_eq!(
            ts.check_identity_cert(&stripped, 150),
            Err(Error::BadSignature)
        );
    }

    #[test]
    fn ed25519_signed_cert_against_store_with_composite_issuer_does_not_verify() {
        // issuer configured as composite; a cert signed by its Ed25519 component alone
        let c = cap(&ed(1), &ed(2));
        assert_eq!(
            store(&comp(1)).check_capability_cert(&c, 150),
            Err(Error::BadSignature)
        );
        let i = ident(&ed(1), &ed(2));
        assert_eq!(
            store(&comp(1)).check_identity_cert(&i, 150),
            Err(Error::BadSignature)
        );
    }

    #[test]
    fn ed25519_key_equal_to_composite_tail_has_distinct_id_and_key() {
        let (c, e) = (comp(1), ed(1));
        let (cpk, epk) = (c.public_key_bytes(), e.public_key_bytes());
        assert_eq!(&cpk[MLDSA_PK..], epk.as_slice());
        assert_ne!(id_of_bytes(&cpk), id_of_bytes(&epk));
        // id_of over 32 bytes is unchanged by the generalisation
        let epk32: [u8; 32] = epk.clone().try_into().unwrap();
        assert_eq!(id_of_bytes(&epk), id_of(&epk32));
        assert_ne!(c.verifying_key(), e.verifying_key());
        // a v1 cert carrying the Ed25519 key is not re-labelled as the composite (and vice versa)
        let mut v1 = cap(&ed(9), &e);
        v1.alg = Some(ALG_COMPOSITE.into());
        assert_eq!(v1.verifying_key(), Err(Error::BadKey));
        let mut pq = cap(&ed(9), &c);
        pq.alg = None;
        assert_eq!(pq.verifying_key(), Err(Error::BadKey));
        // a composite cert whose id is the id of its Ed25519 half alone is rejected
        let mut pq = cap(&ed(9), &c);
        pq.server_id = id_of_bytes(&epk);
        pq.sign_with(&ed(9), &mut OsRng).unwrap();
        assert_eq!(
            store(&ed(9)).check_capability_cert(&pq, 150),
            Err(Error::IdMismatch)
        );
    }

    #[test]
    fn issuer_lookup_is_by_name_not_by_shared_component() {
        // store has the Ed25519 key under "ca" and the composite key (same Ed half) under "pq"
        let mut ts = TrustStore::new();
        ts.add_issuer_key("ca", ed(1).verifying_key());
        ts.add_issuer_key("pq", comp(1).verifying_key());
        let mut c = cap(&comp(1), &ed(2)); // composite-signed, names "ca"
        assert_eq!(ts.check_capability_cert(&c, 150), Err(Error::BadSignature));
        c.issuer = "pq".into();
        c.sign_with(&comp(1), &mut OsRng).unwrap();
        ts.check_capability_cert(&c, 150).unwrap();
        let mut e = cap(&ed(1), &ed(2));
        e.issuer = "pq".into();
        e.sign_with(&ed(1), &mut OsRng).unwrap();
        assert_eq!(ts.check_capability_cert(&e, 150), Err(Error::BadSignature));
    }

    #[test]
    fn self_signed_check_compares_whole_keys_across_algs() {
        // A composite subject reusing the issuer's Ed25519 key as its Ed half (component reuse,
        // forbidden by RFC 10073) is refused.
        let c = cap(&ed(1), &comp(1));
        assert_eq!(
            store(&ed(1)).check_capability_cert(&c, 150),
            Err(Error::SelfSigned)
        );
        // a subject identical to a composite issuer key is still caught
        let c = cap(&comp(1), &comp(1));
        assert_eq!(
            store(&comp(1)).check_capability_cert(&c, 150),
            Err(Error::SelfSigned)
        );
        let i = ident(&comp(1), &comp(1));
        assert_eq!(
            store(&comp(1)).check_identity_cert(&i, 150),
            Err(Error::SelfSigned)
        );
    }

    #[test]
    fn ed25519_subject_equal_to_composite_issuer_ed_half_is_self_signed() {
        // comp(1) has Ed25519 half = key [1; 32]
        let c = cap(&comp(1), &ed(1));
        assert_eq!(
            store(&comp(1)).check_capability_cert(&c, 150),
            Err(Error::SelfSigned)
        );
        let i = ident(&comp(1), &ed(1));
        assert_eq!(
            store(&comp(1)).check_identity_cert(&i, 150),
            Err(Error::SelfSigned)
        );
        // an unrelated Ed25519 subject is fine
        let c = cap(&comp(1), &ed(2));
        store(&comp(1)).check_capability_cert(&c, 150).unwrap();
    }

    // ---- AC1: alg spelling ----

    #[test]
    fn alg_parse_exact_names_only() {
        assert_eq!(Alg::parse(None), Ok(Alg::Ed25519));
        assert_eq!(Alg::parse(Some("ed25519")), Ok(Alg::Ed25519));
        assert_eq!(Alg::parse(Some("mldsa65-ed25519")), Ok(Alg::Composite));
        for a in [
            "ED25519",
            "Ed25519",
            " ed25519",
            "ed25519 ",
            "ed25519\0",
            "ed25519\n",
            "mldsa65-ed25519 ",
            " mldsa65-ed25519",
            "MLDSA65-ED25519",
            "mldsa65_ed25519",
            "mldsa65ed25519",
            "mldsa44-ed25519",
            "mldsa87-ed448",
            "ed25519-mldsa65",
            "ed448",
            "",
            "null",
            "\u{0435}d25519", // Cyrillic e
        ] {
            assert_eq!(Alg::parse(Some(a)), Err(Error::BadAlg), "{a:?}");
        }
    }

    #[test]
    fn bad_alg_spellings_rejected_on_both_cert_kinds_even_when_signed() {
        for a in ["ED25519", " ed25519", "mldsa65-ed25519 ", "Mldsa65-Ed25519"] {
            for subj in [ed(2), comp(2)] {
                let mut c = cap(&ed(1), &subj);
                c.alg = Some(a.into());
                c.sign_with(&ed(1), &mut OsRng).unwrap();
                assert_eq!(c.verifying_key(), Err(Error::BadAlg), "{a:?}");
                assert_eq!(
                    store(&ed(1)).check_capability_cert(&c, 150),
                    Err(Error::BadAlg),
                    "{a:?}"
                );
                let mut i = ident(&ed(1), &subj);
                i.alg = Some(a.into());
                i.sign_with(&ed(1), &mut OsRng).unwrap();
                assert_eq!(i.verifying_key(), Err(Error::BadAlg), "{a:?}");
                assert_eq!(
                    store(&ed(1)).check_identity_cert(&i, 150),
                    Err(Error::BadAlg),
                    "{a:?}"
                );
                // a tool record checked against such a cert is also refused
                let t = tool(&subj);
                assert_eq!(t.check_signed_by(&c), Err(Error::BadAlg), "{a:?}");
            }
        }
    }

    #[test]
    fn explicit_ed25519_alg_accepted_when_signed_with_it() {
        let mut c = cap(&ed(1), &ed(2));
        c.alg = Some(ALG_ED25519.into());
        c.sign_with(&ed(1), &mut OsRng).unwrap();
        store(&ed(1)).check_capability_cert(&c, 150).unwrap();
        assert_eq!(c.verifying_key().unwrap().alg(), Alg::Ed25519);
        assert!(serde_json::to_string(&c)
            .unwrap()
            .contains(r#""alg":"ed25519""#));
        // explicit "ed25519" is in the body: dropping it breaks the signature
        let mut dropped = c.clone();
        dropped.alg = None;
        assert_eq!(
            store(&ed(1)).check_capability_cert(&dropped, 150),
            Err(Error::BadSignature)
        );
    }

    // ---- AC1: `"alg": null` ----

    #[test]
    fn json_alg_null_is_absent_and_body_unchanged() {
        let c = cap(&ed(1), &ed(2));
        let mut v = serde_json::to_value(&c).unwrap();
        v.as_object_mut().unwrap().insert("alg".into(), Value::Null);
        let parsed: CapabilityCert = serde_json::from_value(v).unwrap();
        assert_eq!(parsed.alg, None);
        assert_eq!(parsed, c);
        assert_eq!(body(&parsed, TAG_CAP).unwrap(), body(&c, TAG_CAP).unwrap());
        assert!(!String::from_utf8(body(&parsed, TAG_CAP).unwrap())
            .unwrap()
            .contains("alg"));
        store(&ed(1)).check_capability_cert(&parsed, 150).unwrap();
        // re-serialisation drops the null member
        assert!(!serde_json::to_string(&parsed).unwrap().contains("alg"));

        let i = ident(&ed(1), &ed(2));
        let mut v = serde_json::to_value(&i).unwrap();
        v.as_object_mut().unwrap().insert("alg".into(), Value::Null);
        let parsed: IdentityCert = serde_json::from_value(v).unwrap();
        assert_eq!(parsed.alg, None);
        assert_eq!(body(&parsed, TAG_ID).unwrap(), body(&i, TAG_ID).unwrap());
        store(&ed(1)).check_identity_cert(&parsed, 150).unwrap();
    }

    #[test]
    fn json_alg_non_string_is_rejected_at_parse() {
        let c = cap(&ed(1), &ed(2));
        for bad in [json!(1), json!(true), json!(["ed25519"]), json!({})] {
            let mut v = serde_json::to_value(&c).unwrap();
            v.as_object_mut().unwrap().insert("alg".into(), bad.clone());
            assert!(
                serde_json::from_value::<CapabilityCert>(v).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn json_alg_empty_string_is_bad_alg_not_absent() {
        let c = cap(&ed(1), &ed(2));
        let mut v = serde_json::to_value(&c).unwrap();
        v.as_object_mut().unwrap().insert("alg".into(), json!(""));
        let parsed: CapabilityCert = serde_json::from_value(v).unwrap();
        assert_eq!(parsed.alg.as_deref(), Some(""));
        assert_eq!(parsed.verifying_key(), Err(Error::BadAlg));
    }

    // ---- AC2: composite pk with an all-zero ML-DSA part ----

    #[test]
    fn composite_pk_with_zero_mldsa_part_never_verifies() {
        let real = comp(2);
        let mut pk = real.public_key_bytes();
        pk[..MLDSA_PK].fill(0);
        let key = VerifyingKey::new(Alg::Composite, &pk).unwrap(); // length-only check
        let msg = b"m";
        let sig = real.sign(msg, &mut OsRng).unwrap();
        // the Ed half is valid for this Ed key, the ML-DSA half cannot pass
        assert_eq!(key.verify(msg, &sig), Err(Error::BadSignature));
        assert!(key.verify(msg, &[0u8; composite::SIGNATURE_LEN]).is_err());
        // whole key zero
        let zero = VerifyingKey::new(Alg::Composite, &[0u8; composite::PUBLIC_KEY_LEN]).unwrap();
        assert!(zero.verify(msg, &sig).is_err());
        assert!(zero.verify(msg, &[0u8; composite::SIGNATURE_LEN]).is_err());
    }

    #[test]
    fn tool_record_under_cert_with_zero_mldsa_pk_is_rejected() {
        let srv = comp(2);
        let mut pk = srv.public_key_bytes();
        pk[..MLDSA_PK].fill(0);
        let mut c = cap(&ed(1), &srv);
        c.pk = to_hex(&pk);
        c.server_id = id_of_bytes(&pk);
        c.sign_with(&ed(1), &mut OsRng).unwrap();
        // the cert check does not validate the subject key's structure (issuer's job)
        let _ = store(&ed(1)).check_capability_cert(&c, 150);
        let mut t = tool(&srv);
        t.server_id = c.server_id.clone();
        t.sign_with(&srv, &mut OsRng).unwrap();
        assert_eq!(t.check_signed_by(&c), Err(Error::BadSignature));
    }

    // ---- AC2: length boundaries on both sides ----

    #[test]
    fn composite_pk_length_boundaries() {
        let pk = comp(2).public_key_bytes();
        assert_eq!(pk.len(), 1984);
        for n in [0usize, 32, 1952, 1983, 1985, 2048] {
            let mut b = pk.clone();
            b.resize(n, 7);
            assert_eq!(
                VerifyingKey::new(Alg::Composite, &b),
                Err(Error::BadKey),
                "{n}"
            );
            let mut c = cap(&ed(1), &comp(2));
            c.pk = to_hex(&b);
            assert_eq!(c.verifying_key(), Err(Error::BadKey), "{n}");
            assert_eq!(
                store(&ed(1)).check_capability_cert(&c, 150),
                Err(Error::BadKey),
                "{n}"
            );
        }
        for n in [31usize, 33, 64] {
            assert_eq!(
                VerifyingKey::new(Alg::Ed25519, &vec![1; n]),
                Err(Error::BadKey),
                "{n}"
            );
        }
        // odd-length / non-hex pk is a hex error, not a panic
        let mut c = cap(&ed(1), &comp(2));
        c.pk.push('a');
        assert!(matches!(c.verifying_key(), Err(Error::Hex(_))));
        c.pk = "zz".repeat(1984);
        assert!(matches!(c.verifying_key(), Err(Error::Hex(_))));
    }

    #[test]
    fn composite_sig_length_boundaries() {
        let (ca, srv) = (comp(1), comp(2));
        let ts = store(&ca);
        let c = cap(&ca, &srv);
        let sig = sig_bytes(&c.sig);
        assert_eq!(sig.len(), 3373);
        for n in [0usize, 64, 3309, 3372, 3374, 4096] {
            let mut s = sig.clone();
            s.resize(n, 0);
            let mut bad = c.clone();
            bad.sig = to_hex(&s);
            assert_eq!(
                ts.check_capability_cert(&bad, 150),
                Err(Error::BadSignature),
                "{n}"
            );
        }
        let mut bad = c.clone();
        bad.sig.pop();
        assert!(matches!(
            ts.check_capability_cert(&bad, 150),
            Err(Error::Hex(_))
        ));
    }

    // ---- AC1: v1 bodies frozen; independent canon check of the composite body ----

    #[test]
    fn v1_bodies_byte_identical_with_alg_absent() {
        let (ca, srv) = (ed(1), ed(2));
        let pk = srv.public_key_bytes();
        let (sid, spk) = (id_of_bytes(&pk), to_hex(&pk));
        let c = cap(&ca, &srv);
        let gold = format!(
            r#"{{"capabilities":["tools"],"expires_at":200,"issued_at":100,"issuer":"ca","pk":"{spk}","server_id":"{sid}","t":"tmcp1/cap"}}"#
        );
        assert_eq!(body(&c, TAG_CAP).unwrap(), gold.as_bytes());
        // the Ed25519 CertSigner path equals the v1 signing path byte for byte
        let ca_sk = SigningKey::from_bytes(&[1; 32]);
        assert_eq!(c.sig, to_hex(&crypto::sign(&ca_sk, gold.as_bytes())));
        let mut v1 = c.clone();
        v1.sign(&ca_sk).unwrap();
        assert_eq!(v1.sig, c.sig);
        c.verify(&ca_sk.verifying_key().to_bytes()).unwrap();

        let i = ident(&ca, &srv);
        let gold = format!(
            r#"{{"expires_at":200,"id":"{sid}","issued_at":100,"kind":"user","pk":"{spk}","registry":"reg","t":"tmcp1/id"}}"#
        );
        assert_eq!(body(&i, TAG_ID).unwrap(), gold.as_bytes());
        assert_eq!(i.sig, to_hex(&crypto::sign(&ca_sk, gold.as_bytes())));
        // v1 JSON wire form has no alg member
        assert!(!serde_json::to_string(&i).unwrap().contains("alg"));
    }

    #[test]
    fn composite_body_carries_alg_and_sig_covers_exactly_it() {
        let (ca, srv) = (comp(1), comp(2));
        let pk = srv.public_key_bytes();
        let (sid, spk) = (id_of_bytes(&pk), to_hex(&pk));
        let c = cap(&ca, &srv);
        let gold = format!(
            r#"{{"alg":"mldsa65-ed25519","capabilities":["tools"],"expires_at":200,"issued_at":100,"issuer":"ca","pk":"{spk}","server_id":"{sid}","t":"tmcp1/cap"}}"#
        );
        assert_eq!(body(&c, TAG_CAP).unwrap(), gold.as_bytes());
        let ipk = ca.public_key_bytes();
        composite::verify(&ipk, gold.as_bytes(), &sig_bytes(&c.sig)).unwrap();
        // the same signature over the body without alg does not verify
        let no_alg = format!(
            r#"{{"capabilities":["tools"],"expires_at":200,"issued_at":100,"issuer":"ca","pk":"{spk}","server_id":"{sid}","t":"tmcp1/cap"}}"#
        );
        assert_eq!(
            composite::verify(&ipk, no_alg.as_bytes(), &sig_bytes(&c.sig)),
            Err(Error::BadSignature)
        );
        let i = ident(&ca, &srv);
        let gold = format!(
            r#"{{"alg":"mldsa65-ed25519","expires_at":200,"id":"{sid}","issued_at":100,"kind":"user","pk":"{spk}","registry":"reg","t":"tmcp1/id"}}"#
        );
        assert_eq!(body(&i, TAG_ID).unwrap(), gold.as_bytes());
        composite::verify(&ipk, gold.as_bytes(), &sig_bytes(&i.sig)).unwrap();
    }

    #[test]
    fn alg_relabel_between_valid_names_is_bad_key() {
        // composite subject relabelled to ed25519 with pk unchanged: length check refuses it
        let c = cap(&ed(1), &comp(2));
        let mut flipped = c.clone();
        flipped.alg = Some(ALG_ED25519.into());
        assert_eq!(
            store(&ed(1)).check_capability_cert(&flipped, 150),
            Err(Error::BadKey)
        );
        let i = ident(&ed(1), &comp(2));
        let mut flipped = i.clone();
        flipped.alg = None;
        assert_eq!(
            store(&ed(1)).check_identity_cert(&flipped, 150),
            Err(Error::BadKey)
        );
    }

    // ---- AC3: signatures follow the cert's alg ----

    #[test]
    fn tool_record_by_ed25519_key_against_composite_cert_is_bad_signature() {
        let cert = cap(&ed(1), &comp(2));
        // same Ed25519 key as the composite's Ed half, server id set to the cert's
        let mut t = tool(&ed(2));
        t.server_id = cert.server_id.clone();
        t.sign_with(&ed(2), &mut OsRng).unwrap();
        assert_eq!(sig_bytes(&t.sig).len(), 64);
        assert_eq!(t.check_signed_by(&cert), Err(Error::BadSignature));
        // Ed half of a genuine composite tool signature, stripped
        let good = tool(&comp(2));
        good.check_signed_by(&cert).unwrap();
        let mut stripped = good.clone();
        stripped.sig = to_hex(&sig_bytes(&good.sig)[MLDSA_SIG..]);
        assert_eq!(stripped.check_signed_by(&cert), Err(Error::BadSignature));
        // and against a v1 cert of the Ed half key: the stripped half covers M', not the body
        let v1 = cap(&ed(1), &ed(2));
        let mut s2 = stripped.clone();
        s2.server_id = v1.server_id.clone();
        assert_eq!(s2.check_signed_by(&v1), Err(Error::BadSignature));
    }

    #[test]
    fn tool_record_signature_half_garbage_against_composite_cert() {
        let srv = comp(2);
        let cert = cap(&ed(1), &srv);
        let t = tool(&srv);
        let sig = sig_bytes(&t.sig);
        for range in [0..MLDSA_SIG, MLDSA_SIG..composite::SIGNATURE_LEN] {
            let mut s = sig.clone();
            s[range.clone()].fill(0xa5);
            let mut bad = t.clone();
            bad.sig = to_hex(&s);
            assert_eq!(
                bad.check_signed_by(&cert),
                Err(Error::BadSignature),
                "{range:?}"
            );
        }
    }

    #[test]
    fn delegation_token_follows_user_cert_alg() {
        for (user, other) in [(comp(2), ed(2)), (ed(2), comp(2))] {
            let cert = ident(&ed(1), &user);
            let key = cert.verifying_key().unwrap();
            assert_eq!(key.alg(), user.alg());
            let mut d = DelegationToken {
                from: cert.id.clone(),
                to: "agent".into(),
                scope: vec!["a".into()],
                exp: 500,
                sig: String::new(),
            };
            d.sign_with(&user, &mut OsRng).unwrap();
            d.verify_with(&key).unwrap();
            // signed with the other alg of a key sharing the Ed25519 component
            d.sign_with(&other, &mut OsRng).unwrap();
            assert_eq!(d.verify_with(&key), Err(Error::BadSignature));
        }
    }

    // ---- AC4: composite signer always emits both halves ----

    #[test]
    fn composite_signer_always_emits_full_composite_signature() {
        let s = comp(4);
        assert_eq!(s.alg(), Alg::Composite);
        assert_eq!(s.public_key_bytes().len(), composite::PUBLIC_KEY_LEN);
        let big = [0u8; 10_000];
        for msg in [&b""[..], &b"x"[..], &big[..]] {
            let sig = s.sign(msg, &mut OsRng).unwrap();
            assert_eq!(sig.len(), composite::SIGNATURE_LEN);
            s.verifying_key().verify(msg, &sig).unwrap();
            // the Ed half alone is not a plain Ed25519 signature over msg
            let ed_key = VerifyingKey::new(Alg::Ed25519, &ed_half(&s)).unwrap();
            assert_eq!(
                ed_key.verify(msg, &sig[MLDSA_SIG..]),
                Err(Error::BadSignature)
            );
        }
        let mut d = DelegationToken {
            from: "u".into(),
            to: "a".into(),
            scope: vec![],
            exp: 1,
            sig: String::new(),
        };
        d.sign_with(&s, &mut OsRng).unwrap();
        assert_eq!(sig_bytes(&d.sig).len(), composite::SIGNATURE_LEN);
        let t = tool(&s);
        assert_eq!(sig_bytes(&t.sig).len(), composite::SIGNATURE_LEN);
    }

    // ---- no-panic properties ----

    fn alg_strategy() -> impl Strategy<Value = Option<String>> {
        prop_oneof![
            Just(None),
            Just(Some(ALG_ED25519.to_string())),
            Just(Some(ALG_COMPOSITE.to_string())),
            any::<String>().prop_map(Some),
        ]
    }

    fn pk_hex_strategy() -> impl Strategy<Value = String> {
        prop_oneof![
            proptest::collection::vec(any::<u8>(), 32).prop_map(|b| to_hex(&b)),
            proptest::collection::vec(any::<u8>(), composite::PUBLIC_KEY_LEN)
                .prop_map(|b| to_hex(&b)),
            proptest::collection::vec(any::<u8>(), 0..=2100).prop_map(|b| to_hex(&b)),
            "[0-9a-fA-Fxz ]{0,80}",
        ]
    }

    fn sig_hex_strategy() -> impl Strategy<Value = String> {
        prop_oneof![
            proptest::collection::vec(any::<u8>(), 64).prop_map(|b| to_hex(&b)),
            proptest::collection::vec(any::<u8>(), composite::SIGNATURE_LEN)
                .prop_map(|b| to_hex(&b)),
            proptest::collection::vec(any::<u8>(), 0..=3500).prop_map(|b| to_hex(&b)),
            "[0-9a-fA-Fxz ]{0,80}",
        ]
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]

        #[test]
        fn prop_verifying_key_and_verify_with_never_panic(
            alg in alg_strategy(),
            pk in pk_hex_strategy(),
            sig in sig_hex_strategy(),
        ) {
            let c = CapabilityCert {
                server_id: "s".into(),
                pk: pk.clone(),
                capabilities: vec![],
                issuer: "ca".into(),
                issued_at: 0,
                expires_at: 1,
                alg: alg.clone(),
                sig: sig.clone(),
            };
            let i = IdentityCert {
                id: "i".into(),
                kind: IdentityKind::Agent,
                pk,
                registry: "reg".into(),
                issued_at: 0,
                expires_at: 1,
                alg,
                wallet: None,
                sig,
            };
            if let Ok(k) = c.verifying_key() {
                // random data never verifies
                prop_assert!(c.verify_with(&k).is_err());
                prop_assert!(i.verify_with(&k).is_err());
                let t = ToolRecord {
                    server_id: "s".into(),
                    name: "n".into(),
                    version: "1".into(),
                    def_hash: String::new(),
                    output_level: OutputLevel::Public,
                    risk: Risk::Low,
                    sig: c.sig.clone(),
                };
                prop_assert!(t.check_signed_by(&c).is_err());
            }
            let _ = i.verifying_key();
            let _ = store(&ed(1)).check_capability_cert(&c, 0);
            let _ = store(&ed(1)).check_identity_cert(&i, 0);
        }

        #[test]
        fn prop_verify_with_random_key_bytes_never_panics(
            composite_alg in any::<bool>(),
            pk in proptest::collection::vec(any::<u8>(), composite::PUBLIC_KEY_LEN),
            sig in sig_hex_strategy(),
        ) {
            let (alg, bytes) = if composite_alg {
                (Alg::Composite, &pk[..])
            } else {
                (Alg::Ed25519, &pk[..32])
            };
            let k = VerifyingKey::new(alg, bytes).unwrap();
            let mut d = DelegationToken {
                from: "u".into(),
                to: "a".into(),
                scope: vec![],
                exp: 1,
                sig,
            };
            prop_assert!(d.verify_with(&k).is_err());
            // a real signature of the other algorithm under this random key
            let other = if composite_alg { ed(3) } else { comp(3) };
            d.sign_with(&other, &mut OsRng).unwrap();
            prop_assert!(d.verify_with(&k).is_err());
        }
    }
}
