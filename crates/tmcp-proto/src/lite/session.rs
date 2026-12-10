//! LITE session: per-direction HMAC keys, replay window and origin check (spec §4).

use super::handshake::Tier;
use rand::{CryptoRng, RngCore};
use serde_json::{json, Map, Value};
use thiserror::Error;
use tmcp_core::canon::{canon, from_hex, parse_strict, to_hex};
use tmcp_core::crypto::{hmac_sha256, hmac_verify};
use tmcp_core::error::Error as CoreError;
use tmcp_core::replay::ReplayWindow;

/// Wire version of the `tmcp` object and of the hello (`v`).
pub const VERSION: u64 = 1;
/// Direction label of client-to-server messages.
pub const DIR_C2S: &str = "c2s";
/// Direction label of server-to-client messages.
pub const DIR_S2C: &str = "s2c";
const SAMPLING: &str = "sampling/createMessage";

/// Why a LITE handshake step or a LITE message was refused.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum LiteError {
    /// An error from `tmcp-core`: hex decoding, canonical JSON or serialisation, a key or
    /// signature, the MAC, a degenerate X25519 shared secret, a certificate or tool-record
    /// check, or the replay window.
    #[error(transparent)]
    Core(#[from] CoreError),
    /// A message is malformed; the text names the part.
    #[error("malformed message: {0}")]
    Malformed(&'static str),
    /// The hello offers no tier the server supports.
    #[error("no common tier")]
    NoCommonTier,
    /// The server chose a tier the client did not offer.
    #[error("server chose a tier the client did not offer")]
    TierNotOffered,
    /// The hello's KEM offer is malformed: empty, a repeat, an unknown name, or `ek_c` not
    /// matching the offer of the hybrid.
    #[error("malformed KEM offer")]
    BadKemOffer,
    /// The server chose a KEM the client did not offer.
    #[error("server chose a KEM the client did not offer")]
    KemNotOffered,
    /// The server id differs from the expected one.
    #[error("server id differs from the expected one")]
    ServerIdMismatch,
    /// The advertised capabilities exceed the certificate's.
    #[error("advertised capabilities exceed the certificate")]
    CapabilityOverclaim,
    /// The message names another session's id.
    #[error("wrong session id")]
    BadSid,
    /// The message carries the wrong direction label.
    #[error("wrong direction")]
    BadDir,
    /// A message's origin differs from the session's server.
    #[error("sampling request origin differs from the session server")]
    BadOrigin,
    /// A server-to-client sampling request has no origin.
    #[error("sampling request without origin")]
    MissingOrigin,
    /// The tier is not available on this path (FULL goes through the FULL handshake).
    #[error("tier {got:?} is not available on this path")]
    WrongTier {
        /// The refused tier.
        got: Tier,
    },
    /// The session has ended: `now` is at or past its expiry.
    #[error("session ended: certificate or delegation expired")]
    SessionExpired,
    /// The message's context hash is absent or differs from the session's.
    #[error("message context hash differs from the session")]
    BadCtx,
}

/// One end of a LITE session. `k_send` MACs outgoing messages, `k_recv` checks incoming ones.
/// The fields are private; `Debug` prints the sid and the directions, never the keys.
pub struct Session {
    sid: String,
    k_send: [u8; 32],
    k_recv: [u8; 32],
    dir_send: &'static str,
    dir_recv: &'static str,
    server_id: String,
    replay: ReplayWindow,
    /// The session ends at this time: `seal` and `open` fail when `now >= not_after`. LITE: the
    /// capability cert's `expires_at`; FULL lowers it to the earliest of the certs and the
    /// delegation (full/handshake.rs).
    not_after: u64,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("sid", &self.sid)
            .field("dir_send", &self.dir_send)
            .field("server_id", &self.server_id)
            .field("not_after", &self.not_after)
            .finish_non_exhaustive()
    }
}

impl Session {
    /// A fresh session with an empty replay window; only the handshake builds one.
    pub(super) fn new(
        sid: String,
        keys: ([u8; 32], [u8; 32]),
        dirs: (&'static str, &'static str),
        server_id: String,
        not_after: u64,
    ) -> Self {
        Self {
            sid,
            k_send: keys.0,
            k_recv: keys.1,
            dir_send: dirs.0,
            dir_recv: dirs.1,
            server_id,
            replay: ReplayWindow::new(),
            not_after,
        }
    }

    /// The session id. It is on the wire, not secret (callers: full/handshake.rs, the eval).
    pub fn sid(&self) -> &str {
        &self.sid
    }

    /// The server this session is with; it is in the certificate, not secret (callers:
    /// `FullSession::server_id`, the eval).
    pub fn server_id(&self) -> &str {
        &self.server_id
    }

    /// `SessionExpired` once `now >= not_after` (callers: `seal`, `open`, `FullSession::seal_with`).
    pub(crate) fn check_alive(&self, now: u64) -> Result<(), LiteError> {
        if now >= self.not_after {
            return Err(LiteError::SessionExpired);
        }
        Ok(())
    }

    /// For the attack-suite adversary (key holder); not part of the protocol API.
    ///
    /// Seal `msg` under the send key exactly as a holder of the key could: `msg` is the whole
    /// JSON object including its own `tmcp` object (any `v`, `tier`, `sid`, `dir`, `ts`,
    /// `nonce`, `origin`, `ctx`, ...) but without `mac`; this computes HMAC(k_send, canon(msg)),
    /// inserts `mac` and returns the canonical bytes. It SKIPS everything `seal` does: the
    /// `not_after` check, the reserved-field check, and adding or overwriting any `tmcp` member
    /// (origin, ctx, tier, nonce, ts). It reads no state and changes none.
    ///
    /// # Errors
    /// `Malformed` if `msg` is not an object with a `tmcp` object (or already has a `mac`), or
    /// a canonicalisation error.
    #[cfg(feature = "adversary")]
    pub fn seal_raw(&self, msg: &Value) -> Result<Vec<u8>, LiteError> {
        let mut m = msg
            .as_object()
            .ok_or(LiteError::Malformed("not an object"))?
            .clone();
        let t = m
            .get_mut("tmcp")
            .and_then(Value::as_object_mut)
            .ok_or(LiteError::Malformed("missing tmcp"))?;
        if t.contains_key("mac") {
            return Err(LiteError::Malformed("mac present"));
        }
        let mac = hmac_sha256(&self.k_send, &canon(&Value::Object(m.clone()))?);
        m.get_mut("tmcp")
            .and_then(Value::as_object_mut)
            .expect("checked above")
            .insert("mac".into(), json!(to_hex(&mac)));
        Ok(canon(&Value::Object(m))?)
    }

    #[cfg(test)]
    pub(crate) fn k_send(&self) -> &[u8; 32] {
        &self.k_send
    }

    #[cfg(test)]
    pub(crate) fn k_recv(&self) -> &[u8; 32] {
        &self.k_recv
    }

    #[cfg(test)]
    pub(crate) fn dir_send(&self) -> &'static str {
        self.dir_send
    }

    #[cfg(test)]
    pub(crate) fn dir_recv(&self) -> &'static str {
        self.dir_recv
    }

    #[cfg(test)]
    pub(crate) fn set_server_id(&mut self, id: String) {
        self.server_id = id;
    }

    #[cfg(test)]
    pub(crate) fn not_after(&self) -> u64 {
        self.not_after
    }

    /// End the session no later than `t` (caller: the FULL handshake).
    pub(crate) fn lower_not_after(&mut self, t: u64) {
        self.not_after = self.not_after.min(t);
    }
}

/// Exactly 16 bytes as 32 lowercase hex chars.
pub(crate) fn check_hex16(s: &str, what: &'static str) -> Result<(), LiteError> {
    if s.len() == 32 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        Ok(())
    } else {
        Err(LiteError::Malformed(what))
    }
}

fn is_sampling(m: &Map<String, Value>) -> bool {
    m.get("method").and_then(Value::as_str) == Some(SAMPLING)
}

impl Session {
    /// Seal a JSON-RPC message (as a `Value`) with a `tmcp` object and MAC. Fails with
    /// `SessionExpired` once `now >= not_after`, like `open`.
    ///
    /// # Errors
    /// [`LiteError::SessionExpired`], [`LiteError::Malformed`] if `msg` is not an object, or
    /// [`LiteError::Core`] if it cannot be canonicalised.
    pub fn seal<R: RngCore + CryptoRng>(
        &mut self,
        msg: &Value,
        now: u64,
        rng: &mut R,
    ) -> Result<Vec<u8>, LiteError> {
        self.seal_ext(msg, Tier::Lite, &[], now, rng)
    }

    /// Seal with a given tier and extra fields inside the MACed `tmcp` object (FULL: `ctx`).
    pub(crate) fn seal_ext<R: RngCore + CryptoRng>(
        &mut self,
        msg: &Value,
        tier: Tier,
        extra: &[(&str, Value)],
        now: u64,
        rng: &mut R,
    ) -> Result<Vec<u8>, LiteError> {
        let origin = match msg.as_object() {
            Some(o) if self.dir_send == DIR_S2C && is_sampling(o) => Some(self.server_id.clone()),
            _ => None,
        };
        self.seal_inner(msg, tier, extra, now, rng, origin)
    }

    /// Test helper: seal with an arbitrary origin (a forged or missing one).
    #[cfg(test)]
    fn seal_with_origin<R: RngCore + CryptoRng>(
        &mut self,
        msg: &Value,
        now: u64,
        rng: &mut R,
        origin: Option<String>,
    ) -> Result<Vec<u8>, LiteError> {
        self.seal_inner(msg, Tier::Lite, &[], now, rng, origin)
    }

    fn seal_inner<R: RngCore + CryptoRng>(
        &mut self,
        msg: &Value,
        tier: Tier,
        extra: &[(&str, Value)],
        now: u64,
        rng: &mut R,
        origin: Option<String>,
    ) -> Result<Vec<u8>, LiteError> {
        self.check_alive(now)?;
        let mut m = msg
            .as_object()
            .ok_or(LiteError::Malformed("not an object"))?
            .clone();
        let mut nonce = [0u8; 16];
        rng.fill_bytes(&mut nonce);
        let mut t = Map::new();
        t.insert("v".into(), json!(VERSION));
        t.insert("tier".into(), json!(tier));
        t.insert("sid".into(), json!(self.sid));
        t.insert("dir".into(), json!(self.dir_send));
        t.insert("ts".into(), json!(now));
        t.insert("nonce".into(), json!(to_hex(&nonce)));
        if let Some(o) = origin {
            t.insert("origin".into(), json!(o));
        }
        for (k, x) in extra {
            t.insert((*k).into(), x.clone());
        }
        m.insert("tmcp".into(), Value::Object(t.clone()));
        let mac = hmac_sha256(&self.k_send, &canon(&Value::Object(m.clone()))?);
        t.insert("mac".into(), json!(to_hex(&mac)));
        m.insert("tmcp".into(), Value::Object(t));
        Ok(canon(&Value::Object(m))?)
    }

    /// Verify and strip a received message. The nonce is recorded only after the
    /// session lifetime, MAC, tier, sid, direction and origin checks pass.
    ///
    /// # Errors
    /// [`LiteError::SessionExpired`]; [`LiteError::Malformed`] for bytes that are not a JSON
    /// object with a `tmcp` object holding `mac`, `ts`, `sid`, `dir` and `nonce`, for a
    /// duplicate key, a wrong version or tier, or a nonce that is not 16 bytes of lowercase
    /// hex (`Malformed("nonce")`); [`LiteError::BadSid`], [`LiteError::BadDir`],
    /// [`LiteError::BadOrigin`], [`LiteError::MissingOrigin`]; [`LiteError::Core`] for a MAC
    /// that is not hex or does not verify, a message that cannot be canonicalised (a float,
    /// say), a replayed nonce, a timestamp outside the window (past or future), or a full
    /// window.
    pub fn open(&mut self, bytes: &[u8], now: u64) -> Result<Value, LiteError> {
        self.open_ext(bytes, now, Tier::Lite, None).map(|(v, _)| v)
    }

    /// Like `open` for a given tier; `expect_ctx` (FULL) is the session's ctx hash, which the
    /// message must carry, checked before the nonce is consumed. Also returns the
    /// (MAC-verified) `tmcp` object so the caller can check tier-specific fields.
    pub(crate) fn open_ext(
        &mut self,
        bytes: &[u8],
        now: u64,
        expect_tier: Tier,
        expect_ctx: Option<&str>,
    ) -> Result<(Value, Map<String, Value>), LiteError> {
        self.check_alive(now)?;
        let mut v = parse_strict(bytes).map_err(|e| match e {
            CoreError::DuplicateKey => LiteError::Malformed("duplicate key"),
            _ => LiteError::Malformed("not json"),
        })?;
        let m = v
            .as_object_mut()
            .ok_or(LiteError::Malformed("not an object"))?;
        let t = m
            .get_mut("tmcp")
            .and_then(Value::as_object_mut)
            .ok_or(LiteError::Malformed("missing tmcp"))?;
        let mac_hex = t
            .remove("mac")
            .and_then(|x| x.as_str().map(str::to_owned))
            .ok_or(LiteError::Malformed("missing mac"))?;
        let mac = from_hex(&mac_hex)?;
        hmac_verify(&self.k_recv, &canon(&v)?, &mac)?;
        let m = v.as_object_mut().expect("checked above");
        let t = m
            .get("tmcp")
            .and_then(Value::as_object)
            .expect("checked above");
        let field = |k: &'static str| {
            t.get(k)
                .and_then(Value::as_str)
                .ok_or(LiteError::Malformed(k))
        };
        let ts = t
            .get("ts")
            .and_then(Value::as_u64)
            .ok_or(LiteError::Malformed("ts"))?;
        if t.get("v") != Some(&json!(VERSION)) || t.get("tier") != Some(&json!(expect_tier)) {
            return Err(LiteError::Malformed("version or tier"));
        }
        if field("sid")? != self.sid {
            return Err(LiteError::BadSid);
        }
        if field("dir")? != self.dir_recv {
            return Err(LiteError::BadDir);
        }
        // any origin that is present must be the session server, in both directions
        match t.get("origin") {
            Some(o) if o.as_str() != Some(self.server_id.as_str()) => {
                return Err(LiteError::BadOrigin)
            }
            None if self.dir_recv == DIR_S2C && is_sampling(m) => {
                return Err(LiteError::MissingOrigin)
            }
            _ => {}
        }
        if let Some(want) = expect_ctx {
            if t.get("ctx").and_then(Value::as_str) != Some(want) {
                return Err(LiteError::BadCtx);
            }
        }
        let nonce = field("nonce")?.to_string();
        check_hex16(&nonce, "nonce")?;
        self.replay.check_and_insert(&nonce, ts, now)?;
        let tmcp = m
            .remove("tmcp")
            .and_then(|t| {
                if let Value::Object(o) = t {
                    Some(o)
                } else {
                    None
                }
            })
            .expect("checked above");
        Ok((v, tmcp))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lite::handshake::fixtures::{pair, NOW};
    use proptest::prelude::*;
    use rand::rngs::OsRng;

    fn payload() -> impl Strategy<Value = Value> {
        (any::<i32>(), "[a-z]{0,12}", any::<bool>()).prop_map(|(id, s, req)| {
            if req {
                json!({"jsonrpc":"2.0","id":id,"method":"tools/call","params":{"s":s}})
            } else {
                json!({"jsonrpc":"2.0","id":id,"result":{"s":s}})
            }
        })
    }

    fn sampling() -> Value {
        json!({"jsonrpc":"2.0","id":9,"method":SAMPLING,"params":{"p":"x"}})
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]

        #[test]
        fn single_byte_change_rejected(p in payload(), idx in any::<usize>(), x in 1u8..=255, c2s in any::<bool>()) {
            let (mut c, mut s) = pair();
            let (tx, rx) = if c2s { (&mut c, &mut s) } else { (&mut s, &mut c) };
            let mut b = tx.seal(&p, NOW, &mut OsRng).unwrap();
            let i = idx % b.len();
            b[i] ^= x;
            prop_assert!(rx.open(&b, NOW).is_err());
        }

        #[test]
        fn second_delivery_rejected(p in payload(), c2s in any::<bool>()) {
            let (mut c, mut s) = pair();
            let (tx, rx) = if c2s { (&mut c, &mut s) } else { (&mut s, &mut c) };
            let b = tx.seal(&p, NOW, &mut OsRng).unwrap();
            prop_assert_eq!(rx.open(&b, NOW).unwrap(), p);
            prop_assert_eq!(rx.open(&b, NOW), Err(LiteError::Core(CoreError::DuplicateNonce)));
            prop_assert_eq!(rx.open(&b, NOW + 5), Err(LiteError::Core(CoreError::DuplicateNonce)));
        }

        #[test]
        fn sampling_origin_not_server_rejected(o in "[0-9a-f]{32}") {
            let (mut c, mut s) = pair();
            prop_assume!(o != s.server_id);
            let b = s.seal_with_origin(&sampling(), NOW, &mut OsRng, Some(o)).unwrap();
            prop_assert_eq!(c.open(&b, NOW), Err(LiteError::BadOrigin));
        }

        #[test]
        fn other_session_rejected(p in payload(), c2s in any::<bool>()) {
            let (mut c1, mut s1) = pair();
            let (mut c2, mut s2) = pair();
            let b = if c2s { c1.seal(&p, NOW, &mut OsRng) } else { s1.seal(&p, NOW, &mut OsRng) }.unwrap();
            let rx = if c2s { &mut s2 } else { &mut c2 };
            prop_assert!(rx.open(&b, NOW).is_err());
            // right keys, wrong sid
            let mut s3 = pair().1;
            s3.k_recv = c1.k_send;
            s3.k_send = c1.k_recv;
            let b = c1.seal(&p, NOW, &mut OsRng).unwrap();
            prop_assert_eq!(s3.open(&b, NOW), Err(LiteError::BadSid));
        }

        #[test]
        fn reflected_message_rejected(p in payload()) {
            let (mut c, mut s) = pair();
            let b = c.seal(&p, NOW, &mut OsRng).unwrap();
            // back to the sender, unchanged
            prop_assert_eq!(c.open(&b, NOW), Err(LiteError::Core(CoreError::BadMac)));
            // dir rewritten to s2c
            let mut v: Value = serde_json::from_slice(&b).unwrap();
            v["tmcp"]["dir"] = json!("s2c");
            let b2 = serde_json::to_vec(&v).unwrap();
            prop_assert_eq!(c.open(&b2, NOW), Err(LiteError::Core(CoreError::BadMac)));
            // same keys in both directions: only the dir field stops the reflection
            let mut s2 = pair().1;
            s2.k_recv = c.k_send;
            s2.sid = c.sid.clone();
            s2.dir_recv = DIR_S2C;
            prop_assert_eq!(s2.open(&b, NOW), Err(LiteError::BadDir));
            prop_assert!(s.open(&b, NOW).is_ok());
        }
    }

    #[test]
    fn sampling_missing_origin_rejected() {
        let (mut c, mut s) = pair();
        let b = s
            .seal_with_origin(&sampling(), NOW, &mut OsRng, None)
            .unwrap();
        assert_eq!(c.open(&b, NOW), Err(LiteError::MissingOrigin));
        // c2s sampling-named message needs no origin
        let b = c.seal(&sampling(), NOW, &mut OsRng).unwrap();
        assert!(s.open(&b, NOW).is_ok());
    }

    #[test]
    fn timestamp_window_boundaries() {
        let (mut c, mut s) = pair();
        let m = json!({"jsonrpc":"2.0","method":"n"});
        let b = c.seal(&m, NOW, &mut OsRng).unwrap();
        assert!(s.open(&b, NOW + 30).is_ok());
        let b = c.seal(&m, NOW, &mut OsRng).unwrap();
        assert_eq!(
            s.open(&b, NOW + 31),
            Err(LiteError::Core(CoreError::StaleTimestamp))
        );
        // fresh session: the clock reading NOW is not lifted by the NOW + 30 above
        let (mut c, mut s) = pair();
        let b = c.seal(&m, NOW + 31, &mut OsRng).unwrap();
        assert_eq!(
            s.open(&b, NOW),
            Err(LiteError::Core(CoreError::StaleTimestamp))
        );
    }

    #[test]
    fn malformed_inputs_and_uppercase_mac() {
        let (mut c, mut s) = pair();
        for bad in [&b""[..], b"[]", b"{}", b"{\"tmcp\":1}", b"{\"tmcp\":{}}"] {
            assert!(s.open(bad, NOW).is_err());
        }
        assert!(c.seal(&json!([1]), NOW, &mut OsRng).is_err());
        assert!(c.seal(&json!({"f":1.5}), NOW, &mut OsRng).is_err());
        let b = c
            .seal(&json!({"jsonrpc":"2.0","method":"n"}), NOW, &mut OsRng)
            .unwrap();
        let mut v: Value = serde_json::from_slice(&b).unwrap();
        let mac = v["tmcp"]["mac"].as_str().unwrap().to_uppercase();
        v["tmcp"]["mac"] = json!(mac);
        assert!(s.open(&serde_json::to_vec(&v).unwrap(), NOW).is_err());
        assert!(s.open(&b, NOW).is_ok());
    }
}

#[cfg(test)]
mod edge_tests {
    use super::*;
    use crate::lite::handshake::fixtures::{pair, NOW};
    use rand::rngs::OsRng;
    use tmcp_core::replay::MAX_NONCES;

    /// RNG that always yields the same bytes, to pin the nonce.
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

    fn note() -> Value {
        json!({"jsonrpc":"2.0","method":"notifications/x"})
    }

    fn parse(b: &[u8]) -> Value {
        serde_json::from_slice(b).unwrap()
    }

    /// Edit the `tmcp` object of a sealed message, then re-MAC it with `key`
    /// (what a sender holding the key could produce).
    fn remac(b: &[u8], key: &[u8; 32], edit: impl FnOnce(&mut Map<String, Value>)) -> Vec<u8> {
        let mut v = parse(b);
        let t = v["tmcp"].as_object_mut().unwrap();
        t.remove("mac");
        edit(t);
        let mac = hmac_sha256(key, &canon(&v).unwrap());
        v["tmcp"]["mac"] = json!(to_hex(&mac));
        serde_json::to_vec(&v).unwrap()
    }

    // --- round trips ---

    #[test]
    fn notification_roundtrip_both_directions() {
        let (mut c, mut s) = pair();
        let b = c.seal(&note(), NOW, &mut OsRng).unwrap();
        assert_eq!(s.open(&b, NOW).unwrap(), note());
        let b = s.seal(&note(), NOW, &mut OsRng).unwrap();
        assert_eq!(c.open(&b, NOW).unwrap(), note());
        let m = json!({"jsonrpc":"2.0","method":"notifications/y","params":{"k":[1,2,3]}});
        let b = c.seal(&m, NOW, &mut OsRng).unwrap();
        let got = s.open(&b, NOW).unwrap();
        assert!(got.get("id").is_none());
        assert_eq!(got["method"], json!("notifications/y"));
    }

    #[test]
    fn sealed_wire_has_spec_fields() {
        let (mut c, _) = pair();
        c.not_after = u64::MAX; // a realistic clock is past the fixture certificates
        let b = c.seal(&note(), 1_700_000_000, &mut OsRng).unwrap();
        let v = parse(&b);
        let t = v["tmcp"].as_object().unwrap();
        assert_eq!(t["v"], json!(VERSION));
        assert_eq!(t["tier"], json!("lite"));
        assert_eq!(t["sid"], json!(c.sid));
        assert_eq!(t["dir"], json!("c2s"));
        assert_eq!(t["ts"], json!(1_700_000_000u64));
        assert_eq!(t["nonce"].as_str().unwrap().len(), 32);
        assert_eq!(t["mac"].as_str().unwrap().len(), 64);
        assert!(t.get("origin").is_none());
        // the wire is canonical JSON
        assert_eq!(canon(&v).unwrap(), b);
    }

    #[test]
    fn unicode_params_roundtrip() {
        let (mut c, mut s) = pair();
        let m = json!({"jsonrpc":"2.0","id":"\u{1F600}","method":"tools/call",
            "params":{"t":"h\u{e9}llo \u{202e}rtl \u{0}nul \"q\" \\ \u{2028}","\u{1F511}":"k","e\u{301}":1}});
        let b = c.seal(&m, NOW, &mut OsRng).unwrap();
        assert_eq!(s.open(&b, NOW).unwrap(), m);
        // NFC vs NFD forms are different strings: changing one breaks the MAC
        let b = c.seal(&m, NOW, &mut OsRng).unwrap();
        let mut v = parse(&b);
        v["params"]["t"] = json!("h\u{65}\u{301}llo \u{202e}rtl \u{0}nul \"q\" \\ \u{2028}");
        assert_eq!(
            s.open(&serde_json::to_vec(&v).unwrap(), NOW),
            Err(LiteError::Core(CoreError::BadMac))
        );
    }

    #[test]
    fn escaped_unicode_on_wire_is_equivalent() {
        let (mut c, mut s) = pair();
        let m = json!({"jsonrpc":"2.0","method":"n","params":{"t":"\u{e9}"}});
        let b = c.seal(&m, NOW, &mut OsRng).unwrap();
        let text = String::from_utf8(b).unwrap().replace('\u{e9}', "\\u00e9");
        assert!(text.contains("\\u00e9"));
        assert_eq!(s.open(text.as_bytes(), NOW).unwrap(), m);
    }

    #[test]
    fn one_megabyte_message_roundtrip_and_tamper() {
        let (mut c, mut s) = pair();
        let big = "a".repeat(1 << 20);
        let m = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"blob":big}});
        let b = c.seal(&m, NOW, &mut OsRng).unwrap();
        assert!(b.len() > 1 << 20);
        let mut bad = b.clone();
        let i = bad.len() / 2;
        bad[i] = b'b';
        assert_eq!(s.open(&bad, NOW), Err(LiteError::Core(CoreError::BadMac)));
        assert_eq!(s.open(&b, NOW).unwrap(), m);
    }

    #[test]
    fn empty_object_message_roundtrip() {
        let (mut c, mut s) = pair();
        let b = c.seal(&json!({}), NOW, &mut OsRng).unwrap();
        assert_eq!(s.open(&b, NOW).unwrap(), json!({}));
    }

    #[test]
    fn caller_supplied_tmcp_is_overwritten_on_seal() {
        let (mut c, mut s) = pair();
        let m = json!({"jsonrpc":"2.0","method":"n","tmcp":{"origin":"evil","sid":"x","mac":"00"}});
        let b = c.seal(&m, NOW, &mut OsRng).unwrap();
        let t = parse(&b)["tmcp"].clone();
        assert!(t.get("origin").is_none());
        assert_eq!(t["sid"], json!(c.sid));
        let got = s.open(&b, NOW).unwrap();
        assert!(got.get("tmcp").is_none());
    }

    #[test]
    fn non_object_or_float_messages_not_sealed() {
        let (mut c, _) = pair();
        for bad in [json!(null), json!("s"), json!(1), json!([]), json!(true)] {
            assert_eq!(
                c.seal(&bad, NOW, &mut OsRng),
                Err(LiteError::Malformed("not an object"))
            );
        }
        assert_eq!(
            c.seal(&json!({"p":{"deep":[0.5]}}), NOW, &mut OsRng),
            Err(LiteError::Core(CoreError::Float))
        );
    }

    // --- tampering after sealing ---

    #[test]
    fn extra_fields_after_sealing_rejected() {
        let (mut c, mut s) = pair();
        let b = c.seal(&note(), NOW, &mut OsRng).unwrap();
        let mut v = parse(&b);
        v["id"] = json!(1);
        assert_eq!(
            s.open(&serde_json::to_vec(&v).unwrap(), NOW),
            Err(LiteError::Core(CoreError::BadMac))
        );
        let mut v = parse(&b);
        v["tmcp"]["origin"] = json!(s.server_id);
        assert_eq!(
            s.open(&serde_json::to_vec(&v).unwrap(), NOW),
            Err(LiteError::Core(CoreError::BadMac))
        );
        let mut v = parse(&b);
        v["params"] = json!(null);
        assert_eq!(
            s.open(&serde_json::to_vec(&v).unwrap(), NOW),
            Err(LiteError::Core(CoreError::BadMac))
        );
        // removing a field also breaks the MAC
        let mut v = parse(&b);
        v.as_object_mut().unwrap().remove("jsonrpc");
        assert_eq!(
            s.open(&serde_json::to_vec(&v).unwrap(), NOW),
            Err(LiteError::Core(CoreError::BadMac))
        );
        // untouched original still opens (nothing was burned)
        assert_eq!(s.open(&b, NOW).unwrap(), note());
    }

    #[test]
    fn reordered_and_whitespace_wire_is_equivalent() {
        let (mut c, mut s) = pair();
        let m = json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"b":1,"a":2}});
        let b = c.seal(&m, NOW, &mut OsRng).unwrap();
        let v = parse(&b);
        let pretty = serde_json::to_vec_pretty(&v).unwrap();
        assert_ne!(pretty, b);
        // receiver re-canonicalizes: formatting does not matter
        assert_eq!(s.open(&pretty, NOW).unwrap(), m);
    }

    #[test]
    fn duplicate_key_injection_cannot_change_opened_value() {
        let (mut c, mut s) = pair();
        let m = json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{}});
        let b = c.seal(&m, NOW, &mut OsRng).unwrap();
        let text = String::from_utf8(b.clone()).unwrap();
        // appended duplicate: rejected as a duplicate key
        let appended = format!("{},\"method\":\"evil\"}}", &text[..text.len() - 1]);
        assert_eq!(
            s.open(appended.as_bytes(), NOW),
            Err(LiteError::Malformed("duplicate key"))
        );
        // prepended duplicate: rejected as well
        let prepended = format!("{{\"method\":\"evil\",{}", &text[1..]);
        assert_eq!(
            s.open(prepended.as_bytes(), NOW),
            Err(LiteError::Malformed("duplicate key"))
        );
        // the genuine message is still accepted (nothing was recorded)
        assert!(s.open(&b, NOW).is_ok());
    }

    // --- tmcp object checks (with a valid MAC) ---

    #[test]
    fn missing_tmcp_or_mac_rejected() {
        let (mut c, mut s) = pair();
        assert_eq!(
            s.open(&serde_json::to_vec(&note()).unwrap(), NOW),
            Err(LiteError::Malformed("missing tmcp"))
        );
        let b = c.seal(&note(), NOW, &mut OsRng).unwrap();
        for patch in [json!(null), json!(7), json!({"x":1}), json!([])] {
            let mut v = parse(&b);
            v["tmcp"]["mac"] = patch.clone();
            assert_eq!(
                s.open(&serde_json::to_vec(&v).unwrap(), NOW),
                Err(LiteError::Malformed("missing mac")),
                "{patch}"
            );
        }
        let mut v = parse(&b);
        v["tmcp"] = json!("x");
        assert_eq!(
            s.open(&serde_json::to_vec(&v).unwrap(), NOW),
            Err(LiteError::Malformed("missing tmcp"))
        );
    }

    #[test]
    fn mac_encoding_edges() {
        let (mut c, mut s) = pair();
        let b = c.seal(&note(), NOW, &mut OsRng).unwrap();
        let mac = parse(&b)["tmcp"]["mac"].as_str().unwrap().to_string();
        let with = |m: &str| {
            let mut v = parse(&b);
            v["tmcp"]["mac"] = json!(m);
            serde_json::to_vec(&v).unwrap()
        };
        assert_eq!(
            s.open(&with(&mac.to_uppercase()), NOW),
            Err(LiteError::Core(CoreError::Hex("non-hex character")))
        );
        assert_eq!(
            s.open(&with(""), NOW),
            Err(LiteError::Core(CoreError::BadMac))
        );
        assert_eq!(
            s.open(&with(&mac[..62]), NOW),
            Err(LiteError::Core(CoreError::BadMac))
        );
        assert_eq!(
            s.open(&with(&format!("{mac}00")), NOW),
            Err(LiteError::Core(CoreError::BadMac))
        );
        assert!(matches!(
            s.open(&with(&mac[..63]), NOW),
            Err(LiteError::Core(CoreError::Hex(_)))
        ));
        assert!(matches!(
            s.open(&with(&"zz".repeat(32)), NOW),
            Err(LiteError::Core(CoreError::Hex(_)))
        ));
        assert_eq!(
            s.open(&with(&"0".repeat(64)), NOW),
            Err(LiteError::Core(CoreError::BadMac))
        );
        // none of the above burned the nonce
        assert_eq!(s.open(&b, NOW).unwrap(), note());
    }

    #[test]
    fn version_and_tier_checked_after_mac() {
        let (mut c, mut s) = pair();
        for (k, val) in [
            ("v", json!(2)),
            ("v", json!(0)),
            ("v", json!("1")),
            ("tier", json!("full")),
            ("tier", json!("LITE")),
            ("tier", json!(null)),
        ] {
            let b = c.seal(&note(), NOW, &mut OsRng).unwrap();
            let forged = remac(&b, &c.k_send, |t| {
                t.insert(k.into(), val.clone());
            });
            assert!(
                matches!(s.open(&forged, NOW), Err(LiteError::Malformed(_))),
                "{k}={val}"
            );
        }
        for k in ["v", "tier", "sid", "dir", "ts", "nonce"] {
            let b = c.seal(&note(), NOW, &mut OsRng).unwrap();
            let forged = remac(&b, &c.k_send, |t| {
                t.remove(k);
            });
            assert!(
                matches!(s.open(&forged, NOW), Err(LiteError::Malformed(_))),
                "missing {k}"
            );
        }
    }

    #[test]
    fn ts_type_edges() {
        let (mut c, mut s) = pair();
        for val in [json!(-1), json!("150"), json!(null), json!(150.0)] {
            let b = c.seal(&note(), NOW, &mut OsRng).unwrap();
            let mut v = parse(&b);
            v["tmcp"].as_object_mut().unwrap().remove("mac");
            v["tmcp"]["ts"] = val.clone();
            if canon(&v).is_err() {
                continue; // floats cannot be MACed at all
            }
            let forged = remac(&b, &c.k_send, |t| {
                t.insert("ts".into(), val.clone());
            });
            assert_eq!(
                s.open(&forged, NOW),
                Err(LiteError::Malformed("ts")),
                "{val}"
            );
        }
        let b = c.seal(&note(), NOW, &mut OsRng).unwrap();
        let mut v = parse(&b);
        v["tmcp"]["ts"] = json!(150.0);
        assert!(s.open(&serde_json::to_vec(&v).unwrap(), NOW).is_err());
    }

    #[test]
    fn sid_and_dir_value_edges() {
        let (mut c, mut s) = pair();
        let upper = c.sid.to_uppercase();
        for (k, val, e) in [
            ("sid", json!(""), LiteError::BadSid),
            ("sid", json!(upper), LiteError::BadSid),
            ("sid", json!(1), LiteError::Malformed("sid")),
            ("dir", json!("s2c"), LiteError::BadDir),
            ("dir", json!("C2S"), LiteError::BadDir),
            ("dir", json!(""), LiteError::BadDir),
            ("dir", json!(["c2s"]), LiteError::Malformed("dir")),
        ] {
            let b = c.seal(&note(), NOW, &mut OsRng).unwrap();
            let forged = remac(&b, &c.k_send, |t| {
                t.insert(k.into(), val.clone());
            });
            assert_eq!(s.open(&forged, NOW), Err(e), "{k}={val}");
        }
    }

    // --- timestamps ---

    #[test]
    fn timestamp_window_both_sides() {
        // A fresh session per case: `now` below the window's high-water mark is lifted to it.
        let open_at = |ts: u64, now: u64| {
            let (mut c, mut s) = pair();
            (c.not_after, s.not_after) = (u64::MAX, u64::MAX);
            let b = c.seal(&note(), ts, &mut OsRng).unwrap();
            s.open(&b, now)
        };
        let stale = Err(LiteError::Core(CoreError::StaleTimestamp));
        assert!(open_at(NOW - 30, NOW).is_ok());
        assert!(open_at(NOW + 30, NOW).is_ok());
        assert_eq!(open_at(NOW - 31, NOW), stale);
        assert_eq!(open_at(NOW + 31, NOW), stale);
        // now near 0
        assert!(open_at(0, 0).is_ok());
        assert!(open_at(30, 0).is_ok());
        assert_eq!(open_at(31, 0), stale);
        assert!(open_at(0, 30).is_ok());
        assert_eq!(open_at(0, 31), stale);
        // now near u64::MAX (the last instant is the session end, so the clock stops one
        // before it): no overflow
        let m = u64::MAX - 1;
        assert!(open_at(m, m).is_ok());
        assert!(open_at(m - 30, m).is_ok());
        assert_eq!(open_at(m - 31, m), stale);
        assert!(open_at(m, m - 30).is_ok());
        assert_eq!(open_at(m, m - 31), stale);
        assert_eq!(open_at(m, 0), stale);
        assert_eq!(open_at(0, m), stale);
    }

    #[test]
    fn stale_message_does_not_burn_nonce() {
        let (mut c, mut s) = pair();
        let b = c.seal(&note(), NOW + 31, &mut Fixed(7)).unwrap();
        assert_eq!(
            s.open(&b, NOW),
            Err(LiteError::Core(CoreError::StaleTimestamp))
        );
        assert!(s.open(&b, NOW + 1).is_ok());
    }

    // --- replay and nonce ordering ---

    #[test]
    fn forged_message_does_not_burn_nonce() {
        let (mut c, mut s) = pair();
        let good = c.seal(&note(), NOW, &mut Fixed(1)).unwrap();
        // attacker reuses the same nonce with a bogus MAC and different body
        let mut v = parse(&good);
        v["method"] = json!("evil");
        assert_eq!(
            s.open(&serde_json::to_vec(&v).unwrap(), NOW),
            Err(LiteError::Core(CoreError::BadMac))
        );
        // attacker with a fresh nonce and a random MAC
        let other = c.seal(&note(), NOW, &mut Fixed(2)).unwrap();
        let mut v = parse(&other);
        v["tmcp"]["mac"] = json!("00".repeat(32));
        assert!(s.open(&serde_json::to_vec(&v).unwrap(), NOW).is_err());
        assert!(s.open(&good, NOW).is_ok());
        assert!(s.open(&other, NOW).is_ok());
    }

    #[test]
    fn rejected_sid_dir_origin_do_not_burn_nonce() {
        let (mut c, mut s) = pair();
        // wrong sid, valid MAC, nonce 3
        let b = c.seal(&note(), NOW, &mut Fixed(3)).unwrap();
        let bad_sid = remac(&b, &c.k_send, |t| {
            t.insert("sid".into(), json!("00".repeat(16)));
        });
        assert_eq!(s.open(&bad_sid, NOW), Err(LiteError::BadSid));
        let bad_dir = remac(&b, &c.k_send, |t| {
            t.insert("dir".into(), json!("s2c"));
        });
        assert_eq!(s.open(&bad_dir, NOW), Err(LiteError::BadDir));
        let bad_v = remac(&b, &c.k_send, |t| {
            t.insert("v".into(), json!(2));
        });
        assert!(s.open(&bad_v, NOW).is_err());
        assert!(s.open(&b, NOW).is_ok());
        // s2c sampling without origin, then the honest one with the same nonce
        let samp = json!({"jsonrpc":"2.0","id":1,"method":SAMPLING,"params":{}});
        let no_origin = s.seal_with_origin(&samp, NOW, &mut Fixed(4), None).unwrap();
        assert_eq!(c.open(&no_origin, NOW), Err(LiteError::MissingOrigin));
        let wrong = s
            .seal_with_origin(&samp, NOW, &mut Fixed(4), Some("ff".repeat(16)))
            .unwrap();
        assert_eq!(c.open(&wrong, NOW), Err(LiteError::BadOrigin));
        let ok = s.seal(&samp, NOW, &mut Fixed(4)).unwrap();
        assert!(c.open(&ok, NOW).is_ok());
        assert_eq!(
            c.open(&ok, NOW),
            Err(LiteError::Core(CoreError::DuplicateNonce))
        );
    }

    #[test]
    fn same_nonce_different_body_is_replay() {
        let (mut c, mut s) = pair();
        let a = c.seal(&note(), NOW, &mut Fixed(5)).unwrap();
        let b = c
            .seal(
                &json!({"jsonrpc":"2.0","method":"other"}),
                NOW + 1,
                &mut Fixed(5),
            )
            .unwrap();
        assert!(s.open(&a, NOW).is_ok());
        assert_eq!(
            s.open(&b, NOW + 1),
            Err(LiteError::Core(CoreError::DuplicateNonce))
        );
    }

    #[test]
    fn replay_window_holds_1000_nonces() {
        let (mut c, mut s) = pair();
        let first = c.seal(&note(), NOW, &mut OsRng).unwrap();
        assert!(s.open(&first, NOW).is_ok());
        let mut last = Vec::new();
        for _ in 1..MAX_NONCES {
            last = c.seal(&note(), NOW, &mut OsRng).unwrap();
            assert!(s.open(&last, NOW).is_ok());
        }
        // 1000 in-window nonces stored: the first is still remembered
        assert_eq!(
            s.open(&first, NOW),
            Err(LiteError::Core(CoreError::DuplicateNonce))
        );
        // the 1001st in-window message is rejected (ADR-023), nothing is evicted
        let next = c.seal(&note(), NOW, &mut OsRng).unwrap();
        assert_eq!(
            s.open(&next, NOW),
            Err(LiteError::Core(CoreError::WindowFull))
        );
        assert_eq!(
            s.open(&first, NOW),
            Err(LiteError::Core(CoreError::DuplicateNonce))
        );
        assert_eq!(
            s.open(&last, NOW),
            Err(LiteError::Core(CoreError::DuplicateNonce))
        );
        // after the window passes the old nonces expire and the message is accepted
        assert_eq!(
            s.open(&next, NOW + 1),
            Err(LiteError::Core(CoreError::WindowFull))
        ); // still inside the window
        let later = c.seal(&note(), NOW + 31, &mut OsRng).unwrap();
        assert!(s.open(&later, NOW + 31).is_ok());
    }

    #[test]
    fn nonces_per_direction_are_independent_sessions() {
        // a nonce value used c2s does not block the same value s2c
        let (mut c, mut s) = pair();
        let a = c.seal(&note(), NOW, &mut Fixed(6)).unwrap();
        let b = s.seal(&note(), NOW, &mut Fixed(6)).unwrap();
        assert!(s.open(&a, NOW).is_ok());
        assert!(c.open(&b, NOW).is_ok());
    }

    // --- sampling origin ---

    #[test]
    fn sampling_origin_edges() {
        let (mut c, mut s) = pair();
        let samp = json!({"jsonrpc":"2.0","id":1,"method":SAMPLING,"params":{}});
        // c2s sampling: no origin added, none needed
        let b = c.seal(&samp, NOW, &mut OsRng).unwrap();
        assert!(parse(&b)["tmcp"].get("origin").is_none());
        assert!(s.open(&b, NOW).is_ok());
        // s2c sampling notification (no id) still needs the origin
        let samp_note = json!({"jsonrpc":"2.0","method":SAMPLING,"params":{}});
        let b = s.seal(&samp_note, NOW, &mut OsRng).unwrap();
        assert_eq!(parse(&b)["tmcp"]["origin"], json!(s.server_id));
        assert!(c.open(&b, NOW).is_ok());
        let b = s
            .seal_with_origin(&samp_note, NOW, &mut OsRng, None)
            .unwrap();
        assert_eq!(c.open(&b, NOW), Err(LiteError::MissingOrigin));
        // origin case and type
        let up = s.server_id.to_uppercase();
        let b = s
            .seal_with_origin(&samp, NOW, &mut OsRng, Some(up))
            .unwrap();
        assert_eq!(c.open(&b, NOW), Err(LiteError::BadOrigin));
        let b = s
            .seal_with_origin(&samp, NOW, &mut OsRng, Some(String::new()))
            .unwrap();
        assert_eq!(c.open(&b, NOW), Err(LiteError::BadOrigin));
        let b = s.seal(&samp, NOW, &mut OsRng).unwrap();
        let k = s.k_send;
        let num = remac(&b, &k, |t| {
            t.insert("origin".into(), json!(1));
        });
        assert_eq!(c.open(&num, NOW), Err(LiteError::BadOrigin));
        let null = remac(&b, &k, |t| {
            t.insert("origin".into(), Value::Null);
        });
        assert_eq!(c.open(&null, NOW), Err(LiteError::BadOrigin));
        // method name match is exact
        let near = json!({"jsonrpc":"2.0","id":1,"method":"sampling/createmessage","params":{}});
        let b = s.seal(&near, NOW, &mut OsRng).unwrap();
        assert!(parse(&b)["tmcp"].get("origin").is_none());
    }

    #[test]
    fn sampling_origin_cannot_be_stripped_in_transit() {
        let (mut c, mut s) = pair();
        let samp = json!({"jsonrpc":"2.0","id":1,"method":SAMPLING,"params":{}});
        let b = s.seal(&samp, NOW, &mut OsRng).unwrap();
        let mut v = parse(&b);
        v["tmcp"].as_object_mut().unwrap().remove("origin");
        assert_eq!(
            c.open(&serde_json::to_vec(&v).unwrap(), NOW),
            Err(LiteError::Core(CoreError::BadMac))
        );
        assert!(c.open(&b, NOW).is_ok());
    }

    #[test]
    fn mirrored_keys_and_directions() {
        let (c, s) = pair();
        assert_eq!(c.k_send, s.k_recv);
        assert_eq!(c.k_recv, s.k_send);
        assert_ne!(c.k_send, s.k_send);
        assert_eq!(c.dir_send, s.dir_recv);
        assert_eq!(c.dir_recv, s.dir_send);
        assert_eq!(c.server_id, s.server_id);
    }
}

#[cfg(test)]
mod edge_tests_adr023 {
    use super::*;
    use crate::lite::handshake::fixtures::{pair, NOW};
    use rand::rngs::OsRng;
    use tmcp_core::replay::MAX_NONCES;

    fn note() -> Value {
        json!({"jsonrpc":"2.0","method":"n","params":{"a":[{"x":1}]}})
    }

    fn remac(b: &[u8], key: &[u8; 32], edit: impl FnOnce(&mut Map<String, Value>)) -> Vec<u8> {
        let mut v: Value = serde_json::from_slice(b).unwrap();
        let t = v["tmcp"].as_object_mut().unwrap();
        t.remove("mac");
        edit(t);
        let mac = hmac_sha256(key, &canon(&v).unwrap());
        v["tmcp"]["mac"] = json!(to_hex(&mac));
        serde_json::to_vec(&v).unwrap()
    }

    #[test]
    fn nonce_must_be_32_lowercase_hex() {
        let (mut c, mut s) = pair();
        let b = c.seal(&note(), NOW, &mut OsRng).unwrap();
        let good: Value = serde_json::from_slice(&b).unwrap();
        let nonce = good["tmcp"]["nonce"].as_str().unwrap().to_string();
        assert!(check_hex16(&nonce, "nonce").is_ok());
        let upper = "AB".repeat(16);
        let mixed = format!("{}A", &"ab".repeat(16)[..31]);
        let bad: Vec<String> = vec![
            upper,
            mixed,
            to_hex(&[1u8; 15]),
            to_hex(&[1u8; 17]),
            String::new(),
            format!("{}g", &"0".repeat(31)),
            "\u{e9}".repeat(16), // 32 bytes, not hex
            format!(" {}", &"0".repeat(31)),
        ];
        for n in bad {
            let forged = remac(&b, &c.k_send, |t| {
                t.insert("nonce".into(), json!(n.clone()));
            });
            assert_eq!(
                s.open(&forged, NOW),
                Err(LiteError::Malformed("nonce")),
                "{n:?}"
            );
        }
        // none of the rejections recorded anything; the genuine message opens once
        assert!(s.open(&b, NOW).is_ok());
        assert_eq!(
            s.open(&b, NOW),
            Err(LiteError::Core(CoreError::DuplicateNonce))
        );
    }

    #[test]
    fn nonce_length_check_runs_only_after_mac() {
        let (mut c, mut s) = pair();
        let b = c.seal(&note(), NOW, &mut OsRng).unwrap();
        let mut v: Value = serde_json::from_slice(&b).unwrap();
        v["tmcp"]["nonce"] = json!("ab");
        assert_eq!(
            s.open(&serde_json::to_vec(&v).unwrap(), NOW),
            Err(LiteError::Core(CoreError::BadMac))
        );
    }

    #[test]
    fn duplicate_keys_anywhere_rejected_before_mac() {
        let (mut c, mut s) = pair();
        let b = c.seal(&note(), NOW, &mut OsRng).unwrap();
        let text = String::from_utf8(b.clone()).unwrap();
        let sid = format!("\"sid\":\"{}\"", c.sid);
        let cases = [
            // repeated sid inside tmcp (identical value)
            text.replacen(&sid, &format!("{sid},{sid}"), 1),
            // duplicate inside an object in a params array
            text.replacen("{\"x\":1}", "{\"x\":1,\"x\":1}", 1),
            // key spelled with a unicode escape
            text.replacen(
                "\"method\":\"n\"",
                "\"method\":\"n\",\"\\u006dethod\":\"n\"",
                1,
            ),
            // duplicate tmcp object
            format!("{},\"tmcp\":{{}}}}", &text[..text.len() - 1]),
        ];
        for bad in cases {
            assert_ne!(bad, text);
            assert_eq!(
                s.open(bad.as_bytes(), NOW),
                Err(LiteError::Malformed("duplicate key")),
                "{bad}"
            );
        }
        assert_eq!(
            s.open(b"{\"a\":", NOW),
            Err(LiteError::Malformed("not json"))
        );
        assert_eq!(s.open(&b, NOW).unwrap(), note());
    }

    #[test]
    fn window_full_message_is_not_consumed_and_later_accepted() {
        let (mut c, mut s) = pair();
        for _ in 0..MAX_NONCES {
            let b = c.seal(&note(), NOW - 15, &mut OsRng).unwrap();
            s.open(&b, NOW - 15).unwrap();
        }
        let next = c.seal(&note(), NOW + 15, &mut OsRng).unwrap();
        assert_eq!(
            s.open(&next, NOW),
            Err(LiteError::Core(CoreError::WindowFull))
        );
        // at NOW+16 the ts NOW-15 nonces are 31 s old and expired; next is 1 s off
        assert_eq!(s.open(&next, NOW + 16).unwrap(), note());
        assert_eq!(
            s.open(&next, NOW + 16),
            Err(LiteError::Core(CoreError::DuplicateNonce))
        );
    }
}

#[cfg(test)]
mod edge_tests_fw1_03 {
    use super::*;
    use crate::lite::handshake::fixtures::{pair, NOW};
    use rand::rngs::OsRng;
    use tmcp_core::replay::MAX_NONCES;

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

    fn note() -> Value {
        json!({"jsonrpc":"2.0","method":"notifications/x"})
    }

    const STALE: Result<Value, LiteError> = Err(LiteError::Core(CoreError::StaleTimestamp));
    const DUP: Result<Value, LiteError> = Err(LiteError::Core(CoreError::DuplicateNonce));

    /// core-M1 at the session level: a message rejected as stale at NOW + 31 can never be
    /// accepted later, even when the clock steps back (the old test opened it at NOW + 30).
    #[test]
    fn stale_rejection_lifts_clock_so_message_never_accepted_later() {
        let (mut c, mut s) = pair();
        let b = c.seal(&note(), NOW, &mut OsRng).unwrap();
        assert_eq!(s.open(&b, NOW + 31), STALE);
        for now in [NOW + 30, NOW + 1, NOW, 0] {
            assert_eq!(s.open(&b, now), STALE, "now {now}");
        }
    }

    /// Item 6: a future-dated stale message does not consume its nonce; once accepted it is
    /// single use; and it expires at its own ts + 30.
    #[test]
    fn stale_future_message_not_burned_then_single_use() {
        let (mut c, mut s) = pair();
        s.not_after = u64::MAX;
        let b = c.seal(&note(), NOW + 31, &mut Fixed(7)).unwrap();
        assert_eq!(s.open(&b, NOW), STALE);
        assert_eq!(s.open(&b, NOW), STALE);
        assert_eq!(s.open(&b, NOW + 1).unwrap(), note());
        assert_eq!(s.open(&b, NOW + 1), DUP);
        assert_eq!(s.open(&b, NOW + 61), DUP); // ts + 30: still held
        assert_eq!(s.open(&b, NOW + 62), STALE); // ts + 31: stale, never accepted again
        assert_eq!(s.open(&b, NOW + 1), STALE); // clock back: still stale
    }

    #[test]
    fn clock_step_back_cannot_replay_evicted_message() {
        let (mut c, mut s) = pair();
        let b = c.seal(&note(), NOW, &mut OsRng).unwrap();
        assert!(s.open(&b, NOW).is_ok());
        let later = c.seal(&note(), NOW + 40, &mut OsRng).unwrap();
        assert!(s.open(&later, NOW + 40).is_ok()); // evicts b's nonce
        assert_eq!(s.open(&b, NOW), STALE);
        assert_eq!(s.open(&b, NOW + 30), STALE);
    }

    /// One window per session: a full window on one session does not affect another, and
    /// the same nonce value is independent across sessions (replaces the per-peer tests).
    #[test]
    fn sessions_have_independent_windows() {
        let (mut c1, mut s1) = pair();
        let (mut c2, mut s2) = pair();
        for i in 0..MAX_NONCES {
            s1.replay
                .check_and_insert(&format!("{i:032x}"), NOW, NOW)
                .unwrap();
        }
        let b1 = c1.seal(&note(), NOW, &mut Fixed(9)).unwrap();
        assert_eq!(
            s1.open(&b1, NOW),
            Err(LiteError::Core(CoreError::WindowFull))
        );
        let b2 = c2.seal(&note(), NOW, &mut Fixed(9)).unwrap();
        assert_eq!(s2.open(&b2, NOW).unwrap(), note());
        // s1's clock moving forward does not move s2's
        let (mut c3, mut s3) = pair();
        (c1.not_after, s1.not_after) = (u64::MAX, u64::MAX);
        let late = c1.seal(&note(), NOW + 100, &mut OsRng).unwrap();
        assert!(s1.open(&late, NOW + 100).is_ok());
        let b3 = c3.seal(&note(), NOW - 30, &mut OsRng).unwrap();
        assert_eq!(s3.open(&b3, NOW).unwrap(), note());
    }

    /// AC core-n1: a MAC with a single upper-case hex letter is rejected as hex, before the
    /// MAC check, and burns no nonce.
    #[test]
    fn single_uppercase_letter_in_mac_rejected() {
        let (mut c, mut s) = pair();
        let b = c.seal(&note(), NOW, &mut OsRng).unwrap();
        let mut v: Value = serde_json::from_slice(&b).unwrap();
        let mac = v["tmcp"]["mac"].as_str().unwrap().to_string();
        let i = mac
            .find(|ch: char| ch.is_ascii_lowercase())
            .expect("mac has a hex letter");
        let mut bad = mac.clone();
        bad.replace_range(i..=i, &mac[i..=i].to_uppercase());
        v["tmcp"]["mac"] = json!(bad);
        assert_eq!(
            s.open(&serde_json::to_vec(&v).unwrap(), NOW),
            Err(LiteError::Core(CoreError::Hex("non-hex character")))
        );
        assert_eq!(s.open(&b, NOW).unwrap(), note());
    }
}

#[cfg(test)]
mod edge_tests_fw1_33 {
    use super::*;
    use crate::lite::handshake::fixtures::{pair, NOW};
    use rand::rngs::OsRng;

    fn remac(b: &[u8], key: &[u8; 32], edit: impl FnOnce(&mut Map<String, Value>)) -> Vec<u8> {
        let mut v: Value = serde_json::from_slice(b).unwrap();
        let t = v["tmcp"].as_object_mut().unwrap();
        t.remove("mac");
        edit(t);
        let mac = hmac_sha256(key, &canon(&v).unwrap());
        v["tmcp"]["mac"] = json!(to_hex(&mac));
        canon(&v).unwrap()
    }

    // m4: any origin that is present must equal the session server, in both directions
    // (previously only a sampling request's origin was looked at).
    #[test]
    fn a_present_origin_must_be_the_server_in_both_directions() {
        let (mut c, mut s) = pair();
        let note = json!({"jsonrpc":"2.0","method":"n"});
        for (bad, why) in [
            (json!("evil"), "other id"),
            (json!(""), "empty"),
            (json!(1), "not a string"),
            (json!(null), "null"),
        ] {
            // c2s (the server opens it) and s2c non-sampling (the client opens it)
            let b = c.seal(&note, NOW, &mut OsRng).unwrap();
            let forged = remac(&b, &c.k_send, |t| {
                t.insert("origin".into(), bad.clone());
            });
            assert_eq!(s.open(&forged, NOW), Err(LiteError::BadOrigin), "c2s {why}");
            let b = s.seal(&note, NOW, &mut OsRng).unwrap();
            let forged = remac(&b, &s.k_send, |t| {
                t.insert("origin".into(), bad.clone());
            });
            assert_eq!(c.open(&forged, NOW), Err(LiteError::BadOrigin), "s2c {why}");
        }
        // the server id itself is accepted in both directions
        let id = json!(s.server_id);
        let b = c.seal(&note, NOW, &mut OsRng).unwrap();
        let ok = remac(&b, &c.k_send, |t| {
            t.insert("origin".into(), id.clone());
        });
        assert!(s.open(&ok, NOW).is_ok());
        let b = s.seal(&note, NOW, &mut OsRng).unwrap();
        let ok = remac(&b, &s.k_send, |t| {
            t.insert("origin".into(), id.clone());
        });
        assert!(c.open(&ok, NOW).is_ok());
    }
}

#[cfg(test)]
mod edge_tests_fw1_33_tw {
    use super::*;
    use crate::lite::handshake::fixtures::{key, pair, NOW};
    use rand::rngs::OsRng;
    use tmcp_core::canon::id_of;
    use tmcp_core::replay::MAX_NONCES;

    fn note() -> Value {
        json!({"jsonrpc":"2.0","method":"notifications/x"})
    }

    fn sampling() -> Value {
        json!({"jsonrpc":"2.0","id":9,"method":"sampling/createMessage","params":{}})
    }

    /// Re-MAC `b` with `key` after `edit` changed its `tmcp` object (a key holder's forgery).
    fn remac(b: &[u8], key: &[u8; 32], edit: impl FnOnce(&mut Map<String, Value>)) -> Vec<u8> {
        let mut v: Value = serde_json::from_slice(b).unwrap();
        let t = v["tmcp"].as_object_mut().unwrap();
        t.remove("mac");
        edit(t);
        let mac = hmac_sha256(key, &canon(&v).unwrap());
        v["tmcp"]["mac"] = json!(to_hex(&mac));
        canon(&v).unwrap()
    }

    /// An rng that must never be drawn from.
    struct NoDraw;
    impl RngCore for NoDraw {
        fn next_u32(&mut self) -> u32 {
            panic!("rng drawn")
        }
        fn next_u64(&mut self) -> u64 {
            panic!("rng drawn")
        }
        fn fill_bytes(&mut self, _: &mut [u8]) {
            panic!("rng drawn")
        }
        fn try_fill_bytes(&mut self, _: &mut [u8]) -> Result<(), rand::Error> {
            panic!("rng drawn")
        }
    }
    impl CryptoRng for NoDraw {}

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

    const EXPIRED: Result<Value, LiteError> = Err(LiteError::SessionExpired);

    // M8 boundaries: not_after - 1 works, not_after and anything later is refused, for
    // not_after = 1, 200 (the fixture) and u64::MAX (whose own instant is never usable).
    #[test]
    fn not_after_boundaries_both_sides() {
        for end in [1, 200, u64::MAX] {
            let (mut c, mut s) = pair();
            (c.not_after, s.not_after) = (end, end);
            let b = c.seal(&note(), end - 1, &mut OsRng).unwrap();
            assert_eq!(s.open(&b, end - 1).unwrap(), note(), "end {end}");
            let b = c.seal(&note(), end - 1, &mut OsRng).unwrap();
            assert_eq!(s.open(&b, end), EXPIRED, "end {end}");
            assert_eq!(s.open(&b, u64::MAX), EXPIRED, "end {end}");
            assert_eq!(
                c.seal(&note(), end, &mut OsRng),
                Err(LiteError::SessionExpired),
                "end {end}"
            );
            assert_eq!(
                s.seal(&note(), u64::MAX, &mut OsRng),
                Err(LiteError::SessionExpired),
                "end {end}"
            );
        }
    }

    // not_after = 0: the session is dead at every instant, including now = 0.
    #[test]
    fn not_after_zero_refuses_everything() {
        let (mut c, mut s) = pair();
        let b = c.seal(&note(), NOW, &mut OsRng).unwrap();
        (c.not_after, s.not_after) = (0, 0);
        for now in [0, 1, NOW, u64::MAX] {
            assert_eq!(
                c.seal(&note(), now, &mut OsRng),
                Err(LiteError::SessionExpired)
            );
            assert_eq!(s.open(&b, now), EXPIRED);
        }
    }

    // Expiry is checked first: before the message shape and before any rng draw.
    #[test]
    fn expired_seal_draws_no_randomness_and_wins_over_a_non_object() {
        let (mut c, _) = pair();
        assert_eq!(
            c.seal(&json!(1), 200, &mut NoDraw),
            Err(LiteError::SessionExpired)
        );
        assert_eq!(
            c.seal_ext(&json!(null), Tier::Full, &[], 200, &mut NoDraw),
            Err(LiteError::SessionExpired)
        );
        // one tick earlier the shape check is reached (still before the rng)
        assert_eq!(
            c.seal(&json!(1), 199, &mut NoDraw),
            Err(LiteError::Malformed("not an object"))
        );
    }

    // SessionExpired wins over every other open error: empty input, garbage, bad MAC, wrong
    // tier, bad origin, duplicate nonce, stale timestamp.
    #[test]
    fn session_expired_wins_over_every_other_open_error() {
        let (mut c, mut s) = pair();
        let good = c.seal(&note(), NOW, &mut OsRng).unwrap();
        assert_eq!(s.open(&good, NOW).unwrap(), note());
        // duplicate nonce at a live instant ...
        assert_eq!(
            s.open(&good, NOW),
            Err(LiteError::Core(CoreError::DuplicateNonce))
        );
        let mut v: Value = serde_json::from_slice(&good).unwrap();
        v["tmcp"]["mac"] = json!("00".repeat(32));
        let bad_mac = canon(&v).unwrap();
        let stale = c.seal(&note(), NOW - 31, &mut OsRng).unwrap();
        let other = c.seal(&note(), NOW, &mut OsRng).unwrap();
        let bad_origin = remac(&other, &c.k_send, |t| {
            t.insert("origin".into(), json!("evil"));
        });
        let full_tier = c
            .seal_ext(&note(), Tier::Full, &[], NOW, &mut OsRng)
            .unwrap();
        // ... and every input at not_after (and after) is SessionExpired
        for now in [200, 201, u64::MAX] {
            for (b, why) in [
                (&b""[..], "empty"),
                (&b"not json"[..], "garbage"),
                (&good[..], "duplicate nonce"),
                (&bad_mac[..], "bad mac"),
                (&stale[..], "stale"),
                (&bad_origin[..], "bad origin"),
                (&full_tier[..], "wrong tier"),
            ] {
                assert_eq!(s.open(b, now), EXPIRED, "{why} at {now}");
            }
        }
        // the live-time errors are the usual ones
        assert_eq!(s.open(b"", NOW), Err(LiteError::Malformed("not json")));
        assert_eq!(
            s.open(&bad_mac, NOW),
            Err(LiteError::Core(CoreError::BadMac))
        );
        assert_eq!(s.open(&bad_origin, NOW), Err(LiteError::BadOrigin));
    }

    // No replay-window state changes after a SessionExpired: the refused nonce is not burned
    // and the window's clock is not lifted to the refused `now`.
    #[test]
    fn session_expired_leaves_the_replay_window_untouched() {
        let (mut c, mut s) = pair();
        let b = c.seal(&note(), NOW, &mut Fixed(3)).unwrap();
        // u64::MAX would lift the high-water mark and make every later ts stale
        for _ in 0..3 {
            assert_eq!(s.open(&b, u64::MAX), EXPIRED);
            assert_eq!(s.open(&b, 200), EXPIRED);
        }
        assert_eq!(s.open(&b, NOW).unwrap(), note());
        assert_eq!(
            s.open(&b, NOW),
            Err(LiteError::Core(CoreError::DuplicateNonce))
        );
        // many expired attempts with distinct nonces never fill the window
        let mut late = Vec::new();
        for _ in 0..MAX_NONCES + 5 {
            late.push(c.seal(&note(), NOW, &mut OsRng).unwrap());
        }
        for b in &late {
            assert_eq!(s.open(b, 200), EXPIRED);
        }
        let fresh = c.seal(&note(), NOW, &mut OsRng).unwrap();
        assert_eq!(s.open(&fresh, NOW).unwrap(), note());
    }

    // m4: an absent origin is fine on c2s, even for a sampling-method body (only s2c sampling
    // requires one); an absent origin on s2c non-sampling is fine; s2c sampling without one
    // is MissingOrigin.
    #[test]
    fn absent_origin_rules() {
        let (mut c, mut s) = pair();
        let b = c.seal(&note(), NOW, &mut OsRng).unwrap();
        assert!(parse_strict(&b).unwrap()["tmcp"].get("origin").is_none());
        assert_eq!(s.open(&b, NOW).unwrap(), note());
        let b = c.seal(&sampling(), NOW, &mut OsRng).unwrap();
        assert!(parse_strict(&b).unwrap()["tmcp"].get("origin").is_none());
        assert_eq!(s.open(&b, NOW).unwrap(), sampling());
        let b = s.seal(&note(), NOW, &mut OsRng).unwrap();
        assert_eq!(c.open(&b, NOW).unwrap(), note());
        let b = s
            .seal_with_origin(&sampling(), NOW, &mut OsRng, None)
            .unwrap();
        assert_eq!(c.open(&b, NOW), Err(LiteError::MissingOrigin));
        // the honest s2c sampling seal carries the origin and opens
        let b = s.seal(&sampling(), NOW, &mut OsRng).unwrap();
        assert_eq!(c.open(&b, NOW).unwrap(), sampling());
    }

    /// Look-alikes of `id`: another server's real id, case, Unicode confusables, invisible
    /// characters, whitespace.
    fn look_alikes(id: &str) -> Vec<(String, &'static str)> {
        let other = id_of(&key(9).verifying_key().to_bytes());
        assert_ne!(other, id);
        let mut v = vec![
            (other, "another server id"),
            (id.to_uppercase(), "uppercase"),
            (format!("{id}\u{200b}"), "zero-width space"),
            (format!("\u{feff}{id}"), "bom"),
            (format!("{id} "), "trailing space"),
            (format!("{id}\0"), "nul"),
            (id[..id.len() - 1].to_string(), "one char short"),
        ];
        // fullwidth digit for the first ASCII digit; Cyrillic a/e/c for the first a/e/c
        if let Some(i) = id.find(|ch: char| ch.is_ascii_digit()) {
            let d = id.as_bytes()[i] - b'0';
            let fw = char::from_u32(0xff10 + u32::from(d)).unwrap();
            v.push((
                format!("{}{fw}{}", &id[..i], &id[i + 1..]),
                "fullwidth digit",
            ));
        }
        if let Some(i) = id.find(['a', 'e', 'c']) {
            let cy = match id.as_bytes()[i] {
                b'a' => '\u{430}',
                b'e' => '\u{435}',
                _ => '\u{441}',
            };
            v.push((format!("{}{cy}{}", &id[..i], &id[i + 1..]), "cyrillic"));
        }
        v.retain(|(s, _)| s != id);
        v
    }

    // m4: a present origin equal to another server's id, or a Unicode look-alike of the
    // session server's id, is BadOrigin in both directions, sampling or not.
    #[test]
    fn present_origin_look_alikes_refused_both_directions() {
        let (mut c, mut s) = pair();
        let cases = look_alikes(&s.server_id);
        assert!(cases.len() >= 8, "{cases:?}");
        for (bad, why) in cases {
            for body in [note(), sampling()] {
                let b = c.seal(&body, NOW, &mut OsRng).unwrap();
                let f = remac(&b, &c.k_send, |t| {
                    t.insert("origin".into(), json!(bad));
                });
                assert_eq!(s.open(&f, NOW), Err(LiteError::BadOrigin), "c2s {why}");
                let b = s.seal(&body, NOW, &mut OsRng).unwrap();
                let f = remac(&b, &s.k_send, |t| {
                    t.insert("origin".into(), json!(bad));
                });
                assert_eq!(c.open(&f, NOW), Err(LiteError::BadOrigin), "s2c {why}");
            }
        }
        // a refused origin burned no nonce: the honest stream still works
        let b = c.seal(&note(), NOW, &mut OsRng).unwrap();
        assert_eq!(s.open(&b, NOW).unwrap(), note());
    }

    // A refused origin does not consume the nonce (the origin check is before the replay
    // insert): the forged copy is refused, then the genuine message with the same nonce opens.
    #[test]
    fn bad_origin_burns_no_nonce() {
        let (mut c, mut s) = pair();
        let b = c.seal(&note(), NOW, &mut Fixed(5)).unwrap();
        let f = remac(&b, &c.k_send, |t| {
            t.insert("origin".into(), json!("evil"));
        });
        assert_eq!(s.open(&f, NOW), Err(LiteError::BadOrigin));
        assert_eq!(s.open(&b, NOW).unwrap(), note());
    }

    // The wire `v` is the VERSION const and a different one is refused.
    #[test]
    fn version_const_on_the_wire() {
        assert_eq!(VERSION, 1);
        let (mut c, mut s) = pair();
        let b = c.seal(&note(), NOW, &mut OsRng).unwrap();
        assert_eq!(parse_strict(&b).unwrap()["tmcp"]["v"], json!(VERSION));
        for v in [json!(VERSION + 1), json!(0), json!("1")] {
            let b = c.seal(&note(), NOW, &mut OsRng).unwrap();
            let f = remac(&b, &c.k_send, |t| {
                t.insert("v".into(), v.clone());
            });
            assert_eq!(
                s.open(&f, NOW),
                Err(LiteError::Malformed("version or tier")),
                "v {v}"
            );
        }
    }

    // The Tier enum serializes to the spec spellings; a FULL-tier message on the LITE open
    // is a tier mismatch (WrongTier is the handshake refusal, not a per-message one).
    #[test]
    fn tier_enum_on_the_wire() {
        let (mut c, mut s) = pair();
        let b = c.seal(&note(), NOW, &mut OsRng).unwrap();
        assert_eq!(parse_strict(&b).unwrap()["tmcp"]["tier"], json!("lite"));
        let b = c
            .seal_ext(&note(), Tier::Full, &[], NOW, &mut OsRng)
            .unwrap();
        assert_eq!(parse_strict(&b).unwrap()["tmcp"]["tier"], json!("full"));
        assert_eq!(
            s.open(&b, NOW),
            Err(LiteError::Malformed("version or tier"))
        );
    }
}

#[cfg(test)]
pub(crate) mod edge_tests_fw1_36_tw {
    use super::*;
    use crate::lite::client::Connected;
    use crate::lite::handshake::fixtures::{pair, NOW};
    use proptest::prelude::*;
    use rand::rngs::OsRng;

    const STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    const URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

    fn note() -> Value {
        json!({"jsonrpc":"2.0","method":"notifications/x"})
    }

    fn b64(bytes: &[u8], alphabet: &[u8; 64]) -> String {
        let mut out = String::new();
        for chunk in bytes.chunks(3) {
            let n = chunk
                .iter()
                .enumerate()
                .fold(0u32, |n, (i, b)| n | (u32::from(*b) << (16 - 8 * i)));
            for i in 0..=chunk.len() {
                out.push(alphabet[((n >> (18 - 6 * i)) & 63) as usize] as char);
            }
        }
        out
    }

    /// The form a key leaked in, if any: any 8-byte window of `k` as hex (either case) or as a
    /// decimal list (`{:?}` or `{:#?}`, whitespace ignored), or any 12-char window of its
    /// base64 (standard or URL alphabet).
    pub(crate) fn key_leak(text: &str, k: &[u8; 32]) -> Option<&'static str> {
        let squash: String = text.chars().filter(|c| !c.is_whitespace()).collect();
        let lower = squash.to_lowercase();
        for w in k.windows(8) {
            if lower.contains(&to_hex(w)) {
                return Some("hex");
            }
            let dec: Vec<String> = w.iter().map(u8::to_string).collect();
            if squash.contains(&dec.join(",")) {
                return Some("decimal");
            }
        }
        for alpha in [STD, URL] {
            let enc = b64(k, alpha);
            for i in 0..=enc.len() - 12 {
                if squash.contains(&enc[i..i + 12]) {
                    return Some("base64");
                }
            }
        }
        None
    }

    // The leak detector itself: every form it claims to catch is caught.
    #[test]
    fn key_leak_detector_catches_every_form() {
        let k: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(37).wrapping_add(11));
        assert_eq!(key_leak(&to_hex(&k), &k), Some("hex"));
        assert_eq!(key_leak(&to_hex(&k).to_uppercase(), &k), Some("hex"));
        assert_eq!(key_leak(&format!("{k:?}"), &k), Some("decimal"));
        assert_eq!(key_leak(&format!("{k:#?}"), &k), Some("decimal"));
        assert_eq!(key_leak(&b64(&k, STD), &k), Some("base64"));
        assert_eq!(key_leak(&b64(&k, URL), &k), Some("base64"));
        assert_eq!(key_leak("Session { sid: \"00\" }", &k), None);
    }

    fn session_with(keys: ([u8; 32], [u8; 32]), sid: &[u8; 16], end: u64) -> Session {
        Session::new(to_hex(sid), keys, (DIR_C2S, DIR_S2C), "srv".into(), end)
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]

        // M9: for random keys, no Debug form of a Session, nested or not, prints key bytes;
        // the sid is still shown.
        #[test]
        fn debug_never_prints_key_bytes(
            ks in any::<[u8; 32]>(),
            kr in any::<[u8; 32]>(),
            sid in any::<[u8; 16]>(),
            end in any::<u64>(),
        ) {
            let s = session_with((ks, kr), &sid, end);
            let texts = [
                format!("{s:?}"),
                format!("{s:#?}"),
                format!("{:?}", Some(&s)),
                format!("{:#?}", vec![&s, &s]),
            ];
            for t in &texts {
                prop_assert_eq!(key_leak(t, &ks), None, "k_send in {}", t);
                prop_assert_eq!(key_leak(t, &kr), None, "k_recv in {}", t);
                prop_assert!(t.contains(&to_hex(&sid)), "{}", t);
                prop_assert!(!t.contains("k_send") && !t.contains("k_recv"), "{}", t);
            }
            let conn = Connected { session: Some(s), warnings: vec![] };
            for t in [format!("{conn:?}"), format!("{conn:#?}")] {
                prop_assert_eq!(key_leak(&t, &ks), None, "{}", t);
                prop_assert_eq!(key_leak(&t, &kr), None, "{}", t);
            }
        }

        // M9: lower_not_after never raises the end, whatever the order of the inputs.
        #[test]
        fn lower_not_after_is_the_running_minimum(
            start in any::<u64>(),
            ts in proptest::collection::vec(any::<u64>(), 0..8),
        ) {
            let mut s = session_with(([1; 32], [2; 32]), &[3; 16], start);
            let mut min = start;
            for t in ts {
                s.lower_not_after(t);
                min = min.min(t);
                prop_assert_eq!(s.not_after(), min);
            }
        }
    }

    // M9: the replay window (the nonces seen so far) is not in the Debug output.
    #[test]
    fn debug_never_prints_the_replay_window() {
        let (mut c, mut s) = pair();
        let mut nonces = Vec::new();
        for _ in 0..5 {
            let b = c.seal(&note(), NOW, &mut OsRng).unwrap();
            let v: Value = serde_json::from_slice(&b).unwrap();
            nonces.push(v["tmcp"]["nonce"].as_str().unwrap().to_owned());
            s.open(&b, NOW).unwrap();
        }
        for t in [format!("{s:?}"), format!("{s:#?}")] {
            for n in &nonces {
                assert!(!t.to_lowercase().contains(n), "nonce {n} in {t}");
            }
            for word in ["replay", "seen", "ReplayWindow"] {
                assert!(!t.contains(word), "{word} in {t}");
            }
            assert!(t.contains(s.sid()), "{t}");
            for k in [s.k_send(), s.k_recv()] {
                assert_eq!(key_leak(&t, k), None, "{t}");
            }
        }
    }

    // M9: lower_not_after only lowers: a larger value and the same value leave it, a smaller
    // one and 0 lower it, and nothing raises it again.
    #[test]
    fn lower_not_after_boundaries() {
        let mut s = session_with(([1; 32], [2; 32]), &[3; 16], 100);
        s.lower_not_after(101);
        assert_eq!(s.not_after(), 100, "larger");
        s.lower_not_after(u64::MAX);
        assert_eq!(s.not_after(), 100, "u64::MAX");
        s.lower_not_after(100);
        assert_eq!(s.not_after(), 100, "equal");
        s.lower_not_after(99);
        assert_eq!(s.not_after(), 99, "smaller");
        s.lower_not_after(100);
        assert_eq!(s.not_after(), 99, "back up");
        s.lower_not_after(0);
        assert_eq!(s.not_after(), 0, "zero");
        s.lower_not_after(u64::MAX);
        assert_eq!(s.not_after(), 0, "zero stays");
        assert_eq!(s.check_alive(0), Err(LiteError::SessionExpired));
    }

    // A lowered end takes effect on seal and open at once, on both sides of the new boundary.
    #[test]
    fn lowered_end_applies_to_seal_and_open() {
        let (mut c, mut s) = pair();
        assert_eq!((c.not_after(), s.not_after()), (200, 200));
        c.lower_not_after(NOW + 1);
        s.lower_not_after(NOW + 1);
        let b = c.seal(&note(), NOW, &mut OsRng).unwrap();
        assert_eq!(s.open(&b, NOW).unwrap(), note());
        let b = c.seal(&note(), NOW, &mut OsRng).unwrap();
        assert_eq!(s.open(&b, NOW + 1), Err(LiteError::SessionExpired));
        assert_eq!(
            c.seal(&note(), NOW + 1, &mut OsRng),
            Err(LiteError::SessionExpired)
        );
        // a raising attempt after the lowering changes nothing
        c.lower_not_after(200);
        assert_eq!(
            c.seal(&note(), NOW + 1, &mut OsRng),
            Err(LiteError::SessionExpired)
        );
    }

    // check_alive: alive strictly before not_after, dead at and after it (0, 1, MAX).
    #[test]
    fn check_alive_boundaries() {
        let dead = Err(LiteError::SessionExpired);
        let s = |end| session_with(([1; 32], [2; 32]), &[3; 16], end);
        assert_eq!(s(0).check_alive(0), dead);
        assert_eq!(s(0).check_alive(u64::MAX), dead);
        assert_eq!(s(1).check_alive(0), Ok(()));
        assert_eq!(s(1).check_alive(1), dead);
        assert_eq!(s(u64::MAX).check_alive(u64::MAX - 1), Ok(()));
        assert_eq!(s(u64::MAX).check_alive(u64::MAX), dead);
    }

    // Every seal and open entry point refuses an expired session before any other check:
    // garbage bytes, empty bytes, a non-object message, a server-side sampling request.
    #[test]
    fn every_seal_and_open_path_checks_alive_first() {
        let (mut c, mut s) = pair();
        let dead = LiteError::SessionExpired;
        let sampling =
            json!({"jsonrpc":"2.0","id":9,"method":"sampling/createMessage","params":{}});
        for now in [200, u64::MAX] {
            assert_eq!(c.seal(&json!(null), now, &mut OsRng).unwrap_err(), dead);
            assert_eq!(s.seal(&sampling, now, &mut OsRng).unwrap_err(), dead);
            assert_eq!(
                c.seal_ext(&note(), Tier::Full, &[("ctx", json!("x"))], now, &mut OsRng)
                    .unwrap_err(),
                dead
            );
            assert_eq!(
                s.seal_with_origin(&note(), now, &mut OsRng, Some("x".into()))
                    .unwrap_err(),
                dead
            );
            assert_eq!(s.open(b"not json", now).unwrap_err(), dead);
            assert_eq!(s.open(b"", now).unwrap_err(), dead);
            assert_eq!(
                s.open_ext(b"{}", now, Tier::Full, Some("x")).unwrap_err(),
                dead
            );
        }
    }
}

#[cfg(all(test, feature = "adversary"))]
mod adversary_tests {
    use super::*;
    use crate::lite::handshake::fixtures::{pair, NOW};
    use rand::rngs::OsRng;

    /// The `tmcp` members of an honestly sealed message, minus the mac, as a raw template.
    fn template(c: &mut Session, extra: Option<(&str, Value)>) -> Value {
        let b = c
            .seal(&json!({"jsonrpc":"2.0","method":"n"}), NOW, &mut OsRng)
            .unwrap();
        let mut v: Value = serde_json::from_slice(&b).unwrap();
        let t = v["tmcp"].as_object_mut().unwrap();
        t.remove("mac");
        if let Some((k, x)) = extra {
            t.insert(k.into(), x);
        }
        v
    }

    // A key holder can forge any origin; the honest peer still refuses it.
    #[test]
    fn seal_raw_with_a_forged_origin_is_refused_by_the_honest_peer() {
        let (mut c, mut s) = pair();
        let t = template(&mut c, Some(("origin", json!("evil"))));
        let forged = c.seal_raw(&t).unwrap();
        assert_eq!(s.open(&forged, NOW), Err(LiteError::BadOrigin));
        // in the other direction too
        let t = template(&mut s, Some(("origin", json!("evil"))));
        let forged = s.seal_raw(&t).unwrap();
        assert_eq!(c.open(&forged, NOW), Err(LiteError::BadOrigin));
    }

    // seal_raw changes no state: normal sealing and the receiver's replay window behave as usual.
    #[test]
    fn seal_raw_does_not_change_the_senders_state() {
        let (mut c, mut s) = pair();
        let t = template(&mut c, None);
        let raw = c.seal_raw(&t).unwrap();
        // the receiver accepts the raw message once (nonce recorded) and then treats a replay
        // as a replay
        assert!(s.open(&raw, NOW).is_ok());
        assert_eq!(
            s.open(&raw, NOW),
            Err(LiteError::Core(CoreError::DuplicateNonce))
        );
        // the sender still seals normally, the receiver opens it
        let m = json!({"jsonrpc":"2.0","method":"after"});
        let b = c.seal(&m, NOW, &mut OsRng).unwrap();
        assert_eq!(s.open(&b, NOW).unwrap(), m);
        // the same raw template twice is the same bytes (nothing advanced), and a message
        // that already has a mac, or is not an object, is refused
        let t = template(&mut c, None);
        assert_eq!(c.seal_raw(&t), c.seal_raw(&t));
        assert!(c.seal_raw(&json!([1])).is_err());
        assert!(c.seal_raw(&json!({"tmcp": {"mac": "00"}})).is_err());
        assert!(c.seal_raw(&json!({"no": "tmcp"})).is_err());
    }
}

#[cfg(all(test, feature = "adversary"))]
mod adversary_tests_fw1_36_tw {
    use super::*;
    use crate::lite::handshake::fixtures::{pair, NOW};
    use rand::rngs::OsRng;

    fn template(tx: &mut Session, edit: impl FnOnce(&mut Map<String, Value>)) -> Value {
        let b = tx
            .seal(&json!({"jsonrpc":"2.0","method":"n"}), NOW, &mut OsRng)
            .unwrap();
        let mut v: Value = serde_json::from_slice(&b).unwrap();
        let t = v["tmcp"].as_object_mut().unwrap();
        t.remove("mac");
        edit(t);
        v
    }

    // ADR-037: seal_raw MACs with k_send only. The honest peer accepts the unedited template
    // (k_send = peer's k_recv); the sender itself cannot open it (its k_recv differs), so
    // seal_raw cannot produce a message under the peer's send key.
    #[test]
    fn seal_raw_uses_only_k_send() {
        let (mut c, mut s) = pair();
        let t0 = template(&mut c, |_| {});
        let raw = c.seal_raw(&t0).unwrap();
        // same MAC as HMAC(k_send, canon(msg)) for an identical template
        let t = template(&mut c, |_| {});
        let mut v: Value = serde_json::from_slice(&c.seal_raw(&t).unwrap()).unwrap();
        let mac = v["tmcp"].as_object_mut().unwrap().remove("mac").unwrap();
        assert_eq!(v, t);
        assert_eq!(
            mac,
            json!(to_hex(&hmac_sha256(c.k_send(), &canon(&t).unwrap())))
        );
        assert_ne!(
            mac,
            json!(to_hex(&hmac_sha256(c.k_recv(), &canon(&t).unwrap())))
        );
        // reflection to the sender fails at the MAC, for both roles
        assert_eq!(c.open(&raw, NOW), Err(LiteError::Core(CoreError::BadMac)));
        let t1 = template(&mut s, |_| {});
        let sraw = s.seal_raw(&t1).unwrap();
        assert_eq!(s.open(&sraw, NOW), Err(LiteError::Core(CoreError::BadMac)));
        assert!(s.open(&raw, NOW).is_ok());
        assert!(c.open(&sraw, NOW).is_ok());
    }

    // ADR-037: a seal_raw message claiming the peer's direction is refused by the peer
    // (BadDir), and by the sender itself (BadMac), in both roles.
    #[test]
    fn seal_raw_with_the_peers_direction_is_refused() {
        let (mut c, mut s) = pair();
        let tc = template(&mut c, |t| {
            t.insert("dir".into(), json!(DIR_S2C));
        });
        let fc = c.seal_raw(&tc);
        let fc = fc.unwrap();
        assert_eq!(s.open(&fc, NOW), Err(LiteError::BadDir));
        assert_eq!(c.open(&fc, NOW), Err(LiteError::Core(CoreError::BadMac)));
        let ts = template(&mut s, |t| {
            t.insert("dir".into(), json!(DIR_C2S));
        });
        let fs = s.seal_raw(&ts).unwrap();
        assert_eq!(c.open(&fs, NOW), Err(LiteError::BadDir));
        assert_eq!(s.open(&fs, NOW), Err(LiteError::Core(CoreError::BadMac)));
        // other sid, tier or an unknown direction: refused by the honest peer
        for (k, x, e) in [
            ("sid", json!("00".repeat(16)), LiteError::BadSid),
            ("dir", json!("x2y"), LiteError::BadDir),
            (
                "tier",
                json!("full"),
                LiteError::Malformed("version or tier"),
            ),
        ] {
            let tk = template(&mut c, |t| {
                t.insert(k.into(), x);
            });
            let f = c.seal_raw(&tk).unwrap();
            assert_eq!(s.open(&f, NOW), Err(e), "{k}");
        }
    }

    // seal_raw skips not_after on the sender, but the receiver's open still enforces it.
    #[test]
    fn seal_raw_on_an_expired_session_is_refused_at_open() {
        let (mut c, mut s) = pair();
        let t = template(&mut c, |_| {});
        c.lower_not_after(0);
        let raw = c.seal_raw(&t).unwrap();
        s.lower_not_after(NOW);
        assert_eq!(s.open(&raw, NOW), Err(LiteError::SessionExpired));
    }

    // FULL seal_raw: a wrong or missing ctx, or the LITE tier, is refused by the honest peer.
    #[test]
    fn full_seal_raw_with_a_wrong_ctx_is_refused() {
        use crate::full::context::FullError;
        use crate::full::handshake::fixtures::full_pair;
        let (mut c, mut s) = full_pair();
        let honest = c
            .seal(&json!({"jsonrpc":"2.0","method":"n"}), NOW, &mut OsRng)
            .unwrap();
        let mut t: Value = serde_json::from_slice(&honest).unwrap();
        t["tmcp"].as_object_mut().unwrap().remove("mac");
        assert_eq!(t["tmcp"]["ctx"], json!(c.ctx_hash()));
        type Edit = fn(&mut Map<String, Value>);
        let cases: [(Edit, FullError); 3] = [
            (
                |m| {
                    m.insert("ctx".into(), json!("00".repeat(32)));
                },
                FullError::BadCtx,
            ),
            (
                |m| {
                    m.remove("ctx");
                },
                FullError::BadCtx,
            ),
            (
                |m| {
                    m.insert("tier".into(), json!("lite"));
                },
                FullError::Lite(LiteError::Malformed("version or tier")),
            ),
        ];
        for (i, (edit, want)) in cases.into_iter().enumerate() {
            let mut v = t.clone();
            v["tmcp"]["nonce"] = json!(format!("{i:032x}"));
            edit(v["tmcp"].as_object_mut().unwrap());
            let f = c.seal_raw(&v).unwrap();
            assert_eq!(s.open(&f, NOW), Err(want), "case {i}");
        }
        // the unedited template opens (same nonce as the honest message, so open that one only)
        let f = c.seal_raw(&t).unwrap();
        assert_eq!(f, honest);
        s.open(&f, NOW).unwrap();
    }
}
