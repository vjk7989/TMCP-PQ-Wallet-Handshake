//! Composite ML-DSA-65 + Ed25519 signatures per RFC 10073, id-MLDSA65-Ed25519-SHA512 (spec-pq section 4).
//!
//! Both components sign the same message representative
//! `M' = Prefix || Label || len(ctx) || ctx || SHA512(M)`; the ML-DSA half additionally uses
//! `Label` as its FIPS 204 context. The context `ctx` of the RFC is fixed to the empty string
//! (TMCP does not use it), so `len(ctx)` is the single byte `0x00`. RFC 10073 forbids using a
//! component key on its own, so the component keys never leave this module.
//!
//! The private key is held unzeroised, like the other keys in this crate.

use crate::canon::HASH_LEN;
use crate::crypto;
use crate::error::{Error, Result};
use ed25519_dalek::Signer;
use libcrux_ml_dsa::ml_dsa_65::{
    self, MLDSA65Signature, MLDSA65SigningKey, MLDSA65VerificationKey,
};
use rand::{CryptoRng, RngCore};
use sha2::{Digest, Sha512};

/// Composite public key: ML-DSA-65 key (1952) followed by Ed25519 key (32).
pub const PUBLIC_KEY_LEN: usize = 1984;
/// Composite signature: ML-DSA-65 signature (3309) followed by Ed25519 signature (64).
pub const SIGNATURE_LEN: usize = 3373;
/// Composite private key encoding: ML-DSA seed (32) followed by Ed25519 seed (32).
pub const PRIVATE_KEY_LEN: usize = 64;

const MLDSA_PK_LEN: usize = 1952;
const MLDSA_SIG_LEN: usize = 3309;
const SEED_LEN: usize = 32;

const PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";
const LABEL: &[u8] = b"COMPSIG-MLDSA65-Ed25519-SHA512";

/// `M' = Prefix || Label || 0x00 (len of the empty ctx) || SHA512(M)`.
fn m_prime(label: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(PREFIX.len() + label.len() + 1 + 2 * HASH_LEN);
    out.extend_from_slice(PREFIX);
    out.extend_from_slice(label);
    out.push(0);
    out.extend_from_slice(&Sha512::digest(msg));
    out
}

/// Composite private key (ML-DSA-65 and Ed25519 components).
pub struct SigningKey {
    mldsa: MLDSA65SigningKey,
    ed: ed25519_dalek::SigningKey,
    public: [u8; PUBLIC_KEY_LEN],
}

impl SigningKey {
    /// Fresh key pair from `rng`.
    pub fn generate<R: RngCore + CryptoRng>(rng: &mut R) -> Self {
        let mut seeds = [0u8; PRIVATE_KEY_LEN];
        rng.fill_bytes(&mut seeds);
        Self::from_bytes(&seeds)
    }

    /// Key pair from the RFC 10073 private key encoding `mldsaSeed || edSeed`. The ML-DSA key
    /// is `ML-DSA.KeyGen_internal(mldsaSeed)` (FIPS 204 Algorithm 6, which libcrux implements).
    pub fn from_bytes(sk: &[u8; PRIVATE_KEY_LEN]) -> Self {
        let (mldsa_seed, ed_seed) = sk.split_at(SEED_LEN);
        let mut seed = [0u8; SEED_LEN];
        seed.copy_from_slice(mldsa_seed);
        let pair = ml_dsa_65::generate_key_pair(seed);
        let mut ed_bytes = [0u8; SEED_LEN];
        ed_bytes.copy_from_slice(ed_seed);
        let ed = ed25519_dalek::SigningKey::from_bytes(&ed_bytes);
        let mut public = [0u8; PUBLIC_KEY_LEN];
        public[..MLDSA_PK_LEN].copy_from_slice(pair.verification_key.as_slice());
        public[MLDSA_PK_LEN..].copy_from_slice(ed.verifying_key().as_bytes());
        Self {
            mldsa: pair.signing_key,
            ed,
            public,
        }
    }

    /// The composite public key `mldsaPK || edPK`.
    pub fn public_key(&self) -> [u8; PUBLIC_KEY_LEN] {
        self.public
    }

    /// Signs `msg`: `mldsaSig || edSig`. The ML-DSA signature is hedged with 32 bytes from `rng`.
    ///
    /// # Errors
    /// [`Error::BadSignature`] if ML-DSA signing gives up (rejection sampling exhausted, a
    /// negligible-probability event); the context length error cannot occur.
    pub fn sign<R: RngCore + CryptoRng>(
        &self,
        msg: &[u8],
        rng: &mut R,
    ) -> Result<[u8; SIGNATURE_LEN]> {
        let mp = m_prime(LABEL, msg);
        let mut randomness = [0u8; 32];
        rng.fill_bytes(&mut randomness);
        let mldsa_sig = ml_dsa_65::sign(&self.mldsa, &mp, LABEL, randomness)
            .map_err(|_| Error::BadSignature)?;
        let mut out = [0u8; SIGNATURE_LEN];
        out[..MLDSA_SIG_LEN].copy_from_slice(mldsa_sig.as_slice());
        out[MLDSA_SIG_LEN..].copy_from_slice(&self.ed.sign(&mp).to_bytes());
        Ok(out)
    }
}

/// Verifies a composite signature: the ML-DSA half (context = Label) and the Ed25519 half
/// (`verify_strict`) must both pass.
///
/// # Errors
/// [`Error::BadKey`] for a public key of the wrong length (or an Ed25519 key that
/// [`crypto::verify`] refuses), [`Error::BadSignature`] for a wrong length or any failing half.
pub fn verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<()> {
    let pk: &[u8; PUBLIC_KEY_LEN] = pk.try_into().map_err(|_| Error::BadKey)?;
    let sig: &[u8; SIGNATURE_LEN] = sig.try_into().map_err(|_| Error::BadSignature)?;
    let (mldsa_pk, ed_pk) = pk.split_at(MLDSA_PK_LEN);
    let (mldsa_sig, ed_sig) = sig.split_at(MLDSA_SIG_LEN);
    let mp = m_prime(LABEL, msg);
    let mut a = [0u8; MLDSA_PK_LEN];
    a.copy_from_slice(mldsa_pk);
    let mut b = [0u8; MLDSA_SIG_LEN];
    b.copy_from_slice(mldsa_sig);
    ml_dsa_65::verify(
        &MLDSA65VerificationKey::new(a),
        &mp,
        LABEL,
        &MLDSA65Signature::new(b),
    )
    .map_err(|_| Error::BadSignature)?;
    let ed_pk: &[u8; 32] = ed_pk.try_into().map_err(|_| Error::BadKey)?;
    let ed_sig: &[u8; 64] = ed_sig.try_into().map_err(|_| Error::BadSignature)?;
    crypto::verify(ed_pk, &mp, ed_sig)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::canon::{from_hex, to_hex};
    use rand::rngs::OsRng;

    const MSG: &[u8] = b"The quick brown fox jumps over the lazy dog.";

    fn key() -> SigningKey {
        SigningKey::generate(&mut OsRng)
    }

    #[test]
    fn round_trip() {
        let k = key();
        let sig = k.sign(MSG, &mut OsRng).unwrap();
        assert_eq!(k.public_key().len(), 1984);
        assert_eq!(sig.len(), 3373);
        assert_eq!(verify(&k.public_key(), MSG, &sig), Ok(()));
        assert_eq!(
            verify(&k.public_key(), b"other", &sig),
            Err(Error::BadSignature)
        );
    }

    #[test]
    fn wrong_lengths() {
        let k = key();
        let pk = k.public_key();
        let sig = k.sign(MSG, &mut OsRng).unwrap();
        for n in [0, 32, 1983] {
            assert_eq!(verify(&pk[..n], MSG, &sig), Err(Error::BadKey));
        }
        let long_pk = [pk.as_slice(), &[0]].concat();
        assert_eq!(verify(&long_pk, MSG, &sig), Err(Error::BadKey));
        for n in [0, 64, 3309, 3372] {
            assert_eq!(verify(&pk, MSG, &sig[..n]), Err(Error::BadSignature));
        }
        let long_sig = [sig.as_slice(), &[0]].concat();
        assert_eq!(verify(&pk, MSG, &long_sig), Err(Error::BadSignature));
    }

    #[test]
    fn flipped_byte_in_each_half() {
        let k = key();
        let pk = k.public_key();
        let sig = k.sign(MSG, &mut OsRng).unwrap();
        for i in [0, 1000, MLDSA_SIG_LEN - 1, MLDSA_SIG_LEN, SIGNATURE_LEN - 1] {
            let mut bad = sig;
            bad[i] ^= 1;
            assert!(verify(&pk, MSG, &bad).is_err(), "byte {i}");
        }
    }

    #[test]
    fn stripping_fails() {
        let (a, b) = (key(), key());
        let sa = a.sign(MSG, &mut OsRng).unwrap();
        let sb = b.sign(MSG, &mut OsRng).unwrap();
        // Valid ML-DSA half of `a` with the Ed25519 half of `b`, and vice versa.
        let mut mixed = sa;
        mixed[MLDSA_SIG_LEN..].copy_from_slice(&sb[MLDSA_SIG_LEN..]);
        assert_eq!(
            verify(&a.public_key(), MSG, &mixed),
            Err(Error::BadSignature)
        );
        let mut mixed = sb;
        mixed[MLDSA_SIG_LEN..].copy_from_slice(&sa[MLDSA_SIG_LEN..]);
        assert_eq!(
            verify(&a.public_key(), MSG, &mixed),
            Err(Error::BadSignature)
        );
        // Valid ML-DSA half with an all-zero Ed25519 half.
        let mut zeroed = sa;
        zeroed[MLDSA_SIG_LEN..].fill(0);
        assert_eq!(
            verify(&a.public_key(), MSG, &zeroed),
            Err(Error::BadSignature)
        );
    }

    #[test]
    fn m_prime_layout() {
        let expected = [
            // "CompositeAlgorithmSignatures2025"
            "436f6d706f73697465416c676f726974686d5369676e61747572657332303235",
            // "COMPSIG-MLDSA65-Ed25519-SHA512"
            "434f4d505349472d4d4c44534136352d456432353531392d534841353132",
            // len(ctx) = 0
            "00",
            // SHA-512("abc")
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a",
            "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
        ]
        .concat();
        assert_eq!(to_hex(&m_prime(LABEL, b"abc")), expected);
    }

    #[test]
    fn other_label_does_not_verify() {
        const OTHER: &[u8] = b"COMPSIG-MLDSA44-Ed25519-SHA512";
        let k = key();
        let mp = m_prime(OTHER, MSG);
        let mldsa = ml_dsa_65::sign(&k.mldsa, &mp, OTHER, [7; 32]).unwrap();
        let mut sig = [0u8; SIGNATURE_LEN];
        sig[..MLDSA_SIG_LEN].copy_from_slice(mldsa.as_slice());
        sig[MLDSA_SIG_LEN..].copy_from_slice(&k.ed.sign(&mp).to_bytes());
        assert_eq!(verify(&k.public_key(), MSG, &sig), Err(Error::BadSignature));
    }

    // RFC 10073 Appendix E vector (lamps-wg/draft-composite-sigs, src/testvectors.json at
    // commit f0627ab, id-MLDSA65-Ed25519-SHA512; hex-encoded here), message MSG, empty ctx.
    #[test]
    fn rfc_vector() {
        let v: serde_json::Value =
            serde_json::from_str(include_str!("composite_vector.json")).unwrap();
        let get = |k: &str| from_hex(v[k].as_str().unwrap()).unwrap();
        let (pk, sk, s) = (get("pk"), get("sk"), get("s"));
        assert_eq!(verify(&pk, MSG, &s), Ok(()));
        let key = SigningKey::from_bytes(sk.as_slice().try_into().unwrap());
        assert_eq!(key.public_key().as_slice(), pk.as_slice());
    }

    // NIST ACVP ML-DSA-65 sigVer (FIPS 204 `ML-DSA.Verify`, external interface, pure, with a
    // context; `mldsa65_acvp.json`, tcId 32, 44, 40, 33): the libcrux call the composite
    // verifier makes (`ml_dsa_65::verify` with a context) agrees on two valid and two invalid
    // signatures (modified hint, modified message).
    #[test]
    fn acvp_mldsa65_sigver() {
        let v: serde_json::Value = serde_json::from_str(include_str!("mldsa65_acvp.json")).unwrap();
        let cases = v["cases"].as_array().unwrap();
        assert_eq!(cases.len(), 4);
        let get = |c: &serde_json::Value, k: &str| {
            from_hex(&c[k].as_str().unwrap().to_lowercase()).unwrap()
        };
        let mut verdicts = Vec::new();
        for c in cases {
            let pk: [u8; MLDSA_PK_LEN] = get(c, "pk").try_into().unwrap();
            let sig: [u8; MLDSA_SIG_LEN] = get(c, "signature").try_into().unwrap();
            let ok = ml_dsa_65::verify(
                &MLDSA65VerificationKey::new(pk),
                &get(c, "message"),
                &get(c, "context"),
                &MLDSA65Signature::new(sig),
            )
            .is_ok();
            assert_eq!(ok, c["testPassed"].as_bool().unwrap(), "tcId {}", c["tcId"]);
            verdicts.push(ok);
        }
        assert_eq!(verdicts, [true, true, false, false]);
    }

    // RC AC6 (test writer): the sigVer fixtures are not vacuous. For each valid case, one
    // flipped byte of the signature (first, middle, last), of the message, or of the context,
    // and the empty context in place of a non-empty one, make the same verify call refuse.
    #[test]
    fn acvp_mldsa65_sigver_detects_a_flipped_byte() {
        let v: serde_json::Value = serde_json::from_str(include_str!("mldsa65_acvp.json")).unwrap();
        let get = |c: &serde_json::Value, k: &str| {
            from_hex(&c[k].as_str().unwrap().to_lowercase()).unwrap()
        };
        let verify = |pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]| {
            let pk: [u8; MLDSA_PK_LEN] = pk.try_into().unwrap();
            let sig: [u8; MLDSA_SIG_LEN] = sig.try_into().unwrap();
            ml_dsa_65::verify(
                &MLDSA65VerificationKey::new(pk),
                msg,
                ctx,
                &MLDSA65Signature::new(sig),
            )
            .is_ok()
        };
        let mut valid = 0;
        for c in v["cases"].as_array().unwrap() {
            if !c["testPassed"].as_bool().unwrap() {
                continue;
            }
            valid += 1;
            let id = &c["tcId"];
            let (pk, msg, ctx, sig) = (
                get(c, "pk"),
                get(c, "message"),
                get(c, "context"),
                get(c, "signature"),
            );
            assert!(verify(&pk, &msg, &ctx, &sig), "tcId {id} control");
            for i in [0, sig.len() / 2, sig.len() - 1] {
                let mut bad = sig.clone();
                bad[i] ^= 0x01;
                assert!(!verify(&pk, &msg, &ctx, &bad), "tcId {id} sig byte {i}");
            }
            if !msg.is_empty() {
                let mut bad = msg.clone();
                bad[0] ^= 0x01;
                assert!(!verify(&pk, &bad, &ctx, &sig), "tcId {id} message");
            }
            let mut longer = msg.clone();
            longer.push(0);
            assert!(
                !verify(&pk, &longer, &ctx, &sig),
                "tcId {id} message + 1 byte"
            );
            if !ctx.is_empty() {
                let mut bad = ctx.clone();
                bad[0] ^= 0x01;
                assert!(!verify(&pk, &msg, &bad, &sig), "tcId {id} context");
                assert!(!verify(&pk, &msg, &[], &sig), "tcId {id} empty context");
            }
            let mut bad_pk = pk.clone();
            bad_pk[0] ^= 0x01;
            assert!(!verify(&bad_pk, &msg, &ctx, &sig), "tcId {id} pk");
        }
        assert_eq!(valid, 2);
    }

    // ---- Edge cases (D3a test writer) ----

    use proptest::prelude::*;

    /// RFC 10073 vector `ctx` (testvectors.json, base64-decoded).
    const V_CTX: &[u8] = b"The lethargic, colorless dog sat beneath the energetic, stationary fox.";

    // From the same testvectors.json (lamps-wg/draft-composite-sigs), hex-encoded:
    // `sWithContext` of id-MLDSA65-Ed25519-SHA512 (signed with V_CTX), and the `pk` and `s` of
    // id-MLDSA44-Ed25519-SHA512.
    const V65_S_WITH_CONTEXT: &str = "\
        af799ae0f54450dde3c95843d1929ce5d499d1f06f3ef798ed38f931e3598bfaad52940a7724c7d7c72e0527\
        68f60851c195643fc12c94eee1cb98f3d88231648a50f522d2d0b21c6f247e883a083f7091a21f2e311d717c\
        a2028adf9fc4386a7970cb2fc57301015370f0f31da403547e528578b0f99ca4be0ea26b1630aeda7d9a509c\
        aae86edf85f2f0cecf2f9668d27b080e6645cfb8220fbb8b1f59434cbf5628cb37f141f4932b93cb50407e29\
        63f4be5f75cd572763c8586d3ae3b64a86dcaeb188c989b491d273a58723db26a67fd005e68b9ba946c2463f\
        b00922d2816c6584b00c4bea1d17321282c21f70692ef4cd77ec34176007d59acb885334d90eba0572944852\
        b45b56ff8ce5d7807de3b4b02e06721d0cfc185233832a3185b468df7805f3406d738dc3a1d0fe4ef8f55a6e\
        21d029983cd95349a471707c69cd236fe2ae054f1b5201ef987bdb3624533f15ca9f01beb3f06ff717234fa6\
        7dc1bcc9a8100372f4c10a8ade55ed655f2146e150acc12436804c8593b0288ea6f27f7b0180869c0faf4d36\
        4ff02ded6e4371c099fa32acd1e946edaeb3b69ba7cd5eecc0f9a9e09ad600f1237ab77215d1b113c3069121\
        4c1ad5a8c751c200ef0e627adad915e8ad4c4afecc8e04c0ea4556ffbd4712814c0865f5a10ada25d56cba67\
        5b8c03642781d1c0802c9afb116731b38d12bf1b0dae4de6c9434bfd1a479d22da1cade6ddc488ad217b135e\
        26d2d851db3a7dfbdcd3407bf5d252bdd5d76779a48cd0e7b4b132d522f4597948a054aea9cd301f6cf147a7\
        0ecce7612e8f2f5f6f6d5b46c231a6bed05e4868cd321e76498aad55137e4da3119439f16e8e759301ed014e\
        d23a561ccf7cdc858143bffc79ef4d187d9dae1975582a2d57d8bc105e608070cf6516aa2b63ebeaa247cf05\
        770edf1e637f4d4727c5c3bef21050749d4354b7229b67c50863346260e8182f1bfcd82245e450664ac156fa\
        9e997cdeb37c5619a36c65d15f6a3187fd222f2ae070c11b4e4f51c68f36ffb469b6effc86182fb4097e2a17\
        da22eb3b88fa9b5da34dd35d5668199a62c06f5d8852b216965a62acdfa193ad181ede34b4863e4a31259a92\
        ae401477f9546a64f99d04a222a73cf9ec0b2268043951eeb3a012ba82b2268fe7bd057d70edd2bd7ca4d363\
        e975697902ec2590d0c701af766a7f5a6375871b176ce310f1ef59d58b2d0fec0a37aa0c8f06cb637c0fe719\
        3f846e6eb535aafca99472f0df36e393ca49965d465673c951dd820bcb3e2c4d44afbed7925fbcf0ee02f41d\
        27470d3d1063707dfed5c69929df0ca7630c66ccbfd4321e047b43ff2486b0961906327a1744ce7df4472e2d\
        1f7d7788ee07ee14f96f28d964ebdede70228a5274145dca7c54b33a2e9a6503f3f3dcb0513065366d20dada\
        acbca079a8f21fe040e0d9b1c0a8b0e5ce594279e3a3c871002b4e14d97e6d7bd9146131d65a05c63f35dc75\
        095c6fa333c63f4f96158af48dfa3508f3dbc4c150a9d585b745dc84a8b27ee34935c1f6e0131440498b0b71\
        05e8bb4a06aac75a9d86a40ef0eb51603258954c261eb01377e6915332e696b82f9beaf8f8a8a3d3efa18601\
        0bc59c46f287cb8730caab36ace8c7f57ffc57c197eea2556a7aa5890b34351d9105445ab4e9a759c9235845\
        281442fefa7c8d24124728d9576a21f21a3d9142ca51ee0911db02a6543dee3f86ecee8ed9fc0707e521a356\
        d858d4711fe7886a3a8367c1cdb61c8505a1e40b1a55433e07e3937ed1ef9f8aea4fd491e5ef5ba84f72dd10\
        2bcfe5a2b052118e6c4979baeab0bfbafb602866c5f88dcb4a347639df500a559cace97e6ab153e010b36c7f\
        e3be15d58c86aebf171c303a0db39cc71e457879995a507e8c60b535ae2332ed818d992757ec8b9095d8143e\
        2bc5d59bc8d1d1a6f5ac502918e89f014ea16d12261bd8ad7510268eaae20d7ad263ac85b7d3b3cdb7ddbc72\
        99208260654f306492fc870e7432888367be999d7f84c5a0144c622ddb105c8c843ecf0b410aec36e1556141\
        1406b6e5d6f61241fa2a8170ab89cf6bd912ef3ca34dd68809d30f8560ad35607c19c3b002fe6bb8972af4c6\
        e941e9fe4e2d172de6c635ea69e13d40b6fc79fa91f67646c8703e5ad63cd2d1702fdb332627d0810b9fe347\
        75b212353056c61286c0b19e3d9de44a01dc46a27aace694e6e3454a526e3b8e0824f685795085e593103249\
        32be9a75ada704df118270f1f1f387e22cef4eeee10d2eeae32ac8b21b1db16ecd0013b067e629d6b6b95d6a\
        69d3945a1a989f82d70c67c86a81af82bdac290342efdb4d8205cd3414d4f565164bdeb47a5ff7582a0a443e\
        11b53e766eb994fee547554d3edfc0aaa3b89e3727244e14385098a57a29d976949602b82b258120ed05ac23\
        54a68d18fa634945715da4f28fcd08cb3a1b21433d61e34ed30fba0baf0ae1d4e2bfdfbaff4fd10ad6304029\
        7e412d86596e8421523f58198ad31dd56cbdf3192792777e6d05e76fc85aa581515ab769aac16577245d5f92\
        933c73d09141230edd14aba2ec52f01c3366637671bc5c851198b7cdfa1691653ba8381ee69bce6409af9f3f\
        5f0dafd3440797b851c56a04760584607383c64090b2586d8e63f7b5ada521cf0db3162917f7bab435b61120\
        ca91191991005beca3b7f7f991294836479dad9550d069d989733ea4147573bdf76e7e0ec88b61afdfae6bc3\
        e4cfbf95bc23531c011115102f715c81900d1ba681139124617d74d340081a1dc98b6faf7d6a18724bb4354f\
        6f08e5ea92e7226aec7eeb794586b290becb82251cabac2a678f651d6bc8e45a74ebe9925728fa8ee37576a2\
        ed6d09695dac4e1f55ffc79633f9948a18a8c37e2bf57c968352be354b995ac8df7a9b61793d2d2666f66a94\
        8cf0163f84094d868997292ee76396010c7895f6d8d2f159a7fa85ae533bc4dd2c8e678a2eaa380152904f84\
        c21bad457e33bcdc5d544e698ee7ab378f9948bd490a3ce87ac09762a829cc9d68068317b846513505839958\
        06b5a328296dcbcc7135a10e2c32dd2acd36db18052d604115445a3812873239b171696258ffdd481ebd1613\
        3d7c4e96412dcc5a5e8269f5de6a35d2e0f3e8dbad61968fdaff23cfdd50f1a7d22c7c2ab309ea044a123330\
        e68b7f844d5f0deab6138c12773095dfa2076b100c08497ba388e87c4ba1bac654032c268821c794254c42f5\
        df2beb7504d7576fd625929d22828cbea4d40ad26456870aa3372f072cb9ee6bc0003b224cd0a21ce9464551\
        e4556e1ef2ececffad004069902f9fd391a73208e37fb68b24f55fcb489122fe5ae17d278af46f01645e1055\
        dff7a7be0c4fbf10627f98bb489b29688549d932b899b2618354ea6bbc1a1a567748313f5fb4087a3e1beaca\
        f43aaf354147ed362fb30327d322517c57fdd3c38f81135b9292b9e75c4967f27d7da759e78f0a492a0fbfdb\
        8878af106d3482bfd8d08ff48e47dffa6d9f0c7e9e90763d85fc8b2185ab3adf626fae69f13da5f043bc7f4a\
        c0a0ded8e9baf68317b1197eebb580b8e0f63dfeb6a0fb227afb32dfa21939d28b0b4c969cc3a25814ea3ec2\
        5120ad19e0fa606075fb0279225d73714380f65199221216b067d019c73f7508f1bfb812c94519deefafa532\
        a727cec51582e98492a97213e7a35c997059cd977ccaa6809a982490530862eb8bafd4c4f52329c3bb32c469\
        451114b102d5fe19b30b8e7c9afadc38c62d08d9e6fd33d81186bab78ec0e005f9e6db8e5942c5bcd9105ee3\
        3c2b63a0322dee7da729dec9869442d2e56273638f579d4276e406ecd82979364d8f8e08365f5d43803f5adb\
        51e9337f3ca10d529a8c55b553af30f0b5ca07a0b5ab7c350bb637fe11896ce43eba58a3b84d96be35429dc7\
        1a0fed91cec10daf6842055418aed19c0cb5cba87ba8838476925688eaae90bb819fd8d8a578bd7743ef7069\
        9cfcafb4f4eda264314b097f483119deadd9dd4c7800f5f515055f2f2188acd76cdd51a15d8af23a2ef96f19\
        87024a7e1dc9f2dce291599826b2a14bcc60038eb7b1a4bea062cb45b3aeaab11280ac2ff7ead27438ba1951\
        aad0cf3995ceac5c4c2707970e90fd7b31ff8903e9035b17fe9b4ba2797e0803fba6f0a7c1306b2ed6f5c79d\
        852f086fbc48b7637753a11d32bcc8f0e3f6cbd886e1d82267218d33111434d45bbd3227d3a919c324936e4f\
        b967ebcd473f2d5d2de88b03b3407fe4111bc99fe729b7d2d6b0f3b293ca5090d994976a53fc689457777ebb\
        b4e55474245add7f6b879e5a78bc64ee6418e792c8b0a32648db7c3ad4d4a7237ed2ca942a5b8baf12666a54\
        77cd6c81b18ac44f7d92a98ec7e1b1bcf91694d72213c17510bb32dd239cdd063fe10a85e4506dc85dc52613\
        ea34e910f127b9a95fe03541f0fcea9480d5f6931e00734509f6b05286b49b1700b732763bde7ddbf07a44f9\
        02dc2f6f4f47a17f1d700a6d7708eef2a5b312ad5f5882b1340653d58ad05ee07a546fcdac950101436ec0de\
        2f3f94f2b744415d7d01a209ffc0d44b54b42ed63c625a083a9a26955067d8782cdb9dff40577d8ad41f3134\
        6e798aa0a8cadddf1a1f23285a828dc7d4e6fe495458aefe0f1a2f3f668092a4bf104a768eb0bb0000000000\
        00000005101b20292ff6ba2cfb9cc70ede2321f86c071170f4d78440f445daa176d53bb8f5b82706c2d2420d\
        4729470df46505640a5a4032f4f6a943bf7df19c7f3741816ab31d6203";
    const V44_PK: &str = "\
        165a6569022056e604034e2737d557c8c58ae170e14619da19a58ee85aa80ad883af9acbf3da261054887fcd\
        755f16db1e928127344ea81a8a7db3e0b2b31166305d1de467e4e8b8a4aedbb217630645e6ef20aa3df302e7\
        43e4cca2390854ecc35de2900e14989b81ba94b15c3ce111c8472c2c9ba503c176bfbe4ebe0d2a1d1c11a0e2\
        f461650ddccbb033ffd5df43875379eeb1ce08f2e2ffbb639aa3d8ac2cc5b291000db0642817f03603d16a3c\
        cc97c167401f2a41f3332b9b623ba8ca11bf9f7740b9521c0e61ee0d5cb6b3a6a1adb15f36674202d43ad0bc\
        75cdbde3f21d3fe138049841028cec3f0c512b3de7850564f605aaf42b875272465fbcedc162a1018e8df9f7\
        b6ddae858a4cab3c91c9e6b2c23c2af2dc890b86401ae4d37c3a97afbe9076f4c1e25297e36965832208741c\
        1ce03063ba0598122551fcfc469b3c3220148cf4f8173c05be8a37c4932a9ac97d1c3d04456aa8ba24ac6183\
        4896003193b2c10af287d9c33e0def5d5ca3b2d1352a9f71115bf904fdbf7680412fd566cc724f26cb1cba40\
        083b2af6a0c272d7b01c4299a556b33854644d995322ca7f60177d6af3131562206b14639ee2a268ba4c7a4d\
        07971f4176f49033d6fbcc5948306c35d47041b60fd1db651f2bec76ccda9265e4b764de9fca57ee9b66009b\
        b22b3739f871aafc83ae037d0e803191de3cae1eaa5e5de67f224a1440153460f231afea991a40133539a3dc\
        58c6dad5e0e270de69c82698830ae1632db254ddee4ce178fd9d69c59f174370f1eb3900efd7f83fb74d8631\
        9d6279411f5c009f04dd19e3f87a9937685de347f2498d1c743317af2c460a3770eb484e7cd0a59398610c33\
        d51070fcfdb09ffe560364811286457870d34d6af2f033121ae22fc9859d984168236f1936dc90f4c7e2b8b7\
        a961db883a73b738ea2a0eff6e665f950ecdef2dde5fcc16499d20d1887d28326ac2c21cee66a80f6d0bc504\
        42af6750649f2634e8ecafe3689c20cf040e2eb29f62d7a594d5b07045bf35a7e2ba316adac7ec06fa6d9e06\
        7fe7fed917058632d6bd1f05f8938b315063a6e76b41d2cd7a87930c260d8736d191a8efb244e1b0656a0285\
        435d96ef86d27bb1f03f6f03c6dbd6296e7a22cea532ea9956483c190316e08cf7857f522817bafedc34e8f7\
        a03c36e9fd17c5031ceaf6f71be4553d92c84c767bd3018e88ece8e054647c157378899011cd4e7e04141ae1\
        06e59310d4ca23cb4a3492017de82a45a6bbd4bd2f19ab86c1e077628ea9b64bd7d12866bc7e790cac79a2e3\
        0ee179ebd0dae95d77dcda9e8f8e823d364da7aa23c0d4808cf6366a2d43d2167c190a5369e4d146255c154a\
        6ce141d10ac51b0524c2e5124b5681aa8f478e4408626f8c69ec31a529feecd63f3c647d4e80ec3fac86c532\
        cc8a490b0a2a6236d81a37156da254bfd2a0f18e283ba931026fa25922795a8ad038d4c6c7c32dffd5a64acc\
        e9f1f71488b0e83cfbbd2cf709f5084348037d08bfc34f165823fbd3a547783c17d6bb1c02f9f609cebfab74\
        db3fd6cc62812f4b4e29e4b3c6787b6f5ff3d5c9fbfd24da806eb4559adb9301dd6b42188f3472b9247e5f7b\
        079b97134eb25b8d1f9889dad1fbd11ff72dc6cbea38874bd0dfa31cc73e75f76ab5a9545d596786998af78f\
        00e5fc07d27bcdbc5d861754d5e50d16dfac12e1b203a56c4ec1dff1f65e5e96cfc32d4e051326362277c06f\
        95402ee0b933239e1b3b9258ee5a5859d4c96c9c6ae85fbcb9d71da5efcaf79edc225e4a727e93818837b34c\
        73eef2460c3642da6567a8e1bca0474e120fbe469a3c24606017292bcbd9732a4fc8823bcc1046b2a7788781\
        82640aa23a258f9110950218a6d0b31e3ab4915568bade5a";
    const V44_S: &str = "\
        8dfde5769ff0cdfeda1cd0165cf50b49aed6a2a55b15769cfb3910a4cb45473fdd41df1b6d7aedb52f972a8e\
        c5ff36f466e45f1ed78634da12567914bcf5348b6635ad5b606398fb0e51ca192824f969dcc47fa7bac5d86f\
        892396d0cf65ee00ff2bc6483e81a1aabfd3d62bfde744efd812b356e43722cbed06b7dc18626445004f8777\
        483862d9688fb6fe60922c111ab1ace0f8919249fd8134cf5470e572dd63a5f8a9d250ede41597636d78934d\
        7764a2f46bee799663045e6cab7524e2e8f74150443ad4e0a28961180dab5e58a46a6608f4e2a090149e0477\
        203156742437b6ced7e399744e77f6e34336cf67a93a1e824c35004f887b0e961a9983e1ab7c132282e3a3ac\
        1db09880bcd780d054a90116b8651d6fd2635c9c7a61c8abe12d5d65571248ca29c8d3df36836b915710ae35\
        ee084876c1c50dabc61c605f046a90c14d955d706ae419e83bfe405ec4dffb8c15db4c17d1d1d5df5ff12c2c\
        f5d1a16af88d6f487d33d6cda5a36628f39dd2576fc31b7fe3f18554001f87ca3f3314617b274952e3818bf8\
        fc422acc2e02357536cb7cc417ed040551b4b05d0a29fcee016bd103649fa32e932e8b4fbe3e7be0ca16a144\
        b29bd16f93ad0c1e6b54bd4a30e000101208c03dd475ce926c9ca76665458aadfd8c001e69a303fb1bde2acb\
        094b0e51fddebf516ab23dd21195761688a0674453e7bb03e8b9523eb900840919c1c5c5e1c2d6043e8234e5\
        553c89b7a4c59a5080723f1a2e53a94173b84d3ab96378b380066cf76b7636ba71f060722a00bb387606f9a6\
        28dd9f8abc800dc9f877efb728829f3eb56fd841c85bff6da5f7afeadec716215880f802954499eb38e61a68\
        bf4f1eb09e1bcd5bfd0502959ae6168cd4894ef2caffbe27aa2b6c80d7c39ac66043da03ad7c926d74ab43e8\
        772cb6599be574ec91e4c1f6dfccea97596ed502062f5f62bc70a7c0916d13d9894096d9fa1524fce2df7513\
        74db98ee9c2ea1d573f9db3543bb811bfeccab1aee7da31e7e27217c73361535085f163583efe0dbc390547a\
        6bf7dfcf338e0637abd98e7d97b1660948046bd171c06e35a3e73c3931545f28eb8807815ff277201472aee4\
        20a9947e2ea078e4405ed0a312d2d01039e4c465ff892ee6a2467d9ab6fb4dfca08ae1bddfe3cf97136ef4f3\
        46ec8497ac614503075908f3b2ca21c853512ab817a15a79af75c334bedd01573df9859ab62e17165bbe3108\
        c56949c53c0b2a496429208fc66d0d4825e73ed97e95fd399db582524af6cfd440e99fa0564b621b33041db5\
        4b85f69e12843a016ff095b8f1243356858b9404d77a7d14a26067deb8783d8f9d9911b08f483111518c0d37\
        9246c17f8c5d25d06578dfb86f3f852561a0157dce744533856ab8051014bdd582c535fa5cab93cc10283025\
        ce440bf88ae4547611760940cef18f46b9387faab553bec4d5653094fb01743deb489ef88c6fa80c87b91097\
        50aca2d7828e74b147e6218bd15b01f1567546d7d4d709301f22a4aa2a051392daa19e8c3e860cb4fbd17fef\
        e739a93d9ba6f0b45e48c6b012d5f4464d326632534adf1cccc3042cbabb7928168505d134158395d35034c4\
        ca4de56a37605a6839e6e7458c571ddc032d96755007e891891ffa64b9de1f312c8da6496e09f4b41a0e0ff2\
        fec0ee64f188a8a4f28e5bdcfd7f3337752f4295dbf250070007dba375e3e6690659482550306720fdfbf1a9\
        e06cd108ccb65cb8fb1fadf712194d248b8ccce1a769b71198e4b5fb0e29e543a3dee053b7f415118e7601ad\
        51fecc542edb459f2ebc01b618c89dab0b51452f7417b0fa7d7f8076b10caa8022f7c1b9b59725d6693eac13\
        f70b0707070a421ad7c675435de403da7d15c70e2d3177372855541282d1c53590955bde6892b7cd2a3c5d93\
        8b4b85aa109a0cc1e3863803239f2e945008d397bc253073ae93054ae633c2ac04cbe3457442f30d3f4f2ecb\
        be9f3242053a05ef9f552678a135f8f3fa93c897e14895c406e40241d57366c0ee93c7a2dd048a2e90bc4b59\
        1ab5c04e920471b37515d4b6166c59fc9c3e2e7fbcb93be22aebe57140574ed7b53125aeda9c3f5761ec9021\
        a8c6cbe8c8620fdea470a28c44ccfacdec804b2553a9063ebb773c5fa11c05229181ae5748372415c53f4436\
        0c169d30b3ac8fb5c997e14e5367a70ee0ba02264cc9bd4d5845380f6424a4ff84fc6adc7ca9fd624360ffea\
        6be3bb84bf33a1be94043b828094e85370794d724d9766069e6505e93c325adf7497a920053a845fb3e86a81\
        6c5d4767007b55738042a8c18af9f0d896b66cecf81a41b78255c50a0a8984314be0dfb0f6381ca5fa468b51\
        b5930b2bf76a3582eed7803d2453ce2200ac2d9828990792d295b2c9d44162ca0aa5a63645fd3b3b1a1b30c5\
        b4ffb640e1154e7c9d8bf66fdb95ae60f37d4227d9981cf9f6f9bfeef97cf65a132bd2de81f1a34a4d14d2c7\
        191839dcee131829ba3ade6c227d8636852dbaa9bd1914e8a851f8eb420aa81f376f05c269bc90da47721e2f\
        dab2e4b1e05df5aefce8387fb3c08d7e9ede6a72500d577f1217053f55b2ea6d08d9c9c450731ba57978d3e2\
        e198036b78c45b7658b3d2515196c642d4ae4d18362654bec5eeff1cd64fccff002f0b1a278ce445d11ee799\
        6a356f6717d5e229a617a17e05bd9204d5ad5eee7203dab9cf2013bf85d6a912d68915a79ddddb9ae849898d\
        60443107e98f0e447337879c4ff36f2a927a551728dec41fe7839c8a16000e2f063bab10e59c142ada4ff18d\
        889f359fba53ee17ecc544832e139d7c3c72f699adb5c72c03c6e39386af3d438f03f67af91e5584bf564b55\
        73aabf81f6ec3b3db66b16c82860252629f7068bd866d0d10abc4367a92f0bcd3620c0436d93b242bd39c14b\
        1d8ac233cbc791eabef52a09a6dbd51e4ea234fdc27d083867c3d58e10d71dcf0f8662a830161ba8a21b6c17\
        2f97d211c92a9bc54957f8e0797019fc2e1c8c8aa2a85e810bb00bd590540a01e8bd07a1cb14f8e0adb109ed\
        4ab5d0af9a95f9f72d194cb040ec8bcef2091b300d3b052ac08623484cc51626e958307d43da53d9d8328caa\
        d4d67b81f23ee6c4a814003fa27d30fac282c0ee2be1956856820334a3e34da89fc7b376bd769871370e2b86\
        6dd40b5c9ff63cdbb02f6d9d9cb7beaf606f3da1456d6fec70fbb1739f15da453549058ef2f8df5af31d6f12\
        2466bf202531de0c17d2a351c38d2a2d87f907270fab6f07b58b0c8fbb0cf77d95ff820b0a17ab6a641d607a\
        3c7fbb390c171d244d568e96afdcdffd0a454a607895a7aecbcdedf12d2f3c788fabaee1f2f8fd04263750a2\
        c8d6def20000000000000000000000000000000000000000000000000000000000000000000000000c18232c\
        38a7a66954e1fda808213a91b1982c12e9d4946866f0c568425c14b04adca4a4d2879914e67260f46acffb70\
        168ab02bb253a87388b626aaa46c83c4d829940d";
    /// Ed25519 group order l, little-endian.
    const ED_L: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
    ];

    fn vector() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let v: serde_json::Value =
            serde_json::from_str(include_str!("composite_vector.json")).unwrap();
        let get = |k: &str| from_hex(v[k].as_str().unwrap()).unwrap();
        (get("pk"), get("sk"), get("s"))
    }

    /// `Prefix || Label || len(ctx) || ctx || SHA512(M)` with an arbitrary RFC ctx.
    fn m_prime_ctx(ctx: &[u8], msg: &[u8]) -> Vec<u8> {
        let mut out = [PREFIX, LABEL].concat();
        out.push(u8::try_from(ctx.len()).unwrap());
        out.extend_from_slice(ctx);
        out.extend_from_slice(&Sha512::digest(msg));
        out
    }

    fn mldsa_ok(pk: &[u8], mp: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
        let vk = MLDSA65VerificationKey::new(pk.try_into().unwrap());
        let s = MLDSA65Signature::new(sig.try_into().unwrap());
        ml_dsa_65::verify(&vk, mp, ctx, &s).is_ok()
    }

    fn ed_ok(pk: &[u8], mp: &[u8], sig: &[u8]) -> bool {
        let vk = ed25519_dalek::VerifyingKey::from_bytes(pk.try_into().unwrap()).unwrap();
        let s = ed25519_dalek::Signature::from_bytes(sig.try_into().unwrap());
        vk.verify_strict(mp, &s).is_ok()
    }

    /// Signs an arbitrary M' with both components of `k` (bypasses the fixed empty ctx).
    fn sign_raw(k: &SigningKey, mp: &[u8]) -> [u8; SIGNATURE_LEN] {
        let mldsa = ml_dsa_65::sign(&k.mldsa, mp, LABEL, [9; 32]).unwrap();
        let mut sig = [0u8; SIGNATURE_LEN];
        sig[..MLDSA_SIG_LEN].copy_from_slice(mldsa.as_slice());
        sig[MLDSA_SIG_LEN..].copy_from_slice(&k.ed.sign(mp).to_bytes());
        sig
    }

    // AC1/AC4: the vector halves verify under the component libraries alone, which pins the
    // layout (ML-DSA first), ctx = Label for ML-DSA, and pure Ed25519 over M' (not over M).
    #[test]
    fn vector_halves_verify_with_component_libraries() {
        let (pk, _, s) = vector();
        let mp = m_prime(LABEL, MSG);
        let (mpk, epk) = pk.split_at(MLDSA_PK_LEN);
        let (msig, esig) = s.split_at(MLDSA_SIG_LEN);
        assert!(mldsa_ok(mpk, &mp, LABEL, msig));
        assert!(ed_ok(epk, &mp, esig));
        // Negative controls: the ML-DSA half needs ctx = Label; Ed25519 signs M', not M.
        assert!(!mldsa_ok(mpk, &mp, b"", msig));
        assert!(!mldsa_ok(mpk, MSG, LABEL, msig));
        assert!(!ed_ok(epk, MSG, esig));
        assert!(!ed_ok(epk, &Sha512::digest(MSG), esig));
    }

    // AC3/AC4: sk = mldsaSeed || edSeed maps to pk = mldsaPK || edPK, component by component.
    #[test]
    fn vector_key_layout_per_component() {
        let (pk, sk, _) = vector();
        assert_eq!((sk.len(), pk.len()), (PRIVATE_KEY_LEN, PUBLIC_KEY_LEN));
        let pair = ml_dsa_65::generate_key_pair(sk[..SEED_LEN].try_into().unwrap());
        assert_eq!(pair.verification_key.as_slice(), &pk[..MLDSA_PK_LEN]);
        let ed = ed25519_dalek::SigningKey::from_bytes(sk[SEED_LEN..].try_into().unwrap());
        assert_eq!(ed.verifying_key().as_bytes(), &pk[MLDSA_PK_LEN..]);
        // Swapping the seeds gives a different key.
        let swapped: [u8; PRIVATE_KEY_LEN] = [&sk[SEED_LEN..], &sk[..SEED_LEN]]
            .concat()
            .try_into()
            .unwrap();
        assert_ne!(
            SigningKey::from_bytes(&swapped).public_key().as_slice(),
            pk.as_slice()
        );
    }

    // AC4: our key re-created from the vector sk produces signatures the vector pk accepts.
    #[test]
    fn vector_sk_signs_for_vector_pk() {
        let (pk, sk, _) = vector();
        let key = SigningKey::from_bytes(sk.as_slice().try_into().unwrap());
        let sig = key.sign(MSG, &mut OsRng).unwrap();
        assert_eq!(verify(&pk, MSG, &sig), Ok(()));
        // Ed25519 is deterministic, so the Ed half equals the vector's Ed half.
        let (_, _, s) = vector();
        assert_eq!(&sig[MLDSA_SIG_LEN..], &s[MLDSA_SIG_LEN..]);
    }

    // AC1: the vector's sWithContext (RFC ctx non-empty) is a valid RFC signature over the
    // ctx-bearing M', but our fixed empty ctx must reject it.
    #[test]
    fn vector_s_with_context_rejected() {
        let (pk, _, _) = vector();
        let swc = from_hex(V65_S_WITH_CONTEXT).unwrap();
        assert_eq!(swc.len(), SIGNATURE_LEN);
        // Positive control: it really is the RFC signature with ctx = V_CTX.
        let mp = m_prime_ctx(V_CTX, MSG);
        assert!(mldsa_ok(
            &pk[..MLDSA_PK_LEN],
            &mp,
            LABEL,
            &swc[..MLDSA_SIG_LEN]
        ));
        assert!(ed_ok(&pk[MLDSA_PK_LEN..], &mp, &swc[MLDSA_SIG_LEN..]));
        assert_eq!(verify(&pk, MSG, &swc), Err(Error::BadSignature));
    }

    // AC1: an M' carrying len(ctx) = 1 and one ctx byte does not verify.
    #[test]
    fn one_byte_ctx_does_not_verify() {
        let k = key();
        let sig = sign_raw(&k, &m_prime_ctx(&[0x42], MSG));
        assert_eq!(verify(&k.public_key(), MSG, &sig), Err(Error::BadSignature));
        // Control: the same helper with the empty ctx does verify.
        let sig = sign_raw(&k, &m_prime_ctx(b"", MSG));
        assert_eq!(verify(&k.public_key(), MSG, &sig), Ok(()));
    }

    // AC2: all-zero signature (right length) and all-zero pk + sig are rejected, no panic.
    #[test]
    fn all_zero_inputs_rejected() {
        let k = key();
        let zero_sig = [0u8; SIGNATURE_LEN];
        assert_eq!(
            verify(&k.public_key(), MSG, &zero_sig),
            Err(Error::BadSignature)
        );
        assert!(verify(&[0u8; PUBLIC_KEY_LEN], MSG, &zero_sig).is_err());
        assert!(verify(&[0xffu8; PUBLIC_KEY_LEN], b"", &[0xffu8; SIGNATURE_LEN]).is_err());
    }

    // AC2: with a valid ML-DSA half, verify_strict must reject a non-canonical s (s + l), a
    // small-order R, and a non-canonical R encoding.
    #[test]
    fn ed_half_malleability_rejected() {
        let k = key();
        let pk = k.public_key();
        let sig = k.sign(MSG, &mut OsRng).unwrap();
        // s + l (s < l < 2^253, so no overflow out of 256 bits).
        let mut bad = sig;
        let mut carry = 0u16;
        for i in 0..32 {
            let v = u16::from(bad[MLDSA_SIG_LEN + 32 + i]) + u16::from(ED_L[i]) + carry;
            bad[MLDSA_SIG_LEN + 32 + i] = v as u8;
            carry = v >> 8;
        }
        assert_eq!(carry, 0);
        assert_eq!(verify(&pk, MSG, &bad), Err(Error::BadSignature));
        // s = l exactly, and s = 2^256 - 1.
        for s in [ED_L, [0xff; 32]] {
            let mut bad = sig;
            bad[MLDSA_SIG_LEN + 32..].copy_from_slice(&s);
            assert_eq!(verify(&pk, MSG, &bad), Err(Error::BadSignature));
        }
        // R = identity (small order), R = order-8 point, R = non-canonical y = p + 1, each with s = 0.
        let mut ident = [0u8; 32];
        ident[0] = 1;
        let order8 =
            from_hex("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a").unwrap();
        let mut noncanon = [0xffu8; 32];
        noncanon[0] = 0xee;
        noncanon[31] = 0x7f;
        for r in [ident.as_slice(), &order8, &noncanon] {
            let mut bad = sig;
            bad[MLDSA_SIG_LEN..MLDSA_SIG_LEN + 32].copy_from_slice(r);
            bad[MLDSA_SIG_LEN + 32..].fill(0);
            assert_eq!(verify(&pk, MSG, &bad), Err(Error::BadSignature));
        }
    }

    // AC2: small-order Ed25519 public key + (R = identity, s = 0) is the classic "verifies any
    // message" pair under cofactored verification; it must fail even with a valid ML-DSA half.
    #[test]
    fn small_order_ed_key_rejected() {
        let k = key();
        let sig = k.sign(MSG, &mut OsRng).unwrap();
        let mut ident = [0u8; 32];
        ident[0] = 1;
        let mut pk = k.public_key();
        pk[MLDSA_PK_LEN..].copy_from_slice(&ident);
        let mut forged = sig;
        forged[MLDSA_SIG_LEN..MLDSA_SIG_LEN + 32].copy_from_slice(&ident);
        forged[MLDSA_SIG_LEN + 32..].fill(0);
        assert_eq!(verify(&pk, MSG, &forged), Err(Error::BadKey));
    }

    // AC2: a pk whose ML-DSA half belongs to another key fails (and vice versa for Ed25519).
    #[test]
    fn mixed_public_key_halves_rejected() {
        let (a, b) = (key(), key());
        let sig = a.sign(MSG, &mut OsRng).unwrap();
        let (pa, pb) = (a.public_key(), b.public_key());
        let mut pk = pa;
        pk[..MLDSA_PK_LEN].copy_from_slice(&pb[..MLDSA_PK_LEN]);
        assert_eq!(verify(&pk, MSG, &sig), Err(Error::BadSignature));
        let mut pk = pa;
        pk[MLDSA_PK_LEN..].copy_from_slice(&pb[MLDSA_PK_LEN..]);
        assert_eq!(verify(&pk, MSG, &sig), Err(Error::BadSignature));
    }

    // AC1/AC2: edSig || mldsaSig (truncated to keep the length) and a public key with swapped
    // halves (edPK || mldsaPK, padded) both fail.
    #[test]
    fn swapped_half_order_rejected() {
        let k = key();
        let pk = k.public_key();
        let sig = k.sign(MSG, &mut OsRng).unwrap();
        let swapped = [&sig[MLDSA_SIG_LEN..], &sig[..MLDSA_SIG_LEN]].concat();
        assert_eq!(swapped.len(), SIGNATURE_LEN);
        assert_eq!(verify(&pk, MSG, &swapped), Err(Error::BadSignature));
        let swapped_pk = [&pk[MLDSA_PK_LEN..], &pk[..MLDSA_PK_LEN]].concat();
        assert!(verify(&swapped_pk, MSG, &sig).is_err());
    }

    // AC1: empty and 1 MiB messages round trip; one changed byte at the end of 1 MiB fails.
    #[test]
    fn empty_and_large_message_round_trip() {
        let k = key();
        let pk = k.public_key();
        let sig = k.sign(b"", &mut OsRng).unwrap();
        assert_eq!(verify(&pk, b"", &sig), Ok(()));
        assert_eq!(verify(&pk, b"\0", &sig), Err(Error::BadSignature));
        let mut big = vec![0xa5u8; 1 << 20];
        let sig = k.sign(&big, &mut OsRng).unwrap();
        assert_eq!(verify(&pk, &big, &sig), Ok(()));
        *big.last_mut().unwrap() ^= 1;
        assert_eq!(verify(&pk, &big, &sig), Err(Error::BadSignature));
    }

    // AC1: ML-DSA is hedged (fresh randomness per signature), Ed25519 is deterministic; both
    // signatures verify.
    #[test]
    fn hedged_mldsa_deterministic_ed() {
        let k = key();
        let s1 = k.sign(MSG, &mut OsRng).unwrap();
        let s2 = k.sign(MSG, &mut OsRng).unwrap();
        assert_ne!(&s1[..MLDSA_SIG_LEN], &s2[..MLDSA_SIG_LEN]);
        assert_eq!(&s1[MLDSA_SIG_LEN..], &s2[MLDSA_SIG_LEN..]);
        assert_eq!(verify(&k.public_key(), MSG, &s1), Ok(()));
        assert_eq!(verify(&k.public_key(), MSG, &s2), Ok(()));
    }

    // AC3 boundary: all-zero and all-0xff seed encodings give working keys.
    #[test]
    fn extreme_seed_bytes_round_trip() {
        for b in [0u8, 0xff] {
            let k = SigningKey::from_bytes(&[b; PRIVATE_KEY_LEN]);
            let sig = k.sign(MSG, &mut OsRng).unwrap();
            assert_eq!(verify(&k.public_key(), MSG, &sig), Ok(()));
        }
    }

    // AC4: the id-MLDSA44-Ed25519-SHA512 vector from the same file does not verify under the
    // MLDSA65 verifier: its pk has the wrong size, and its signature has the wrong size even
    // against a valid MLDSA65 key.
    #[test]
    fn mldsa44_vector_rejected() {
        let (pk44, s44) = (from_hex(V44_PK).unwrap(), from_hex(V44_S).unwrap());
        assert_eq!((pk44.len(), s44.len()), (1312 + 32, 2420 + 64));
        assert_eq!(verify(&pk44, MSG, &s44), Err(Error::BadKey));
        let (pk65, _, _) = vector();
        assert_eq!(verify(&pk65, MSG, &s44), Err(Error::BadSignature));
    }

    proptest! {
        // AC2: verify never panics on random pk/sig bytes of random lengths up to 4096.
        #[test]
        fn prop_verify_never_panics(
            pk in prop::collection::vec(any::<u8>(), 0..=4096),
            sig in prop::collection::vec(any::<u8>(), 0..=4096),
            msg in prop::collection::vec(any::<u8>(), 0..64),
        ) {
            prop_assert!(verify(&pk, &msg, &sig).is_err());
        }

        // AC2: exact-length random inputs reach both component decoders; still no panic.
        #[test]
        fn prop_verify_exact_lengths_never_panics(
            pk in prop::collection::vec(any::<u8>(), PUBLIC_KEY_LEN),
            sig in prop::collection::vec(any::<u8>(), SIGNATURE_LEN),
        ) {
            prop_assert!(verify(&pk, MSG, &sig).is_err());
        }

        // AC2: random Ed25519 half with a valid ML-DSA half (Ed decoder fuzzed); no panic.
        #[test]
        fn prop_random_ed_half_rejected(ed in prop::collection::vec(any::<u8>(), 64)) {
            let (pk, _, s) = vector();
            let mut sig = s.clone();
            sig[MLDSA_SIG_LEN..].copy_from_slice(&ed);
            prop_assume!(sig != s);
            prop_assert_eq!(verify(&pk, MSG, &sig), Err(Error::BadSignature));
        }
    }
}
