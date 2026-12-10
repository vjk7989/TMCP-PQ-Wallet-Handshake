//! Ed25519, X25519, HMAC-SHA256 and HKDF helpers.
//!
//! Session keys and HKDF intermediates are plain byte arrays and are not zeroised.

use crate::canon::HASH_LEN;
use crate::error::{Error, Result};
use ed25519_dalek::Signer;
use hmac::{Hmac, Mac};
use rand::{CryptoRng, RngCore};
use sha2::Sha256;

pub use ed25519_dalek::SigningKey;
pub use x25519_dalek::StaticSecret;

type HmacSha256 = Hmac<Sha256>;

/// Ed25519 signature.
pub fn sign(sk: &SigningKey, msg: &[u8]) -> [u8; 64] {
    sk.sign(msg).to_bytes()
}

/// Ed25519 verification via ed25519-dalek's `verify_strict`: `s` must be canonical (s < l),
/// `R` must be canonically encoded, and neither `R` nor the key may be of small order; the
/// equation is cofactorless. Small-order ("weak") keys are refused first only so that they
/// report [`Error::BadKey`]. Keys of mixed order and non-canonical key encodings (y >= p) are
/// not rejected, so a cofactored verifier may accept signatures this one rejects.
///
/// # Errors
/// [`Error::BadKey`] for a non-point or weak key, [`Error::BadSignature`] otherwise.
pub fn verify(pk: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> Result<()> {
    let vk = ed25519_dalek::VerifyingKey::from_bytes(pk).map_err(|_| Error::BadKey)?;
    if vk.is_weak() {
        return Err(Error::BadKey);
    }
    vk.verify_strict(msg, &ed25519_dalek::Signature::from_bytes(sig))
        .map_err(|_| Error::BadSignature)
}

/// HMAC-SHA256.
pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; HASH_LEN] {
    let mut m = HmacSha256::new_from_slice(key).expect("hmac accepts any key length");
    m.update(msg);
    m.finalize().into_bytes().into()
}

/// Constant-time MAC check.
///
/// # Errors
/// [`Error::BadMac`] if `tag` is not the MAC of `msg` under `key`.
pub fn hmac_verify(key: &[u8], msg: &[u8], tag: &[u8]) -> Result<()> {
    let mut m = HmacSha256::new_from_slice(key).expect("hmac accepts any key length");
    m.update(msg);
    m.verify_slice(tag).map_err(|_| Error::BadMac)
}

/// RFC 5869 extract + expand with SHA-256.
///
/// # Errors
/// [`Error::BadLength`] if `len` exceeds 255 hash blocks.
pub fn hkdf_sha256(salt: &[u8], ikm: &[u8], info: &[u8], len: usize) -> Result<Vec<u8>> {
    if len > 255 * HASH_LEN {
        return Err(Error::BadLength);
    }
    let zero = [0u8; HASH_LEN];
    let prk = hmac_sha256(if salt.is_empty() { &zero } else { salt }, ikm);
    let mut okm = Vec::with_capacity(len);
    let mut t: Vec<u8> = Vec::new();
    // `len <= 255 * HASH_LEN` was checked above, so the block counter fits in a byte.
    for i in 1..=len.div_ceil(HASH_LEN) as u8 {
        let mut m = HmacSha256::new_from_slice(&prk).expect("hmac accepts any key length");
        m.update(&t);
        m.update(info);
        m.update(&[i]);
        t = m.finalize().into_bytes().to_vec();
        okm.extend_from_slice(&t);
    }
    okm.truncate(len);
    Ok(okm)
}

/// Ephemeral X25519 keypair: (secret, public).
pub fn x25519_keypair<R: RngCore + CryptoRng>(rng: &mut R) -> (StaticSecret, [u8; 32]) {
    let s = StaticSecret::random_from_rng(rng);
    let p = x25519_dalek::PublicKey::from(&s).to_bytes();
    (s, p)
}

/// X25519 shared secret.
///
/// # Errors
/// [`Error::WeakSecret`] if `peer_pub` is a low-order point (non-contributory result).
pub fn x25519_shared(secret: &StaticSecret, peer_pub: &[u8; 32]) -> Result<[u8; 32]> {
    let shared = secret.diffie_hellman(&x25519_dalek::PublicKey::from(*peer_pub));
    if !shared.was_contributory() {
        return Err(Error::WeakSecret);
    }
    Ok(shared.to_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::canon::{from_hex, to_hex};

    #[test]
    fn hmac_rfc4231_tc2() {
        let tag = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            to_hex(&tag),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        assert!(hmac_verify(b"Jefe", b"what do ya want for nothing?", &tag).is_ok());
        assert!(hmac_verify(b"Jefe", b"what do ya want for nothing!", &tag).is_err());
        assert!(hmac_verify(b"Jefe", b"x", &tag[..31]).is_err());
    }

    #[test]
    fn hkdf_rfc5869_tc1() {
        let ikm = [0x0bu8; 22];
        let salt = from_hex("000102030405060708090a0b0c").unwrap();
        let info = from_hex("f0f1f2f3f4f5f6f7f8f9").unwrap();
        let okm = hkdf_sha256(&salt, &ikm, &info, 42).unwrap();
        assert_eq!(
            to_hex(&okm),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        );
        assert_eq!(hkdf_sha256(&salt, &ikm, &info, 0).unwrap().len(), 0);
        assert_eq!(
            hkdf_sha256(&salt, &ikm, &info, 255 * 32).unwrap().len(),
            8160
        );
        assert_eq!(
            hkdf_sha256(&salt, &ikm, &info, 255 * 32 + 1),
            Err(Error::BadLength)
        );
    }

    #[test]
    fn sign_verify() {
        let sk = SigningKey::generate(&mut rand::rngs::OsRng);
        let pk = sk.verifying_key().to_bytes();
        let sig = sign(&sk, b"msg");
        assert!(verify(&pk, b"msg", &sig).is_ok());
        assert!(verify(&pk, b"", &sig).is_err());
        let mut bad = sig;
        bad[10] ^= 1;
        assert_eq!(verify(&pk, b"msg", &bad), Err(Error::BadSignature));
        let e = sign(&sk, b"");
        assert!(verify(&pk, b"", &e).is_ok());
    }

    #[test]
    fn x25519_agree_and_reject_zero() {
        let mut rng = rand::rngs::OsRng;
        let (sa, pa) = x25519_keypair(&mut rng);
        let (sb, pb) = x25519_keypair(&mut rng);
        assert_eq!(
            x25519_shared(&sa, &pb).unwrap(),
            x25519_shared(&sb, &pa).unwrap()
        );
        assert_eq!(x25519_shared(&sa, &[0u8; 32]), Err(Error::WeakSecret));
    }
}

#[cfg(test)]
mod edge_tests {
    use super::*;
    use crate::canon::{from_hex, to_hex};

    fn h32(s: &str) -> [u8; 32] {
        from_hex(s).unwrap().try_into().unwrap()
    }
    fn h64(s: &str) -> [u8; 64] {
        from_hex(s).unwrap().try_into().unwrap()
    }

    // AC: HMAC-SHA256 matches RFC 4231 (TC1, 3, 4, 6, 7).
    #[test]
    fn hmac_rfc4231_more_cases() {
        let long_key = [0xaau8; 131];
        let k4: Vec<u8> = (1u8..=25).collect();
        let cases: [(&[u8], &[u8], &str); 5] = [
            (
                &[0x0b; 20],
                b"Hi There",
                "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
            ),
            (
                &[0xaa; 20],
                &[0xdd; 50],
                "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe",
            ),
            (
                &k4,
                &[0xcd; 50],
                "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b",
            ),
            (
                &long_key,
                b"Test Using Larger Than Block-Size Key - Hash Key First",
                "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
            ),
            (
                &long_key,
                b"This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.",
                "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2",
            ),
        ];
        for (key, msg, want) in cases {
            let tag = hmac_sha256(key, msg);
            assert_eq!(to_hex(&tag), want);
            assert_eq!(hmac_verify(key, msg, &tag), Ok(()));
        }
    }

    // RFC 4231 TC5 is a 128-bit truncation: prefix matches, but verify demands the full tag.
    #[test]
    fn hmac_rfc4231_tc5_truncated_rejected_by_verify() {
        let key = [0x0cu8; 20];
        let tag = hmac_sha256(&key, b"Test With Truncation");
        assert_eq!(to_hex(&tag[..16]), "a3b6167473100ee06e0c796c2955552b");
        assert_eq!(
            hmac_verify(&key, b"Test With Truncation", &tag[..16]),
            Err(Error::BadMac)
        );
    }

    // Empty key/msg/tag; wrong key; any flipped tag bit; oversized tag.
    #[test]
    fn hmac_empty_and_rejections() {
        let tag = hmac_sha256(b"", b"");
        assert_eq!(
            to_hex(&tag),
            "b613679a0814d9ec772f95d778c35fc5ff1697c493715653c6c712144292c5ad"
        );
        assert_eq!(hmac_verify(b"", b"", &tag), Ok(()));
        assert_eq!(hmac_verify(b"", b"", &[]), Err(Error::BadMac));
        assert_eq!(hmac_verify(b"k", b"", &tag), Err(Error::BadMac));
        let mut long = tag.to_vec();
        long.push(0);
        assert_eq!(hmac_verify(b"", b"", &long), Err(Error::BadMac));
        for bit in 0..256 {
            let mut t = tag;
            t[bit / 8] ^= 1 << (bit % 8);
            assert_eq!(hmac_verify(b"", b"", &t), Err(Error::BadMac), "bit {bit}");
        }
    }

    // AC: RFC 5869 TC2 (long inputs, L=82).
    #[test]
    fn hkdf_rfc5869_tc2() {
        let ikm: Vec<u8> = (0x00u8..=0x4f).collect();
        let salt: Vec<u8> = (0x60u8..=0xaf).collect();
        let info: Vec<u8> = (0xb0u8..=0xff).collect();
        assert_eq!(
            to_hex(&hkdf_sha256(&salt, &ikm, &info, 82).unwrap()),
            "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71cc30c58179ec3e87c14c01d5c1f3434f1d87"
        );
    }

    // AC: RFC 5869 TC3 (zero-length salt and info).
    #[test]
    fn hkdf_rfc5869_tc3_empty_salt_info() {
        let ikm = [0x0bu8; 22];
        let want =
            "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8";
        assert_eq!(to_hex(&hkdf_sha256(&[], &ikm, &[], 42).unwrap()), want);
        // RFC 5869 2.2: absent salt == HashLen zeros.
        assert_eq!(
            to_hex(&hkdf_sha256(&[0u8; 32], &ikm, &[], 42).unwrap()),
            want
        );
    }

    // Boundaries: len 0, 1, 32, 33, 255*32 OK; 255*32+1 and usize::MAX error. Prefix property.
    #[test]
    fn hkdf_length_boundaries() {
        let full = hkdf_sha256(b"s", b"k", b"i", 255 * 32).unwrap();
        assert_eq!(full.len(), 8160);
        for len in [0usize, 1, 31, 32, 33, 64, 8159] {
            let o = hkdf_sha256(b"s", b"k", b"i", len).unwrap();
            assert_eq!(o.len(), len);
            assert_eq!(&o[..], &full[..len], "prefix {len}");
        }
        // Block 255 must not repeat an earlier block (counter must not wrap).
        let last = &full[254 * 32..];
        for b in 0..254 {
            assert_ne!(&full[b * 32..b * 32 + 32], last, "block {b}");
        }
        assert_eq!(
            hkdf_sha256(b"s", b"k", b"i", 255 * 32 + 1),
            Err(Error::BadLength)
        );
        assert_eq!(
            hkdf_sha256(b"s", b"k", b"i", usize::MAX),
            Err(Error::BadLength)
        );
        assert_eq!(hkdf_sha256(&[], &[], &[], 0).unwrap(), Vec::<u8>::new());
        assert_eq!(hkdf_sha256(&[], &[], &[], 32).unwrap().len(), 32);
    }

    // Different info -> different keys (c2s vs s2c).
    #[test]
    fn hkdf_info_separates_directions() {
        let a = hkdf_sha256(b"salt", b"ikm", b"tmcp1 c2s", 32).unwrap();
        let b = hkdf_sha256(b"salt", b"ikm", b"tmcp1 s2c", 32).unwrap();
        assert_ne!(a, b);
    }

    // AC: RFC 8032 test 1 (empty message) and test 2 (one byte).
    #[test]
    fn ed25519_rfc8032_vectors() {
        let cases = [
            (
                "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
                "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
                "",
                "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
            ),
            (
                "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
                "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
                "72",
                "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
            ),
        ];
        for (sk, pk, msg, sig) in cases {
            let sk = SigningKey::from_bytes(&h32(sk));
            let pk = h32(pk);
            let msg = from_hex(msg).unwrap();
            assert_eq!(sk.verifying_key().to_bytes(), pk);
            let got = sign(&sk, &msg);
            assert_eq!(to_hex(&got), sig);
            assert_eq!(verify(&pk, &msg, &h64(sig)), Ok(()));
        }
    }

    // AC: any flipped bit in signature, public key or message is rejected.
    #[test]
    fn ed25519_every_flipped_bit_rejected() {
        let sk = SigningKey::from_bytes(&[42u8; 32]);
        let pk = sk.verifying_key().to_bytes();
        let msg = b"tmcp edge";
        let sig = sign(&sk, msg);
        assert_eq!(verify(&pk, msg, &sig), Ok(()));
        for bit in 0..512 {
            let mut s = sig;
            s[bit / 8] ^= 1 << (bit % 8);
            assert!(verify(&pk, msg, &s).is_err(), "sig bit {bit}");
        }
        for bit in 0..256 {
            let mut p = pk;
            p[bit / 8] ^= 1 << (bit % 8);
            assert!(verify(&p, msg, &sig).is_err(), "pk bit {bit}");
        }
        for bit in 0..msg.len() * 8 {
            let mut m = msg.to_vec();
            m[bit / 8] ^= 1 << (bit % 8);
            assert_eq!(
                verify(&pk, &m, &sig),
                Err(Error::BadSignature),
                "msg bit {bit}"
            );
        }
        assert!(verify(&pk, b"tmcp edge\0", &sig).is_err());
        assert!(verify(&pk, b"tmcp edg", &sig).is_err());
    }

    // Error path: all-zero signature, and a public key that is not a curve point -> BadKey.
    #[test]
    fn ed25519_zero_sig_and_invalid_key() {
        let sk = SigningKey::from_bytes(&[1u8; 32]);
        let pk = sk.verifying_key().to_bytes();
        assert!(verify(&pk, b"", &[0u8; 64]).is_err());
        let bad_pk = (0u8..=255)
            .map(|i| {
                let mut b = [0u8; 32];
                b[0] = i;
                b[1] = 0x55;
                b
            })
            .find(|b| ed25519_dalek::VerifyingKey::from_bytes(b).is_err())
            .expect("some y has no x");
        assert_eq!(verify(&bad_pk, b"", &[0u8; 64]), Err(Error::BadKey));
    }

    // Weak key: identity public key with (R = identity, S = 0) verifies for every message under
    // cofactorless non-strict verification. A key chosen by an attacker must not give a
    // universal signature.
    #[test]
    fn ed25519_small_order_key_universal_signature_rejected() {
        let mut identity = [0u8; 32];
        identity[0] = 1;
        let mut sig = [0u8; 64];
        sig[0] = 1; // R = identity encoding, S = 0
        assert!(verify(&identity, b"any message", &sig).is_err());
        assert!(verify(&identity, b"", &sig).is_err());
    }

    // AC: RFC 7748 6.1 Alice/Bob agree on the published shared secret.
    #[test]
    fn x25519_rfc7748_dh_vector() {
        let a = h32("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let a_pub = h32("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
        let b = h32("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
        let b_pub = h32("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
        let want = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742";
        assert_eq!(
            x25519_dalek::PublicKey::from(&StaticSecret::from(a)).to_bytes(),
            a_pub
        );
        assert_eq!(
            to_hex(&x25519_shared(&StaticSecret::from(a), &b_pub).unwrap()),
            want
        );
        assert_eq!(
            to_hex(&x25519_shared(&StaticSecret::from(b), &a_pub).unwrap()),
            want
        );
    }

    // RFC 7748 5.2 scalar-mult vector 1 (unclamped scalar input is clamped).
    #[test]
    fn x25519_rfc7748_scalarmult_vector() {
        let k = h32("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4");
        let u = h32("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c");
        assert_eq!(
            to_hex(&x25519_shared(&StaticSecret::from(k), &u).unwrap()),
            "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"
        );
    }

    // AC: all-zero shared secret rejected for every known low-order / non-canonical u.
    #[test]
    fn x25519_low_order_points_rejected() {
        let (sk, _) = x25519_keypair(&mut rand::rngs::OsRng);
        let mut one = [0u8; 32];
        one[0] = 1;
        let mut p_minus_1 = [0xffu8; 32];
        p_minus_1[0] = 0xec;
        p_minus_1[31] = 0x7f;
        let mut p = p_minus_1;
        p[0] = 0xed;
        let mut p_plus_1 = p_minus_1;
        p_plus_1[0] = 0xee;
        let low = [
            [0u8; 32],
            one,
            h32("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"),
            h32("5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157"),
            p_minus_1,
            p,
            p_plus_1,
        ];
        for (i, u) in low.iter().enumerate() {
            assert_eq!(x25519_shared(&sk, u), Err(Error::WeakSecret), "point {i}");
        }
    }

    // Empty-ish input: an all-zero secret is clamped (not zero) and still agrees with a valid peer.
    #[test]
    fn x25519_zero_secret_input_and_fresh_keys_differ() {
        let mut rng = rand::rngs::OsRng;
        let (s1, p1) = x25519_keypair(&mut rng);
        let (s2, p2) = x25519_keypair(&mut rng);
        assert_ne!(s1.to_bytes(), s2.to_bytes());
        assert_ne!(p1, p2);
        let zero = StaticSecret::from([0u8; 32]);
        assert!(x25519_shared(&zero, &p1).is_ok());
        let zero_pub = x25519_dalek::PublicKey::from(&StaticSecret::from([0u8; 32])).to_bytes();
        assert_eq!(
            x25519_shared(&zero, &p1).unwrap(),
            x25519_shared(&s1, &zero_pub).unwrap()
        );
    }
}

#[cfg(test)]
mod edge_tests_fw1_02 {
    use super::*;
    use crate::canon::from_hex;

    fn h32(s: &str) -> [u8; 32] {
        from_hex(s).unwrap().try_into().unwrap()
    }

    fn with_high_bit(mut u: [u8; 32]) -> [u8; 32] {
        u[31] |= 0x80;
        u
    }

    /// Small-order Curve25519 u-coordinates (order 1, 2, 4, 8) plus their
    /// non-canonical encodings p, p+1 (u >= p) and the bit-255-set variants
    /// (RFC 7748 masks bit 255, so they decode to the same small-order u).
    fn small_order() -> Vec<(&'static str, [u8; 32])> {
        let mut one = [0u8; 32];
        one[0] = 1;
        let mut p_minus_1 = [0xffu8; 32];
        p_minus_1[0] = 0xec;
        p_minus_1[31] = 0x7f;
        let mut p = p_minus_1;
        p[0] = 0xed;
        let mut p_plus_1 = p_minus_1;
        p_plus_1[0] = 0xee;
        let o8a = h32("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800");
        let o8b = h32("5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157");
        let base = [
            ("0", [0u8; 32]),
            ("1", one),
            ("p-1", p_minus_1),
            ("order8 a", o8a),
            ("order8 b", o8b),
            ("p", p),
            ("p+1", p_plus_1),
        ];
        let mut v = base.to_vec();
        v.extend(
            base.iter()
                .map(|(_, u)| ("high bit set", with_high_bit(*u))),
        );
        v
    }

    // AC m2: every small-order peer key gives a non-contributory result -> WeakSecret.
    #[test]
    fn x25519_shared_every_small_order_point_is_weak() {
        let (sk, _) = x25519_keypair(&mut rand::rngs::OsRng);
        // a fixed and an all-0xFF secret too: the check does not depend on the scalar
        for s in [
            sk,
            StaticSecret::from([7u8; 32]),
            StaticSecret::from([0xffu8; 32]),
        ] {
            for (name, u) in small_order() {
                assert_eq!(x25519_shared(&s, &u), Err(Error::WeakSecret), "{name}");
            }
        }
    }

    // Boundary: the all-0xFF key masks to 2^255-1 = p+18, i.e. u = 18 -- not small order.
    #[test]
    fn x25519_shared_all_ff_peer_key_reduces_to_u18_and_is_ok() {
        let (sk, _) = x25519_keypair(&mut rand::rngs::OsRng);
        let mut u18 = [0u8; 32];
        u18[0] = 18;
        let ff = x25519_shared(&sk, &[0xffu8; 32]).unwrap();
        assert_ne!(ff, [0u8; 32]);
        assert_eq!(ff, x25519_shared(&sk, &u18).unwrap());
    }

    // AC M3: keypair returns the secret type; a valid point is Ok and both sides agree.
    #[test]
    fn x25519_keypair_secret_matches_public_and_both_sides_agree() {
        let mut rng = rand::rngs::OsRng;
        let (sa, pa): (StaticSecret, [u8; 32]) = x25519_keypair(&mut rng);
        let (sb, pb) = x25519_keypair(&mut rng);
        assert_eq!(x25519_dalek::PublicKey::from(&sa).to_bytes(), pa);
        assert_eq!(x25519_dalek::PublicKey::from(&sb).to_bytes(), pb);
        let ab = x25519_shared(&sa, &pb).unwrap();
        assert_eq!(ab, x25519_shared(&sb, &pa).unwrap());
        assert_ne!(ab, [0u8; 32]);
        // own public key: valid point, Ok
        assert!(x25519_shared(&sa, &pa).is_ok());
    }
}

#[cfg(test)]
mod edge_tests_fw1_04 {
    use super::*;
    use crate::canon::from_hex;

    fn h32(s: &str) -> [u8; 32] {
        from_hex(s).unwrap().try_into().unwrap()
    }

    /// Canonical encodings of the 8 small-order Edwards25519 points (orders 1, 2, 4, 8),
    /// plus the x-sign-bit variants of the order-8 points.
    fn small_order_ed() -> Vec<[u8; 32]> {
        vec![
            h32("0100000000000000000000000000000000000000000000000000000000000000"),
            h32("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
            h32("0000000000000000000000000000000000000000000000000000000000000000"),
            h32("0000000000000000000000000000000000000000000000000000000000000080"),
            h32("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"),
            h32("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa"),
            h32("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"),
            h32("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85"),
        ]
    }

    // Doc "# Errors": a weak (small-order) key is BadKey, for every small-order point.
    #[test]
    fn every_small_order_key_is_bad_key() {
        for pk in small_order_ed() {
            if let Ok(vk) = ed25519_dalek::VerifyingKey::from_bytes(&pk) {
                assert!(vk.is_weak(), "{pk:02x?}");
            }
            // (R = identity, S = 0) is the universal forgery under a small-order key.
            let mut sig = [0u8; 64];
            sig[0] = 1;
            assert_eq!(verify(&pk, b"m", &sig), Err(Error::BadKey), "{pk:02x?}");
        }
    }

    // Doc: verify_strict rejects non-canonical s. s + l satisfies the cofactorless equation
    // ([s+l]B = [s]B) but must be rejected as BadSignature.
    #[test]
    fn non_canonical_s_rejected() {
        // l = 2^252 + 27742317777372353535851937790883648493, little-endian.
        let l = h32("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010");
        let sk = SigningKey::from_bytes(&[5u8; 32]);
        let pk = sk.verifying_key().to_bytes();
        let sig = sign(&sk, b"msg");
        assert_eq!(verify(&pk, b"msg", &sig), Ok(()));
        let mut bad = sig;
        let mut carry = 0u16;
        for i in 0..32 {
            let v = u16::from(sig[32 + i]) + u16::from(l[i]) + carry;
            bad[32 + i] = v as u8;
            carry = v >> 8;
        }
        assert_eq!(carry, 0);
        assert_ne!(bad, sig);
        assert_eq!(verify(&pk, b"msg", &bad), Err(Error::BadSignature));
    }

    // Doc: verify_strict rejects a small-order R component, with a valid (non-weak) key.
    #[test]
    fn small_order_r_rejected_under_valid_key() {
        let sk = SigningKey::from_bytes(&[6u8; 32]);
        let pk = sk.verifying_key().to_bytes();
        let s = sign(&sk, b"msg");
        for r in small_order_ed() {
            let mut sig = s;
            sig[..32].copy_from_slice(&r);
            assert_eq!(
                verify(&pk, b"msg", &sig),
                Err(Error::BadSignature),
                "{r:02x?}"
            );
        }
    }

    // Doc "# Errors": BadKey only for a non-point or weak key. A non-canonical encoding
    // (y = p + k >= p) of a point that is not of small order decodes and is not BadKey.
    #[test]
    fn non_canonical_key_encoding_is_not_bad_key() {
        let mut p = [0xffu8; 32];
        p[0] = 0xed;
        p[31] = 0x7f;
        let pk = (2u8..=18)
            .map(|k| {
                let mut b = p;
                b[0] += k;
                b
            })
            .find(|b| ed25519_dalek::VerifyingKey::from_bytes(b).is_ok_and(|vk| !vk.is_weak()))
            .expect("some y = p + k in 2..=18 is a non-small-order point");
        assert_eq!(verify(&pk, b"m", &[0u8; 64]), Err(Error::BadSignature));
    }

    // Spec §2: a key of mixed order is not rejected, and the check is cofactorless, so a
    // cofactored verifier may accept a signature this one rejects. Key A = [a]B + T with T of
    // order 8; R = [r]B, s = r + k*a mod l, k = H(R || A || M) mod l. The cofactorless
    // equation [s]B = R + [k]A holds iff [k]T = 0, i.e. k = 0 mod 8 ("m4"); for "m0"
    // (k != 0 mod 8) only the cofactored equation [8][s]B = [8]R + [8][k]A holds. Vectors
    // computed offline with affine Edwards25519 arithmetic; both equations were checked there.
    #[test]
    fn mixed_order_key_accepted_and_cofactorless() {
        let pk = h32("8cb45d3707e7f739e9458de12d86654a53baaa359429ffcb55b58a8e0395d117");
        let vk = ed25519_dalek::VerifyingKey::from_bytes(&pk).unwrap();
        assert!(!vk.is_weak());
        let r = "15db697518a279d907509031290531fe2862ff200fe14babeb09bb4c26de2780";
        let sig =
            |s: &str| -> [u8; 64] { from_hex(&format!("{r}{s}")).unwrap().try_into().unwrap() };
        let ok = sig("e32af9b782df387feb8a627aa3b2f8f14c86a39fd8ce5952d9bf9b40f1a7d50a");
        let cofactored_only =
            sig("7733acc5ff16f6bf898f9ed3607f3d23fa70e21ca1e215ae21e1a35174317709");
        assert_eq!(verify(&pk, b"m4", &ok), Ok(()));
        assert_eq!(
            verify(&pk, b"m0", &cofactored_only),
            Err(Error::BadSignature)
        );
    }
}
