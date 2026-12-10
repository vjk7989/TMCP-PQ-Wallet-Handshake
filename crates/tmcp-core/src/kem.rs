//! Hybrid X25519 + ML-KEM-768 key exchange (spec-pq section 3).
//!
//! This module wraps the ML-KEM-768 part (FIPS 203) and the key combiner. X25519 stays in
//! [`crate::crypto`].

use crate::canon::{INFO_PQ_C2S, INFO_PQ_S2C};
use crate::crypto::hkdf_sha256;
use crate::error::{Error, Result};
use libcrux_ml_kem::mlkem768::{self, MlKem768Ciphertext, MlKem768PublicKey};
use rand::{CryptoRng, RngCore};

/// Length of an ML-KEM-768 encapsulation key (FIPS 203, Table 3).
pub const EK_LEN: usize = 1184;
/// Length of an ML-KEM-768 ciphertext (FIPS 203, Table 3).
pub const CT_LEN: usize = 1088;
/// Length of the key-generation seed `d || z` (FIPS 203, Algorithm 16).
pub const SEED_LEN: usize = 64;

/// The client's ML-KEM-768 decapsulation key, kept only as its 64-byte seed.
///
/// The seed is not zeroized on drop: libcrux offers no way to do it without a new
/// dependency. The same holds for the session keys of v1.
pub struct KemSeed([u8; SEED_LEN]);

impl KemSeed {
    /// Wraps an existing seed.
    pub fn from_seed(seed: [u8; SEED_LEN]) -> Self {
        Self(seed)
    }

    /// Draws a fresh seed from `rng`.
    pub fn generate<R: RngCore + CryptoRng>(rng: &mut R) -> Self {
        let mut seed = [0u8; SEED_LEN];
        rng.fill_bytes(&mut seed);
        Self(seed)
    }

    /// The encapsulation key for this seed.
    pub fn ek(&self) -> [u8; EK_LEN] {
        *mlkem768::generate_key_pair(self.0).pk()
    }

    /// Decapsulates `ct` and returns the ML-KEM shared secret.
    ///
    /// A well-sized but wrong ciphertext gives no error. FIPS 203 implicit rejection returns
    /// a pseudorandom secret instead.
    ///
    /// # Errors
    /// [`Error::BadCt`] if `ct` is not [`CT_LEN`] bytes long.
    pub fn decaps(&self, ct: &[u8]) -> Result<[u8; 32]> {
        let ct: &[u8; CT_LEN] = ct.try_into().map_err(|_| Error::BadCt)?;
        let pair = mlkem768::generate_key_pair(self.0);
        Ok(mlkem768::decapsulate(
            pair.private_key(),
            &MlKem768Ciphertext::from(ct),
        ))
    }
}

/// Encapsulates a fresh shared secret to `ek`. Returns the ciphertext and the secret.
///
/// # Errors
/// [`Error::BadEk`] if `ek` is not [`EK_LEN`] bytes long or fails the FIPS 203
/// encapsulation-key check (every 12-bit coefficient must be below q).
pub fn encaps<R: RngCore + CryptoRng>(ek: &[u8], rng: &mut R) -> Result<([u8; CT_LEN], [u8; 32])> {
    let ek: &[u8; EK_LEN] = ek.try_into().map_err(|_| Error::BadEk)?;
    let pk = MlKem768PublicKey::from(ek);
    if !mlkem768::validate_public_key(&pk) {
        return Err(Error::BadEk);
    }
    let mut m = [0u8; 32];
    rng.fill_bytes(&mut m);
    let (ct, ss) = mlkem768::encapsulate(&pk, m);
    Ok((*ct.as_slice(), ss))
}

/// Derives the two session keys `(k_c2s, k_s2c)` of a hybrid session.
///
/// `ikm` is `ss_mlkem || ss_x25519`. The order is that of RFC 10024 and it matters. `salt`
/// is `nc || ns` and `h` is the transcript hash. The derivation is the one v1 uses for its
/// classical keys (HKDF-SHA-256, `info = label || h`, 32 bytes). Only the `ikm` and the
/// labels (`INFO_PQ_C2S`, `INFO_PQ_S2C`) differ.
///
/// # Errors
/// [`Error::BadLength`] if HKDF does not return 32 bytes. This does not happen for these
/// inputs.
pub fn combine(
    ss_mlkem: &[u8; 32],
    ss_x25519: &[u8; 32],
    salt: &[u8],
    h: &[u8; 32],
) -> Result<([u8; 32], [u8; 32])> {
    let ikm = [ss_mlkem.as_slice(), ss_x25519.as_slice()].concat();
    let k = |label: &[u8]| -> Result<[u8; 32]> {
        let info = [label, h.as_slice()].concat();
        hkdf_sha256(salt, &ikm, &info, 32)?
            .try_into()
            .map_err(|_| Error::BadLength)
    };
    Ok((k(INFO_PQ_C2S)?, k(INFO_PQ_S2C)?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::canon::from_hex;
    use rand::rngs::OsRng;

    fn seed() -> KemSeed {
        KemSeed::from_seed(core::array::from_fn(|i| i as u8))
    }

    #[test]
    fn round_trip() {
        let s = KemSeed::generate(&mut OsRng);
        let (ct, ss) = encaps(&s.ek(), &mut OsRng).unwrap();
        assert_eq!(s.decaps(&ct).unwrap(), ss);
    }

    #[test]
    fn ek_is_deterministic_from_seed() {
        assert_eq!(seed().ek(), seed().ek());
        let other = KemSeed::from_seed([7u8; SEED_LEN]);
        assert_ne!(seed().ek(), other.ek());
    }

    #[test]
    fn ek_wrong_length_is_bad_ek() {
        let ek = seed().ek();
        for n in [0, EK_LEN - 1] {
            assert!(matches!(encaps(&ek[..n], &mut OsRng), Err(Error::BadEk)));
        }
        let mut long = ek.to_vec();
        long.push(0);
        assert!(matches!(encaps(&long, &mut OsRng), Err(Error::BadEk)));
    }

    #[test]
    fn ek_coefficient_not_below_q_is_bad_ek() {
        let mut ek = seed().ek();
        // The first 12-bit coefficient is the low 12 bits of the first two bytes.
        ek[0] = 0xFF;
        ek[1] |= 0x0F;
        assert!(matches!(encaps(&ek, &mut OsRng), Err(Error::BadEk)));
    }

    #[test]
    fn ct_wrong_length_is_bad_ct() {
        let s = seed();
        let (ct, _) = encaps(&s.ek(), &mut OsRng).unwrap();
        assert!(matches!(s.decaps(&[]), Err(Error::BadCt)));
        assert!(matches!(s.decaps(&ct[..CT_LEN - 1]), Err(Error::BadCt)));
        let mut long = ct.to_vec();
        long.push(0);
        assert!(matches!(s.decaps(&long), Err(Error::BadCt)));
    }

    #[test]
    fn flipped_ct_byte_gives_other_secret_without_error() {
        let s = seed();
        let (mut ct, ss) = encaps(&s.ek(), &mut OsRng).unwrap();
        ct[CT_LEN / 2] ^= 1;
        let got = s.decaps(&ct).unwrap();
        assert_ne!(got, ss);
        // Implicit rejection is deterministic.
        assert_eq!(s.decaps(&ct).unwrap(), got);
    }

    fn keys(a: u8, b: u8, salt: &[u8], h: u8) -> ([u8; 32], [u8; 32]) {
        combine(&[a; 32], &[b; 32], salt, &[h; 32]).unwrap()
    }

    #[test]
    fn combine_directions_differ_and_are_deterministic() {
        let (c2s, s2c) = keys(1, 2, b"salt", 3);
        assert_ne!(c2s, s2c);
        assert_eq!(keys(1, 2, b"salt", 3), (c2s, s2c));
    }

    #[test]
    fn combine_binds_every_input() {
        let base = keys(1, 2, b"salt", 3);
        for other in [
            keys(9, 2, b"salt", 3),
            keys(1, 9, b"salt", 3),
            keys(1, 2, b"salu", 3),
            keys(1, 2, b"salt", 9),
        ] {
            assert_ne!(other.0, base.0);
            assert_ne!(other.1, base.1);
        }
    }

    #[test]
    fn combine_order_of_secrets_matters() {
        let (a, b) = (keys(1, 2, b"salt", 3), keys(2, 1, b"salt", 3));
        assert_ne!(a.0, b.0);
        assert_ne!(a.1, b.1);
    }

    /// NIST ACVP ML-KEM-768 vectors (`kem_acvp.json`): encapsulation, decapsulation, key check.
    fn acvp() -> serde_json::Value {
        serde_json::from_str(include_str!("kem_acvp.json")).unwrap()
    }

    /// ACVP writes hex in upper case. `from_hex` takes lower case only.
    fn hex(v: &serde_json::Value, k: &str) -> Vec<u8> {
        from_hex(&v[k].as_str().unwrap().to_lowercase()).unwrap()
    }

    #[test]
    fn acvp_decapsulation() {
        let v = acvp();
        let cases = v["decapsulation"].as_array().unwrap();
        assert_eq!(cases.len(), 3);
        for c in cases {
            // `KemSeed` holds a seed and cannot take a raw dk, so the libcrux function is
            // tested directly with the raw 2400-byte dk.
            let dk: [u8; 2400] = hex(c, "dk").try_into().unwrap();
            let ct: [u8; CT_LEN] = hex(c, "c").try_into().unwrap();
            let ss = mlkem768::decapsulate(&dk.into(), &MlKem768Ciphertext::from(&ct));
            assert_eq!(ss.to_vec(), hex(c, "k"), "tcId {}", c["tcId"]);
        }
    }

    /// A source of fixed bytes: `encaps` draws exactly the 32-byte message `m` from it.
    struct FixedRng(Vec<u8>);

    impl rand::RngCore for FixedRng {
        fn next_u32(&mut self) -> u32 {
            unimplemented!("encaps only calls fill_bytes")
        }
        fn next_u64(&mut self) -> u64 {
            unimplemented!("encaps only calls fill_bytes")
        }
        fn fill_bytes(&mut self, dest: &mut [u8]) {
            assert_eq!(dest.len(), self.0.len(), "encaps draws one 32-byte m");
            dest.copy_from_slice(&self.0);
        }
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> std::result::Result<(), rand::Error> {
            self.fill_bytes(dest);
            Ok(())
        }
    }

    impl rand::CryptoRng for FixedRng {}

    // ACVP encapsulation AFT (FIPS 203 Algorithm 17, `m` given): `encaps` with the ACVP `m`
    // must give exactly the ACVP ciphertext and shared secret (tcId 26-28).
    #[test]
    fn acvp_encapsulation() {
        let v = acvp();
        let cases = v["encapsulation"].as_array().unwrap();
        assert_eq!(cases.len(), 3);
        for c in cases {
            let (ct, k) = encaps(&hex(c, "ek"), &mut FixedRng(hex(c, "m"))).unwrap();
            assert_eq!(ct.to_vec(), hex(c, "c"), "tcId {} c", c["tcId"]);
            assert_eq!(k.to_vec(), hex(c, "k"), "tcId {} k", c["tcId"]);
        }
    }

    // RC AC6 (test writer): the encapsulation fixtures are not vacuous. One flipped byte of
    // the expected `c` or `k`, of `m`, or of the `ek` seed part (the last 32 bytes, not
    // range-checked) makes the comparison fail.
    #[test]
    fn acvp_encapsulation_detects_a_flipped_byte() {
        let v = acvp();
        for c in v["encapsulation"].as_array().unwrap() {
            let id = &c["tcId"];
            let (ek, m) = (hex(c, "ek"), hex(c, "m"));
            let (ct, k) = encaps(&ek, &mut FixedRng(m.clone())).unwrap();
            for (name, got, want) in [
                ("c", ct.to_vec(), hex(c, "c")),
                ("k", k.to_vec(), hex(c, "k")),
            ] {
                for i in [0, want.len() / 2, want.len() - 1] {
                    let mut bad = want.clone();
                    bad[i] ^= 0x01;
                    assert_ne!(got, bad, "tcId {id} {name} byte {i}");
                }
            }
            let mut m2 = m.clone();
            m2[31] ^= 0x80;
            let (ct2, k2) = encaps(&ek, &mut FixedRng(m2)).unwrap();
            assert_ne!(ct2.to_vec(), hex(c, "c"), "tcId {id} m flipped: c");
            assert_ne!(k2.to_vec(), hex(c, "k"), "tcId {id} m flipped: k");
            let mut ek2 = ek.clone();
            let last = ek2.len() - 1;
            ek2[last] ^= 0x01;
            let (ct3, k3) = encaps(&ek2, &mut FixedRng(m)).unwrap();
            assert_ne!(ct3.to_vec(), hex(c, "c"), "tcId {id} ek seed flipped: c");
            assert_ne!(k3.to_vec(), hex(c, "k"), "tcId {id} ek seed flipped: k");
        }
    }

    // RC AC6 (test writer): an encapsulation key one byte short or long is `BadEk` before any
    // randomness is drawn (FixedRng would panic on a draw of the wrong size; it is not drawn).
    #[test]
    fn acvp_encapsulation_rejects_a_truncated_or_extended_ek() {
        let v = acvp();
        let c = &v["encapsulation"][0];
        let ek = hex(c, "ek");
        let m = || FixedRng(hex(c, "m"));
        assert!(matches!(
            encaps(&ek[..ek.len() - 1], &mut m()),
            Err(Error::BadEk)
        ));
        let mut long = ek.clone();
        long.push(0);
        assert!(matches!(encaps(&long, &mut m()), Err(Error::BadEk)));
        assert!(matches!(encaps(&[], &mut m()), Err(Error::BadEk)));
    }

    #[test]
    fn acvp_encapsulation_key_check() {
        let v = acvp();
        let cases = v["encapsulationKeyCheck"].as_array().unwrap();
        assert_eq!(cases.len(), 2);
        for c in cases {
            let ok = encaps(&hex(c, "ek"), &mut OsRng).is_ok();
            assert_eq!(ok, c["testPassed"].as_bool().unwrap(), "tcId {}", c["tcId"]);
        }
    }

    // ---- Edge cases written from the D1a diff and AC (spec-pq 3.2-3.3). ----

    use hmac::{Hmac, Mac};
    use proptest::prelude::*;
    use sha2::Sha256;

    /// NIST ACVP ML-KEM-768 keyGen vectors (`kem_acvp_keygen.json`), tcId 26-28.
    fn acvp_keygen() -> Vec<serde_json::Value> {
        let v: serde_json::Value =
            serde_json::from_str(include_str!("kem_acvp_keygen.json")).unwrap();
        v["keyGen"].as_array().unwrap().clone()
    }

    /// `d || z` of an ACVP keyGen case. libcrux splits the 64-byte randomness as
    /// `[0..32]` = d (K-PKE seed) and `[32..]` = z (implicit-rejection value).
    fn acvp_seed(c: &serde_json::Value) -> [u8; SEED_LEN] {
        [hex(c, "d"), hex(c, "z")].concat().try_into().unwrap()
    }

    // AC3: ek(seed) == ML-KEM.KeyGen_internal(d, z).ek on NIST vectors.
    #[test]
    fn acvp_keygen_ek_from_seed_d_then_z() {
        let cases = acvp_keygen();
        assert_eq!(cases.len(), 3);
        for c in &cases {
            let ek = KemSeed::from_seed(acvp_seed(c)).ek();
            assert_eq!(ek.to_vec(), hex(c, "ek"), "tcId {}", c["tcId"]);
        }
    }

    // AC3: the same seed also gives the NIST dk, so z (which only enters dk) sits in the
    // second half of the seed. A swapped z || d must not reproduce the vector.
    #[test]
    fn acvp_keygen_dk_from_seed_and_swapped_seed_differs() {
        for c in &acvp_keygen() {
            let pair = mlkem768::generate_key_pair(acvp_seed(c));
            assert_eq!(pair.sk().to_vec(), hex(c, "dk"), "tcId {}", c["tcId"]);
            let swapped: [u8; SEED_LEN] = [hex(c, "z"), hex(c, "d")].concat().try_into().unwrap();
            assert_ne!(KemSeed::from_seed(swapped).ek().to_vec(), hex(c, "ek"));
        }
    }

    // AC2 + AC3: FIPS 203 implicit rejection returns J(z || c) = SHAKE256(z || c, 32).
    // Expected values computed independently with Python hashlib.shake_256 for the seed of
    // ACVP keyGen tcId 26 and an all-zero / all-0xFF ciphertext (neither re-encrypts).
    #[test]
    fn implicit_rejection_matches_shake256_z_ct_kat() {
        let c = &acvp_keygen()[0];
        assert_eq!(c["tcId"], 26);
        let s = KemSeed::from_seed(acvp_seed(c));
        let zero = s.decaps(&[0u8; CT_LEN]).unwrap();
        let ff = s.decaps(&[0xFFu8; CT_LEN]).unwrap();
        assert_eq!(
            zero.to_vec(),
            from_hex("14e7d96f2c26bf63c04c75276c1c6802b5332671f7de7d73baba967cb8210d16").unwrap()
        );
        assert_eq!(
            ff.to_vec(),
            from_hex("a934855ff2535e2b0af8fe42c0d4f14089f275fa7c642d1b3f35e109117f2de7").unwrap()
        );
        // Same result through libcrux with the raw NIST dk.
        let dk: [u8; 2400] = hex(c, "dk").try_into().unwrap();
        let raw = mlkem768::decapsulate(&dk.into(), &MlKem768Ciphertext::from(&[0u8; CT_LEN]));
        assert_eq!(raw, zero);
    }

    // AC2: implicit rejection is deterministic per (seed, ct) and depends on both.
    #[test]
    fn implicit_rejection_is_deterministic_and_seed_bound() {
        let ct = [0u8; CT_LEN];
        let a = seed().decaps(&ct).unwrap();
        assert_eq!(seed().decaps(&ct).unwrap(), a);
        assert_ne!(KemSeed::from_seed([7u8; SEED_LEN]).decaps(&ct).unwrap(), a);
        let mut ct2 = ct;
        ct2[CT_LEN - 1] = 1;
        assert_ne!(seed().decaps(&ct2).unwrap(), a);
    }

    // AC2: only z differs -> rejection secret differs (z is the rejection key).
    #[test]
    fn implicit_rejection_depends_on_z() {
        let mut s2: [u8; SEED_LEN] = core::array::from_fn(|i| i as u8);
        s2[SEED_LEN - 1] ^= 1;
        let ct = [0x55u8; CT_LEN];
        assert_eq!(
            KemSeed::from_seed(s2).ek(),
            seed().ek(),
            "z does not enter ek"
        );
        assert_ne!(
            KemSeed::from_seed(s2).decaps(&ct).unwrap(),
            seed().decaps(&ct).unwrap()
        );
    }

    // AC1 boundary: an all-zero ek has every coefficient 0 < q, so FIPS 203 accepts it.
    #[test]
    fn all_zero_ek_passes_modulus_check() {
        assert!(encaps(&[0u8; EK_LEN], &mut OsRng).is_ok());
    }

    // AC1: an all-0xFF ek has coefficients 4095 >= q.
    #[test]
    fn all_ff_ek_is_bad_ek() {
        assert!(matches!(
            encaps(&[0xFFu8; EK_LEN], &mut OsRng),
            Err(Error::BadEk)
        ));
    }

    // AC1 boundary: first coefficient q-1 = 3328 passes, q = 3329 fails.
    #[test]
    fn first_coefficient_q_minus_1_ok_q_rejected() {
        let mut ek = seed().ek();
        ek[1] = (ek[1] & 0xF0) | 0x0D;
        ek[0] = 0x00; // 0xD00 = 3328
        assert!(encaps(&ek, &mut OsRng).is_ok());
        ek[0] = 0x01; // 0xD01 = 3329
        assert!(matches!(encaps(&ek, &mut OsRng), Err(Error::BadEk)));
    }

    // AC1 boundary: the last (768th) coefficient is the high 12 bits of bytes 1149..1152.
    #[test]
    fn last_coefficient_q_minus_1_ok_q_rejected() {
        let mut ek = seed().ek();
        ek[1151] = 0xD0;
        ek[1150] &= 0x0F; // 0xD00 = 3328
        assert!(encaps(&ek, &mut OsRng).is_ok());
        ek[1150] |= 0x10; // 0xD01 = 3329
        assert!(matches!(encaps(&ek, &mut OsRng), Err(Error::BadEk)));
    }

    // AC1: the trailing 32-byte rho is not range-checked, any value is valid.
    #[test]
    fn rho_bytes_are_not_range_checked() {
        let mut ek = seed().ek();
        ek[EK_LEN - 32..].fill(0xFF);
        assert!(encaps(&ek, &mut OsRng).is_ok());
    }

    // AC2: an all-zero / all-0xFF ct of the right size is no error.
    #[test]
    fn degenerate_ct_gives_secret_without_error() {
        let s = seed();
        assert!(s.decaps(&[0u8; CT_LEN]).is_ok());
        assert!(s.decaps(&[0xFFu8; CT_LEN]).is_ok());
    }

    /// RFC 5869 HKDF-SHA256 with L = 32 (one block), built on `hmac` directly so it does
    /// not share code with `crypto::hkdf_sha256`.
    fn hkdf32(salt: &[u8], ikm: &[u8], info: &[u8]) -> [u8; 32] {
        let zero = [0u8; 32];
        let key = if salt.is_empty() { &zero[..] } else { salt };
        let mut m = <Hmac<Sha256>>::new_from_slice(key).unwrap();
        m.update(ikm);
        let prk = m.finalize().into_bytes();
        let mut m = <Hmac<Sha256>>::new_from_slice(&prk).unwrap();
        m.update(info);
        m.update(&[1]);
        m.finalize().into_bytes().into()
    }

    // AC4: byte layout pinned against an independent HKDF and hand-built info bytes.
    #[test]
    fn combine_equals_independent_hkdf_with_literal_labels() {
        let (ssm, ssx, h) = ([1u8; 32], [2u8; 32], [3u8; 32]);
        let salt: Vec<u8> = (0..64).collect();
        let mut ikm = ssm.to_vec();
        ikm.extend_from_slice(&ssx);
        let mut info_c = b"tmcp1pq c2s".to_vec();
        info_c.extend_from_slice(&h);
        let mut info_s = b"tmcp1pq s2c".to_vec();
        info_s.extend_from_slice(&h);
        let (c2s, s2c) = combine(&ssm, &ssx, &salt, &h).unwrap();
        assert_eq!(c2s, hkdf32(&salt, &ikm, &info_c));
        assert_eq!(s2c, hkdf32(&salt, &ikm, &info_s));
        assert_eq!(c2s.to_vec(), hkdf_sha256(&salt, &ikm, &info_c, 32).unwrap());
        assert_eq!(INFO_PQ_C2S, b"tmcp1pq c2s");
        assert_eq!(INFO_PQ_S2C, b"tmcp1pq s2c");
    }

    // AC4: frozen known answer (computed with Python hmac/hashlib, salt = 00..3f).
    #[test]
    fn combine_known_answer() {
        let salt: Vec<u8> = (0..64).collect();
        let (c2s, s2c) = combine(&[1u8; 32], &[2u8; 32], &salt, &[3u8; 32]).unwrap();
        assert_eq!(
            c2s.to_vec(),
            from_hex("ba0d5894a213b234136b47c1943b0199f32951c35949e5781bf8ba29b171c239").unwrap()
        );
        assert_eq!(
            s2c.to_vec(),
            from_hex("a1c44bf7680f5ec933942db0bfaceeef12f31639df9c28467bf029aab20556db").unwrap()
        );
    }

    // AC4: the hybrid keys differ from v1's classical keys for the same inputs (v1: ikm =
    // ss_x25519, labels INFO_C2S/INFO_S2C), and the ML-KEM secret is actually in the ikm.
    #[test]
    fn combine_differs_from_v1_classical_derivation() {
        use crate::canon::{INFO_C2S, INFO_S2C};
        let (ssm, ssx, h, salt) = ([1u8; 32], [2u8; 32], [3u8; 32], b"nc||ns".as_slice());
        let (c2s, s2c) = combine(&ssm, &ssx, salt, &h).unwrap();
        let info = |l: &[u8]| [l, h.as_slice()].concat();
        assert_ne!(c2s, hkdf32(salt, &ssx, &info(INFO_C2S)));
        assert_ne!(s2c, hkdf32(salt, &ssx, &info(INFO_S2C)));
        // Same PQ labels, classical-only ikm: still different, so ss_mlkem is bound.
        assert_ne!(c2s, hkdf32(salt, &ssx, &info(INFO_PQ_C2S)));
        assert_ne!(s2c, hkdf32(salt, &ssx, &info(INFO_PQ_S2C)));
    }

    // AC4: a single-bit flip in the last byte of each input changes both keys.
    #[test]
    fn combine_binds_last_bit_of_every_input() {
        let (ssm, ssx, h) = ([0xA5u8; 32], [0x5Au8; 32], [0x33u8; 32]);
        let salt = [0x11u8; 64];
        let base = combine(&ssm, &ssx, &salt, &h).unwrap();
        let flip32 = |mut a: [u8; 32]| {
            a[31] ^= 1;
            a
        };
        let mut salt2 = salt;
        salt2[63] ^= 1;
        for other in [
            combine(&flip32(ssm), &ssx, &salt, &h).unwrap(),
            combine(&ssm, &flip32(ssx), &salt, &h).unwrap(),
            combine(&ssm, &ssx, &salt2, &h).unwrap(),
            combine(&ssm, &ssx, &salt[..63], &h).unwrap(),
            combine(&ssm, &ssx, &salt, &flip32(h)).unwrap(),
        ] {
            assert_ne!(other.0, base.0);
            assert_ne!(other.1, base.1);
        }
    }

    // AC4 boundary: empty salt is accepted and follows RFC 5869 (zero-filled salt); all-zero
    // secrets still give two distinct keys.
    #[test]
    fn combine_empty_salt_and_zero_secrets() {
        let z = [0u8; 32];
        let (c2s, s2c) = combine(&z, &z, &[], &z).unwrap();
        assert_ne!(c2s, s2c);
        assert_eq!(c2s, hkdf32(&[], &[0u8; 64], &[INFO_PQ_C2S, &z].concat()));
        assert_eq!((c2s, s2c), combine(&z, &z, &[0u8; 32], &z).unwrap());
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]

        // AC1: encaps never panics; any length other than EK_LEN is BadEk.
        #[test]
        fn prop_encaps_never_panics(ek in proptest::collection::vec(any::<u8>(), 0..=2048)) {
            let r = encaps(&ek, &mut OsRng);
            if ek.len() != EK_LEN {
                prop_assert!(matches!(r, Err(Error::BadEk)));
            } else {
                prop_assert!(matches!(r, Ok(_) | Err(Error::BadEk)));
            }
        }

        // AC1: random bytes of exactly EK_LEN give Ok or BadEk, never a panic.
        #[test]
        fn prop_encaps_exact_len_never_panics(ek in proptest::collection::vec(any::<u8>(), EK_LEN)) {
            prop_assert!(matches!(encaps(&ek, &mut OsRng), Ok(_) | Err(Error::BadEk)));
        }

        // AC2: decaps never panics; any length other than CT_LEN is BadCt.
        #[test]
        fn prop_decaps_never_panics(ct in proptest::collection::vec(any::<u8>(), 0..=2048)) {
            let r = seed().decaps(&ct);
            if ct.len() != CT_LEN {
                prop_assert!(matches!(r, Err(Error::BadCt)));
            } else {
                prop_assert!(r.is_ok());
            }
        }

        // AC2: random CT_LEN bytes always decapsulate, deterministically.
        #[test]
        fn prop_decaps_exact_len_ok_and_deterministic(
            ct in proptest::collection::vec(any::<u8>(), CT_LEN),
            s in proptest::array::uniform32(any::<u8>()),
        ) {
            let k = KemSeed::from_seed([s, s].concat().try_into().unwrap());
            let a = k.decaps(&ct).unwrap();
            prop_assert_eq!(k.decaps(&ct).unwrap(), a);
        }
    }
}
