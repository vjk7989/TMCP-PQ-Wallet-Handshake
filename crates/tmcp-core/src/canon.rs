//! Canonical JSON serialization for signing and hashing, plus hex and SHA-256 helpers.

use crate::error::{Error, Result};
use serde_json::Value;
use sha2::{Digest, Sha256};

/// Length in bytes of a SHA-256 digest.
pub const HASH_LEN: usize = 32;

/// Compact JSON with keys sorted at every depth. Floats are rejected.
///
/// This is not RFC 8785 (JCS): keys are sorted by UTF-8 bytes (code point order) rather than
/// UTF-16 code units, which differs only between U+E000..U+FFFF and supplementary-plane
/// characters; numbers must be integers and are written exactly over the full i64/u64 range,
/// where JCS would write integers above 2^53 in magnitude as their nearest double. String
/// escaping and whitespace are the same as JCS. Equal values have equal bytes, which is all
/// signing and hashing need. A MAC or signature over `canon(v)` covers the parsed
/// value, not the raw bytes it was parsed from (whitespace and key order are not authenticated).
///
/// # Errors
/// [`Error::Float`] for any non-integer number (a `serde_json::Number` cannot hold NaN or
/// infinity, so this one check also rules those out; note `serde_json::to_value(f64::NAN)`
/// is `null`, not an error), [`Error::Json`] if serde_json fails to write a scalar (not
/// reachable when writing to a `Vec`).
pub fn canon(v: &Value) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    write(v, &mut out)?;
    Ok(out)
}

fn write(v: &Value, out: &mut Vec<u8>) -> Result<()> {
    match v {
        Value::Number(n) if n.is_f64() => return Err(Error::Float),
        Value::Array(a) => {
            out.push(b'[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write(x, out)?;
            }
            out.push(b']');
        }
        Value::Object(m) => {
            // Sort explicitly: `Map` is a BTreeMap only while no crate in the build enables
            // serde_json's `preserve_order` (feature unification could), and then it is not.
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort();
            out.push(b'{');
            for (i, k) in keys.into_iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                serde_json::to_writer(&mut *out, k).map_err(|e| Error::Json(e.to_string()))?;
                out.push(b':');
                write(&m[k], out)?;
            }
            out.push(b'}');
        }
        other => serde_json::to_writer(&mut *out, other).map_err(|e| Error::Json(e.to_string()))?,
    }
    Ok(())
}

/// Type tag of a [`CapabilityCert`](crate::cert::CapabilityCert) signature.
pub const TAG_CAP: &str = "tmcp1/cap";
/// Type tag of an [`IdentityCert`](crate::cert::IdentityCert) signature.
pub const TAG_ID: &str = "tmcp1/id";
/// Type tag of a [`ToolRecord`](crate::cert::ToolRecord) signature.
pub const TAG_TOOL: &str = "tmcp1/tool";
/// Type tag of a [`DelegationToken`](crate::cert::DelegationToken) signature.
pub const TAG_DELEG: &str = "tmcp1/deleg";
/// Type tag of the handshake transcript signature.
pub const TAG_HS: &str = "tmcp1/hs";
/// Type tag of the handshake finish signature.
pub const TAG_FIN: &str = "tmcp1/fin";
/// Type tag of a validator vote.
pub const TAG_VOTE: &str = "tmcp1/vote";
/// Type tag of a revocation transaction.
pub const TAG_REVOKE: &str = "tmcp1/revoke";
/// Type tag of an audit-anchor transaction.
pub const TAG_ANCHOR: &str = "tmcp1/anchor";
/// Type tag of a signed tree head.
pub const TAG_STH: &str = "tmcp1/sth";
/// Type tag of an audit-log entry.
pub const TAG_AUDIT: &str = "tmcp1/audit";
/// Type tag of a block header.
pub const TAG_HEADER: &str = "tmcp1/header";
/// Type tag of a wallet step-up body (TMCP-PQ). Only a wallet signs it, through a chain encoding.
pub const TAG_STEPUP: &str = "tmcp1/stepup";

/// HKDF `info` for the client-to-server session key.
pub const INFO_C2S: &[u8] = b"tmcp1 c2s";
/// HKDF `info` for the server-to-client session key.
pub const INFO_S2C: &[u8] = b"tmcp1 s2c";
/// HKDF `info` for the client-to-server key of a hybrid-KEM session (TMCP-PQ).
pub const INFO_PQ_C2S: &[u8] = b"tmcp1pq c2s";
/// HKDF `info` for the server-to-client key of a hybrid-KEM session (TMCP-PQ).
pub const INFO_PQ_S2C: &[u8] = b"tmcp1pq s2c";

/// The bytes a signature of type `tag` covers: `canon(v)` without its `sig` member and
/// with the type tag inserted as `t`, so a signature over one record type never verifies
/// as another.
///
/// # Errors
/// [`Error::NotObject`] if `v` is not a JSON object, [`Error::TagPresent`] if it already
/// has a `t` member (a caller could otherwise choose the tag), or a [`canon`] error.
pub fn typed_bytes(v: &Value, tag: &str) -> Result<Vec<u8>> {
    let Value::Object(m) = v else {
        return Err(Error::NotObject);
    };
    if m.contains_key("t") {
        return Err(Error::TagPresent);
    }
    let mut m = m.clone();
    m.remove("sig");
    m.insert("t".into(), Value::String(tag.into()));
    canon(&Value::Object(m))
}

/// Parse JSON, rejecting objects with a repeated key at any depth (serde_json would
/// silently keep the last one).
///
/// # Errors
/// [`Error::DuplicateKey`] on a repeated key, [`Error::Json`] on any other parse error.
pub fn parse_strict(bytes: &[u8]) -> Result<Value> {
    use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
    use std::fmt;

    struct Strict(Value);
    struct V;
    impl<'de> Visitor<'de> for V {
        type Value = Value;
        fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
            f.write_str("any JSON value")
        }
        fn visit_bool<E>(self, b: bool) -> std::result::Result<Value, E> {
            Ok(Value::Bool(b))
        }
        fn visit_i64<E>(self, n: i64) -> std::result::Result<Value, E> {
            Ok(n.into())
        }
        fn visit_u64<E>(self, n: u64) -> std::result::Result<Value, E> {
            Ok(n.into())
        }
        fn visit_f64<E>(self, n: f64) -> std::result::Result<Value, E> {
            Ok(serde_json::Number::from_f64(n).map_or(Value::Null, Value::Number))
        }
        fn visit_str<E>(self, s: &str) -> std::result::Result<Value, E> {
            Ok(Value::String(s.to_string()))
        }
        fn visit_unit<E>(self) -> std::result::Result<Value, E> {
            Ok(Value::Null)
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> std::result::Result<Value, A::Error> {
            let mut v = Vec::new();
            while let Some(Strict(x)) = a.next_element()? {
                v.push(x);
            }
            Ok(Value::Array(v))
        }
        fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> std::result::Result<Value, A::Error> {
            let mut m = serde_json::Map::new();
            while let Some((k, Strict(x))) = a.next_entry::<String, Strict>()? {
                if m.insert(k, x).is_some() {
                    return Err(de::Error::custom(DUP));
                }
            }
            Ok(Value::Object(m))
        }
    }
    impl<'de> Deserialize<'de> for Strict {
        fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
            d.deserialize_any(V).map(Strict)
        }
    }
    const DUP: &str = "duplicate key";
    serde_json::from_slice::<Strict>(bytes)
        .map(|s| s.0)
        .map_err(|e| {
            // The only data error `Strict` can raise is the duplicate key.
            if e.classify() == serde_json::error::Category::Data {
                Error::DuplicateKey
            } else {
                Error::Json(e.to_string())
            }
        })
}

/// Lowercase hex encoding.
pub fn to_hex(b: &[u8]) -> String {
    const D: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        s.push(D[(x >> 4) as usize] as char);
        s.push(D[(x & 15) as usize] as char);
    }
    s
}

/// Decode lowercase hex (the only form `to_hex` produces).
///
/// # Errors
/// [`Error::Hex`] on odd length or any character outside `0-9a-f`.
pub fn from_hex(s: &str) -> Result<Vec<u8>> {
    let b = s.as_bytes();
    if !b.len().is_multiple_of(2) {
        return Err(Error::Hex("odd length"));
    }
    let nib = |c: u8| match c {
        b'0'..=b'9' => Ok(c - b'0'),
        b'a'..=b'f' => Ok(c - b'a' + 10),
        _ => Err(Error::Hex("non-hex character")),
    };
    b.chunks(2)
        .map(|p| Ok((nib(p[0])? << 4) | nib(p[1])?))
        .collect()
}

/// SHA-256 digest.
pub fn sha256(b: &[u8]) -> [u8; HASH_LEN] {
    Sha256::digest(b).into()
}

/// Identity of a public key: hex of the first 16 bytes of its SHA-256.
///
/// 128 bits give about 2^64 collision resistance and about 2^128 second-preimage resistance
/// for one target (2^128 / N against N known ids). The cert checks bind an id to its key
/// by requiring `id == id_of(pk)`.
pub fn id_of(pk: &[u8; 32]) -> String {
    id_of_bytes(pk)
}

/// [`id_of`] over a public key of any length (the composite key is 1984 bytes).
pub fn id_of_bytes(pk: &[u8]) -> String {
    to_hex(&sha256(pk)[..16])
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn nested_sort() {
        let v = json!({"b":1,"a":{"z":[{"y":2,"x":null}],"c":"s\"q"}});
        assert_eq!(
            String::from_utf8(canon(&v).unwrap()).unwrap(),
            r#"{"a":{"c":"s\"q","z":[{"x":null,"y":2}]},"b":1}"#
        );
    }

    #[test]
    fn rejects_floats() {
        assert_eq!(canon(&json!({"a":[1.5]})), Err(Error::Float));
        assert_eq!(canon(&json!(1.0)), Err(Error::Float));
        assert!(canon(&json!({"a":-5,"b":u64::MAX})).is_ok());
    }

    #[test]
    fn empty_containers() {
        assert_eq!(canon(&json!({})).unwrap(), b"{}");
        assert_eq!(canon(&json!([])).unwrap(), b"[]");
    }

    #[test]
    fn hex_roundtrip_and_errors() {
        assert_eq!(to_hex(&[0, 0xab, 0xff]), "00abff");
        assert_eq!(from_hex("00abff").unwrap(), vec![0, 0xab, 0xff]);
        assert_eq!(from_hex("00abFF"), Err(Error::Hex("non-hex character")));
        assert_eq!(from_hex("").unwrap(), Vec::<u8>::new());
        assert_eq!(to_hex(&[]), "");
        assert!(from_hex("abc").is_err());
        assert!(from_hex("zz").is_err());
    }

    #[test]
    fn sha_and_id() {
        assert_eq!(
            to_hex(&sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        let pk = [7u8; 32];
        let id = id_of(&pk);
        assert_eq!(id.len(), 32);
        assert_eq!(id, to_hex(&sha256(&pk)[..16]));
    }
}

#[cfg(test)]
mod edge_tests {
    use super::*;
    use proptest::prelude::*;
    use serde_json::json;

    fn s(v: &Value) -> String {
        String::from_utf8(canon(v).unwrap()).unwrap()
    }

    // AC: keys sorted at every depth; nested arrays of objects.
    #[test]
    fn canon_sorts_inside_arrays_of_objects_at_depth() {
        let v = json!([{"b":[{"d":1,"c":[{"f":0,"e":0}]}],"a":0},{"z":{},"y":[]}]);
        assert_eq!(
            s(&v),
            r#"[{"a":0,"b":[{"c":[{"e":0,"f":0}],"d":1}]},{"y":[],"z":{}}]"#
        );
    }

    // AC: compact output - pretty input loses all whitespace outside strings.
    #[test]
    fn canon_is_compact_regardless_of_input_formatting() {
        let v: Value =
            serde_json::from_str("{\n  \"b\" : [ 1 , 2 ] ,\n\t\"a\" : \"x y\"\n}").unwrap();
        assert_eq!(s(&v), r#"{"a":"x y","b":[1,2]}"#);
    }

    // Known output: sort is by UTF-8 bytes (not UTF-16 units); "" first, uppercase before lowercase.
    #[test]
    fn canon_sorts_unicode_keys_by_utf8_bytes() {
        let v = json!({"\u{1F600}":1,"\u{E000}":2,"\u{e9}":3,"z":4,"Z":5,"":6,"aa":7,"a":8});
        // UTF-16 order would put U+1F600 (D83D) before U+E000; UTF-8 byte order is the reverse.
        assert_eq!(
            s(&v),
            "{\"\":6,\"Z\":5,\"a\":8,\"aa\":7,\"z\":4,\"\u{e9}\":3,\"\u{E000}\":2,\"\u{1F600}\":1}"
        );
    }

    // Escapes: control chars as \uXXXX, \n short form, '/' and non-ASCII unescaped, in keys and values.
    #[test]
    fn canon_escapes_strings_and_keys() {
        let v = json!({"k\"\\\u{1}":"\u{1}\n\t/\u{e9}"});
        assert_eq!(s(&v), r#"{"k\"\\\u0001":"\u0001\n\t/é"}"#);
    }

    // Boundary integers: u64::MAX, i64::MIN, -1, 0 render exactly.
    #[test]
    fn canon_extreme_integers_exact() {
        let v = json!([u64::MAX, i64::MIN, i64::MAX, -1, 0]);
        assert_eq!(
            s(&v),
            "[18446744073709551615,-9223372036854775808,9223372036854775807,-1,0]"
        );
    }

    // Error path: float-looking literals parse as f64 and are rejected, also deep inside.
    #[test]
    fn canon_rejects_float_looking_literals() {
        for lit in ["1.0", "1e2", "1E0", "-0.0", "0.5", "2.5e-3"] {
            let v: Value = serde_json::from_str(lit).unwrap();
            assert_eq!(canon(&v), Err(Error::Float), "{lit}");
            let deep: Value =
                serde_json::from_str(&format!(r#"{{"a":[{{"b":[1,{{"c":{lit}}}]}}]}}"#)).unwrap();
            assert_eq!(canon(&deep), Err(Error::Float), "deep {lit}");
        }
    }

    // Boundary: one past u64::MAX / below i64::MIN become floats -> rejected, never rounded.
    #[test]
    fn canon_rejects_integers_out_of_64bit_range() {
        for lit in ["18446744073709551616", "-9223372036854775809"] {
            let v: Value = serde_json::from_str(lit).unwrap();
            assert_eq!(canon(&v), Err(Error::Float), "{lit}");
        }
    }

    // Empty/null: scalars at top level and empty string.
    #[test]
    fn canon_top_level_scalars_and_empty() {
        assert_eq!(s(&json!(null)), "null");
        assert_eq!(s(&json!(true)), "true");
        assert_eq!(s(&json!(false)), "false");
        assert_eq!(s(&json!("")), "\"\"");
        assert_eq!(s(&json!(0)), "0");
        assert_eq!(s(&json!({"":null})), "{\"\":null}");
        assert_eq!(s(&json!([[], {}, [{}]])), "[[],{},[{}]]");
    }

    // Float rejection must not leave a partial-success: error even when float is the last element.
    #[test]
    fn canon_float_last_in_object_still_errors() {
        assert_eq!(canon(&json!({"a":1,"b":2,"zz":0.1})), Err(Error::Float));
        assert_eq!(canon(&json!([1, 2, [3, [4.5]]])), Err(Error::Float));
    }

    // AC: hex lowercase over all byte values + round trip.
    #[test]
    fn hex_all_bytes_lowercase_roundtrip() {
        let all: Vec<u8> = (0..=255u8).collect();
        let h = to_hex(&all);
        assert_eq!(h.len(), 512);
        assert!(h
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)));
        assert_eq!(from_hex(&h).unwrap(), all);
        assert_eq!(
            from_hex(&h.to_uppercase()),
            Err(Error::Hex("non-hex character"))
        );
    }

    // Error path: odd lengths and non-hex chars with exact variants.
    #[test]
    fn hex_rejections() {
        for odd in ["a", "abc", "0", "00000"] {
            assert_eq!(from_hex(odd), Err(Error::Hex("odd length")), "{odd}");
        }
        for bad in ["0g", "g0", " 0", "0 ", "-1", "0x", "\u{e9}", "zz", "+0"] {
            assert_eq!(
                from_hex(bad),
                Err(Error::Hex("non-hex character")),
                "{bad:?}"
            );
        }
        // Non-hex anywhere, not only at the start.
        assert!(from_hex("00ff00fg").is_err());
    }

    // Boundary: any upper-case digit is rejected, empty is empty.
    #[test]
    fn hex_mixed_case_rejected_and_empty() {
        assert_eq!(from_hex("aBcD"), Err(Error::Hex("non-hex character")));
        assert_eq!(from_hex("abcd").unwrap(), vec![0xab, 0xcd]);
        assert_eq!(from_hex("").unwrap(), Vec::<u8>::new());
    }

    // AC: id_of = hex(SHA-256(pk)[0..16]), independent oracle (sha256sum).
    #[test]
    fn id_of_known_vectors() {
        assert_eq!(id_of(&[0u8; 32]), "66687aadf862bd776c8fc18b8e9f8e20");
        let pk: [u8; 32] =
            from_hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
                .unwrap()
                .try_into()
                .unwrap();
        let id = id_of(&pk);
        assert_eq!(id, "21fe31dfa154a261626bf854046fd227");
        assert_eq!(id.len(), 32);
        assert_eq!(id, id.to_lowercase());
        assert_ne!(id_of(&[0u8; 32]), id_of(&[1u8; 32]));
    }

    // AC: errors use thiserror -> std::error::Error + Display.
    #[test]
    fn errors_implement_std_error_with_messages() {
        fn is_err<E: std::error::Error>(_: &E) {}
        for e in [
            Error::Float,
            Error::Hex("odd length"),
            Error::BadKey,
            Error::BadSignature,
            Error::BadMac,
            Error::BadLength,
            Error::WeakSecret,
            Error::Json("x".into()),
        ] {
            is_err(&e);
            assert!(!e.to_string().is_empty());
        }
        assert!(Error::Hex("odd length").to_string().contains("odd length"));
    }

    fn arb_value() -> impl Strategy<Value = Value> {
        let leaf = prop_oneof![
            Just(Value::Null),
            any::<bool>().prop_map(Value::Bool),
            any::<i64>().prop_map(|i| json!(i)),
            any::<u64>().prop_map(|u| json!(u)),
            any::<String>().prop_map(Value::String),
        ];
        leaf.prop_recursive(4, 64, 6, |inner| {
            prop_oneof![
                prop::collection::vec(inner.clone(), 0..6).prop_map(Value::Array),
                prop::collection::btree_map(any::<String>(), inner, 0..6)
                    .prop_map(|m| Value::Object(m.into_iter().collect())),
            ]
        })
    }

    proptest! {
        // Idempotence: canon(parse(canon(v))) == canon(v), and the parse equals v.
        #[test]
        fn prop_canon_idempotent(v in arb_value()) {
            let c = canon(&v).unwrap();
            let back: Value = serde_json::from_slice(&c).unwrap();
            prop_assert_eq!(&back, &v);
            prop_assert_eq!(canon(&back).unwrap(), c);
        }

        #[test]
        fn prop_hex_roundtrip(b in prop::collection::vec(any::<u8>(), 0..64)) {
            let h = to_hex(&b);
            prop_assert_eq!(h.len(), b.len() * 2);
            prop_assert_eq!(h.to_lowercase(), h.clone());
            prop_assert_eq!(from_hex(&h).unwrap(), b);
        }
    }
}

#[cfg(test)]
mod edge_tests_adr023 {
    use super::*;
    use serde_json::json;

    fn p(s: &str) -> Result<Value> {
        parse_strict(s.as_bytes())
    }

    #[test]
    fn duplicate_key_deep_inside_arrays_of_objects() {
        for s in [
            r#"{"a":[{"x":1},{"y":1,"y":2}]}"#,
            r#"[[{"k":1,"k":1}]]"#,
            r#"{"a":[1,[2,{"b":{"c":0,"c":0}}]]}"#,
            r#"[{},{"z":null,"z":null}]"#,
            r#"{"a":1,"b":2,"a":1}"#,
        ] {
            assert_eq!(p(s), Err(Error::DuplicateKey), "{s}");
        }
    }

    #[test]
    fn same_key_in_sibling_or_nested_objects_is_fine() {
        assert!(p(r#"[{"a":1},{"a":1}]"#).is_ok());
        assert!(p(r#"{"a":{"a":{"a":1}}}"#).is_ok());
        assert!(p(r#"{"a":1,"A":1,"a ":1}"#).is_ok());
    }

    #[test]
    fn unicode_escaped_key_counts_as_the_same_key() {
        for s in [
            r#"{"a":1,"\u0061":2}"#,
            r#"{"\u0061":1,"a":2}"#,
            "{\"\u{e9}\":1,\"\\u00e9\":2}",
            r#"{"\ud83d\ude00":1,"😀":2}"#,
            r#"{"a\/b":1,"a/b":2}"#,
        ] {
            assert_eq!(p(s), Err(Error::DuplicateKey), "{s}");
        }
        // NFC vs NFD are different strings, so different keys
        assert!(p("{\"\u{e9}\":1,\"e\u{301}\":2}").is_ok());
    }

    #[test]
    fn empty_and_scalar_documents() {
        assert_eq!(p("{}"), Ok(Value::Object(Default::default())));
        assert_eq!(p("[]"), Ok(Value::Array(vec![])));
        assert_eq!(p(" \n{ }\t"), Ok(Value::Object(Default::default())));
        assert_eq!(p("null"), Ok(Value::Null));
        assert_eq!(p("true"), Ok(Value::Bool(true)));
        assert_eq!(p(r#""s""#), Ok(Value::String("s".into())));
    }

    #[test]
    fn invalid_json_is_json_error_not_duplicate() {
        for s in [
            "",
            " ",
            "{",
            "}",
            "{\"a\":1,}",
            "{a:1}",
            "{\"a\":1} x",
            "{\"a\":1}{}",
            "NaN",
            "'a'",
            "[1,]",
            "\u{feff}{}",
            "{\"a\" 1}",
            "01",
            "\"\\x\"",
        ] {
            assert!(matches!(p(s), Err(Error::Json(_))), "{s:?}");
        }
        assert!(matches!(parse_strict(&[0xff, 0xfe]), Err(Error::Json(_))));
        // invalid UTF-8 inside a string
        assert!(matches!(parse_strict(b"\"\xc3\x28\""), Err(Error::Json(_))));
    }

    #[test]
    fn nesting_limit_matches_serde_json_and_never_overflows() {
        for depth in [1usize, 64, 126, 127, 128, 129, 130] {
            for (open, close) in [("[", "]"), ("{\"a\":", "}")] {
                let s = format!("{}0{}", open.repeat(depth), close.repeat(depth));
                let ours = parse_strict(s.as_bytes());
                let theirs = serde_json::from_str::<Value>(&s);
                assert_eq!(ours.is_ok(), theirs.is_ok(), "{open} depth {depth}");
                if let Ok(v) = ours {
                    assert_eq!(v, theirs.unwrap());
                }
            }
        }
        assert!(p(&"[".repeat(100_000)).is_err());
        let deep = format!("{}0{}", "[".repeat(100_000), "]".repeat(100_000));
        assert!(matches!(p(&deep), Err(Error::Json(_))));
        let deep = "{\"a\":".repeat(100_000);
        assert!(matches!(p(&deep), Err(Error::Json(_))));
    }

    #[test]
    fn numbers_and_floats_pass_through_like_serde_json() {
        let s = r#"[0,-0,1,-1,18446744073709551615,-9223372036854775808,1.5,-0.0,1e3,1E-3,100000000000000000000,{"f":2.25}]"#;
        let ours = p(s).unwrap();
        assert_eq!(ours, serde_json::from_str::<Value>(s).unwrap());
        assert_eq!(ours[4].as_u64(), Some(u64::MAX));
        assert_eq!(ours[5].as_i64(), Some(i64::MIN));
        assert!(ours[6].is_f64());
        // floats parse, canon still refuses them
        assert_eq!(canon(&ours), Err(Error::Float));
    }

    #[test]
    fn strings_and_order_pass_through() {
        let s = r#"{"b":"\"\\\n\u0000\u2028","a":[true,false,null]}"#;
        let ours = p(s).unwrap();
        assert_eq!(ours, serde_json::from_str::<Value>(s).unwrap());
        assert_eq!(
            canon(&ours).unwrap(),
            canon(&serde_json::from_str::<Value>(s).unwrap()).unwrap()
        );
    }

    #[test]
    fn typed_bytes_drops_sig_and_adds_tag() {
        let v = json!({"b": 1, "a": 2, "sig": "ff"});
        assert_eq!(
            typed_bytes(&v, TAG_STH).unwrap(),
            br#"{"a":2,"b":1,"t":"tmcp1/sth"}"#
        );
    }

    #[test]
    fn typed_bytes_rejects_non_object_and_existing_tag() {
        assert_eq!(typed_bytes(&json!([1]), TAG_STH), Err(Error::NotObject));
        assert_eq!(
            typed_bytes(&json!({"t": "tmcp1/cap"}), TAG_STH),
            Err(Error::TagPresent)
        );
    }

    #[test]
    fn tags_are_the_wire_strings() {
        let tags = [
            TAG_CAP, TAG_ID, TAG_TOOL, TAG_DELEG, TAG_HS, TAG_FIN, TAG_VOTE, TAG_REVOKE,
            TAG_ANCHOR, TAG_STH, TAG_AUDIT, TAG_HEADER,
        ];
        let names = [
            "cap", "id", "tool", "deleg", "hs", "fin", "vote", "revoke", "anchor", "sth", "audit",
            "header",
        ];
        for (t, n) in tags.into_iter().zip(names) {
            assert_eq!(t, format!("tmcp1/{n}"));
        }
        assert_eq!((INFO_C2S, INFO_S2C), (&b"tmcp1 c2s"[..], &b"tmcp1 s2c"[..]));
    }
}

/// FW1-01 (core-m1, core-m5): edge cases of `typed_bytes` and of the duplicate-key
/// classification in `parse_strict`.
#[cfg(test)]
mod edge_tests_fw1_01 {
    use super::*;
    use serde_json::json;

    /// The pre-FW1-01 `body()` path: remove `sig`, insert `t`, canon.
    fn old_body(v: &Value, tag: &str) -> Vec<u8> {
        let mut v = v.clone();
        if let Value::Object(m) = &mut v {
            m.remove("sig");
            m.insert("t".into(), Value::String(tag.into()));
        }
        canon(&v).unwrap()
    }

    #[test]
    fn typed_bytes_empty_object_and_sig_only_object() {
        assert_eq!(
            typed_bytes(&json!({}), TAG_CAP).unwrap(),
            br#"{"t":"tmcp1/cap"}"#
        );
        assert_eq!(
            typed_bytes(&json!({"sig": "ab"}), TAG_CAP).unwrap(),
            br#"{"t":"tmcp1/cap"}"#
        );
        // `sig` is removed whatever its JSON type
        for sig in [json!(null), json!(0), json!([]), json!({"x": 1}), json!("")] {
            assert_eq!(
                typed_bytes(&json!({"a": 1, "sig": sig}), TAG_ID).unwrap(),
                br#"{"a":1,"t":"tmcp1/id"}"#,
                "sig={sig}"
            );
        }
    }

    #[test]
    fn typed_bytes_rejects_every_non_object() {
        for v in [
            json!(null),
            json!(true),
            json!(0),
            json!(""),
            json!("tmcp1/cap"),
            json!([]),
            json!([{}]),
            json!([{"sig": "x"}]),
        ] {
            assert_eq!(typed_bytes(&v, TAG_CAP), Err(Error::NotObject), "{v}");
        }
    }

    #[test]
    fn typed_bytes_rejects_any_existing_t_member() {
        for t in [
            json!(null),
            json!(""),
            json!(TAG_CAP),
            json!(TAG_STH),
            json!(0),
            json!({}),
        ] {
            // same tag, other tag, null, empty: all rejected, even alongside `sig`
            assert_eq!(
                typed_bytes(&json!({"t": t, "sig": "00"}), TAG_CAP),
                Err(Error::TagPresent),
                "t={t}"
            );
        }
        // `T` (other case) is just another member
        assert_eq!(
            typed_bytes(&json!({"T": 1}), TAG_CAP).unwrap(),
            br#"{"T":1,"t":"tmcp1/cap"}"#
        );
    }

    #[test]
    fn typed_bytes_keeps_nested_sig_and_nested_t() {
        let v = json!({"a": {"sig": 1, "t": 2}, "l": [{"sig": 3}], "sig": 4});
        assert_eq!(
            typed_bytes(&v, TAG_TOOL).unwrap(),
            br#"{"a":{"sig":1,"t":2},"l":[{"sig":3}],"t":"tmcp1/tool"}"#
        );
    }

    #[test]
    fn typed_bytes_does_not_mutate_input_and_propagates_canon_errors() {
        let v = json!({"b": 1, "sig": "ff"});
        let before = v.clone();
        typed_bytes(&v, TAG_DELEG).unwrap();
        assert_eq!(v, before);
        assert_eq!(typed_bytes(&json!({"x": 1.5}), TAG_CAP), Err(Error::Float));
        // a float only inside `sig` is removed before canon, so it is not an error
        assert!(typed_bytes(&json!({"sig": 1.5}), TAG_CAP).is_ok());
    }

    #[test]
    fn typed_bytes_tag_is_escaped_not_spliced() {
        let evil = "x\",\"a\":\"y";
        let b = typed_bytes(&json!({"a": 1}), evil).unwrap();
        let back: Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(back["a"], json!(1));
        assert_eq!(back["t"], json!(evil));
        assert_eq!(typed_bytes(&json!({}), "").unwrap(), br#"{"t":""}"#);
    }

    #[test]
    fn typed_bytes_equals_pre_change_body_for_t_free_objects() {
        for v in [
            json!({}),
            json!({"sig": "00"}),
            json!({"z": [1, {"b": 2, "a": 3}], "a": "s", "sig": "ff"}),
            json!({"size": 3, "root": "ab", "ts": 42}),
        ] {
            for tag in [
                TAG_CAP, TAG_ID, TAG_TOOL, TAG_DELEG, TAG_HS, TAG_FIN, TAG_VOTE, TAG_REVOKE,
                TAG_ANCHOR, TAG_STH, TAG_AUDIT, TAG_HEADER,
            ] {
                assert_eq!(
                    typed_bytes(&v, tag).unwrap(),
                    old_body(&v, tag),
                    "{v} {tag}"
                );
            }
        }
    }

    #[test]
    fn tag_constants_are_pairwise_distinct() {
        let tags = [
            TAG_CAP, TAG_ID, TAG_TOOL, TAG_DELEG, TAG_HS, TAG_FIN, TAG_VOTE, TAG_REVOKE,
            TAG_ANCHOR, TAG_STH, TAG_AUDIT, TAG_HEADER,
        ];
        let set: std::collections::HashSet<_> = tags.iter().collect();
        assert_eq!(set.len(), tags.len());
        assert_eq!(TAG_HEADER, "tmcp1/header");
        assert_ne!(INFO_C2S, INFO_S2C);
    }

    #[test]
    fn duplicate_key_top_level_and_nested_classified_as_duplicate() {
        for s in [
            r#"{"sig":"a","sig":"a"}"#,
            r#"{"t":1,"t":2}"#,
            r#"{"x":{"sig":"a","sig":"b"}}"#,
            r#"[{"a":[{"b":1,"b":1}]}]"#,
        ] {
            assert_eq!(parse_strict(s.as_bytes()), Err(Error::DuplicateKey), "{s}");
        }
    }

    #[test]
    fn non_duplicate_errors_are_not_classified_as_duplicate() {
        for s in [
            "1e400",
            r#"{"a":-1e400}"#,
            r#""\ud800""#,
            r#""\udc00x""#,
            r#"{"a":1,"a""#,
            r#"{"duplicate key":1"#,
            "\"duplicate key",
        ] {
            let r = parse_strict(s.as_bytes());
            assert!(matches!(r, Err(Error::Json(_))), "{s:?} -> {r:?}");
        }
        // the phrase as data is fine
        assert!(parse_strict(br#"{"duplicate key":"duplicate key"}"#).is_ok());
        // a wrong type is a typed-deserialization error after parsing, never DuplicateKey
        let v = parse_strict(br#"{"a":"1"}"#).unwrap();
        #[derive(Debug, serde::Deserialize)]
        #[allow(dead_code)]
        struct A {
            a: u64,
        }
        let e = serde_json::from_value::<A>(v).unwrap_err();
        assert_eq!(e.classify(), serde_json::error::Category::Data);
    }
}

#[cfg(test)]
mod edge_tests_fw1_03 {
    use super::*;

    const ODD: Error = Error::Hex("odd length");
    const BAD: Error = Error::Hex("non-hex character");

    // AC core-m11/n1: from_hex accepts lowercase only; behaviour pinned per input.
    #[test]
    fn from_hex_pinned_inputs() {
        assert_eq!(from_hex(""), Ok(vec![]));
        assert_eq!(from_hex("0"), Err(ODD));
        assert_eq!(from_hex("00"), Ok(vec![0]));
        assert_eq!(from_hex("ff"), Ok(vec![0xff]));
        assert_eq!(from_hex("09af"), Ok(vec![0x09, 0xaf]));
        for bad in [
            "0A", "A0", "FF", "fF", "Ff", "aZ", "Za", "0x00", "0X00", "gg", "/0", ":0",
        ] {
            assert_eq!(from_hex(bad), Err(BAD), "{bad:?}");
        }
        // the length check runs first, on bytes: "0x0" is odd, not non-hex
        assert_eq!(from_hex("0x0"), Err(ODD));
        assert_eq!(from_hex("A"), Err(ODD));
    }

    #[test]
    fn from_hex_rejects_whitespace_anywhere() {
        for ws in [" 0", "0 0 ", "\t0", "0\n", "\r\n", "  ", "00\u{0}0", "\t\t"] {
            assert_eq!(from_hex(ws), Err(BAD), "{ws:?}");
        }
        for ws in [" 00", "00 ", " "] {
            assert_eq!(from_hex(ws), Err(ODD), "{ws:?}");
        }
    }

    #[test]
    fn from_hex_rejects_unicode_digits_and_letters() {
        // Arabic-Indic 0,1 (2 bytes each), fullwidth 0 and A (3 bytes each), superscript 2
        // (2 bytes), Cyrillic small a (2 bytes, looks like 'a'): judged on UTF-8 bytes
        assert_eq!(from_hex("\u{660}\u{661}"), Err(BAD));
        assert_eq!(from_hex("\u{ff10}"), Err(ODD));
        assert_eq!(from_hex("\u{ff10}\u{ff10}"), Err(BAD));
        assert_eq!(from_hex("\u{ff21}0"), Err(BAD));
        assert_eq!(from_hex("\u{b2}"), Err(BAD));
        assert_eq!(from_hex("\u{430}0"), Err(ODD));
        assert_eq!(from_hex("\u{430}\u{430}"), Err(BAD));
    }

    #[test]
    fn every_single_byte_upper_letter_rejected_lower_accepted() {
        for (lo, up) in ('a'..='f').zip('A'..='F') {
            let l = format!("0{lo}");
            let u = format!("0{up}");
            assert!(from_hex(&l).is_ok(), "{l}");
            assert_eq!(from_hex(&u), Err(BAD), "{u}");
            assert_eq!(from_hex(&format!("{up}0")), Err(BAD));
        }
        // one upper letter at the very end of a long string is enough
        let mut s = to_hex(&[0xab; 32]);
        s.pop();
        s.push('B');
        assert_eq!(from_hex(&s), Err(BAD));
    }
}

#[cfg(test)]
mod edge_tests_fw1_04 {
    use super::*;
    use serde_json::json;

    fn s(v: &Value) -> String {
        String::from_utf8(canon(v).unwrap()).unwrap()
    }

    // Doc: a MAC or signature over canon(v) covers the parsed value, not the raw bytes.
    // Different whitespace, key order and escape spellings give the same canonical bytes,
    // hence the same MAC; a changed value does not.
    #[test]
    fn different_raw_bytes_same_value_same_canon_and_mac() {
        let raws: [&[u8]; 4] = [
            br#"{"a":1,"b":[true,{"y":"x","z":null}]}"#,
            b" { \"b\" : [ true , { \"z\" : null , \"y\" : \"x\" } ] ,\n\t\"a\" : 1 } ",
            br#"{"\u0062":[true,{"\u007a":null,"y":"\u0078"}],"a":1}"#,
            br#"{"b":[true,{"y":"x","z":null}],"a":1}"#,
        ];
        let want = br#"{"a":1,"b":[true,{"y":"x","z":null}]}"#;
        let key = b"k";
        let mac = crate::crypto::hmac_sha256(key, want);
        for raw in raws {
            let c = canon(&parse_strict(raw).unwrap()).unwrap();
            assert_eq!(c, want, "{}", String::from_utf8_lossy(raw));
            assert_eq!(crate::crypto::hmac_verify(key, &c, &mac), Ok(()));
        }
        let changed = canon(&parse_strict(br#"{"a":2,"b":[true,{"y":"x","z":null}]}"#).unwrap());
        assert_eq!(
            crate::crypto::hmac_verify(key, &changed.unwrap(), &mac),
            Err(Error::BadMac)
        );
    }

    // Doc: keys sorted by UTF-8 bytes, not UTF-16 code units (RFC 8785 3.2.3). The two orders
    // differ exactly for a BMP char in U+E000..U+FFFF against a supplementary-plane char.
    #[test]
    fn key_order_is_utf8_where_it_differs_from_utf16() {
        for (bmp, astral) in [("\u{E000}", "\u{1F600}"), ("\u{FFFF}", "\u{10000}")] {
            let utf16_lt = bmp.encode_utf16().cmp(astral.encode_utf16()).is_lt();
            let utf8_lt = bmp.as_bytes() < astral.as_bytes();
            assert!(
                !utf16_lt && utf8_lt,
                "orders must differ for {bmp:?}/{astral:?}"
            );
            let mut m = serde_json::Map::new();
            m.insert(astral.into(), json!(1));
            m.insert(bmp.into(), json!(2));
            assert_eq!(
                s(&Value::Object(m)),
                format!("{{\"{bmp}\":2,\"{astral}\":1}}")
            );
        }
        // Where both orders agree (both BMP below the surrogates), plain code point order.
        assert_eq!(
            s(&json!({"\u{D7FF}":1,"\u{80}":2})),
            "{\"\u{80}\":2,\"\u{D7FF}\":1}"
        );
    }

    // String escaping agrees with RFC 8785 3.2.2.2: \b \t \n \f \r short forms, other
    // controls as lowercase \u00hh, `"` and `\` escaped, everything else (incl. `/`, DEL,
    // U+2028) raw.
    #[test]
    fn string_escaping_matches_jcs_rules() {
        let v = json!("\u{8}\t\n\u{c}\r\u{0}\u{b}\u{1f}\"\\/\u{7f}\u{2028}\u{e9}");
        let want = concat!(
            r#""\b\t\n\f\r\u0000\u000b\u001f\"\\/"#,
            "\u{7f}\u{2028}\u{e9}\""
        );
        assert_eq!(s(&v), want);
    }

    // Integers are written exactly; RFC 8785 would write 2^53+1 as the double 9007199254740992.
    #[test]
    fn integers_above_2_pow_53_are_exact_unlike_jcs() {
        assert_eq!(s(&json!(9_007_199_254_740_993u64)), "9007199254740993");
        assert_eq!(s(&json!(-9_007_199_254_740_993i64)), "-9007199254740993");
        assert_eq!(s(&json!(9_007_199_254_740_992u64)), "9007199254740992");
    }

    // Doc: a serde_json::Number cannot hold NaN or infinity, so Error::Float is the only check.
    // Building a Value from a non-finite f64 yields null, never a Number.
    #[test]
    fn number_cannot_hold_nan_or_infinity() {
        for f in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            assert!(serde_json::Number::from_f64(f).is_none(), "{f}");
            assert_eq!(json!(f), Value::Null, "{f}");
            assert_eq!(serde_json::to_value(f).unwrap(), Value::Null, "{f}");
        }
        assert!(matches!(parse_strict(b"NaN"), Err(Error::Json(_))));
        assert!(matches!(parse_strict(b"[Infinity]"), Err(Error::Json(_))));
        // 1e400 overflows f64: serde_json rejects it at parse time instead of producing inf.
        assert!(matches!(parse_strict(b"1e400"), Err(Error::Json(_))));
        assert_eq!(canon(&json!(f64::MAX)), Err(Error::Float));
    }

    // Doc: id is 16 bytes (128 bits) of SHA-256.
    #[test]
    fn id_of_is_128_bits() {
        let id = id_of(&[9u8; 32]);
        assert_eq!(from_hex(&id).unwrap().len(), 16);
        assert_eq!(from_hex(&id).unwrap(), sha256(&[9u8; 32])[..16]);
        assert_eq!(HASH_LEN, sha256(b"").len());
    }
}
