//! FULL taint tracking: message-level labels `{o, l}` (spec §4).

use serde::de::Error;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Map, Value};
use tmcp_core::cert::OutputLevel;

/// Origin server and the level of data it contributed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Label {
    /// Id of the origin server.
    pub o: String,
    /// Output level of the data that server contributed.
    pub l: OutputLevel,
}

/// Only a JSON object `{o, l}` is a label: serde's derive would also take a positional array.
impl<'de> Deserialize<'de> for Label {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Fields {
            o: String,
            l: OutputLevel,
        }
        let object = Map::<String, Value>::deserialize(d)?;
        let Fields { o, l } =
            serde_json::from_value(Value::Object(object)).map_err(D::Error::custom)?;
        Ok(Label { o, l })
    }
}

/// Highest label level whose origin is not `target_server`.
pub fn max_level_from_other_origin(labels: &[Label], target_server: &str) -> Option<OutputLevel> {
    labels
        .iter()
        .filter(|x| x.o != target_server)
        .map(|x| x.l)
        .max()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn empty_and_other_origin() {
        assert_eq!(max_level_from_other_origin(&[], "x"), None);
        let ls = vec![
            Label {
                o: "x".into(),
                l: OutputLevel::Secret,
            },
            Label {
                o: "y".into(),
                l: OutputLevel::Internal,
            },
        ];
        assert_eq!(
            max_level_from_other_origin(&ls, "x"),
            Some(OutputLevel::Internal)
        );
        assert_eq!(max_level_from_other_origin(&ls[..1], "x"), None);
    }

    #[test]
    fn serde_names() {
        let l = Label {
            o: "a".into(),
            l: OutputLevel::Public,
        };
        assert_eq!(
            serde_json::to_string(&l).unwrap(),
            r#"{"o":"a","l":"public"}"#
        );
    }
}

#[cfg(test)]
mod edge_tests {
    use super::*;
    use OutputLevel::{Internal, Public, Secret};

    fn lab(o: &str, l: OutputLevel) -> Label {
        Label { o: o.into(), l }
    }

    // Origins are exact and case-sensitive.
    #[test]
    fn origin_case_sensitive() {
        let ls = [lab("ServerA", Secret)];
        assert_eq!(max_level_from_other_origin(&ls, "servera"), Some(Secret));
        assert_eq!(max_level_from_other_origin(&ls, "ServerA"), None);
    }

    // Many origins, mixed levels; own-origin secret ignored even when it is the highest.
    #[test]
    fn many_origins_mixed_levels() {
        let mut ls: Vec<Label> = (0..200).map(|i| lab(&format!("s{i}"), Public)).collect();
        assert_eq!(max_level_from_other_origin(&ls, "s0"), Some(Public));
        ls.push(lab("tgt", Secret));
        assert_eq!(max_level_from_other_origin(&ls, "tgt"), Some(Public));
        ls.push(lab("s150", Internal));
        assert_eq!(max_level_from_other_origin(&ls, "tgt"), Some(Internal));
        assert_eq!(max_level_from_other_origin(&ls, "s150"), Some(Secret));
    }

    // Only own-origin labels -> None; an empty id is just another origin.
    #[test]
    fn only_own_origin_and_empty_ids() {
        let ls = [lab("x", Secret), lab("x", Internal)];
        assert_eq!(max_level_from_other_origin(&ls, "x"), None);
        assert_eq!(max_level_from_other_origin(&ls, ""), Some(Secret));
        let e = [lab("", Internal)];
        assert_eq!(max_level_from_other_origin(&e, ""), None);
        assert_eq!(max_level_from_other_origin(&e, "x"), Some(Internal));
    }

    // Wire form (spec §4): round trip; wrong case, unknown level, missing and unknown fields rejected.
    #[test]
    fn label_serde_edges() {
        let l: Label = serde_json::from_str(r#"{"o":"srvA","l":"secret"}"#).unwrap();
        assert_eq!(l, lab("srvA", Secret));
        assert_eq!(
            serde_json::to_string(&l).unwrap(),
            r#"{"o":"srvA","l":"secret"}"#
        );
        for bad in [
            r#"{"o":"a","l":"Secret"}"#,
            r#"{"o":"a","l":"top"}"#,
            r#"{"o":"a"}"#,
            r#"{"l":"public"}"#,
            r#"{"o":"a","l":"public","x":1}"#,
            r#"{"o":null,"l":"public"}"#,
        ] {
            assert!(
                serde_json::from_str::<Label>(bad).is_err(),
                "accepted: {bad}"
            );
        }
    }
}

#[cfg(test)]
mod edge_tests_adr028 {
    use super::*;

    fn parse(s: &str) -> Result<Vec<Label>, serde_json::Error> {
        serde_json::from_str(s)
    }

    #[test]
    fn only_objects_are_labels_even_inside_an_array() {
        assert!(parse(r#"[{"o":"a","l":"public"}]"#).is_ok());
        for bad in [
            r#"[["a","public"]]"#,
            r#"[{"o":"a","l":"public"},["a","secret"]]"#,
            r#"[{"o":"a","l":"public"},{"o":"a","l":"public","x":{"y":[1]}}]"#,
            r#"[{"o":{"o":"a"},"l":"public"}]"#,
            r#"[{"o":"a","l":["public"]}]"#,
            r#"[null]"#,
            r#"["a"]"#,
        ] {
            assert!(parse(bad).is_err(), "accepted: {bad}");
        }
    }

    /// State: Label goes through a JSON Map, so a repeated key is not an error here and the
    /// last one wins. Not reachable on the wire: `parse_strict` rejects duplicate keys first.
    #[test]
    fn repeated_key_in_a_label_object_last_wins() {
        let v = parse(r#"[{"o":"a","o":"b","l":"public"}]"#).unwrap();
        assert_eq!(
            v,
            [Label {
                o: "b".into(),
                l: OutputLevel::Public
            }]
        );
    }
}

#[cfg(test)]
mod edge_tests_fw1_21 {
    //! FW1-21 (proto-m20): `labels_for` is gone; `max_level_from_other_origin` keeps its edges.
    use super::*;
    use OutputLevel::{Internal, Public, Secret};

    fn lab(o: &str, l: OutputLevel) -> Label {
        Label { o: o.into(), l }
    }

    #[test]
    fn empty_input_is_none_for_any_target() {
        for t in ["", "x", " ", "X", r"C:\srv"] {
            assert_eq!(max_level_from_other_origin(&[], t), None, "{t:?}");
        }
    }

    /// Repeated other-origin labels: the highest wins in any input order.
    #[test]
    fn highest_other_origin_level_in_any_order() {
        let (p, i, s) = (lab("a", Public), lab("a", Internal), lab("a", Secret));
        for order in [[&p, &i, &s], [&s, &i, &p], [&i, &s, &p], [&p, &s, &i]] {
            let ls: Vec<Label> = order.into_iter().cloned().collect();
            assert_eq!(max_level_from_other_origin(&ls, "t"), Some(Secret));
            assert_eq!(max_level_from_other_origin(&ls, "a"), None);
        }
        let ls: Vec<Label> = (0..100).map(|_| lab("a", Internal)).collect();
        assert_eq!(max_level_from_other_origin(&ls, "t"), Some(Internal));
    }

    /// Case, whitespace and Unicode variants of the target are other origins.
    #[test]
    fn origin_match_is_exact_bytes() {
        for o in [
            "Srv",
            "SRV",
            "srv ",
            " srv",
            "srv\u{0}",
            "s\u{0072}v\u{301}",
        ] {
            let ls = [lab(o, Secret), lab("srv", Secret)];
            assert_eq!(
                max_level_from_other_origin(&ls, "srv"),
                Some(Secret),
                "{o:?}"
            );
        }
        let ls = [lab("srv", Secret), lab("SRV", Public)];
        assert_eq!(max_level_from_other_origin(&ls, "srv"), Some(Public));
        assert_eq!(max_level_from_other_origin(&ls, "SRV"), Some(Secret));
    }
}
