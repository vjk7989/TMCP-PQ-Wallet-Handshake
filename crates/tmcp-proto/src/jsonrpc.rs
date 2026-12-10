//! JSON-RPC 2.0 message types.

use serde_json::{json, Map, Value};
use thiserror::Error;

/// The bytes are not valid JSON (-32700).
pub const PARSE_ERROR: i64 = -32700;
/// The JSON is not a valid JSON-RPC 2.0 message (-32600).
pub const INVALID_REQUEST: i64 = -32600;
/// The method does not exist (-32601).
pub const METHOD_NOT_FOUND: i64 = -32601;
/// The params are invalid for the method (-32602).
pub const INVALID_PARAMS: i64 = -32602;
/// The FULL server refused a call by policy (-32001). The application codes
/// (-32001..-32003) lie in the range JSON-RPC reserves for the implementation.
pub const ERR_POLICY_DENIED: i64 = -32001;
/// The FULL server refused a call outside the session scope (-32002).
pub const ERR_SCOPE_DENIED: i64 = -32002;
/// The FULL server cannot ask the user to confirm a call its policy marks for
/// confirmation (-32003).
pub const ERR_CONFIRMATION_UNAVAILABLE: i64 = -32003;

/// A JSON-RPC error object: a code and a message.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("rpc error {code}: {message}")]
pub struct RpcError {
    /// The JSON-RPC error code.
    pub code: i64,
    /// Human-readable description.
    pub message: String,
}

impl RpcError {
    /// An error with `code` and `message`.
    pub fn new(code: i64, message: &str) -> Self {
        Self {
            code,
            message: message.to_string(),
        }
    }
}

/// A decoded JSON-RPC 2.0 message.
#[derive(Debug, Clone, PartialEq)]
pub enum Message {
    /// `id` is a number or a string.
    Request {
        /// The request id.
        id: Value,
        /// The method name.
        method: String,
        /// The params: an array or object, `Null` when absent.
        params: Value,
    },
    /// A request without an id: no reply is expected.
    Notification {
        /// The method name.
        method: String,
        /// The params: an array or object, `Null` when absent.
        params: Value,
    },
    /// The successful reply to the request with id `id`.
    Response {
        /// The id of the request answered.
        id: Value,
        /// The result value.
        result: Value,
    },
    /// `id` is `null` when the request could not be parsed.
    Error {
        /// The id of the request answered, or `null`.
        id: Value,
        /// The error returned.
        error: RpcError,
    },
}

fn invalid(msg: &str) -> RpcError {
    RpcError::new(INVALID_REQUEST, msg)
}

/// Parse the bytes of a JSON-RPC 2.0 message.
///
/// # Errors
/// [`PARSE_ERROR`] if the bytes are not JSON, otherwise the errors of [`parse_value`].
pub fn parse(bytes: &[u8]) -> Result<Message, RpcError> {
    let v: Value =
        serde_json::from_slice(bytes).map_err(|e| RpcError::new(PARSE_ERROR, &e.to_string()))?;
    parse_value(&v)
}

/// `parse` for a message that is already a JSON value (the FULL session opens to a value).
///
/// # Errors
/// [`INVALID_REQUEST`] if the value is not an object with `"jsonrpc": "2.0"`, has an id
/// that is not a number, a string or `null` (null only alongside an `error` member), has
/// params that are neither array nor object, has a `method` that is not a string, mixes
/// `method` with `result` or `error`, lacks an id on a response or error, carries both
/// `result` and `error`, or has none of method, result and error or a malformed error
/// object.
pub fn parse_value(v: &Value) -> Result<Message, RpcError> {
    let o = v.as_object().ok_or_else(|| invalid("not an object"))?;
    if o.get("jsonrpc") != Some(&json!("2.0")) {
        return Err(invalid("jsonrpc must be \"2.0\""));
    }
    let id = o.get("id").cloned();
    if let Some(i) = &id {
        if !(i.is_number() || i.is_string() || (i.is_null() && o.contains_key("error"))) {
            return Err(invalid("bad id"));
        }
    }
    let params = match o.get("params") {
        None => Value::Null,
        Some(p) if p.is_array() || p.is_object() => p.clone(),
        Some(_) => return Err(invalid("params must be an array or object")),
    };
    if let Some(m) = o.get("method") {
        if o.contains_key("result") || o.contains_key("error") {
            return Err(invalid("method together with result or error"));
        }
        let method = m.as_str().ok_or_else(|| invalid("method not a string"))?;
        let method = method.to_string();
        return Ok(match id {
            Some(id) => Message::Request { id, method, params },
            None => Message::Notification { method, params },
        });
    }
    let id = id.ok_or_else(|| invalid("missing id"))?;
    if o.contains_key("result") && o.contains_key("error") {
        return Err(invalid("both result and error"));
    }
    if let Some(result) = o.get("result") {
        return Ok(Message::Response {
            id,
            result: result.clone(),
        });
    }
    let e = o
        .get("error")
        .and_then(Value::as_object)
        .ok_or_else(|| invalid("no method, result or error"))?;
    let code = e
        .get("code")
        .and_then(Value::as_i64)
        .ok_or_else(|| invalid("bad error code"))?;
    let message = e
        .get("message")
        .and_then(Value::as_str)
        .ok_or_else(|| invalid("bad error message"))?;
    Ok(Message::Error {
        id,
        error: RpcError::new(code, message),
    })
}

/// The JSON bytes of a message.
pub fn to_bytes(m: &Message) -> Vec<u8> {
    serde_json::to_vec(&to_value(m)).expect("a JSON value always serialises")
}

/// The JSON value of a message (the FULL session seals a value).
pub fn to_value(m: &Message) -> Value {
    let mut o = Map::new();
    o.insert("jsonrpc".into(), json!("2.0"));
    match m {
        Message::Request { id, method, params } => {
            o.insert("id".into(), id.clone());
            o.insert("method".into(), json!(method));
            if !params.is_null() {
                o.insert("params".into(), params.clone());
            }
        }
        Message::Notification { method, params } => {
            o.insert("method".into(), json!(method));
            if !params.is_null() {
                o.insert("params".into(), params.clone());
            }
        }
        Message::Response { id, result } => {
            o.insert("id".into(), id.clone());
            o.insert("result".into(), result.clone());
        }
        Message::Error { id, error } => {
            o.insert("id".into(), id.clone());
            o.insert(
                "error".into(),
                json!({"code": error.code, "message": error.message}),
            );
        }
    }
    Value::Object(o)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip(m: Message) {
        assert_eq!(parse(&to_bytes(&m)).unwrap(), m);
    }

    #[test]
    fn round_trips() {
        roundtrip(Message::Request {
            id: json!(1),
            method: "tools/list".into(),
            params: json!({}),
        });
        roundtrip(Message::Request {
            id: json!("abc"),
            method: "x".into(),
            params: Value::Null,
        });
        roundtrip(Message::Notification {
            method: "notifications/initialized".into(),
            params: Value::Null,
        });
        roundtrip(Message::Response {
            id: json!(2),
            result: json!({"ok": true}),
        });
        roundtrip(Message::Error {
            id: Value::Null,
            error: RpcError::new(PARSE_ERROR, "bad"),
        });
    }

    #[test]
    fn notification_has_no_id() {
        let b = to_bytes(&Message::Notification {
            method: "n".into(),
            params: Value::Null,
        });
        let v: Value = serde_json::from_slice(&b).unwrap();
        assert!(v.get("id").is_none());
    }

    #[test]
    fn parse_errors() {
        assert_eq!(parse(b"{not json").unwrap_err().code, PARSE_ERROR);
        assert_eq!(parse(b"").unwrap_err().code, PARSE_ERROR);
        assert_eq!(parse(b"[]").unwrap_err().code, INVALID_REQUEST);
        assert_eq!(parse(b"{}").unwrap_err().code, INVALID_REQUEST);
        assert_eq!(
            parse(br#"{"jsonrpc":"1.0","id":1,"method":"m"}"#)
                .unwrap_err()
                .code,
            INVALID_REQUEST
        );
        assert_eq!(
            parse(br#"{"jsonrpc":"2.0","id":[1],"method":"m"}"#)
                .unwrap_err()
                .code,
            INVALID_REQUEST
        );
        assert_eq!(
            parse(br#"{"jsonrpc":"2.0","id":1,"method":5}"#)
                .unwrap_err()
                .code,
            INVALID_REQUEST
        );
        assert_eq!(
            parse(br#"{"jsonrpc":"2.0","id":1}"#).unwrap_err().code,
            INVALID_REQUEST
        );
    }
}

#[cfg(test)]
mod edge_tests {
    use super::*;

    fn code(b: &[u8]) -> i64 {
        parse(b).unwrap_err().code
    }

    fn roundtrip(m: Message) {
        assert_eq!(parse(&to_bytes(&m)).unwrap(), m);
    }

    #[test]
    fn empty_and_whitespace_only_are_parse_errors() {
        assert_eq!(code(b""), PARSE_ERROR);
        assert_eq!(code(b"   "), PARSE_ERROR);
        assert_eq!(code(b" \r\n\t "), PARSE_ERROR);
    }

    #[test]
    fn non_utf8_and_trailing_garbage_are_parse_errors() {
        assert_eq!(code(b"\xff\xfe{}"), PARSE_ERROR);
        assert_eq!(
            code(br#"{"jsonrpc":"2.0","id":1,"method":"m"}x"#),
            PARSE_ERROR
        );
        // Two concatenated objects are not one message.
        assert_eq!(
            code(br#"{"jsonrpc":"2.0","id":1,"method":"m"}{"jsonrpc":"2.0","id":2,"method":"m"}"#),
            PARSE_ERROR
        );
        // Trailing whitespace is fine.
        assert!(parse(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"m\"}\r\n").is_ok());
    }

    #[test]
    fn method_with_result_or_error_is_invalid_request() {
        for b in [
            &br#"{"jsonrpc":"2.0","id":1,"method":"m","result":1}"#[..],
            br#"{"jsonrpc":"2.0","id":1,"method":"m","error":{"code":-1,"message":"x"}}"#,
            br#"{"jsonrpc":"2.0","id":1,"method":"m","result":1,"error":{"code":-1,"message":"x"}}"#,
            br#"{"jsonrpc":"2.0","method":"m","result":1}"#,
        ] {
            assert_eq!(code(b), INVALID_REQUEST, "{:?}", std::str::from_utf8(b));
        }
        assert!(parse(br#"{"jsonrpc":"2.0","id":1,"method":"m"}"#).is_ok());
        assert!(parse(br#"{"jsonrpc":"2.0","id":1,"result":1}"#).is_ok());
    }

    #[test]
    fn value_api_matches_bytes_api() {
        let m = Message::Request {
            id: json!(3),
            method: "m".into(),
            params: json!({"a": 1}),
        };
        assert_eq!(parse_value(&to_value(&m)).unwrap(), m);
        assert_eq!(
            serde_json::from_slice::<Value>(&to_bytes(&m)).unwrap(),
            to_value(&m)
        );
        assert_eq!(parse_value(&json!({})).unwrap_err().code, INVALID_REQUEST);
    }

    #[test]
    fn non_object_json_is_invalid_request() {
        for b in [&b"1"[..], b"\"s\"", b"null", b"true"] {
            assert_eq!(code(b), INVALID_REQUEST, "{:?}", std::str::from_utf8(b));
        }
    }

    #[test]
    fn batch_is_not_supported_and_is_invalid_request() {
        // Behaviour: the baseline does not implement batches; any array is -32600.
        assert_eq!(code(b"[]"), INVALID_REQUEST);
        assert_eq!(
            code(br#"[{"jsonrpc":"2.0","id":1,"method":"m"}]"#),
            INVALID_REQUEST
        );
    }

    #[test]
    fn jsonrpc_version_missing_or_wrong() {
        assert_eq!(code(br#"{"id":1,"method":"m"}"#), INVALID_REQUEST);
        assert_eq!(
            code(br#"{"jsonrpc":"1.0","id":1,"method":"m"}"#),
            INVALID_REQUEST
        );
        assert_eq!(
            code(br#"{"jsonrpc":2.0,"id":1,"method":"m"}"#),
            INVALID_REQUEST
        );
        assert_eq!(
            code(br#"{"jsonrpc":"2.0 ","id":1,"method":"m"}"#),
            INVALID_REQUEST
        );
        assert_eq!(
            code(br#"{"jsonrpc":null,"id":1,"method":"m"}"#),
            INVALID_REQUEST
        );
        // Also for notifications and responses.
        assert_eq!(code(br#"{"method":"n"}"#), INVALID_REQUEST);
        assert_eq!(
            code(br#"{"jsonrpc":"1.0","id":1,"result":1}"#),
            INVALID_REQUEST
        );
    }

    #[test]
    fn id_string_and_number_kinds_accepted() {
        for id in [
            json!("abc"),
            json!(""),
            json!("\u{1F600}"),
            json!(0),
            json!(-1),
            json!(u64::MAX),
            json!(i64::MIN),
            json!(1.5),
        ] {
            roundtrip(Message::Request {
                id: id.clone(),
                method: "m".into(),
                params: json!({}),
            });
            roundtrip(Message::Response {
                id,
                result: json!(null),
            });
        }
    }

    #[test]
    fn id_bad_kinds_rejected() {
        for id in ["{}", "[]", "true", "false", "{\"a\":1}"] {
            let req = format!(r#"{{"jsonrpc":"2.0","id":{id},"method":"m"}}"#);
            assert_eq!(code(req.as_bytes()), INVALID_REQUEST, "request id {id}");
            let resp = format!(r#"{{"jsonrpc":"2.0","id":{id},"result":1}}"#);
            assert_eq!(code(resp.as_bytes()), INVALID_REQUEST, "response id {id}");
        }
    }

    #[test]
    fn null_id_only_allowed_on_error_responses() {
        // Behaviour (stricter than the spec, which allows but discourages a null request id).
        assert_eq!(
            code(br#"{"jsonrpc":"2.0","id":null,"method":"m"}"#),
            INVALID_REQUEST
        );
        assert_eq!(
            code(br#"{"jsonrpc":"2.0","id":null,"result":1}"#),
            INVALID_REQUEST
        );
        assert_eq!(
            parse(br#"{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"x"}}"#).unwrap(),
            Message::Error {
                id: Value::Null,
                error: RpcError::new(PARSE_ERROR, "x"),
            }
        );
    }

    #[test]
    fn scalar_params_is_invalid_request() {
        // JSON-RPC 2.0 s4.2: params, if present, MUST be an Array or Object.
        assert_eq!(
            code(br#"{"jsonrpc":"2.0","id":1,"method":"m","params":5}"#),
            INVALID_REQUEST
        );
        assert_eq!(
            code(br#"{"jsonrpc":"2.0","id":1,"method":"m","params":"s"}"#),
            INVALID_REQUEST
        );
        assert_eq!(
            code(br#"{"jsonrpc":"2.0","method":"n","params":true}"#),
            INVALID_REQUEST
        );
    }

    #[test]
    fn array_and_absent_params_accepted() {
        assert_eq!(
            parse(br#"{"jsonrpc":"2.0","id":1,"method":"m","params":[1,2]}"#).unwrap(),
            Message::Request {
                id: json!(1),
                method: "m".into(),
                params: json!([1, 2]),
            }
        );
        assert_eq!(
            parse(br#"{"jsonrpc":"2.0","method":"n"}"#).unwrap(),
            Message::Notification {
                method: "n".into(),
                params: Value::Null,
            }
        );
    }

    #[test]
    fn response_with_both_result_and_error() {
        // JSON-RPC 2.0 section 5: a response has result or error, never both.
        assert_eq!(
            code(br#"{"jsonrpc":"2.0","id":1,"result":7,"error":{"code":-32603,"message":"x"}}"#),
            INVALID_REQUEST
        );
    }

    #[test]
    fn malformed_error_objects_rejected() {
        for e in [
            r#""oops""#,
            r#"{}"#,
            r#"{"code":"1","message":"m"}"#,
            r#"{"code":1.5,"message":"m"}"#,
            r#"{"code":18446744073709551615,"message":"m"}"#,
            r#"{"code":1}"#,
            r#"{"code":1,"message":5}"#,
        ] {
            let b = format!(r#"{{"jsonrpc":"2.0","id":1,"error":{e}}}"#);
            assert_eq!(code(b.as_bytes()), INVALID_REQUEST, "error {e}");
        }
    }

    #[test]
    fn error_code_boundaries_round_trip() {
        for c in [i64::MIN, i64::MAX, 0, -32603] {
            roundtrip(Message::Error {
                id: json!(1),
                error: RpcError::new(c, ""),
            });
        }
    }

    #[test]
    fn unicode_and_empty_method_names_round_trip() {
        for m in [
            "",
            "\u{65e5}\u{672c}/\u{8a9e}",
            "tools/\u{1F527}",
            "a\u{0}b",
            "x\"y\\z",
        ] {
            roundtrip(Message::Request {
                id: json!(1),
                method: m.into(),
                params: json!({}),
            });
            roundtrip(Message::Notification {
                method: m.into(),
                params: json!([]),
            });
        }
    }

    #[test]
    fn large_params_round_trip() {
        let big = "x".repeat(4 * 1024 * 1024);
        roundtrip(Message::Request {
            id: json!(1),
            method: "m".into(),
            params: json!({"blob": big, "path": "C:\\Users\\a b\\f.txt"}),
        });
    }

    #[test]
    fn moderately_nested_params_round_trip() {
        let mut v = json!(1);
        for _ in 0..60 {
            v = json!({ "a": [v] });
        }
        roundtrip(Message::Request {
            id: json!(1),
            method: "m".into(),
            params: v,
        });
    }

    #[test]
    fn deeply_nested_input_is_rejected_without_overflow() {
        let depth = 100_000;
        let mut s = String::from(r#"{"jsonrpc":"2.0","id":1,"method":"m","params":"#);
        s.push_str(&"[".repeat(depth));
        s.push_str(&"]".repeat(depth));
        s.push('}');
        assert_eq!(code(s.as_bytes()), PARSE_ERROR);
    }

    #[test]
    fn notification_never_carries_id_and_request_always_does() {
        let n: Value = serde_json::from_slice(&to_bytes(&Message::Notification {
            method: "n".into(),
            params: json!({}),
        }))
        .unwrap();
        assert_eq!(n["jsonrpc"], "2.0");
        assert!(n.get("id").is_none());
        let r: Value = serde_json::from_slice(&to_bytes(&Message::Request {
            id: json!(0),
            method: "n".into(),
            params: json!({}),
        }))
        .unwrap();
        assert_eq!(r["id"], 0);
    }

    #[test]
    fn rpc_error_display() {
        assert_eq!(
            RpcError::new(METHOD_NOT_FOUND, "nope").to_string(),
            "rpc error -32601: nope"
        );
    }

    /// FW1-20 (m19/m21): one table of edge inputs; `parse` (bytes) and `parse_value` (value)
    /// must give the same answer, and the expected kind is pinned per row.
    /// `None` = INVALID_REQUEST; `Some(kind)` = accepted as that message kind.
    #[test]
    fn parse_and_parse_value_agree_on_every_edge_case() {
        let max = i64::MAX.to_string();
        let max_req = format!(r#"{{"jsonrpc":"2.0","id":{max},"method":"m"}}"#);
        let rows: Vec<(&str, Option<&str>)> = vec![
            // Empty object; missing / wrong "jsonrpc".
            (r#"{}"#, None),
            (r#"{"id":1,"method":"m"}"#, None),
            (r#"{"jsonrpc":"1.0","id":1,"method":"m"}"#, None),
            (r#"{"jsonrpc":2,"id":1,"method":"m"}"#, None),
            (r#"{"jsonrpc":"2.0"}"#, None),
            // id kinds. State: a float id is accepted (spec: string or integer; not enforced).
            (
                r#"{"jsonrpc":"2.0","id":1.5,"method":"m"}"#,
                Some("request"),
            ),
            (r#"{"jsonrpc":"2.0","id":true,"method":"m"}"#, None),
            (r#"{"jsonrpc":"2.0","id":false,"method":"m"}"#, None),
            (r#"{"jsonrpc":"2.0","id":{},"method":"m"}"#, None),
            (r#"{"jsonrpc":"2.0","id":[1],"method":"m"}"#, None),
            (r#"{"jsonrpc":"2.0","id":null,"method":"m"}"#, None),
            (r#"{"jsonrpc":"2.0","id":"","method":"m"}"#, Some("request")),
            (r#"{"jsonrpc":"2.0","id":-1,"method":"m"}"#, Some("request")),
            (max_req.as_str(), Some("request")),
            // method kinds. State: an empty method name is accepted by the parser.
            (r#"{"jsonrpc":"2.0","id":1,"method":1}"#, None),
            (r#"{"jsonrpc":"2.0","id":1,"method":null}"#, None),
            (r#"{"jsonrpc":"2.0","id":1,"method":["m"]}"#, None),
            (r#"{"jsonrpc":"2.0","id":1,"method":""}"#, Some("request")),
            // params kinds: explicit null and scalars are rejected; object/array accepted.
            (
                r#"{"jsonrpc":"2.0","id":1,"method":"m","params":null}"#,
                None,
            ),
            (
                r#"{"jsonrpc":"2.0","id":1,"method":"m","params":"s"}"#,
                None,
            ),
            (r#"{"jsonrpc":"2.0","id":1,"method":"m","params":5}"#, None),
            (
                r#"{"jsonrpc":"2.0","id":1,"method":"m","params":true}"#,
                None,
            ),
            (r#"{"jsonrpc":"2.0","method":"m","params":null}"#, None),
            (
                r#"{"jsonrpc":"2.0","id":1,"method":"m","params":{}}"#,
                Some("request"),
            ),
            (
                r#"{"jsonrpc":"2.0","method":"m","params":[]}"#,
                Some("notification"),
            ),
            // method together with result / error (m19), also for notifications.
            (
                r#"{"jsonrpc":"2.0","id":1,"method":"m","result":null}"#,
                None,
            ),
            (
                r#"{"jsonrpc":"2.0","method":"m","error":{"code":1,"message":"x"}}"#,
                None,
            ),
            // The method/result check runs before the method type check.
            (r#"{"jsonrpc":"2.0","id":1,"method":5,"result":1}"#, None),
            // State: result and error both, without method: rejected (section 5).
            (
                r#"{"jsonrpc":"2.0","id":1,"result":1,"error":{"code":1,"message":"x"}}"#,
                None,
            ),
            // error without code / message; no method, result or error; response without id.
            (r#"{"jsonrpc":"2.0","id":1,"error":{"message":"x"}}"#, None),
            (r#"{"jsonrpc":"2.0","id":1,"error":{"code":1}}"#, None),
            (r#"{"jsonrpc":"2.0","id":1}"#, None),
            (r#"{"jsonrpc":"2.0","result":1}"#, None),
            (
                r#"{"jsonrpc":"2.0","id":null,"error":{"code":1,"message":"x"}}"#,
                Some("error"),
            ),
            // State: unknown top-level fields are ignored.
            (
                r#"{"jsonrpc":"2.0","id":1,"method":"m","extra":1}"#,
                Some("request"),
            ),
            (
                r#"{"jsonrpc":"2.0","id":1,"result":1,"extra":{}}"#,
                Some("response"),
            ),
            // State: batches are not supported; an array is INVALID_REQUEST, empty or not.
            (r#"[]"#, None),
            (r#"[{"jsonrpc":"2.0","id":1,"method":"m"}]"#, None),
        ];
        for (src, want) in rows {
            let by_bytes = parse(src.as_bytes());
            let v: Value = serde_json::from_str(src).unwrap();
            let by_value = parse_value(&v);
            assert_eq!(by_bytes, by_value, "{src}");
            match (want, by_value) {
                (None, Err(e)) => assert_eq!(e.code, INVALID_REQUEST, "{src}"),
                (Some("request"), Ok(Message::Request { .. }))
                | (Some("notification"), Ok(Message::Notification { .. }))
                | (Some("response"), Ok(Message::Response { .. }))
                | (Some("error"), Ok(Message::Error { .. })) => {}
                (want, got) => panic!("{src}: want {want:?}, got {got:?}"),
            }
        }
    }

    /// i64::MAX as an id survives both parsers exactly (no float rounding).
    #[test]
    fn i64_max_id_is_kept_exactly() {
        let src = format!(r#"{{"jsonrpc":"2.0","id":{},"method":"m"}}"#, i64::MAX);
        match parse(src.as_bytes()).unwrap() {
            Message::Request { id, .. } => assert_eq!(id.as_i64(), Some(i64::MAX)),
            other => panic!("{other:?}"),
        }
    }

    /// to_value / to_bytes agree and both round-trip through parse / parse_value.
    #[test]
    fn to_value_and_to_bytes_round_trip_every_kind() {
        for m in [
            Message::Request {
                id: json!("r-1"),
                method: "tools/call".into(),
                params: json!({"name": "echo", "path": r"C:\Users\x\a b.txt"}),
            },
            Message::Request {
                id: json!(0),
                method: "m".into(),
                params: Value::Null,
            },
            Message::Notification {
                method: "n".into(),
                params: json!([1]),
            },
            Message::Response {
                id: json!(7),
                result: json!({"content": []}),
            },
            Message::Response {
                id: json!(8),
                result: Value::Null,
            },
            Message::Error {
                id: json!(9),
                error: RpcError::new(ERR_POLICY_DENIED, "denied by policy"),
            },
            Message::Error {
                id: Value::Null,
                error: RpcError::new(INVALID_REQUEST, ""),
            },
        ] {
            let v = to_value(&m);
            assert_eq!(serde_json::from_slice::<Value>(&to_bytes(&m)).unwrap(), v);
            assert_eq!(v["jsonrpc"], "2.0", "{m:?}");
            assert_eq!(parse_value(&v).unwrap(), m);
            assert_eq!(parse(&to_bytes(&m)).unwrap(), m);
        }
    }

    /// The application codes moved here unchanged and stay inside the implementation range.
    #[test]
    fn application_error_codes_are_unchanged_and_in_the_reserved_range() {
        assert_eq!(ERR_POLICY_DENIED, -32001);
        assert_eq!(ERR_SCOPE_DENIED, -32002);
        assert_eq!(ERR_CONFIRMATION_UNAVAILABLE, -32003);
        for c in [
            ERR_POLICY_DENIED,
            ERR_SCOPE_DENIED,
            ERR_CONFIRMATION_UNAVAILABLE,
        ] {
            assert!((-32099..=-32000).contains(&c), "{c}");
        }
    }
}
