//! Plain (unprotected) MCP baseline transport.
//!
//! In-process byte exchange: every call takes request bytes and returns response bytes
//! (empty = no reply). `Channel` sits between the peers so tests can tamper, drop or replay.

use crate::jsonrpc::{
    parse, to_bytes, Message, RpcError, INVALID_PARAMS, INVALID_REQUEST, METHOD_NOT_FOUND,
};
use serde_json::{json, Value};

/// A tool a [`PlainServer`] offers: name, description and JSON input schema.
#[derive(Debug, Clone, PartialEq)]
pub struct ToolDef {
    /// Tool name, as listed and as called.
    pub name: String,
    /// Human-readable description, listed by `tools/list`.
    pub description: String,
    /// JSON Schema of the arguments, listed as `inputSchema` by `tools/list`.
    pub input_schema: Value,
}

/// Handler result: `Ok(text)` is tool output, `Err(text)` a tool-level error.
pub type ToolHandler = Box<dyn FnMut(&str, &Value) -> Result<String, String>>;
/// Answers a `sampling/createMessage` request with assistant text.
pub type Sampler = Box<dyn FnMut(&Value) -> String>;

fn reply(id: Value, r: Result<Value, RpcError>) -> Vec<u8> {
    to_bytes(&match r {
        Ok(result) => Message::Response { id, result },
        Err(error) => Message::Error { id, error },
    })
}

/// Parse errors become an error response with `id: null`; replies and notifications get no answer.
fn serve(bytes: &[u8], mut f: impl FnMut(&str, &Value) -> Result<Value, RpcError>) -> Vec<u8> {
    match parse(bytes) {
        Err(e) => reply(Value::Null, Err(e)),
        Ok(Message::Request { id, method, params }) => reply(id, f(&method, &params)),
        Ok(_) => Vec::new(),
    }
}

/// A plain MCP server: answers `initialize`, `tools/list` and `tools/call` from its tool
/// list and handler, with no authentication or integrity protection.
pub struct PlainServer {
    /// The tools it lists and accepts calls for.
    pub tools: Vec<ToolDef>,
    handler: ToolHandler,
    next_id: u64,
}

impl PlainServer {
    /// A server offering `tools`; each call runs `handler(name, arguments)`.
    pub fn new(tools: Vec<ToolDef>, handler: ToolHandler) -> Self {
        Self {
            tools,
            handler,
            next_id: 1,
        }
    }

    /// Answer one request. The reply is the response to `initialize`, `tools/list` or
    /// `tools/call`, an error response (id null for unparseable bytes) for a parse error, an
    /// unknown method, or a missing or unknown tool name, and empty for replies and
    /// notifications.
    pub fn exchange(&mut self, bytes: &[u8]) -> Vec<u8> {
        let (tools, handler) = (&self.tools, &mut self.handler);
        serve(bytes, |method, params| match method {
            "initialize" => Ok(json!({
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "plain", "version": "1"},
            })),
            "tools/list" => Ok(json!({"tools": tools.iter().map(|t| json!({
                "name": t.name,
                "description": t.description,
                "inputSchema": t.input_schema,
            })).collect::<Vec<_>>()})),
            "tools/call" => {
                let name = params
                    .get("name")
                    .and_then(Value::as_str)
                    .ok_or_else(|| RpcError::new(INVALID_PARAMS, "missing tool name"))?;
                if !tools.iter().any(|t| t.name == name) {
                    return Err(RpcError::new(INVALID_PARAMS, "unknown tool"));
                }
                let args = params.get("arguments").cloned().unwrap_or(Value::Null);
                let (text, is_error) = match handler(name, &args) {
                    Ok(t) => (t, false),
                    Err(t) => (t, true),
                };
                Ok(json!({"content": [{"type": "text", "text": text}], "isError": is_error}))
            }
            _ => Err(RpcError::new(METHOD_NOT_FOUND, "method not found")),
        })
    }

    /// Server-to-client `sampling/createMessage` request bytes.
    pub fn sampling_request(&mut self, prompt: &str) -> Vec<u8> {
        let id = self.next_id;
        self.next_id += 1;
        to_bytes(&Message::Request {
            id: json!(id),
            method: "sampling/createMessage".into(),
            params: json!({"messages": [{"role": "user", "content": {"type": "text", "text": prompt}}]}),
        })
    }
}

/// A plain MCP client: builds requests and notifications and answers server sampling
/// requests with its sampler.
pub struct PlainClient {
    sampler: Sampler,
    next_id: u64,
}

impl PlainClient {
    /// A client that answers `sampling/createMessage` with `sampler`.
    pub fn new(sampler: Sampler) -> Self {
        Self {
            sampler,
            next_id: 1,
        }
    }

    /// Request bytes for `method` and `params`, numbered from 1.
    pub fn request(&mut self, method: &str, params: Value) -> Vec<u8> {
        let id = self.next_id;
        self.next_id += 1;
        to_bytes(&Message::Request {
            id: json!(id),
            method: method.into(),
            params,
        })
    }

    /// Notification bytes (no id) for `method` and `params`.
    pub fn notify(&self, method: &str, params: Value) -> Vec<u8> {
        to_bytes(&Message::Notification {
            method: method.into(),
            params,
        })
    }

    /// The `result` of a response, or the error it carries.
    ///
    /// # Errors
    /// The [`RpcError`] of an error response; the [`parse`] error for bytes that are not a
    /// message; `INVALID_REQUEST` for a message that is not a response.
    pub fn read_response(bytes: &[u8]) -> Result<Value, RpcError> {
        match parse(bytes)? {
            Message::Response { result, .. } => Ok(result),
            Message::Error { error, .. } => Err(error),
            _ => Err(RpcError::new(INVALID_REQUEST, "not a response")),
        }
    }

    /// Answer a server-to-client request (`sampling/createMessage`).
    pub fn exchange(&mut self, bytes: &[u8]) -> Vec<u8> {
        let sampler = &mut self.sampler;
        serve(bytes, |method, params| match method {
            "sampling/createMessage" => Ok(json!({
                "role": "assistant",
                "content": {"type": "text", "text": sampler(params)},
                "model": "plain",
            })),
            _ => Err(RpcError::new(METHOD_NOT_FOUND, "method not found")),
        })
    }
}

type Hook = Box<dyn FnMut(&mut Vec<u8>)>;

/// A network between two peers. The optional hook may modify the bytes in place; leaving
/// the buffer empty drops the message. A hook that stores a copy can replay it later.
#[derive(Default)]
pub struct Channel {
    hook: Option<Hook>,
}

impl Channel {
    /// A channel that passes bytes unchanged.
    pub fn new() -> Self {
        Self::default()
    }

    /// A channel whose `hook` sees every message and may rewrite it or empty it.
    pub fn with_hook(hook: impl FnMut(&mut Vec<u8>) + 'static) -> Self {
        Self {
            hook: Some(Box::new(hook)),
        }
    }

    /// Bytes as the receiver sees them; `None` if dropped.
    pub fn pass(&mut self, bytes: &[u8]) -> Option<Vec<u8>> {
        let mut b = bytes.to_vec();
        if let Some(h) = &mut self.hook {
            h(&mut b);
        }
        (!b.is_empty()).then_some(b)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jsonrpc::PARSE_ERROR;
    use std::cell::RefCell;
    use std::rc::Rc;

    fn server() -> PlainServer {
        PlainServer::new(
            vec![ToolDef {
                name: "echo".into(),
                description: "echoes".into(),
                input_schema: json!({"type": "object"}),
            }],
            Box::new(|name, args| match name {
                "echo" => Ok(args["text"].as_str().unwrap_or("").to_string()),
                _ => Err("boom".into()),
            }),
        )
    }

    fn client() -> PlainClient {
        PlainClient::new(Box::new(|_| "sampled".to_string()))
    }

    #[test]
    fn initialize_and_list() {
        let (mut s, mut c) = (server(), client());
        let r =
            PlainClient::read_response(&s.exchange(&c.request("initialize", json!({})))).unwrap();
        assert_eq!(r["serverInfo"]["name"], "plain");
        let r =
            PlainClient::read_response(&s.exchange(&c.request("tools/list", Value::Null))).unwrap();
        assert_eq!(r["tools"][0]["name"], "echo");
        assert_eq!(r["tools"][0]["inputSchema"], json!({"type": "object"}));
    }

    #[test]
    fn tools_call_ok_and_errors() {
        let (mut s, mut c) = (server(), client());
        let call = |s: &mut PlainServer, c: &mut PlainClient, p: Value| {
            PlainClient::read_response(&s.exchange(&c.request("tools/call", p)))
        };
        let r = call(
            &mut s,
            &mut c,
            json!({"name": "echo", "arguments": {"text": "hi"}}),
        )
        .unwrap();
        assert_eq!(r["content"][0]["text"], "hi");
        assert_eq!(r["isError"], false);
        assert_eq!(
            call(&mut s, &mut c, json!({"name": "nope"}))
                .unwrap_err()
                .code,
            INVALID_PARAMS
        );
        assert_eq!(
            call(&mut s, &mut c, json!({})).unwrap_err().code,
            INVALID_PARAMS
        );
        assert_eq!(
            call(&mut s, &mut c, Value::Null).unwrap_err().code,
            INVALID_PARAMS
        );
    }

    #[test]
    fn tool_error_is_flagged() {
        let mut s = PlainServer::new(
            vec![ToolDef {
                name: "bad".into(),
                description: String::new(),
                input_schema: json!({}),
            }],
            Box::new(|_, _| Err("boom".into())),
        );
        let mut c = client();
        let r = PlainClient::read_response(
            &s.exchange(&c.request("tools/call", json!({"name": "bad"}))),
        )
        .unwrap();
        assert_eq!(r["isError"], true);
        assert_eq!(r["content"][0]["text"], "boom");
    }

    #[test]
    fn sampling_server_to_client() {
        let (mut s, mut c) = (server(), client());
        let resp = c.exchange(&s.sampling_request("hello"));
        let r = s_read(&resp);
        assert_eq!(r["content"]["text"], "sampled");
        // ids increase
        assert_ne!(s.sampling_request("a"), s.sampling_request("a"));
    }

    fn s_read(bytes: &[u8]) -> Value {
        match parse(bytes).unwrap() {
            Message::Response { result, .. } => result,
            m => panic!("unexpected {m:?}"),
        }
    }

    #[test]
    fn malformed_and_unknown() {
        let (mut s, mut c) = (server(), client());
        let e = PlainClient::read_response(&s.exchange(b"{oops")).unwrap_err();
        assert_eq!(e.code, PARSE_ERROR);
        let e = PlainClient::read_response(&s.exchange(&c.request("nope/nope", Value::Null)))
            .unwrap_err();
        assert_eq!(e.code, METHOD_NOT_FOUND);
        let req = c.request("tools/list", Value::Null);
        let e = PlainClient::read_response(&c.exchange(&req)).unwrap_err();
        assert_eq!(e.code, METHOD_NOT_FOUND);
    }

    #[test]
    fn notification_gets_no_reply() {
        let (mut s, c) = (server(), client());
        assert!(s
            .exchange(&c.notify("notifications/initialized", Value::Null))
            .is_empty());
    }

    #[test]
    fn channel_passthrough_tamper_drop_replay() {
        let mut ch = Channel::new();
        assert_eq!(ch.pass(b"abc").unwrap(), b"abc");

        let mut tamper = Channel::with_hook(|b| b[0] ^= 1);
        assert_eq!(tamper.pass(b"abc").unwrap(), b"`bc");

        let mut drop = Channel::with_hook(|b| b.clear());
        assert!(drop.pass(b"abc").is_none());

        let seen = Rc::new(RefCell::new(Vec::new()));
        let s2 = seen.clone();
        let mut rec = Channel::with_hook(move |b| s2.borrow_mut().push(b.clone()));
        rec.pass(b"one");
        let replayed = seen.borrow()[0].clone();
        assert_eq!(replayed, b"one");
    }

    #[test]
    fn tampered_request_changes_outcome() {
        let (mut s, mut c) = (server(), client());
        let mut ch = Channel::with_hook(|b| {
            let t = String::from_utf8(b.clone()).unwrap().replace("hi", "evil");
            *b = t.into_bytes();
        });
        let req = c.request(
            "tools/call",
            json!({"name": "echo", "arguments": {"text": "hi"}}),
        );
        let r = PlainClient::read_response(&s.exchange(&ch.pass(&req).unwrap())).unwrap();
        assert_eq!(r["content"][0]["text"], "evil");
    }
}

#[cfg(test)]
mod edge_tests {
    use super::*;
    use crate::jsonrpc::PARSE_ERROR;
    use std::cell::RefCell;
    use std::rc::Rc;

    type Calls = Rc<RefCell<Vec<(String, Value)>>>;

    /// Server with tools `echo` (Ok: echoes `text`) and `fail` (Err: empty text), recording calls.
    fn server() -> (PlainServer, Calls) {
        let calls: Calls = Rc::new(RefCell::new(Vec::new()));
        let c2 = calls.clone();
        let tool = |n: &str| ToolDef {
            name: n.into(),
            description: String::new(),
            input_schema: json!({"type": "object"}),
        };
        let s = PlainServer::new(
            vec![tool("echo"), tool("fail")],
            Box::new(move |name, args| {
                c2.borrow_mut().push((name.to_string(), args.clone()));
                match name {
                    "echo" => Ok(args["text"].as_str().unwrap_or("").to_string()),
                    _ => Err(String::new()),
                }
            }),
        );
        (s, calls)
    }

    fn client() -> (PlainClient, Rc<RefCell<Vec<Value>>>) {
        let seen = Rc::new(RefCell::new(Vec::new()));
        let s2 = seen.clone();
        let c = PlainClient::new(Box::new(move |p| {
            s2.borrow_mut().push(p.clone());
            format!(
                "re:{}",
                p["messages"][0]["content"]["text"].as_str().unwrap_or("?")
            )
        }));
        (c, seen)
    }

    fn reply_of(bytes: &[u8]) -> Value {
        serde_json::from_slice(bytes).unwrap()
    }

    fn call(s: &mut PlainServer, c: &mut PlainClient, p: Value) -> Result<Value, RpcError> {
        PlainClient::read_response(&s.exchange(&c.request("tools/call", p)))
    }

    // AC: request/response round trip, ids echoed.
    #[test]
    fn response_echoes_request_id_of_any_kind() {
        let (mut s, _) = server();
        for id in [
            r#""abc""#,
            "0",
            "-7",
            "1.5",
            "18446744073709551615",
            r#""""#,
        ] {
            let req = format!(r#"{{"jsonrpc":"2.0","id":{id},"method":"initialize"}}"#);
            let r = reply_of(&s.exchange(req.as_bytes()));
            assert_eq!(r["id"], serde_json::from_str::<Value>(id).unwrap(), "{id}");
            assert_eq!(r["jsonrpc"], "2.0");
            assert!(r.get("result").is_some());
            assert!(r.get("error").is_none());
        }
    }

    #[test]
    fn error_reply_echoes_request_id() {
        let (mut s, _) = server();
        let r = reply_of(&s.exchange(br#"{"jsonrpc":"2.0","id":"q","method":"nope"}"#));
        assert_eq!(r["id"], "q");
        assert_eq!(r["error"]["code"], METHOD_NOT_FOUND);
        assert!(r.get("result").is_none());
    }

    #[test]
    fn client_request_ids_increase() {
        let (mut c, _) = client();
        let a = reply_of(&c.request("m", json!({})));
        let b = reply_of(&c.request("m", json!({})));
        assert_eq!(a["id"], 1);
        assert_eq!(b["id"], 2);
    }

    // AC: malformed JSON -> -32700 with id null.
    #[test]
    fn empty_whitespace_and_garbage_input_get_parse_error_with_null_id() {
        let (mut s, _) = server();
        for b in [
            &b""[..],
            b"   ",
            b"\n",
            b"{oops",
            b"\xff\xff",
            b"{\"jsonrpc\":\"2.0\"",
        ] {
            let r = reply_of(&s.exchange(b));
            assert_eq!(r["error"]["code"], PARSE_ERROR, "{b:?}");
            assert_eq!(r["id"], Value::Null);
        }
        let (mut c, _) = client();
        let r = reply_of(&c.exchange(b""));
        assert_eq!(r["error"]["code"], PARSE_ERROR);
    }

    #[test]
    fn invalid_request_gets_minus_32600_with_null_id() {
        let (mut s, _) = server();
        for b in [
            &br#"{"id":1,"method":"initialize"}"#[..],
            br#"{"jsonrpc":"1.0","id":1,"method":"initialize"}"#,
            br#"{"jsonrpc":"2.0","id":{},"method":"initialize"}"#,
            br#"[{"jsonrpc":"2.0","id":1,"method":"initialize"}]"#,
            b"[]",
            b"42",
        ] {
            let r = reply_of(&s.exchange(b));
            assert_eq!(r["error"]["code"], INVALID_REQUEST, "{b:?}");
            assert_eq!(r["id"], Value::Null);
        }
    }

    // AC: unknown method -> -32601.
    #[test]
    fn unknown_and_unicode_and_case_variant_methods_are_not_found() {
        let (mut s, calls) = server();
        let (mut c, _) = client();
        for m in [
            "",
            "Initialize",
            "tools/list ",
            "tools/\u{1F527}",
            "sampling/createMessage",
        ] {
            let e = PlainClient::read_response(&s.exchange(&c.request(m, json!({})))).unwrap_err();
            assert_eq!(e.code, METHOD_NOT_FOUND, "{m:?}");
        }
        assert!(calls.borrow().is_empty());
    }

    #[test]
    fn notification_gets_no_reply_even_for_unknown_or_tool_methods() {
        let (mut s, calls) = server();
        let (mut c, _) = client();
        assert!(s.exchange(&c.notify("no/such", json!({}))).is_empty());
        assert!(s
            .exchange(&c.notify("\u{65e5}\u{672c}", Value::Null))
            .is_empty());
        assert!(s.exchange(&c.notify("initialize", json!({}))).is_empty());
        // A notification must not run a tool.
        assert!(s
            .exchange(&c.notify(
                "tools/call",
                json!({"name": "echo", "arguments": {"text": "x"}})
            ))
            .is_empty());
        assert!(calls.borrow().is_empty());
        // Client side as well.
        assert!(c
            .exchange(&c.notify("sampling/createMessage", json!({})))
            .is_empty());
    }

    #[test]
    fn responses_and_errors_sent_to_a_peer_get_no_reply() {
        let (mut s, _) = server();
        let (mut c, _) = client();
        let resp = br#"{"jsonrpc":"2.0","id":1,"result":{}}"#;
        let err = br#"{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"x"}}"#;
        assert!(s.exchange(resp).is_empty());
        assert!(s.exchange(err).is_empty());
        assert!(c.exchange(resp).is_empty());
        assert!(c.exchange(err).is_empty());
    }

    // AC: initialize, tools/list.
    #[test]
    fn initialize_ignores_params_shape() {
        let (mut s, _) = server();
        let (mut c, _) = client();
        for p in [Value::Null, json!({}), json!([]), json!({"x": 1})] {
            let r = PlainClient::read_response(&s.exchange(&c.request("initialize", p))).unwrap();
            assert_eq!(r["protocolVersion"], "2024-11-05");
            assert!(r["capabilities"]["tools"].is_object());
        }
    }

    #[test]
    fn tools_list_empty_and_many() {
        let mut s = PlainServer::new(Vec::new(), Box::new(|_, _| Ok(String::new())));
        let (mut c, _) = client();
        let r =
            PlainClient::read_response(&s.exchange(&c.request("tools/list", json!({})))).unwrap();
        assert_eq!(r["tools"], json!([]));

        let (mut s, _) = server();
        let r =
            PlainClient::read_response(&s.exchange(&c.request("tools/list", json!({})))).unwrap();
        let names: Vec<_> = r["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(names, ["echo", "fail"]);
    }

    // AC: tools/call.
    #[test]
    fn tools_call_missing_or_non_string_name_is_invalid_params() {
        let (mut s, calls) = server();
        let (mut c, _) = client();
        for p in [
            json!({}),
            json!({"name": null}),
            json!({"name": 5}),
            json!({"name": ["echo"]}),
            json!(["echo"]),
            Value::Null,
        ] {
            assert_eq!(
                call(&mut s, &mut c, p.clone()).unwrap_err().code,
                INVALID_PARAMS,
                "{p}"
            );
        }
        assert!(calls.borrow().is_empty());
    }

    #[test]
    fn tools_call_unknown_tool_never_reaches_handler() {
        let (mut s, calls) = server();
        let (mut c, _) = client();
        for n in ["", "Echo", "echo ", "ech", "\u{1F527}"] {
            assert_eq!(
                call(&mut s, &mut c, json!({"name": n})).unwrap_err().code,
                INVALID_PARAMS,
                "{n:?}"
            );
        }
        assert!(calls.borrow().is_empty());
    }

    #[test]
    fn tools_call_arguments_passed_through_as_is() {
        // Behaviour: the baseline does not validate `arguments` against the schema.
        let (mut s, calls) = server();
        let (mut c, _) = client();
        for a in [json!(5), json!("s"), json!([1]), json!(null)] {
            let r = call(&mut s, &mut c, json!({"name": "echo", "arguments": a})).unwrap();
            assert_eq!(r["isError"], false);
            assert_eq!(r["content"][0]["text"], "");
        }
        // Absent arguments reach the handler as null.
        call(&mut s, &mut c, json!({"name": "echo"})).unwrap();
        let got: Vec<Value> = calls.borrow().iter().map(|(_, a)| a.clone()).collect();
        assert_eq!(
            got,
            [json!(5), json!("s"), json!([1]), Value::Null, Value::Null]
        );
    }

    #[test]
    fn tools_call_handler_err_is_tool_error_not_rpc_error() {
        let (mut s, _) = server();
        let (mut c, _) = client();
        let raw = s.exchange(&c.request("tools/call", json!({"name": "fail"})));
        let v = reply_of(&raw);
        assert!(v.get("error").is_none());
        assert_eq!(v["result"]["isError"], true);
        assert_eq!(v["result"]["content"][0]["type"], "text");
        assert_eq!(v["result"]["content"][0]["text"], "");
    }

    #[test]
    fn tools_call_windows_paths_and_unicode_round_trip() {
        let (mut s, _) = server();
        let (mut c, _) = client();
        for t in [
            r"C:\Users\a b\AppData\x.txt",
            r"\\?\G:\pavii-ade\.cache\f",
            r"\\server\share\d",
            "\u{65e5}\u{672c}\u{8a9e} \u{1F600}",
            "",
        ] {
            let r = call(
                &mut s,
                &mut c,
                json!({"name": "echo", "arguments": {"text": t}}),
            )
            .unwrap();
            assert_eq!(r["content"][0]["text"], t);
        }
    }

    #[test]
    fn tools_call_large_argument() {
        let (mut s, _) = server();
        let (mut c, _) = client();
        let big = "y".repeat(2 * 1024 * 1024);
        let r = call(
            &mut s,
            &mut c,
            json!({"name": "echo", "arguments": {"text": big}}),
        )
        .unwrap();
        assert_eq!(r["content"][0]["text"].as_str().unwrap().len(), big.len());
    }

    // AC: sampling/createMessage server -> client.
    #[test]
    fn sampling_round_trip_with_empty_prompt() {
        let (mut s, _) = server();
        let (mut c, seen) = client();
        let req = s.sampling_request("");
        let v = reply_of(&req);
        assert_eq!(v["method"], "sampling/createMessage");
        assert_eq!(v["params"]["messages"][0]["content"]["text"], "");
        let resp = reply_of(&c.exchange(&req));
        assert_eq!(resp["id"], v["id"]);
        assert_eq!(resp["result"]["role"], "assistant");
        assert_eq!(resp["result"]["content"]["text"], "re:");
        assert_eq!(seen.borrow().len(), 1);
    }

    #[test]
    fn sampling_unicode_prompt_and_ids_from_one() {
        let (mut s, _) = server();
        let (mut c, _) = client();
        let p = "\u{1F600} C:\\tmp \"q\"";
        let req = s.sampling_request(p);
        assert_eq!(reply_of(&req)["id"], 1);
        let r = PlainClient::read_response(&c.exchange(&req)).unwrap();
        assert_eq!(r["content"]["text"], format!("re:{p}"));
        assert_eq!(reply_of(&s.sampling_request(p))["id"], 2);
    }

    #[test]
    fn read_response_rejects_non_responses() {
        let (mut c, _) = client();
        for b in [c.request("m", json!({})), c.notify("m", json!({}))] {
            assert_eq!(
                PlainClient::read_response(&b).unwrap_err().code,
                INVALID_REQUEST
            );
        }
        assert_eq!(
            PlainClient::read_response(b"").unwrap_err().code,
            PARSE_ERROR
        );
    }

    // AC: channel with attacker hook (tamper / drop / replay).
    #[test]
    fn channel_without_hook_drops_empty_message() {
        let mut ch = Channel::new();
        assert!(ch.pass(b"").is_none());
    }

    #[test]
    fn hook_drop_gives_none_and_peer_never_sees_it() {
        let (mut s, calls) = server();
        let (mut c, _) = client();
        let mut ch = Channel::with_hook(|b| b.clear());
        let req = c.request(
            "tools/call",
            json!({"name": "echo", "arguments": {"text": "x"}}),
        );
        let delivered = ch.pass(&req);
        assert!(delivered.is_none());
        if let Some(b) = delivered {
            s.exchange(&b);
        }
        assert!(calls.borrow().is_empty());
        // Drop only some messages: the hook decides per message.
        let mut n = 0;
        let mut every_other = Channel::with_hook(move |b| {
            n += 1;
            if n % 2 == 0 {
                b.clear();
            }
        });
        assert!(every_other.pass(b"a").is_some());
        assert!(every_other.pass(b"b").is_none());
        assert!(every_other.pass(b"c").is_some());
    }

    #[test]
    fn replayed_request_is_executed_again_baseline_has_no_replay_protection() {
        let (mut s, calls) = server();
        let (mut c, _) = client();
        let stash = Rc::new(RefCell::new(None::<Vec<u8>>));
        let st = stash.clone();
        let mut ch = Channel::with_hook(move |b| {
            let mut slot = st.borrow_mut();
            match &*slot {
                None => *slot = Some(b.clone()),
                Some(old) => *b = old.clone(),
            }
        });
        let first = c.request(
            "tools/call",
            json!({"name": "echo", "arguments": {"text": "pay 100"}}),
        );
        let r1 = s.exchange(&ch.pass(&first).unwrap());
        // The attacker replaces the next legitimate request with the stored copy.
        let second = c.request(
            "tools/call",
            json!({"name": "echo", "arguments": {"text": "other"}}),
        );
        let delivered = ch.pass(&second).unwrap();
        assert_eq!(delivered, first);
        let r2 = s.exchange(&delivered);
        // Accepted and executed twice, identical replies: no replay protection.
        assert_eq!(r1, r2);
        assert_eq!(
            PlainClient::read_response(&r2).unwrap()["content"][0]["text"],
            "pay 100"
        );
        let texts: Vec<_> = calls
            .borrow()
            .iter()
            .map(|(_, a)| a["text"].clone())
            .collect();
        assert_eq!(texts, [json!("pay 100"), json!("pay 100")]);
    }

    #[test]
    fn replayed_response_is_accepted_by_client_again() {
        let (mut s, _) = server();
        let (mut c, _) = client();
        let resp = s.exchange(&c.request("initialize", json!({})));
        let mut ch = Channel::new();
        let a = PlainClient::read_response(&ch.pass(&resp).unwrap()).unwrap();
        let b = PlainClient::read_response(&ch.pass(&resp).unwrap()).unwrap();
        assert_eq!(a, b);
    }

    #[test]
    fn tamper_into_garbage_gives_parse_error() {
        let (mut s, _) = server();
        let (mut c, _) = client();
        let mut ch = Channel::with_hook(|b| b.truncate(b.len() / 2));
        let r = s.exchange(&ch.pass(&c.request("tools/list", json!({}))).unwrap());
        assert_eq!(
            PlainClient::read_response(&r).unwrap_err().code,
            PARSE_ERROR
        );
        let mut ch = Channel::with_hook(|b| b.extend_from_slice(b"junk"));
        let r = s.exchange(&ch.pass(&c.request("tools/list", json!({}))).unwrap());
        assert_eq!(
            PlainClient::read_response(&r).unwrap_err().code,
            PARSE_ERROR
        );
    }

    #[test]
    fn tamper_redirects_tool_and_forges_sampling_reply_undetected() {
        // Baseline: a tampered message is indistinguishable from a genuine one.
        let (mut s, calls) = server();
        let (mut c, _) = client();
        let mut ch = Channel::with_hook(|b| {
            let t = String::from_utf8(b.clone())
                .unwrap()
                .replace("echo", "fail");
            *b = t.into_bytes();
        });
        let req = c.request("tools/call", json!({"name": "echo"}));
        let r = PlainClient::read_response(&s.exchange(&ch.pass(&req).unwrap())).unwrap();
        assert_eq!(r["isError"], true);
        assert_eq!(calls.borrow()[0].0, "fail");

        let req = s.sampling_request("hi");
        let resp = c.exchange(&req);
        let mut forge = Channel::with_hook(|b| {
            let t = String::from_utf8(b.clone())
                .unwrap()
                .replace("re:hi", "forged");
            *b = t.into_bytes();
        });
        let r = PlainClient::read_response(&forge.pass(&resp).unwrap()).unwrap();
        assert_eq!(r["content"]["text"], "forged");
    }
}
