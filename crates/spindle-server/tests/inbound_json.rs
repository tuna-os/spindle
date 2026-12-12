//! MSC4458: handling incoming JSON in the server-server API.
//!
//! The proposal says a server parses federation JSON into a data structure
//! first, and that every hash and signature runs over the Canonical JSON
//! that comes out of that structure -- never over the bytes on the wire.
//! Spindle parses into `serde_json::Value` and canonicalises with ruma, so
//! the proposal's vectors are run here against that pipeline directly, and
//! then end to end through `PUT /send`, where a PDU whose bytes carry
//! duplicate keys or surrogate escapes must still be judged by its parsed
//! form.
//!
//! Duplicate keys: `serde_json` keeps the last value of a repeated key
//! (SPEC.md section 11.4). Vector 03 allows that outcome.

#![allow(dead_code)]

#[path = "support/federation_auth.rs"]
mod federation_auth;

use std::net::SocketAddr;
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use ruma::signatures::{Ed25519KeyPair, hash_and_sign_event};
use ruma::{CanonicalJsonValue, RoomVersionId};
use serde_json::{Value, json};
use spindle_store::FjallStore;
use tempfile::TempDir;
use tower::ServiceExt;

// -- a real peer, so the envelope verifies and the PDUs inside are judged --

struct Peer {
    name: String,
    pair: Ed25519KeyPair,
}

impl Peer {
    async fn start() -> Peer {
        let document = Ed25519KeyPair::generate();
        let pair = Ed25519KeyPair::from_der(&document, "0".to_owned()).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address: SocketAddr = listener.local_addr().unwrap();
        let name = format!("127.0.0.1:{}", address.port());

        let signing = Ed25519KeyPair::from_der(&document, "0".to_owned()).unwrap();
        let mut key_document = json!({
            "server_name": name,
            "valid_until_ts": now_millis() + 60_000,
            "verify_keys": { "ed25519:0": { "key": unpadded(&public_key(&pair)) } },
        });
        sign_value(&name, &signing, &mut key_document);
        let router = axum::Router::new()
            .route(
                "/_matrix/key/v2/server",
                axum::routing::get(move || {
                    let body = key_document.clone();
                    async move { axum::Json(body) }
                }),
            )
            .route(
                "/_matrix/federation/v2/invite/{_room_id}/{_event_id}",
                axum::routing::put(
                    |axum::extract::Json(body): axum::extract::Json<Value>| async move {
                        axum::Json(json!({ "event": body["event"] }))
                    },
                ),
            );
        tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        Peer { name, pair }
    }

    fn user(&self) -> String {
        format!("@bob:{}", self.name)
    }

    /// A V11 event of this peer's making: hashed and signed like the real thing.
    fn event(&self, event: Value) -> Value {
        let ruma::CanonicalJsonValue::Object(mut canonical) =
            ruma::CanonicalJsonValue::try_from(event).unwrap()
        else {
            unreachable!()
        };
        let rules = RoomVersionId::V11.rules().unwrap();
        hash_and_sign_event(&self.name, &self.pair, &mut canonical, &rules.redaction).unwrap();
        serde_json::to_value(&canonical).unwrap()
    }

    fn transaction_header(&self, txn_id: &str, body: &Value) -> String {
        let mut object = json!({
            "method": "PUT",
            "uri": format!("/_matrix/federation/v1/send/{txn_id}"),
            "origin": self.name,
            "destination": "example.org",
            "content": body,
        });
        sign_value(&self.name, &self.pair, &mut object);
        let signature = object["signatures"][&self.name]["ed25519:0"]
            .as_str()
            .unwrap();
        format!(
            "X-Matrix origin=\"{}\",destination=\"example.org\",key=\"ed25519:0\",sig=\"{signature}\"",
            self.name
        )
    }
}

fn public_key(pair: &Ed25519KeyPair) -> Vec<u8> {
    pair.public_key().to_vec()
}

fn sign_value(entity: &str, pair: &Ed25519KeyPair, value: &mut Value) {
    let ruma::CanonicalJsonValue::Object(mut object) =
        ruma::CanonicalJsonValue::try_from(value.clone()).unwrap()
    else {
        unreachable!()
    };
    ruma::signatures::sign_json(entity, pair, &mut object).unwrap();
    *value = serde_json::to_value(&object).unwrap();
}

fn unpadded(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let byte = |index: usize| -> u32 { chunk.get(index).copied().unwrap_or(0).into() };
        let triple = (byte(0) << 16) | (byte(1) << 8) | byte(2);
        for position in 0..=chunk.len() {
            out.push(ALPHABET[((triple >> (18 - 6 * position)) & 0x3f) as usize] as char);
        }
    }
    out
}

fn now_millis() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX))
        .unwrap()
}

// -- the server under test ------------------------------------------------

struct Harness {
    _dir: TempDir,
    app: axum::Router,
    store: Arc<FjallStore>,
}

impl Harness {
    fn new() -> Self {
        let dir = TempDir::new().unwrap();
        let store = Arc::new(FjallStore::open(dir.path()).unwrap());
        let config = spindle_server::Config::parse(
            "[server]\nname = \"example.org\"\n[ratelimit]\nenabled = false\n\
             [federation]\ninsecure_http = true\nallow_internal = [\"127.0.0.0/8\"]\n",
        )
        .unwrap();
        let app = spindle_server::app(config, store.clone()).expect("the app builds");
        Self {
            _dir: dir,
            app,
            store,
        }
    }

    async fn call(&self, request: Request<Body>) -> (StatusCode, Value) {
        let response = self.app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    async fn send(
        &self,
        method: &str,
        path: &str,
        token: &str,
        body: &Value,
    ) -> (StatusCode, Value) {
        self.call(
            Request::builder()
                .method(method)
                .uri(path)
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
    }

    async fn register(&self, username: &str) -> String {
        let (status, body) = self
            .call(
                Request::builder()
                    .method("POST")
                    .uri("/_matrix/client/v3/register")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "username": username,
                            "password": "hunter2",
                            "auth": { "type": "m.login.dummy", "session": "register" },
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body["access_token"].as_str().unwrap().to_owned()
    }

    /// A room with the peer's user invited, and the head event's ID.
    async fn room_with_invite(&self, alice: &str, peer_user: &str) -> (String, String) {
        let (_, body) = self
            .send("POST", "/_matrix/client/v3/createRoom", alice, &json!({}))
            .await;
        let room = body["room_id"].as_str().unwrap().to_owned();
        let (status, body) = self
            .send(
                "POST",
                &format!("/_matrix/client/v3/rooms/{room}/invite"),
                alice,
                &json!({ "user_id": peer_user }),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let (_, body) = self
            .call(
                Request::builder()
                    .uri(format!(
                        "/_matrix/client/v3/rooms/{room}/messages?dir=b&limit=1"
                    ))
                    .header("authorization", format!("Bearer {alice}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
        let head = body["chunk"][0]["event_id"].as_str().unwrap().to_owned();
        (room, head)
    }

    /// A transaction the peer signed, carrying whatever `pdus` and `edus`
    /// hold -- the envelope is honest so the contents get judged.
    async fn deliver(
        &self,
        peer: &Peer,
        txn_id: &str,
        pdus: Vec<Value>,
        edus: Vec<Value>,
    ) -> (StatusCode, Value) {
        let body = json!({
            "origin": peer.name,
            "origin_server_ts": now_millis(),
            "pdus": pdus,
            "edus": edus,
        });
        let header = peer.transaction_header(txn_id, &body);
        self.call(
            Request::builder()
                .method("PUT")
                .uri(format!("/_matrix/federation/v1/send/{txn_id}"))
                .header("authorization", header)
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
    }

    /// A request whose only claim is the header: no peer, no signature.
    async fn knock_with(&self, authorization: &str) -> (StatusCode, Value) {
        self.call(
            Request::builder()
                .method("PUT")
                .uri("/_matrix/federation/v1/send/knock")
                .header("authorization", authorization)
                .header("content-type", "application/json")
                .body(Body::from(json!({ "pdus": [] }).to_string()))
                .unwrap(),
        )
        .await
    }
}

fn join_event(store: &Arc<FjallStore>, peer: &Peer, room: &str, prev: &str) -> Value {
    peer.event(federation_auth::with_auth_events(
        store,
        json!({
            "type": "m.room.member",
            "state_key": peer.user(),
            "sender": peer.user(),
            "room_id": room,
            "content": { "membership": "join" },
            "origin_server_ts": now_millis(),
            "depth": 10,
            "prev_events": [prev],
            "auth_events": [],
        }),
    ))
}

impl Harness {
    /// Like `deliver`, but the caller owns the exact bytes of the body.
    /// The envelope signature is made over the parsed form of those bytes,
    /// which is what a conforming peer signs.
    async fn deliver_raw(&self, peer: &Peer, txn_id: &str, raw: String) -> (StatusCode, Value) {
        let parsed: Value = serde_json::from_str(&raw).expect("test body parses");
        let header = peer.transaction_header(txn_id, &parsed);
        self.call(
            Request::builder()
                .method("PUT")
                .uri(format!("/_matrix/federation/v1/send/{txn_id}"))
                .header("authorization", header)
                .header("content-type", "application/json")
                .body(Body::from(raw))
                .unwrap(),
        )
        .await
    }
}

// -- the proposal's vectors ----------------------------------------------

/// What one vector allows. `REJECT` and a list of encodings may both be
/// acceptable; any listed encoding is acceptable.
struct Vector {
    input: Vec<u8>,
    reject_ok: bool,
    encodings: Vec<&'static str>,
}

/// The server's whole inbound pipeline for one body, without the network:
/// parse to `Value`, convert to Canonical JSON, encode. `None` is a
/// rejection at any step.
fn canonical_encoding(input: &[u8]) -> Option<String> {
    let value: Value = serde_json::from_slice(input).ok()?;
    let canonical = CanonicalJsonValue::try_from(value).ok()?;
    Some(canonical.to_string())
}

fn assert_acceptable(name: &str, vector: &Vector) {
    match canonical_encoding(&vector.input) {
        None => assert!(
            vector.reject_ok,
            "{name}: rejected, but REJECT is not listed"
        ),
        Some(encoding) => assert!(
            vector.encodings.contains(&encoding.as_str()),
            "{name}: encoded as {encoding}, allowed: {:?}",
            vector.encodings
        ),
    }
}

fn vector(input: &str, reject_ok: bool, encodings: &[&'static str]) -> Vector {
    Vector {
        input: input.as_bytes().to_vec(),
        reject_ok,
        encodings: encodings.to_vec(),
    }
}

#[test]
fn msc4458_vectors_00_to_03_objects() {
    assert_acceptable("00-empty-object", &vector("{}", false, &["{}"]));
    assert_acceptable(
        "01-object1",
        &vector(
            "{\n    \"one\": 1,\n    \"two\": \"Two\"\n}",
            false,
            &[r#"{"one":1,"two":"Two"}"#],
        ),
    );
    assert_acceptable(
        "02-object-key-sorting",
        &vector(
            "{\"\u{1F600}\": \"smiley face\", \"\u{FB33}\": \"dalet\"}",
            false,
            &["{\"\u{FB33}\":\"dalet\",\"\u{1F600}\":\"smiley face\"}"],
        ),
    );
    assert_acceptable(
        "03-object-duplicate-keys",
        &vector(r#"{"a": 1, "a": 2}"#, true, &[r#"{"a":1}"#, r#"{"a":2}"#]),
    );
}

#[test]
fn msc4458_vectors_10_to_12_numbers() {
    assert_acceptable("10-float1", &vector("1.5", true, &["1"]));
    assert_acceptable(
        "11-exponent",
        &vector(
            "{\"a\": -0, \"b\": 1e10}",
            true,
            &[r#"{"a":0,"b":10000000000}"#],
        ),
    );
    assert_acceptable(
        "12-negative-zero",
        &vector("{\"a\": -0}", false, &[r#"{"a":0}"#]),
    );
}

#[test]
fn msc4458_vectors_20_to_23_strings() {
    assert_acceptable(
        "20-string-japanese",
        &vector(
            "{\"a\": \"\u{65E5}\u{672C}\u{8A9E}\"}",
            false,
            &["{\"a\":\"\u{65E5}\u{672C}\u{8A9E}\"}"],
        ),
    );
    assert_acceptable(
        "21-string-unpaired-surrogate",
        &vector(r#""a \ud83d z""#, true, &[]),
    );
    assert_acceptable(
        "22-string-utf-16",
        &vector(r#""a 😀 b""#, false, &["\"a \u{1F600} b\""]),
    );
    // The UTF-8 bytes of the lone surrogate U+D83D: ED A0 BD. A Rust
    // `&str` cannot hold them, so the vector is built from raw bytes.
    let mut invalid = b"\"a ".to_vec();
    invalid.extend_from_slice(&[0xED, 0xA0, 0xBD]);
    invalid.extend_from_slice(b"\\ude00 b\"");
    assert_acceptable(
        "23-string-invalid-utf-8",
        &Vector {
            input: invalid,
            reject_ok: true,
            encodings: vec![],
        },
    );
}

/// `serde_json` keeps the last of a repeated key. Pinned so a dependency
/// change that began to keep the first, or to keep both, fails here.
#[test]
fn duplicate_keys_collapse_to_the_last_value_before_encoding() {
    assert_eq!(
        canonical_encoding(br#"{"a": 1, "a": 2, "b": {"c": 1, "c": 3, "c": 4}}"#).as_deref(),
        Some(r#"{"a":2,"b":{"c":4}}"#)
    );
}

// -- end to end through /send -------------------------------------------

/// A peer-signed join, serialised once so the test can rewrite its bytes.
async fn setup() -> (Peer, Harness, String, String, Value) {
    let peer = Peer::start().await;
    let harness = Harness::new();
    let alice = harness.register("alice").await;
    let (room, head) = harness.room_with_invite(&alice, &peer.user()).await;
    let join = join_event(&harness.store, &peer, &room, &head);
    (peer, harness, room, alice, join)
}

fn transaction_bytes(peer: &Peer, pdu_bytes: &str) -> String {
    format!(
        "{{\"origin\":{},\"origin_server_ts\":{},\"pdus\":[{pdu_bytes}],\"edus\":[]}}",
        Value::String(peer.name.clone()),
        now_millis()
    )
}

fn only_result(body: &Value) -> (&String, &Value) {
    body["pdus"]
        .as_object()
        .and_then(|results| results.iter().next())
        .unwrap_or_else(|| panic!("no PDU result in {body}"))
}

/// A PDU whose bytes repeat a key still verifies: the hash and signature
/// are over the parsed object, in which the last value is the only one.
#[tokio::test]
async fn pdu_with_duplicate_keys_is_judged_by_its_parsed_form() {
    let (peer, harness, _room, _alice, join) = setup().await;
    let mut bytes = serde_json::to_string(&join).unwrap();
    // A first `origin_server_ts` that disagrees with the signed one. If
    // the server read the first value, or hashed the wire bytes, the hash
    // check would fail.
    bytes.replace_range(0..1, "{\"origin_server_ts\":1,\"type\":\"m.room.message\",");
    let (status, body) = harness
        .deliver_raw(&peer, "dup", transaction_bytes(&peer, &bytes))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (_, result) = only_result(&body);
    assert_eq!(
        result,
        &json!({}),
        "the deduplicated PDU was refused: {body}"
    );
}

/// A repeated key whose last value is wrong fails the signature and hash,
/// so a peer cannot smuggle a different value past a first-wins reader.
#[tokio::test]
async fn pdu_whose_last_duplicate_is_unsigned_is_refused() {
    let (peer, harness, _room, _alice, join) = setup().await;
    let mut bytes = serde_json::to_string(&join).unwrap();
    let end = bytes.len() - 1;
    bytes.replace_range(end.., ",\"origin_server_ts\":1}");
    let (status, body) = harness
        .deliver_raw(&peer, "dup-bad", transaction_bytes(&peer, &bytes))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (_, result) = only_result(&body);
    assert_ne!(
        result,
        &json!({}),
        "a tampered duplicate was accepted: {body}"
    );
}

/// A valid surrogate pair in a PDU decodes to its codepoint before the
/// hash is taken, so the escaped and the literal spelling are one event.
#[tokio::test]
async fn pdu_with_a_surrogate_pair_is_accepted() {
    let (peer, harness, room, alice, join) = setup().await;
    let (status, body) = harness.deliver(&peer, "j", vec![join], Vec::new()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let head = honest_event_id(&harness, &alice, &room).await;
    let message = peer.event(federation_auth::with_auth_events(
        &harness.store,
        json!({
            "type": "m.room.message",
            "sender": peer.user(),
            "room_id": room,
            "content": { "msgtype": "m.text", "body": "a \u{1F600} b" },
            "origin_server_ts": now_millis(),
            "depth": 11,
            "prev_events": [head],
            "auth_events": [],
        }),
    ));
    let literal = serde_json::to_string(&message).unwrap();
    assert!(
        literal.contains('\u{1F600}'),
        "serde_json writes the literal"
    );
    let escaped = literal.replace('\u{1F600}', "\\ud83d\\ude00");
    let (status, body) = harness
        .deliver_raw(&peer, "pair", transaction_bytes(&peer, &escaped))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (_, result) = only_result(&body);
    assert_eq!(result, &json!({}), "the escaped pair was refused: {body}");
}

/// An unpaired surrogate anywhere in the transaction is a body that does
/// not parse, so nothing in it is read or stored.
#[tokio::test]
async fn pdu_with_an_unpaired_surrogate_is_rejected() {
    let (peer, harness, _room, _alice, join) = setup().await;
    let literal = serde_json::to_string(&join).unwrap();
    let bad = literal.replacen("\"content\":{", "\"content\":{\"x\":\"a \\ud83d z\",", 1);
    assert_ne!(bad, literal);
    let raw = transaction_bytes(&peer, &bad);
    assert!(serde_json::from_str::<Value>(&raw).is_err());
    let header = peer.transaction_header("lone", &json!({}));
    let response = harness
        .call(
            Request::builder()
                .method("PUT")
                .uri("/_matrix/federation/v1/send/lone")
                .header("authorization", header)
                .header("content-type", "application/json")
                .body(Body::from(raw))
                .unwrap(),
        )
        .await;
    assert_eq!(response.0, StatusCode::BAD_REQUEST, "{}", response.1);
}

/// Floats, exponents and out-of-range integers in a PDU make the
/// transaction body non-canonical, so the request-auth object cannot be
/// verified and the whole transaction is unauthorised (401), rather than
/// the value being truncated or rounded. Reworked per James's approval
/// 2026-12-11: a conforming peer cannot sign such a body, so per-PDU
/// refusal is unreachable.
#[tokio::test]
async fn pdu_with_a_float_is_refused() {
    let (peer, harness, _room, _alice, join) = setup().await;
    let literal = serde_json::to_string(&join).unwrap();
    for (i, number) in ["1.5", "1e10", "9007199254740993"].iter().enumerate() {
        let bad = literal.replacen(
            "\"content\":{",
            &format!("\"content\":{{\"x\":{number},"),
            1,
        );
        assert_ne!(bad, literal);
        let raw = format!(
            "{{\"origin\":{},\"origin_server_ts\":{},\"pdus\":[{}],\"edus\":[]}}",
            Value::String(peer.name.clone()),
            now_millis(),
            bad
        );
        let txn = format!("flt{i}");
        let header = peer.transaction_header(&txn, &json!({}));
        let (status, body) = harness
            .call(
                Request::builder()
                    .method("PUT")
                    .uri(format!("/_matrix/federation/v1/send/{txn}"))
                    .header("authorization", header)
                    .header("content-type", "application/json")
                    .body(Body::from(raw))
                    .unwrap(),
            )
            .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{number}: {body}");
    }
}

/// A float inside the request-auth object (the transaction body) makes
/// the signed object non-canonical, so the request is unauthorised
/// rather than verified over a rounded value.
#[tokio::test]
async fn transaction_with_a_float_in_an_edu_is_unauthorised() {
    let (peer, harness, ..) = setup().await;
    let raw = format!(
        "{{\"origin\":{},\"origin_server_ts\":{},\"pdus\":[],\"edus\":[{{\"edu_type\":\"x\",\"content\":{{\"n\":1.5}}}}]}}",
        Value::String(peer.name.clone()),
        now_millis()
    );
    let header = peer.transaction_header("flt", &json!({}));
    let (status, body) = harness
        .call(
            Request::builder()
                .method("PUT")
                .uri("/_matrix/federation/v1/send/flt")
                .header("authorization", header)
                .header("content-type", "application/json")
                .body(Body::from(raw))
                .unwrap(),
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
}

/// The room's current head, as the peer would learn it.
async fn honest_event_id(harness: &Harness, alice: &str, room: &str) -> String {
    let (_, body) = harness
        .call(
            Request::builder()
                .uri(format!(
                    "/_matrix/client/v3/rooms/{room}/messages?dir=b&limit=1"
                ))
                .header("authorization", format!("Bearer {alice}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    body["chunk"][0]["event_id"].as_str().unwrap().to_owned()
}
