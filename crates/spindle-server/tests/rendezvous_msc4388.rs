//! MSC4388: the JSON rendezvous mailbox for "sign in with QR".
//!
//! The server stores opaque strings; these tests hold its half: create,
//! discovery, compare-and-swap writes, `txnId` replay, delete, expiry and
//! the 4096-byte cap, under both the stable and the unstable prefix.

use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{Value, json};
use spindle_store::FjallStore;
use tempfile::TempDir;
use tower::ServiceExt;

const STABLE: &str = "/_matrix/client/v1/rendezvous";
const UNSTABLE: &str = "/_matrix/client/unstable/io.element.msc4388/rendezvous";

struct Harness {
    _dir: TempDir,
    app: axum::Router,
}

impl Harness {
    fn new() -> Self {
        let dir = TempDir::new().unwrap();
        let store = Arc::new(FjallStore::open(dir.path()).unwrap());
        let config = spindle_server::Config::parse(
            "[server]\nname = \"example.org\"\npublic_base_url = \"https://matrix.example.org\"\n[ratelimit]\nenabled = false\n",
        )
        .unwrap();
        Self {
            _dir: dir,
            app: spindle_server::app(config, store).unwrap(),
        }
    }

    async fn send(
        &self,
        method: &str,
        path: &str,
        body: &str,
        headers: &[(&str, &str)],
    ) -> (StatusCode, Value) {
        let mut request = Request::builder().method(method).uri(path);
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let response = self
            .app
            .clone()
            .oneshot(request.body(Body::from(body.to_owned())).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 16384)
            .await
            .unwrap();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    async fn json(&self, method: &str, path: &str, body: &Value) -> (StatusCode, Value) {
        self.send(
            method,
            path,
            &body.to_string(),
            &[("content-type", "application/json")],
        )
        .await
    }

    async fn create(&self, prefix: &str, data: &str) -> (String, String) {
        let (status, body) = self.json("POST", prefix, &json!({ "data": data })).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        (
            body["id"].as_str().unwrap().to_owned(),
            body["sequence_token"].as_str().unwrap().to_owned(),
        )
    }
}

#[tokio::test]
async fn msc4388_discovery_and_create_then_read() {
    let h = Harness::new();
    for prefix in [STABLE, UNSTABLE] {
        let (status, body) = h.send("GET", prefix, "", &[]).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, json!({ "create_available": true }));

        let (status, body) = h.json("POST", prefix, &json!({ "data": "hello" })).await;
        assert_eq!(status, StatusCode::OK);
        let ttl = body["expires_in_ms"].as_u64().unwrap();
        assert!((120_000..=300_000).contains(&ttl), "{ttl}");
        let id = body["id"].as_str().unwrap();

        let (status, read) = h.send("GET", &format!("{prefix}/{id}"), "", &[]).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(read["data"], "hello");
        assert_eq!(read["sequence_token"], body["sequence_token"]);
        assert!(read["expires_in_ms"].as_u64().unwrap() <= ttl);
    }
    let (status, body) = h.send("GET", &format!("{STABLE}/nope"), "", &[]).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["errcode"], "M_NOT_FOUND");
}

#[tokio::test]
async fn msc4388_cas_write_conflict_and_fresh_tokens() {
    let h = Harness::new();
    let (id, first) = h.create(STABLE, "one").await;
    let path = |txn: &str| format!("{STABLE}/{id}/{txn}");

    let (status, body) = h
        .json(
            "PUT",
            &path("a"),
            &json!({ "sequence_token": first, "data": "two" }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let second = body["sequence_token"].as_str().unwrap().to_owned();
    assert_ne!(second, first);

    // The first token is now stale: a different txnId is a real conflict.
    let (status, body) = h
        .json(
            "PUT",
            &path("b"),
            &json!({ "sequence_token": first, "data": "lost" }),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["errcode"], "M_CONCURRENT_WRITE");

    let (_, read) = h.send("GET", &format!("{STABLE}/{id}"), "", &[]).await;
    assert_eq!(read["data"], "two");
    assert_eq!(read["sequence_token"], second);

    // A later write gets a token never seen before in this session.
    let (_, body) = h
        .json(
            "PUT",
            &path("c"),
            &json!({ "sequence_token": second, "data": "three" }),
        )
        .await;
    let third = body["sequence_token"].as_str().unwrap();
    assert!(third != first && third != second);
}

#[tokio::test]
async fn msc4388_unstable_prefix_spells_the_conflict_errcode() {
    let h = Harness::new();
    let (id, token) = h.create(UNSTABLE, "one").await;
    let path = format!("{UNSTABLE}/{id}/a");
    h.json(
        "PUT",
        &path,
        &json!({ "sequence_token": token, "data": "two" }),
    )
    .await;
    let (status, body) = h
        .json(
            "PUT",
            &format!("{UNSTABLE}/{id}/b"),
            &json!({ "sequence_token": token, "data": "late" }),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["errcode"], "IO_ELEMENT_MSC4388_CONCURRENT_WRITE");
}

#[tokio::test]
async fn msc4388_a_repeated_txn_id_replays_without_writing() {
    let h = Harness::new();
    let (id, token) = h.create(STABLE, "one").await;
    let path = format!("{STABLE}/{id}/txn1");
    let request = json!({ "sequence_token": token, "data": "two" });
    let (status, first) = h.json("PUT", &path, &request).await;
    assert_eq!(status, StatusCode::OK);

    // The other side writes in between, then the lost reply is retried.
    let next = first["sequence_token"].as_str().unwrap();
    h.json(
        "PUT",
        &format!("{STABLE}/{id}/txn2"),
        &json!({ "sequence_token": next, "data": "three" }),
    )
    .await;
    let (status, replay) = h.json("PUT", &path, &request).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(replay, first);
    let (_, read) = h.send("GET", &format!("{STABLE}/{id}"), "", &[]).await;
    assert_eq!(read["data"], "three");
}

#[tokio::test]
async fn msc4388_delete_ends_the_session() {
    let h = Harness::new();
    let (id, token) = h.create(STABLE, "x").await;
    let (status, _) = h.send("DELETE", &format!("{STABLE}/{id}"), "", &[]).await;
    assert_eq!(status, StatusCode::OK);
    for (method, path, body) in [
        ("GET", format!("{STABLE}/{id}"), String::new()),
        (
            "PUT",
            format!("{STABLE}/{id}/t"),
            json!({ "sequence_token": token, "data": "y" }).to_string(),
        ),
        ("DELETE", format!("{STABLE}/{id}"), String::new()),
    ] {
        let (status, body) = h
            .send(
                method,
                &path,
                &body,
                &[("content-type", "application/json")],
            )
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{method}");
        assert_eq!(body["errcode"], "M_NOT_FOUND");
    }
}

#[tokio::test(start_paused = true)]
async fn msc4388_a_session_expires() {
    let h = Harness::new();
    let (id, token) = h.create(STABLE, "x").await;
    tokio::time::advance(Duration::from_secs(119)).await;
    let (status, read) = h.send("GET", &format!("{STABLE}/{id}"), "", &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert!(read["expires_in_ms"].as_u64().unwrap() <= 1000);
    tokio::time::advance(Duration::from_secs(2)).await;
    let (status, _) = h.send("GET", &format!("{STABLE}/{id}"), "", &[]).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = h
        .json(
            "PUT",
            &format!("{STABLE}/{id}/t"),
            &json!({ "sequence_token": token, "data": "late" }),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn msc4388_the_4096_byte_cap_and_bad_bodies() {
    let h = Harness::new();
    let (status, body) = h
        .json("POST", STABLE, &json!({ "data": "x".repeat(4097) }))
        .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(body["errcode"], "M_TOO_LARGE");
    // Exactly the cap is fine, and so is a write at the cap.
    let (id, token) = h.create(STABLE, &"x".repeat(4096)).await;
    let (status, _) = h
        .json(
            "PUT",
            &format!("{STABLE}/{id}/t"),
            &json!({ "sequence_token": token, "data": "y".repeat(4097) }),
        )
        .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    let (status, body) = h.json("POST", STABLE, &json!({})).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["errcode"], "M_BAD_JSON");
}

#[tokio::test]
async fn msc4388_a_bad_access_token_is_an_error_not_anonymous() {
    let h = Harness::new();
    let headers = [
        ("authorization", "Bearer not-a-token"),
        ("content-type", "application/json"),
    ];
    let (status, body) = h
        .send(
            "POST",
            STABLE,
            &json!({ "data": "x" }).to_string(),
            &headers,
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["errcode"], "M_UNKNOWN_TOKEN");
    let (status, body) = h.send("GET", STABLE, "", &headers).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["errcode"], "M_UNKNOWN_TOKEN");
}

#[tokio::test]
async fn msc4388_session_capacity_evicts_the_oldest() {
    let h = Harness::new();
    let (first, _) = h.create(STABLE, "first").await;
    for _ in 0..100 {
        h.create(STABLE, "x").await;
    }
    let (status, _) = h.send("GET", &format!("{STABLE}/{first}"), "", &[]).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn msc4388_a_txn_id_is_at_most_255_bytes() {
    let h = Harness::new();
    let (id, token) = h.create(STABLE, "one").await;
    let request = json!({ "sequence_token": token, "data": "two" });
    // The session keeps the txnId of each write, so a long one is refused
    // before it is kept.
    let (status, body) = h
        .json(
            "PUT",
            &format!("{STABLE}/{id}/{}", "t".repeat(256)),
            &request,
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["errcode"], "M_INVALID_PARAM");
    let (_, read) = h.send("GET", &format!("{STABLE}/{id}"), "", &[]).await;
    assert_eq!(read["data"], "one", "a refused write changes nothing");
    // An id at the bound is fine, with the token the refusal did not spend.
    let (status, body) = h
        .json(
            "PUT",
            &format!("{STABLE}/{id}/{}", "t".repeat(255)),
            &request,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}
