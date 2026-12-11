//! A room summary that needs a peer spends a per-source budget, the way
//! an outbound directory lookup does. A room this server holds is a local
//! read and is never charged (the `federation_remote_hierarchy` and
//! `room_summary` suites cover that it still works).

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::Router;
use axum::extract::State;
use axum::routing::any;
use spindle_store::FjallStore;
use tempfile::TempDir;

/// A peer that answers nothing and counts every request it receives, so a
/// test can see how many federation requests one client call started.
async fn counting_peer() -> (String, Arc<AtomicUsize>) {
    let hits = Arc::new(AtomicUsize::new(0));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let name = format!("127.0.0.1:{}", listener.local_addr().unwrap().port());
    let app = Router::new()
        .fallback(any(|State(hits): State<Arc<AtomicUsize>>| async move {
            hits.fetch_add(1, Ordering::SeqCst);
            (axum::http::StatusCode::NOT_FOUND, "{}")
        }))
        .with_state(Arc::clone(&hits));
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (name, hits)
}

async fn start_spindle() -> (String, reqwest::Client, TempDir) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let name = format!("127.0.0.1:{}", listener.local_addr().unwrap().port());
    let dir = TempDir::new().unwrap();
    let store = Arc::new(FjallStore::open(dir.path()).unwrap());
    // Rate limiting on: this is what bounds the outbound work.
    let config = spindle_server::Config::parse(&format!(
        "[server]\nname = \"{name}\"\n[ratelimit]\nenabled = true\n\
         [federation]\ninsecure_http = true\nallow_internal = [\"127.0.0.0/8\"]\nretry_base_ms = 50\n",
    ))
    .unwrap();
    let app = spindle_server::app(config, store).expect("app builds");
    tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await
        .unwrap();
    });
    (name, reqwest::Client::new(), dir)
}

fn encode(value: &str) -> String {
    value
        .bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (b as char).to_string()
            }
            other => format!("%{other:02X}"),
        })
        .collect()
}

#[tokio::test]
async fn remote_summaries_spend_a_per_source_budget() {
    let (peer, hits) = counting_peer().await;
    let (a, client, _dir) = start_spindle().await;

    // Each call names a fresh room id, so the 120 s answer cache (keyed by
    // room) never spares the peer. No Authorization header.
    let call = |room: String| {
        let (client, a, peer) = (client.clone(), a.clone(), peer.clone());
        async move {
            client
                .get(format!(
                    "http://{a}/_matrix/client/v1/room_summary/{}?via={peer}",
                    encode(&room)
                ))
                .send()
                .await
                .unwrap()
                .status()
                .as_u16()
        }
    };

    let mut refused = 0;
    for n in 0..60 {
        if call(format!("!probe{n}:{a}")).await == 429 {
            refused += 1;
        }
    }
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    let reached = hits.load(Ordering::SeqCst);
    println!("60 calls: {refused} refused (429); peer reached {reached} times");

    // The budget is 30 a minute, so most of 60 fresh-room calls are
    // refused and the peer is reached far fewer than 60 times.
    assert!(
        refused >= 20,
        "the flood was bounded: only {refused} refused"
    );
    assert!(
        reached <= 35,
        "the peer was reached {reached} times, the budget did not hold"
    );
}
