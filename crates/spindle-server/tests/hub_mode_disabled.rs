//! With `[federation.hub]` off, a server carries no MSC3995 hub mode on the
//! wire (#22's first exit criterion: "feature-disabled builds contain no
//! unstable wire behavior").
//!
//! Covers two builds: one without `--features hub-mode`, where the code is
//! absent, and one with it and the setting off, where only the runtime
//! switch keeps it quiet. The full gate builds with `--all-features`, so a
//! file-level `cfg` for the first build alone kept these checks out of that
//! gate (#1281). `hub_mode.rs` covers the feature with the setting on. What
//! neither build may do:
//!
//! - serve any hub endpoint;
//! - put anything namespaced for hub mode into what it sends a peer, or act
//!   on an `org.spindle.msc3995.hub` event: in a room that has one, two such servers
//!   exchange ordinary events and nothing else, and an attestation EDU sent
//!   to one is dropped as the unknown EDU it is.
//!
//! A build without the feature must also refuse `[federation.hub] enabled =
//! true`, not quietly ignore it.

#[path = "support/hub_rig.rs"]
mod hub_rig;

use hub_rig::{Node, eventually};
use serde_json::json;
use spindle_server::metrics::{EduResult, EduType};

// There is no route-table test here any more. There was one: it read
// `routes::MOUNTED` and asserted no hub path was in it. But MOUNTED was
// a hand-kept subset of the router that never contained a hub path, so
// the test could not fail. The coverage gate now pins MOUNTED to the
// router itself (#930), and `surface.rs` holds every entry in the table
// to a minimal-config server like these, so a hub path in the table
// would fail there. What is left for this file is the behaviour: the
// request-level test below.

// A build with the feature can honour the switch, so it accepts this config.
#[cfg(not(feature = "hub-mode"))]
#[test]
fn a_config_that_turns_hub_mode_on_is_refused_rather_than_ignored() {
    let refused = spindle_server::Config::parse(
        "[server]\nname = \"example.org\"\n[federation.hub]\nenabled = true\n",
    )
    .expect_err("this build cannot honour the switch");
    assert!(refused.to_string().contains("hub-mode"), "{refused}");
}

#[test]
fn hub_mode_is_off_when_the_section_is_absent_or_says_so() {
    for section in ["", "[federation.hub]\nenabled = false\n"] {
        let config =
            spindle_server::Config::parse(&format!("[server]\nname = \"example.org\"\n{section}"))
                .expect("off is fine in every build");
        assert!(!config.federation.hub.enabled, "{section:?}");
    }
}

/// A build without the feature has no hub series to scrape.
#[cfg(not(feature = "hub-mode"))]
fn assert_no_hub_activity(scrape: &str) {
    assert!(
        !scrape.contains("spindle_hub"),
        "no hub series in this build"
    );
}

/// A build with the feature always renders the hub series, so what shows
/// that the switch is off is that none of them ever counted anything.
#[cfg(feature = "hub-mode")]
fn assert_no_hub_activity(scrape: &str) {
    let samples: Vec<&str> = scrape
        .lines()
        .filter(|line| line.starts_with("spindle_hub"))
        .collect();
    assert!(!samples.is_empty(), "this build renders the hub series");
    for sample in samples {
        assert!(sample.ends_with(" 0"), "hub mode is off: {sample}");
    }
}

#[tokio::test]
async fn no_hub_endpoint_answers_and_nothing_hub_shaped_crosses_the_wire() {
    let first = Node::start(false).await;
    let second = Node::start(false).await;

    for (method, path) in [
        (
            reqwest::Method::GET,
            "/_matrix/federation/unstable/org.spindle.msc3995/capabilities",
        ),
        (
            reqwest::Method::POST,
            "/_matrix/federation/unstable/org.spindle.msc3995/submit/!r:example.org",
        ),
    ] {
        let (status, body) = first.request(method, path, None, Some(&json!({}))).await;
        assert_eq!(status, 404, "{path}: {body}");
        assert_eq!(body["errcode"], "M_UNRECOGNIZED", "{path}: {body}");
    }
    let (status, keys) = first
        .request(reqwest::Method::GET, "/_matrix/key/v2/server", None, None)
        .await;
    assert_eq!(status, 200);
    assert!(!keys.to_string().contains("msc3995"), "{keys}");
    assert!(!keys.to_string().contains("linearized"), "{keys}");

    // A room with an `org.spindle.msc3995.hub` in it is an ordinary room here: the
    // event is just state, and both servers author their own events.
    let (alice, _) = first.register("alice").await;
    let room = first.create_room(&alice).await;
    first.designate_hub(&alice, &room).await;
    let (bob, bob_id) = second.register("bob").await;
    second.join(&bob, &room, &first).await;
    assert!(
        eventually(10, async || first
            .state
            .rooms
            .joined_member_ids(&room)
            .is_ok_and(|members| members.contains(&bob_id)))
        .await
    );
    let mut sent = Vec::new();
    for n in 0..3 {
        sent.push(second.say(&bob, &room, &format!("bob {n}")).await);
        sent.push(first.say(&alice, &room, &format!("alice {n}")).await);
    }
    assert!(
        eventually(10, async || sent
            .iter()
            .all(|id| first.holds(&room, id) && second.holds(&room, id)))
        .await,
        "ordinary federation delivers everything"
    );
    for id in &sent {
        for node in [&first, &second] {
            let pdu = node.pdu(&room, id).to_string();
            assert!(
                !pdu.contains("org.spindle") && !pdu.contains("hub_server"),
                "{pdu}"
            );
        }
    }
    for node in [&first, &second] {
        assert_no_hub_activity(&node.state.metrics.render());
        let unknown: u64 = EduResult::ALL
            .iter()
            .map(|result| {
                node.state
                    .metrics
                    .edu_received_count(EduType::Other, *result)
            })
            .sum();
        assert_eq!(unknown, 0, "{} was sent no unknown EDU", node.name);
    }

    // An attestation EDU from a peer that does speak hub mode is just an
    // EDU type this server does not know: counted, and dropped.
    let body = json!({
        "origin": first.name,
        "origin_server_ts": 0,
        "pdus": [],
        "edus": [{
            "edu_type": "org.spindle.msc3995.attestations",
            "content": { "room_id": room, "attestations": [] },
        }],
    });
    let (status, answer) = first
        .federation_put(&second, "/_matrix/federation/v1/send/attest", &body)
        .await;
    assert_eq!(status, 200, "{answer}");
    assert_eq!(
        second
            .state
            .metrics
            .edu_received_count(EduType::Other, EduResult::Unsupported),
        1
    );
}
