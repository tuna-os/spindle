//! What hub mode saves and what it costs, in counts (#1278, ADR 0011).
//!
//! Hub mode puts a request in front of each participant's event, and in
//! return the room does not fork. This file runs one workload with hub mode
//! off, on, and on beside one server that does not speak it, and counts
//! both sides of that trade. `docs/benchmarks.md` publishes the counts:
//!
//! ```sh
//! cargo test -p spindle-server --features hub-mode --test hub_cost -- --nocapture
//! ```
//!
//! **The fork is made, not raced.** In each round every server sends one
//! event while the rig holds all `/send` transactions, so no server has
//! another's event when it builds its own. The servers send one after the
//! other and the hub sends first: every submission then finds a stale head
//! once, on any host. Then the transactions go, and the round ends when
//! every server has every event and no request is open.
//!
//! Nothing here reads a clock to judge a result.

#![cfg(feature = "hub-mode")]

#[path = "support/hub_rig.rs"]
mod hub_rig;

use std::time::Duration;

use hub_rig::{Node, Traffic, eventually};
use spindle_server::metrics::ForkCase;

const ROUNDS: usize = 3;

/// How long a participant waits for its hub. Every server here stays
/// connected, so a fallback must mean that the hub did not place the event,
/// never that the host was busy.
const SUBMIT_TIMEOUT_MS: u64 = 60_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Arm {
    Off,
    On,
    /// On, but the last server to join has it off.
    Mixed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Workload {
    Messages,
    /// Every event sets the room's topic: one state key, all competing.
    State,
}

/// What one arm did, summed over its servers, from the end of the set-up.
#[derive(Clone, Copy, Debug, Default)]
struct Counts {
    case_2: u64,
    case_3: u64,
    uncached: u64,
    /// Of the workload's events, each counted once.
    multi_parent: u64,
    fallbacks: u64,
    placed: u64,
    traffic: Traffic,
}

fn traffic(nodes: &[Node]) -> Traffic {
    nodes
        .iter()
        .map(Node::received)
        .fold(Traffic::default(), |sum, node| Traffic {
            sends: sum.sends + node.sends,
            submits: sum.submits + node.submits,
            others: sum.others + node.others,
            request_bytes: sum.request_bytes + node.request_bytes,
            answer_bytes: sum.answer_bytes + node.answer_bytes,
            open: sum.open + node.open,
        })
}

impl Counts {
    /// The servers' counters now; `multi_parent` is not a counter.
    fn read(nodes: &[Node]) -> Self {
        let mut counts = Self {
            traffic: traffic(nodes),
            ..Self::default()
        };
        for node in nodes {
            let metrics = &node.state.metrics;
            counts.case_2 += metrics.fork_case_count(ForkCase::StateUncontested);
            counts.case_3 += metrics.fork_case_count(ForkCase::StateContested);
            counts.uncached += metrics.state_res_counts().0;
            counts.fallbacks += metrics.hub().counts().fallbacks;
            counts.placed += metrics.hub().counts().submitted;
        }
        counts
    }

    fn since(self, before: Self) -> Self {
        Self {
            case_2: self.case_2 - before.case_2,
            case_3: self.case_3 - before.case_3,
            uncached: self.uncached - before.uncached,
            multi_parent: self.multi_parent,
            fallbacks: self.fallbacks - before.fallbacks,
            placed: self.placed - before.placed,
            traffic: Traffic {
                sends: self.traffic.sends - before.traffic.sends,
                submits: self.traffic.submits - before.traffic.submits,
                others: self.traffic.others - before.traffic.others,
                request_bytes: self.traffic.request_bytes - before.traffic.request_bytes,
                answer_bytes: self.traffic.answer_bytes - before.traffic.answer_bytes,
                open: self.traffic.open,
            },
        }
    }

    /// A row of the tables in `docs/benchmarks.md`.
    fn print(&self, servers: usize, workload: Workload, arm: Arm) {
        let traffic = self.traffic;
        println!(
            "| {servers} | {workload:?} | {arm:?} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} |",
            self.case_2,
            self.case_3,
            self.uncached,
            self.multi_parent,
            self.fallbacks,
            self.placed,
            traffic.submits,
            traffic.sends,
            traffic.others,
            traffic.requests(),
            traffic.request_bytes,
            traffic.answer_bytes,
        );
    }
}

/// Wait until no server is sending another anything. A background send can
/// start a little after the event that caused it, so the quiet must last.
async fn quiet(nodes: &[Node]) {
    let mut last = traffic(nodes);
    let mut unchanged = 0;
    assert!(
        eventually(120, async || {
            let now = traffic(nodes);
            unchanged = if now == last && now.open == 0 {
                unchanged + 1
            } else {
                0
            };
            last = now;
            unchanged >= 8
        })
        .await,
        "the servers stop sending: {last:?}"
    );
}

/// One room with a user on each server, and the users' tokens. Every arm
/// gets the same events, the `m.room.hub` included: with hub mode off it is
/// a state event like any other.
async fn room_on(nodes: &[Node]) -> (String, Vec<String>) {
    let (alice, _) = nodes[0].register("user0").await;
    let room = nodes[0].create_room(&alice).await;
    nodes[0].designate_hub(&alice, &room).await;
    let mut tokens = vec![alice];
    for (index, node) in nodes.iter().enumerate().skip(1) {
        let (token, user) = node.register(&format!("user{index}")).await;
        node.join(&token, &room, &nodes[0]).await;
        assert!(
            eventually(30, async || {
                !node.state.rooms.is_partial_state(&room)
                    && nodes[..=index].iter().all(|server| {
                        server
                            .state
                            .rooms
                            .joined_member_ids(&room)
                            .is_ok_and(|members| members.contains(&user))
                    })
            })
            .await,
            "{user}'s join reaches every server"
        );
        tokens.push(token);
    }
    quiet(nodes).await;
    (room, tokens)
}

async fn run(servers: usize, workload: Workload, arm: Arm) -> Counts {
    let mut nodes = Vec::new();
    for index in 0..servers {
        let hub_mode = match arm {
            Arm::Off => false,
            Arm::On => true,
            Arm::Mixed => index + 1 < servers,
        };
        nodes.push(Node::start_with(hub_mode, SUBMIT_TIMEOUT_MS).await);
    }
    let (room, tokens) = room_on(&nodes).await;

    let before = Counts::read(&nodes);
    let mut sent = Vec::new();
    for round in 0..ROUNDS {
        let earlier = sent.len();
        for node in &nodes {
            node.hold_sends(true);
        }
        for (index, (node, token)) in nodes.iter().zip(&tokens).enumerate() {
            let text = format!("round {round} server {index}");
            sent.push(match workload {
                Workload::Messages => node.say(token, &room, &text).await,
                Workload::State => node.set_topic(token, &room, &text).await,
            });
        }
        for node in &nodes {
            node.hold_sends(false);
        }
        assert!(
            eventually(120, async || {
                nodes
                    .iter()
                    .all(|node| sent[earlier..].iter().all(|id| node.holds(&room, id)))
            })
            .await,
            "every event of round {round} reaches every server"
        );
        quiet(&nodes).await;
    }
    let mut counts = Counts::read(&nodes).since(before);
    counts.multi_parent = sent
        .iter()
        .filter(|id| {
            nodes[0].pdu(&room, id)["prev_events"]
                .as_array()
                .is_some_and(|parents| parents.len() > 1)
        })
        .count() as u64;

    // The arms are comparable only if each one ends in agreement.
    let state = nodes[0].state_ids(&tokens[0], &room).await;
    for (node, token) in nodes.iter().zip(&tokens) {
        assert_eq!(node.state_ids(token, &room).await, state, "{}", node.name);
    }
    counts
}

/// One arm on a runtime of its own, so that its servers are gone, with
/// their background work, before the next arm starts.
fn measure(servers: usize, workload: Workload, arm: Arm) -> Counts {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let counts = runtime.block_on(run(servers, workload, arm));
    counts.print(servers, workload, arm);
    counts
}

/// The three arms on one workload, and ADR 0011's pass condition.
fn compare(servers: usize, workload: Workload) {
    let [off, on, mixed] =
        [Arm::Off, Arm::On, Arm::Mixed].map(|arm| measure(servers, workload, arm));
    let (servers, rounds) = (servers as u64, ROUNDS as u64);

    // Without the hub every round leaves one tip for each server, and every
    // event of the next round names them all.
    assert_eq!(off.multi_parent, servers * (rounds - 1), "{off:?}");
    assert_eq!(off.traffic.submits, 0, "{off:?}");
    if workload == Workload::State {
        assert!(off.case_3 > 0, "{off:?}");
        assert!(off.uncached > 0, "{off:?}");
    } else {
        // Forks of messages alone hold one state: nothing to contest.
        assert_eq!((off.case_3, off.uncached), (0, 0), "{off:?}");
    }

    // With every server in hub mode there is no fork, and no event left the
    // hub's path.
    assert_eq!(on.case_3, 0, "{on:?}");
    assert_eq!(on.uncached, 0, "{on:?}");
    assert_eq!(on.fallbacks, 0, "{on:?}");
    assert_eq!(on.multi_parent, 0, "{on:?}");
    // The price: each participant's event is submitted, refused once as
    // stale, and submitted again.
    assert_eq!(on.placed, (servers - 1) * rounds, "{on:?}");
    assert_eq!(on.traffic.submits, 2 * on.placed, "{on:?}");
    assert!(on.traffic.requests() > off.traffic.requests(), "{on:?}");
    assert!(
        on.traffic.request_bytes > off.traffic.request_bytes,
        "{on:?}"
    );

    // One server outside hub mode is enough to bring the forks back.
    assert!(mixed.multi_parent > 0, "{mixed:?}");
    assert_eq!(mixed.placed, (servers - 2) * rounds, "{mixed:?}");
}

#[test]
fn two_servers_messages() {
    compare(2, Workload::Messages);
}

#[test]
fn two_servers_competing_state() {
    compare(2, Workload::State);
}

#[test]
fn four_servers_messages() {
    compare(4, Workload::Messages);
}

#[test]
fn four_servers_competing_state() {
    compare(4, Workload::State);
}

#[test]
fn eight_servers_messages() {
    compare(8, Workload::Messages);
}

#[test]
fn eight_servers_competing_state() {
    compare(8, Workload::State);
}

#[tokio::test]
async fn held_sends_wait_while_hub_requests_go_through() {
    let nodes = [Node::start(true).await, Node::start(true).await];
    let (room, tokens) = room_on(&nodes).await;
    let [hub, participant] = &nodes;
    for node in &nodes {
        node.hold_sends(true);
    }

    let from_hub = hub.say(&tokens[0], &room, "held").await;
    // The transaction is at the proxy, so what follows is not just early.
    assert!(
        eventually(10, async || participant.received().open > 0).await,
        "the hub's transaction waits"
    );
    assert!(!participant.holds(&room, &from_hub));

    // The participant is behind; only the hub's answers can tell it so.
    let placed = participant.say(&tokens[1], &room, "submitted").await;
    let counts = participant.state.metrics.hub().counts();
    assert_eq!((counts.submitted, counts.fallbacks), (1, 0), "{counts:?}");
    assert!(hub.holds(&room, &placed), "the submission reached the hub");

    // With no submission to carry it, an event stays where it was sent.
    let after = hub.say(&tokens[0], &room, "still held").await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!participant.holds(&room, &after));

    let held = participant.received();
    for node in &nodes {
        node.hold_sends(false);
    }
    assert!(
        eventually(10, async || participant.holds(&room, &after)).await,
        "a released transaction arrives"
    );
    assert!(held.sends > 0, "{held:?}");
}
