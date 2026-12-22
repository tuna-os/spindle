#!/usr/bin/env python3
"""Generate the coverage and feature dashboard from the route table.

The implemented column is *parsed out of the router*, not typed: an endpoint
appears here because `routes.rs` registers it, so the dashboard cannot claim
a surface the server does not serve. What still needs human judgement — which
endpoints are in scope but missing, and where each milestone stands — lives
in the curated tables below, where a pull request reviews it like any other
claim. A CI gate regenerates this file and fails on drift, so the published
page and the code move together or not at all.

Usage:
    scripts/coverage-dashboard.py                 # rewrite docs/dashboard.md
    scripts/coverage-dashboard.py --check         # fail if docs/dashboard.md is stale
    scripts/coverage-dashboard.py --html out.html # also render the page form
"""

from __future__ import annotations

import argparse
import html
import pathlib
import re
import sys

import sitetheme

REPO = pathlib.Path(__file__).resolve().parent.parent
ROUTES = REPO / "crates" / "spindle-server" / "src" / "routes.rs"
DASHBOARD = REPO / "docs" / "dashboard.md"

# ---------------------------------------------------------------------------
# Curated: milestone standing. Statuses are claims, and claims get reviewed —
# that is why they live in a script a pull request diffs rather than in prose
# nobody re-reads. Issue numbers refer to tuna-os/spindle.
MILESTONES = [
    ("M0", "Prove the core", "**Done**",
     "Fork resolution vs ruma-state-res and HAMT-vs-im benchmarks published on the "
     "[benchmark site](https://tuna-os.github.io/spindle/); durability and recovery "
     "covered by restart and torn-write tests."),
    ("M1", "Usable local homeserver", "**Done**",
     "Full local CS-API surface with classic `/sync`; leftovers tracked on #7 "
     "(room upgrade, spaces, search, OpenAPI validation, Element Web rig). "
     "Benchmarked vs Synapse and Continuwuity — see docs/benchmarks.md."),
    ("M2", "Modern encrypted clients", "**Done**",
     "Media + thumbnails (#99, #104), Simplified Sliding Sync (#105) with the "
     "to-device, E2EE, account-data, receipts and typing extensions Element X "
     "reads everything but timelines through, E2EE "
     "transport (#106), fallback keys + device lists (#107), key backup + "
     "cross-signing (#108), URL previews (#109), S3 media backend (#110). "
     "Close-out benchmark: four-way vs Synapse, Continuwuity and Tuwunel "
     "(built from source) — 60 of 63 cells won; the one real loss became "
     "#113's unread-index fix (11.79 ms → 1.00 ms); the three residual cells "
     "are within measured noise. See docs/benchmarks.md and the comparisons "
     "page. Element X client-gate coverage (#112) protects 49 "
     "matrix-rust-sdk tests in `contrib/rust-sdk/allowlist.txt`; MSC4268 "
     "shared history and MSC4108 QR-code login stay deferred."),
    ("M3", "Ordinary Matrix federation", "In progress",
     "The identity, transport, join, state, history, catch-up and fork-rig "
     "tracks are complete (#14–#16). Synapse interoperability runs nightly "
     "in both directions, and `federation_fork.rs` checks stale, disjoint, "
     "contested and partition-and-heal forks through real federation. The "
     "intermittent restricted-room join in #342 is fixed (#641), and its "
     "faithful local sequence is a permanent regression test."),
    ("M4", "Ecosystem integration", "**Done**",
     "Delegated MAS/OIDC authentication and the built-in OIDC provider are "
     "complete (#17). The application-service surface is complete (#18), "
     "with matrix-hookshot and the mautrix-go harness running in scheduled "
     "CI. Evidence and operator guidance live under `docs/evidence/` and "
     "`docs/delegated-auth.md`."),
    ("M5", "Production lifecycle", "In progress",
     "#83's admin API is served: 20 endpoints under `/_spindle/admin/v1`, "
     "each also mounted at `/_synapse/admin/v1` for existing tooling — users, "
     "rooms, state-at, purge_history, room deletion, make_room_admin, event "
     "reports and the "
     "audit log. #166's observability landed too: a `/metrics` exposition on "
     "its own listener with the fork-case counter, append and HTTP "
     "histograms. #21 has its counting performance gate (`read_budget.rs`, "
     "#177), which asserts flat-in-membership rather than timing on CI. "
     "#20 is three-quarters done and split: `spindle backup`, `restore` and "
     "`verify-media` are served, and #230 added versioned schema migrations "
     "whose guarantees — chaining, the no-path refusal, dry runs writing "
     "nothing, and the marker never landing ahead of the data — are proven "
     "against synthetic tables; the real migration table is deliberately "
     "empty because no schema change has yet needed a data rewrite, and "
     "`docs/lifecycle.md` says so rather than implying otherwise. The "
     "Synapse importer (#240) is served behind the `synapse-import` cargo "
     "feature: `spindle import-synapse` reads a Synapse PostgreSQL "
     "database, and the migration workspace and the ESS/Kubernetes driver "
     "(`docs/migration-workspace.md`, `docs/ess-kubernetes-driver.md`) "
     "carried the reilly.asia cutover (#563). The release artifacts carry "
     "the feature (#826). `backups.rs` is M2's "
     "E2EE key backup and not this. #42's parity gate vs Synapse and "
     "Tuwunel is built and closed; the weekly benchmark sitting runs it, so "
     "a regression turns that run red."),
    ("M6", "Optional differentiators", "In progress",
     "#22 hub mode is built behind the off-by-default `hub-mode` cargo "
     "feature and `[federation.hub] enabled`: `hub_mode.rs` and the "
     "Complement `hub_mode_test.go` job check compare-and-append ordering, "
     "attested checkpoints and backup failover between Spindle peers. "
     "Release builds do not have the feature. #23 MLS is a recorded no-go "
     "(`docs/mls.md`)."),
    ("M7", "MatrixRTC", "In progress",
     "#36's delayed events (MSC4140) are served, which no other Rust homeserver has — Tuwunel's compliance table records the endpoints as unimplemented despite having the Ruma types. All four endpoints, authorisation at *fire* time rather than schedule time, survival across a restart, and both caps configurable with a zero refused at startup rather than silently disabling the mechanism. `restart` is the hot path and costs no writes: it moves an in-memory deadline and lets the fire loop settle the row when it reaches it, so the write rate follows how much is happening rather than how many people are on calls. The trade-off is recorded rather than implied — a crash loses the bumps and a delay fires early, never late, which is the direction a dead-man's switch should fail in. MSC4309 reports finished delays on `/sync` under the unstable name, capped per user and evicted oldest-first. #36's three benchmarks are collected and published (docs/benchmarks.md): `restart` is flat from 10 to 1,000 live delays and writes nothing, firing jitter is set by the tick rather than by the size, and the third — the reload at 10k — found the fire loop reading every pending row on every idle tick (#348, fixed in #350: 3.12 ms to 854 ns at ten thousand pending, flat where it was linear). The comparison against Synapse with MSC4140 enabled is done on #42's rig (scripts/delayed-events-benchmark.py, Synapse 1.160 on Postgres, same host): `restart` is flat at ~0.3 ms from 10 to 1,000 live delays against Synapse's 2.8-5.6 ms, and at a thousand Spindle lands every leave within a third of a second while Synapse had delivered 382 of 1,000 two minutes after the last deadline. Its first sitting lost -- delays landed 504 ms late at the median against Synapse's 59 -- because the fire loop was deployed with a one-second tick where the benchmarks described 100 ms; it ticks at 100 ms now, and Synapse's per-delay timers still keep a tighter p99 at ten and a hundred, which docs/benchmarks.md records as the loss it is. #37 is served too: MatrixRTC transport discovery (MSC4143) on both the stable and the unstable path, and the same backends named unauthenticated in `.well-known` — one renderer behind both, because a client reads well-known before it has a token and the endpoint after it, and a deployment whose two answers disagree is one where a call works or does not depending on which the client believed. A server with no backend answers an empty list rather than a 404: the endpoint's presence is the claim to implement the MSC, and the list is what it currently has. MSC4158 needed nothing separate — it was folded into MSC4143 and closed, so the well-known key is `org.matrix.msc4143.rtc_foci`. #39's server half is served: pushers are driven — a delivery loop walks the stream, asks every reader's rules, and posts the spec's notification body to the gateway each device registered, with the gateway address vetted like a preview's and a `rejected` pushkey forgotten. MSC4075 in its current form defines no push rule of its own: a ring is routed by `m.mentions`, so the default mention rules are what make a fresh account's phone ring, at high priority, and an MSC4310 decline carries no mention and pushes nobody. The ring has a budget of its own (`[ratelimit] rings_per_minute`, ten by default), because it is the one event that makes every phone in a room sound and no other send is limited at all. The ring dispatch latency benchmark (`--bench ring_latency`) is published in docs/benchmarks.md: the first phone rings within the push loop's 100 ms tick up to a hundred members and within a quarter second at a thousand, and the last within one gateway round-trip per member, which is what one gateway URL serving every device costs. Its first run found the loop compiling every rule's glob per reader per event, and a per-gateway queue cap one ring in a large room could fill; both are fixed and written up there. #40's server half is served, and it is smaller than the issue supposed: MatrixRTC membership is room state and to-device traffic, and both were already carried. What the server owed was what the reference clients rely on to get a call off the ground. `power_level_content_override` on `/createRoom` is honoured -- Element X names `org.matrix.msc3401.call.member` at 0 on every room it creates, because a fresh room's `state_default` of 50 otherwise keeps every ordinary member out of the call -- and `trusted_private_chat` gives the invitee the creator's power, as a `users` entry before v12 and as an additional creator (MSC4289) from it, which is what lets a DM call be answered. The state-key rule is the spec's own, run by ruma: a key starting with `@` belongs to that user, which is exactly why Element Call's per-device key starts with `_` -- and the server invents no owner for that key, since MSC3757 (which would have) is closed and MSC4354 is where the problem is being solved. The lifecycle is pinned end to end in the order Element Call drives it: the delayed leave is scheduled *before* the join and survives it, heartbeats keep the membership, silence fires the leave, everyone else sees it on `/sync`, and the scheduler reads it back under MSC4309. To-device signalling (MSC3401) needed nothing: a burst of call invites rides the per-device stream in order and the room's own timeline arrives beside it. MSC4354 sticky events, which MSC4143 now makes `m.rtc.member`, are served: `org.matrix.msc4354.sticky_duration_ms` on `/send` and `/state` (and on a delayed send, so the pair Element Call drives works together), the `msc4354_sticky` key on the PDU outside the redaction algorithm and capped at the hour the MSC allows, expiry from the earlier of the event's own timestamp and its arrival so a peer cannot stretch it, an index keyed by expiry so what has lapsed is a bounded prefix, and the `msc4354_sticky` section of `/sync` -- everything unexpired on an initial sync or a join, only what is new since the token otherwise, never an event the timeline beside it already carries, each stamped with the time it has left. Across federation a sticky event rides `/send` like any PDU, and a server that joins later gets the room's unexpired ones both pushed through the outbox, as the MSC says, and carried in the `send_join` response, because a Spindle seeds the join response and backfills nothing, so a pushed event older than what it knows would have no predecessor to hang on. `crates/spindle-server/tests/sticky_events.rs` pins all of it, the three-server case included. #40's 5/20/100-participant churn benchmarks are published (`--bench call_churn`): a hundred-party join is in everyone's call in 180 ms and its 9,900 key messages delivered in 282 ms, churn writes stay at 4.7 ms p50 under everyone's heartbeat, and the finding is that a timeline message sent into the key burst arrives in 193 ms against 16 ms idle -- delayed by the shared sync responses, not stalled. #38 is served on both of its halves, and ADR 0004 records the decision between them. The homeserver's half of LiveKit authorisation is the OpenID round trip: `/openid/request_token` mints a short-lived credential that opens nothing on this server, and the federation `/openid/userinfo` redeems it -- with the user's ID while it lives, with `M_UNKNOWN_TOKEN` once it has expired, and the two refusals indistinguishable from a forged one. Tokens are keyed by expiry, the way delayed events are keyed by deadline, so every mint sweeps what has expired in a bounded read and the keyspace never needs a loop of its own. That is everything `lk-jwt-service` needs, and the external path is what `[rtc] foci` advertises. The other half is the built-in JWT service behind `[rtc.livekit]`, off by default: it serves `lk-jwt-service`'s own `/sfu/get` contract at `/_spindle/rtc/livekit`, so Element Call cannot tell which minter it reached, and mints only for a room the user is joined to *at that moment* -- the one check the external service has no state to make, and a single membership-index read here. A user who has left is refused; an invited one is refused; a room that does not exist is refused identically. The window is fifteen minutes by default and exactly `token_ttl_seconds` wide, the secret is LiveKit's and not the signing key, minting is rate limited per user (the first authenticated rates this server enforces, docs/rate-limits.md), and `roomCreate` is withheld because in LiveKit it is also `roomDelete`. What a stateless token cannot do is be revoked when its holder leaves, and docs/matrix-rtc.md says so in those words rather than implying a guarantee the mechanism cannot make; it also lays out both deployments end to end. #269's rig is on main (contrib/element-call): Element Call's own Playwright stack, upstream and pinned, with Spindle in both of Synapse's seats through a compose override, and a ratchet over their specs in the shape of the Complement one (scripts/element-call-check.py), run nightly and on demand. Thirteen of their specs pass and are protected: the landing page and sign-up; a guest creating a call, sharing the link and a second guest joining with video tiles on both sides; create-call with a clean leave; the JWT error paths; the two SFU-reconnect specs; and spa-call-sticky, which is MatrixRTC 2.0 -- this server's sticky events driven by the real client -- including the rejoin after an improper leave that is the kill scenario #41 names. That is LiveKit, lk-jwt-service and this server composing in a real browser, which is the composition #41 says no unit test reaches. The widget and restricted-SFU specs register users through Synapse's admin API with a shared secret, which this server does not serve, and stay out of scope. What #41 owed beyond upstream's suite is now driven by Spindle's own specs in the same rig (contrib/element-call/specs/) and protected: ringing and decline through Element Web's widget (upstream's voice-call-dm, promoted after passing nightly), a ring the caller abandons, five-party churn with a participant killed mid-call, a homeserver restart mid-call in both membership modes (the call survives and a later crash still expires -- which needed graceful shutdown to keep restarted deadlines, or every live call's leave fired the moment the server came back), and a federated call across the rig's two Spindles in both modes: twenty-two of twenty-two in run 37853447544. Spec drift since: MSC4140 merged on 2026-10-06 and is served in its merged shape beside the unstable one; MSC4075 now carries its own ring push rules, served and merged into rulesets stored before they existed; MSC4310 is folded into MSC4075; and lk-jwt-service 0.7+ runs as the homeserver's sidecar through MSC4502 (`is_joined`) and MSC4512 (request proxying, `fed_proxy`), both served (docs/matrix-rtc.md option C). And the call with no SFU at all, which a mesh with no uplink has to make: Element Call's frozen full-mesh branch, the peer-to-peer client, meets in a call against this server with media on a host-to-host candidate pair, on one Spindle and then across the mesh seam with the creator on a Neutrino node (contrib/element-call-full-mesh, docs/p2p-calls.md). This server needed one thing for it, the deprecated r0 API prefix a 2023 matrix-js-sdk still asks for, now served as v3; the node needed contrib/neutrino/0003-browser-clients.patch to be a browser's homeserver at all."),
]

# ---------------------------------------------------------------------------
# Curated: what each area still owes. An endpoint listed here is *in scope*
# for the roadmap and absent from the router; endpoints that are neither
# implemented nor listed are out of scope (deprecated surfaces, bundled
# services the roadmap explicitly refuses). Keep entries tuple-of-(method,
# path, note); the generator cross-checks every entry against the router and
# fails if one has since been implemented, so this list can only rot loudly.
PLANNED = {
    "Accounts, devices & auth": [
    ],
    "Profiles & presence": [
    ],
    "Rooms & membership": [
    ],
    "Timeline, messaging & search": [],
    "Sync": [],
    "Account data, filters & push": [
    ],
    "End-to-end encryption": [],
    "Media": [],
    "Server, discovery & operations": [],
    # Federated invites came out of this list, not because the gap was
    # waived but because #15 shipped it — `federation_invite` has been
    # routed all along, and only the placeholder spelling
    # (`{roomId}` here against `{room_id}` in the router) kept the
    # stale-entry check from saying so.
    "Federation": [],
    "VoIP & MatrixRTC": [
    ],
}

# How implemented paths are grouped. First match wins, so more specific
# prefixes come first.
AREA_RULES = [
    # Widening the parser to follow the router's merges (admin, MAS, OIDC)
    # put 73 of 154 endpoints into the catch-all, which is not a breakdown --
    # it is a pile. These four areas are the milestones those endpoints
    # belong to, so the page shows M4's and M5's surfaces as their own rows
    # instead of burying them under "server and operations".
    ("Admin & moderation", ("/_spindle/admin/", "/_synapse/admin/")),
    ("Delegated auth & OIDC", (
        "/_synapse/mas/",
        "/_matrix/client/v1/auth_metadata",
        "/_matrix/client/unstable/org.matrix.msc2965/",
        "/.well-known/openid-configuration",
        "/_matrix/client/unstable/org.matrix.msc2964/",
        "/oauth2/",
        "/_spindle/oidc/",
    )),
    ("Appservices", (
        "/_matrix/app/",
        "/_matrix/client/v1/appservice/",
        "/_matrix/client/v3/thirdparty/",
    )),
    # M7's own surface. These fell into the catch-all (the `/voip/` and
    # `/rtc/` routes) or into "Account data" by the `/user/` prefix (the
    # OpenID mint), so the milestone's area read "0 implemented" while its
    # endpoints were served under other headings. The OpenID pair is here
    # rather than under auth because a call is what a client mints one for:
    # it is the credential the LiveKit JWT service redeems.
    ("VoIP & MatrixRTC", (
        "/_matrix/client/v3/voip/",
        "/_matrix/client/v1/rtc/",
        "/_matrix/client/unstable/org.matrix.msc4143/",
        "/_matrix/client/unstable/org.matrix.msc4140/",
        "/_matrix/client/v3/user/{user_id}/openid/",
        "/_matrix/federation/v1/openid/",
        "/_spindle/rtc/",
    )),
    ("Key backup", ("/_matrix/client/v3/room_keys/",)),
    ("Federation", ("/_matrix/federation/",)),
    ("End-to-end encryption", ("/_matrix/client/v3/keys/", "/_matrix/client/v3/sendToDevice/")),
    ("Sync", ("/_matrix/client/v3/sync", "/_matrix/client/unstable/org.matrix.simplified_msc3575/sync")),
    ("Account data, filters & push", ("/_matrix/client/v3/user/", "/_matrix/client/v3/pushrules/")),
    ("Media", ("/_matrix/client/v1/media/", "/_matrix/media/v3/", "/_matrix/client/v1/media/config")),
    ("Timeline, messaging & search", (
        "/_matrix/client/v3/search",
        "/_matrix/client/v3/notifications",
        "/_matrix/client/v3/rooms/{room_id}/messages",
        "/_matrix/client/v3/rooms/{room_id}/context/",
        "/_matrix/client/v3/rooms/{room_id}/event/",
        "/_matrix/client/v3/rooms/{room_id}/send/",
        "/_matrix/client/v3/rooms/{room_id}/redact/",
        "/_matrix/client/v1/rooms/{room_id}/relations/",
        "/_matrix/client/v3/rooms/{room_id}/receipt/",
        "/_matrix/client/v3/rooms/{room_id}/read_markers",
        "/_matrix/client/v3/rooms/{room_id}/typing/",
    )),
    ("Rooms & membership", (
        "/_matrix/client/v3/createRoom",
        "/_matrix/client/v3/rooms/",
        "/_matrix/client/v3/join/",
        "/_matrix/client/v3/knock/",
        "/_matrix/client/v3/joined_rooms",
        "/_matrix/client/v3/directory/",
        "/_matrix/client/v1/room_summary/",
        "/_matrix/client/unstable/im.nheko.summary/",
    )),
    # `profile/` had no rule at all, so three served endpoints fell into the
    # catch-all and "Profiles & presence" drew a 0%% bar next to its one
    # planned entry -- an area reading as untouched while three quarters of
    # it shipped.
    ("Profiles & presence", (
        "/_matrix/client/v3/profile/",
        "/_matrix/client/v3/presence/",
    )),
    ("Accounts, devices & auth", (
        "/_matrix/client/v3/register",
        "/_matrix/client/v3/login",
        "/_matrix/client/v3/logout",
        "/_matrix/client/v3/refresh",
        "/_matrix/client/v3/account/",
        "/_matrix/client/v3/devices",
        "/_matrix/client/v3/delete_devices",
    )),
    ("Server, discovery & operations", (
        "/_matrix/client/versions",
        "/_matrix/client/v3/capabilities",
        "/.well-known/",
        "/_matrix/key/",
        "/health",
        "/ready",
    )),
]


# Paths the router registers but a server on the minimal configuration
# does not answer. Each sits behind a config switch: its GET handler
# answers 404 M_UNRECOGNIZED until the switch is on, so
# `routes::MOUNTED` cannot claim them — `tests/surface.rs` holds every
# entry in that table to a bare GET on a minimal-config server. (A
# POST-only path behind the same switch is in the table, not here: a
# bare GET gets a 405 from the router, which is an answer. The LiveKit
# minter paths in the table are the standing example.) This is the one
# part of the served surface that lives outside the table, and
# `check_mounted` holds it to the router as strictly as PLANNED above —
# a served path on neither list fails the gate, and so does an entry
# here that the router stops serving.
MOUNTED_EXCLUSIONS = {
    # The built-in OIDC provider's own surface: its discovery document,
    # the authorize page and the account pages a browser is sent to. Off
    # unless `[auth] builtin_oidc = true`.
    "/.well-known/openid-configuration": "[auth] builtin_oidc",
    "/account": "[auth] builtin_oidc",
    "/account/": "[auth] builtin_oidc",
    "/account/login": "[auth] builtin_oidc",
    "/account/recover": "[auth] builtin_oidc",
    "/oauth2/authorize": "[auth] builtin_oidc",
    "/oauth2/device": "[auth] builtin_oidc",
    "/oauth2/register": "[auth] builtin_oidc",
    # The provider's mail flows: they need `[email]` on top of the
    # provider itself.
    "/account/3pid/validate": "[email]",
    "/account/emails/verify": "[email]",
    "/account/password/forgot": "[email]",
    "/account/password/reset": "[email]",
    # MSC2965 auth metadata: served when the provider is built in or when
    # `[auth.delegated]` names one; with neither there is no metadata to
    # publish.
    "/_matrix/client/v1/auth_metadata": "[auth] builtin_oidc or [auth.delegated]",
    "/_matrix/client/unstable/org.matrix.msc2965/auth_metadata":
        "[auth] builtin_oidc or [auth.delegated]",
    # Sign-in through an upstream provider: nothing answers until
    # `[[auth.upstream_oidc]]` configures one.
    "/_matrix/client/v3/login/sso/redirect": "[[auth.upstream_oidc]]",
    "/_matrix/client/v3/login/sso/redirect/{idp_id}": "[[auth.upstream_oidc]]",
    "/upstream/authorize/{id}": "[[auth.upstream_oidc]]",
    "/upstream/callback/{id}": "[[auth.upstream_oidc]]",
}


def mounted_paths() -> list[str]:
    """The paths `routes::MOUNTED` names, read out of `routes.rs`.

    The table is a string literal in the file the router is built in, so
    reading it back is a parse, not a second copy of the list.
    """
    source = ROUTES.read_text()
    block = source.split("pub const MOUNTED", 1)[1].split("];", 1)[0]
    return re.findall(r'"([^"]+)"', block)


def check_mounted() -> None:
    """Fail if the router serves a path `routes::MOUNTED` does not name.

    `tests/surface.rs` holds the other direction at runtime — every path
    in the table must answer on a minimal-config server — but a test
    cannot check this direction: the table is all it can see. So the
    missing half lives here, beside the parser that already reads the
    router for the dashboard. Until it did, the table named 62 of the
    paths the router serves and the checks that trust it covered only
    those (#930).
    """
    served = {path for path, _ in parse_routes()}
    mounted = set(mounted_paths())
    excluded = set(MOUNTED_EXCLUSIONS)
    both = sorted(mounted & excluded)
    if both:
        raise SystemExit(
            "coverage-dashboard: these paths are in both routes::MOUNTED "
            "and MOUNTED_EXCLUSIONS; a path belongs on exactly one list:\n"
            + "\n".join(f"  {path}" for path in both)
        )
    stale = sorted(excluded - served)
    if stale:
        raise SystemExit(
            "coverage-dashboard: MOUNTED_EXCLUSIONS names paths the router "
            "does not serve; remove them:\n"
            + "\n".join(f"  {path}" for path in stale)
        )
    missing = sorted(served - mounted - excluded)
    if missing:
        raise SystemExit(
            "coverage-dashboard: the router serves paths that "
            "routes::MOUNTED does not name. Add each to MOUNTED in "
            "crates/spindle-server/src/routes.rs, or — only if a config "
            "switch gates it — to MOUNTED_EXCLUSIONS in this script, with "
            "the switch as its reason:\n"
            + "\n".join(f"  {path}" for path in missing)
        )


def route_sources() -> list[pathlib.Path]:
    """Every file that contributes routes to the merged router.

    `routes.rs` is not the whole router. It ends by merging sibling modules
    that register their own:

        .merge(crate::mas::routes())
        .merge(crate::admin::routes())

    Reading only `routes.rs` missed 35 of 136 endpoints -- the entire admin
    API, the whole MAS surface, and the built-in OIDC provider. On a page
    whose premise is that the implemented column is parsed rather than
    typed, so it "cannot claim a surface the server does not serve",
    failing to show a surface it *does* serve is the same misrepresentation
    pointed the other way -- and worse here, because the page exists to say
    what is left to build.

    Derived from the merge calls rather than hand-listed, for the same
    reason `areas()` is: a hand-list is a second place to forget.

    `main.rs` is deliberately excluded. Its one `.route` is the `/metrics`
    exposition, which runs on its own listener (`[metrics] bind`) and is not
    part of the client-server surface this page inventories.
    """
    source = ROUTES.read_text()
    files = [ROUTES]
    for match in re.finditer(r"\.merge\(crate::(\w+)::routes\(", source):
        # A merge behind a Cargo feature (`hub-mode`'s, #22) is not in the
        # default build, which is the server this page inventories.
        if "#[cfg(feature" in source[max(0, match.start() - 400) : match.start()]:
            continue
        module = match.group(1)
        path = ROUTES.parent / f"{module}.rs"
        if not path.exists():
            # A module can be a directory with a `mod.rs` instead of a
            # sibling file — `hub/` is the one today. The fallback matters
            # even though hub's merge is feature-gated and skipped above:
            # if that gate ever comes off, this parser is what makes the
            # checks see hub's routes and demand they be accounted for,
            # rather than skipping the module in silence (#930).
            path = ROUTES.parent / module / "mod.rs"
        if not path.exists():
            raise SystemExit(
                f"coverage-dashboard: routes.rs merges crate::{module}::routes() "
                f"but neither {module}.rs nor {module}/mod.rs exists"
            )
        if path not in files:
            files.append(path)
    return files


def parse_routes() -> list[tuple[str, list[str]]]:
    """Every `.route("path", …)` the merged router registers.

    A balanced-paren scan rather than a one-line regex, because a third of
    the registrations chain methods (`get(x).put(y)`) across lines and a
    regex that stops at the first method under-reports the surface.
    """
    routes = []
    for source_file in route_sources():
        routes.extend(_routes_in(source_file.read_text()))

    # Nothing may reach the page with an unexpanded interpolation in it. A
    # path like `{prefix}/users` is not an endpoint; publishing one would be
    # worse than the undercount this parser was widened to fix, because it
    # reads as a real route until someone tries it.
    for path, _ in routes:
        if "{prefix}" in path or path.startswith("{"):
            raise SystemExit(
                f"coverage-dashboard: {path!r} still holds an unexpanded "
                "format argument; teach `_prefixes_in` how that router is built"
            )
    return sorted(routes)


def _prefixes_in(source: str) -> list[str]:
    """The literal path prefixes a file applies its route group under.

    `admin.rs` builds one group of routes from a `format!("{prefix}/…")`
    template and mounts it twice --

        group("/_spindle/admin/v1").merge(group("/_synapse/admin/v1"))

    -- because the `/_synapse/admin/v1` alias is what existing tooling
    drives. Reading the template literally yields nine `{prefix}/…`
    non-paths instead of eighteen real ones, so the interpolation has to be
    resolved rather than printed.

    Returns an empty list for the ordinary case, where paths are literals.
    """
    closure = re.search(r"let\s+(\w+)\s*=\s*\|\s*\w+\s*:\s*&str\s*\|", source)
    if not closure:
        return []
    calls = re.findall(rf"\b{closure.group(1)}\(\s*\"(/[^\"]*)\"\s*\)", source)
    return list(dict.fromkeys(calls))


def _routes_in(source: str) -> list[tuple[str, list[str]]]:
    """The `.route(…)` registrations in one file's text.

    A templated path is emitted once per prefix the file mounts the group
    under, because that is how many endpoints the router ends up serving.
    """
    prefixes = _prefixes_in(source)
    routes = []
    index = 0
    while True:
        index = source.find(".route(", index)
        if index < 0:
            break
        depth, end = 0, index + len(".route(") - 1
        while True:
            if source[end] == "(":
                depth += 1
            elif source[end] == ")":
                depth -= 1
                if depth == 0:
                    break
            end += 1
        call = source[index : end + 1]
        path = re.search(r'"([^"]+)"', call).group(1)
        methods = [m.upper() for m in re.findall(r"\b(get|post|put|delete|patch)\(", call)]
        if "{prefix}" in path and prefixes:
            # Inside a `format!` a literal brace is doubled, so the path
            # parameters in the template read `{{room_id}}`. Undo that, or
            # every templated route is published with braces the router
            # never had.
            path = path.replace("{{", "{").replace("}}", "}")
            for prefix in prefixes:
                routes.append((path.replace("{prefix}", prefix), methods))
        else:
            routes.append((path, methods))
        index = end
    return routes


def _shape(path: str) -> str:
    """A path with its parameter names erased.

    `/rooms/{room_id}/state` and `/rooms/{roomId}/state` are the same
    endpoint; only the placeholder spelling differs, and the spec and this
    router disagree about it in places. Comparing shapes rather than strings
    is what makes the stale-gap check actually catch a stale gap.
    """
    return re.sub(r"\{[^}]*\}", "{}", path)


def area_of(path: str) -> str:
    for area, prefixes in AREA_RULES:
        if any(path.startswith(prefix) for prefix in prefixes):
            return area
    return "Server, discovery & operations"


def survey() -> tuple[list[tuple[str, list[str]]], dict[str, list[tuple[str, list[str]]]]]:
    """The routes the server serves, and the same grouped by area.

    Shared by the markdown and the HTML so the published page and the
    committed file cannot describe different surfaces — the whole reason the
    implemented column is parsed rather than typed.
    """
    routes = parse_routes()
    implemented: dict[str, list[tuple[str, list[str]]]] = {}
    for path, methods in routes:
        implemented.setdefault(area_of(path), []).append((path, methods))

    # A planned entry that the router now serves is stale curation; refuse to
    # publish it. Silently dropping it instead would let the list rot quietly.
    #
    # Compared with parameter *names* erased, because that guarantee already
    # failed once on spelling alone: the router registers
    # `/_matrix/federation/v2/invite/{room_id}/{event_id}` and this list said
    # `{roomId}/{eventId}`, so an endpoint #15 had shipped went on being
    # published as a known gap. A list that "can only rot loudly" must not be
    # defeated by camelCase.
    served = {
        (method, _shape(path)) for path, methods in routes for method in methods
    }
    for area, entries in PLANNED.items():
        for method, path, _ in entries:
            if (method, _shape(path)) in served:
                raise SystemExit(
                    f"coverage-dashboard: PLANNED lists {method} {path} "
                    f"({area}) but the router serves it — remove the entry"
                )
    return routes, implemented


def areas() -> list[str]:
    """Every area, in the order the page presents them.

    Derived from both tables rather than hand-listed. It was hand-listed --
    `AREA_RULES` plus a literal `"VoIP & MatrixRTC"` -- and the cost of that
    was `Profiles & presence`, which exists only in `PLANNED` and so was
    never rendered at all. Its one endpoint counted toward the headline gap
    total and appeared in none of the lists below it, which is the specific
    failure a coverage page must not have: a gap it knows about and does not
    show.
    """
    ordered = [area for area, _ in AREA_RULES]
    for area in PLANNED:
        if area not in ordered:
            ordered.append(area)
    return ordered


def build_markdown() -> str:
    routes, implemented = survey()

    lines = [
        "# Spindle dashboard",
        "",
        "<!-- GENERATED by scripts/coverage-dashboard.py — edit the script, not this file. -->",
        "<!-- CI regenerates this and fails on drift, so what you read matches main. -->",
        "",
        "The **implemented** counts below are parsed out of the router at",
        "generation time: an endpoint is listed because `routes.rs` registers",
        "it. The **planned** lists and milestone standings are curated in the",
        "generator script, where pull requests review them; a planned entry",
        "that gets implemented breaks the build until it is removed.",
        "",
        "## Milestones",
        "",
        "Roadmap: #4. Statuses here are the current standing, not the plan.",
        "",
        "| Milestone | Scope | Status | Evidence |",
        "|---|---|---|---|",
    ]
    for name, scope, status, evidence in MILESTONES:
        lines.append(f"| {name} | {scope} | {status} | {evidence} |")

    total_impl = len(routes)
    total_planned = sum(len(v) for v in PLANNED.values())
    lines += [
        "",
        "## Endpoint coverage",
        "",
        f"**{total_impl} routes implemented; {total_planned} known gaps in scope.**",
        "Deprecated surfaces and deliberately-unbundled services (TURN, push",
        "gateway, identity server — see #4's *what not to build early*) are",
        "neither implemented nor counted.",
        "",
    ]
    for area in areas():
        have = implemented.get(area, [])
        missing = PLANNED.get(area, [])
        lines.append(f"### {area} — {len(have)} implemented, {len(missing)} planned")
        lines.append("")
        for path, methods in have:
            lines.append(f"- `{'/'.join(methods)} {path}`")
        for method, path, note in missing:
            lines.append(f"- ⏳ `{method} {path}` — {note}")
        lines.append("")

    lines += [
        "## Benchmarks",
        "",
        "- **Micro-benchmarks** (fork resolution vs ruma-state-res, HAMT vs im,",
        "  storage ops): published automatically to the",
        "  [benchmark site](https://tuna-os.github.io/spindle/) every week",
        "  from main — the numbers in the open are the numbers from the code.",
        "- **Server-level comparisons** vs Synapse and Continuwuity: measured",
        "  per milestone with `scripts/api-benchmark.py` (same driver, same",
        "  host, same sitting); raw results are committed under",
        "  docs/benchmarks/data/ and rendered to the",
        "  [comparisons page](https://tuna-os.github.io/spindle/comparisons.html),",
        "  with method and caveats in",
        "  [docs/benchmarks.md](./benchmarks.md). As of the M2 close-out the",
        "  comparison covers all three siblings — Tuwunel builds from source",
        "  in the bench environment (the recipe is in docs/benchmarks.md).",
        "- What the CS-API numbers do **not** establish — the fork/state-",
        "  resolution claim — is documented in docs/benchmarks.md; it is",
        "  what #16's federated rig (`federation_fork.rs`, and the nightly",
        "  Synapse interop board) exercises.",
        "",
    ]
    return "\n".join(lines)


DASHBOARD_CSS = """
.bars { display: grid; gap: 10px; margin: 16px 0 0; }
.bar { display: grid; grid-template-columns: minmax(11rem, 15rem) 1fr auto;
  gap: 12px; align-items: center; }
.bar .name { font-size: .92rem; }
/* `display: block` is load-bearing: these are spans, and an inline box
   ignores width and height, which rendered every bar as an empty sliver --
   including the areas that are complete. */
.bar .track { display: block; height: 20px; border-radius: 6px;
  background: var(--loss-bg); overflow: hidden;
  border: 1px solid var(--line); }
.bar .fill { display: block; height: 100%; min-width: 2px;
  background: var(--win-fg); opacity: .85; }
.bar .count { font-size: .85rem; color: var(--muted);
  font-variant-numeric: tabular-nums; white-space: nowrap; }

.remaining { display: grid;
  grid-template-columns: repeat(auto-fill, minmax(320px, 1fr));
  gap: 16px; margin-top: 16px; }
.remaining h3 { margin: 0 0 8px; font-size: .95rem; }
.remaining ul { margin: 0; padding-left: 0; list-style: none; }
.remaining li { padding: 5px 0; border-top: 1px solid var(--line);
  font-size: .87rem; }
.remaining li:first-child { border-top: 0; }
.remaining .m { display: inline-block; min-width: 3.2em; font-weight: 600;
  color: var(--loss-fg); font-size: .78rem; }
.remaining .note { color: var(--muted); display: block; margin-left: 3.2em; }

.ms { display: grid; grid-template-columns: repeat(auto-fill, minmax(260px, 1fr));
  gap: 14px; margin-top: 16px; }
.ms .card h3 { margin: 0 0 4px; font-size: 1rem; }
.ms .card p { margin: 6px 0 0; font-size: .85rem; color: var(--muted); }
.ms .done { border-left: 4px solid var(--win-fg); }
.ms .wip { border-left: 4px solid var(--accent); }
.ms .todo { border-left: 4px solid var(--line); }

details.area { margin: 8px 0; }
details.area summary { cursor: pointer; padding: 6px 0; font-weight: 600; }
details.area .paths { columns: 2 22rem; column-gap: 24px; margin: 6px 0 12px; }
details.area .paths div { break-inside: avoid; font-size: .82rem;
  padding: 2px 0; color: var(--muted); }
details.area .paths .verb { color: var(--win-fg); font-weight: 600; }
"""


def status_class(status: str) -> str:
    """Which accent a milestone card carries, from its curated status."""
    plain = status.replace("*", "").strip().lower()
    if plain.startswith("done"):
        return "done"
    if "progress" in plain:
        return "wip"
    return "todo"


def build_html() -> str:
    """The coverage dashboard.

    Rendered from the same survey the markdown uses rather than by parsing
    the markdown back out -- the previous version did that, and it meant the
    page could only ever show what a line-by-line markdown converter could
    express, which is why it was a wall of bullet lists.

    The headline it leads with is *in-scope* coverage: implemented over
    implemented-plus-planned. That is deliberately not "percent of the Matrix
    spec", and the page says so, because the denominator here is a curated
    list of what this roadmap intends to build. Reaching 100% would mean
    nothing we have scoped is missing -- not that the spec is finished.
    """
    routes, implemented = survey()
    total_impl = len(routes)
    total_planned = sum(len(v) for v in PLANNED.values())
    total = total_impl + total_planned
    pct = round(100 * total_impl / total) if total else 100

    out: list[str] = [
        sitetheme.head("Spindle coverage", DASHBOARD_CSS),
        sitetheme.nav("dashboard.html"),
        "<main>",
        '<div class="hero"><h1>Coverage</h1>',
        '<p class="sub">Every endpoint below is read out of the router at build '
        "time, so this page cannot claim a surface the server does not serve. "
        "What is <em>missing</em> is curated, reviewed in pull requests, and "
        "cross-checked against the router — a gap that gets implemented and "
        "left listed here fails the build.</p>",
        '<div class="scoreline">',
        f'<div class="score win"><b>{total_impl}</b>routes served</div>',
        f'<div class="score loss"><b>{total_planned}</b>known gaps</div>',
        f'<div class="score"><b>{pct}%</b>of scoped surface</div>',
        "</div></div>",
    ]

    out.append("<h2>Where the gaps are</h2>")
    out.append(
        '<p class="legend">Implemented against implemented-plus-planned, per '
        "area. The denominator is what this roadmap has scoped, not the whole "
        "specification: a full bar means nothing we intend to build in that "
        "area is outstanding.</p>"
    )
    out.append('<div class="bars">')
    rows = []
    for area in areas():
        have, missing = len(implemented.get(area, [])), len(PLANNED.get(area, []))
        if have + missing:
            rows.append((area, have, missing))
    # Least-complete first: the page exists to show what is left.
    for area, have, missing in sorted(rows, key=lambda r: (r[1] / (r[1] + r[2]), -r[2])):
        share = round(100 * have / (have + missing))
        out.append(
            '<div class="bar">'
            f'<span class="name">{html.escape(area)}</span>'
            f'<span class="track"><span class="fill" style="width:{share}%"></span></span>'
            f'<span class="count">{have} served · {missing} left</span>'
            "</div>"
        )
    out.append("</div>")

    out.append("<h2>What is still missing</h2>")
    outstanding = [(a, PLANNED.get(a, [])) for a in areas() if PLANNED.get(a)]
    if outstanding:
        out.append('<div class="remaining">')
        for area, entries in outstanding:
            out.append('<div class="card">')
            out.append(f"<h3>{html.escape(area)}</h3><ul>")
            for method, path, note in entries:
                out.append(
                    f'<li><span class="m">{html.escape(method)}</span>'
                    f"<code>{html.escape(path)}</code>"
                    f'<span class="note">{inline(note)}</span></li>'
                )
            out.append("</ul></div>")
        out.append("</div>")
    else:
        out.append("<p>Nothing in scope is outstanding.</p>")
    out.append(
        '<p class="legend">Deprecated surfaces and deliberately-unbundled '
        "services — TURN, the push gateway, an identity server; see #4's "
        "<em>what not to build early</em> — are neither implemented nor "
        "counted here.</p>"
    )

    out.append("<h2>Milestones</h2>")
    out.append(
        '<p class="legend">Roadmap: #4. These are the current standing rather '
        "than the plan.</p>"
    )
    out.append('<div class="ms">')
    for name, scope, status, evidence in MILESTONES:
        out.append(
            f'<div class="card {status_class(status)}">'
            f"<h3>{html.escape(name)} — {html.escape(scope)}</h3>"
            f"<div>{inline(status)}</div>"
            f"<p>{inline(evidence)}</p></div>"
        )
    out.append("</div>")

    out.append("<h2>Every endpoint</h2>")
    out.append(
        '<p class="legend">The served surface in full, by area, as parsed from '
        "<code>routes.rs</code>.</p>"
    )
    for area in areas():
        have = implemented.get(area, [])
        if not have:
            continue
        out.append(
            f'<details class="area"><summary>{html.escape(area)} '
            f"({len(have)})</summary><div class=\"paths\">"
        )
        for path, methods in have:
            verbs = html.escape("/".join(methods))
            out.append(
                f'<div><span class="verb">{verbs}</span> {html.escape(path)}</div>'
            )
        out.append("</div></details>")

    out.append("</main>")
    out.append(
        sitetheme.footer(
            "endpoints parsed from <code>routes.rs</code>; gaps and milestones "
            "curated in <code>scripts/coverage-dashboard.py</code>"
        )
    )
    return "\n".join(out) + "\n"


def inline(text: str) -> str:
    text = html.escape(text, quote=False)
    text = re.sub(r"`([^`]+)`", r"<code>\1</code>", text)
    text = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", text)
    text = re.sub(r"\[([^\]]+)\]\(([^)]+)\)", r'<a href="\2">\1</a>', text)
    text = re.sub(
        r"#(\d+)\b",
        r'<a href="https://github.com/tuna-os/spindle/issues/\1">#\1</a>',
        text,
    )
    return text


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true",
                        help="fail if docs/dashboard.md does not match")
    parser.add_argument("--html", type=pathlib.Path,
                        help="also write the HTML page form here")
    arguments = parser.parse_args()

    check_mounted()
    markdown = build_markdown() + "\n"
    if arguments.check:
        current = DASHBOARD.read_text() if DASHBOARD.exists() else ""
        if current != markdown:
            print(
                "coverage-dashboard: docs/dashboard.md is stale.\n"
                "Run scripts/coverage-dashboard.py and commit the result.",
                file=sys.stderr,
            )
            return 1
        print("coverage-dashboard: docs/dashboard.md matches the router")
    else:
        DASHBOARD.write_text(markdown)
        print(f"coverage-dashboard: wrote {DASHBOARD}")
    if arguments.html:
        arguments.html.parent.mkdir(parents=True, exist_ok=True)
        arguments.html.write_text(build_html())
        print(f"coverage-dashboard: wrote {arguments.html}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
