# ADR 0011: Direction for linearized Matrix (hub) mode

**Status:** Accepted. No code changes with this record. The work it chooses is in [Child issues](#child-issues), and three of the four are done. A maintainer does the [security review](#security-review), in private.

## Context

Hub mode between Spindle peers is on `main` (#22). It is behind the
`hub-mode` Cargo feature and `[federation.hub] enabled`, and both are off
by default. It is an overlay on rooms of an ordinary version, so a room can
have Synapse members at the same time (SPEC §12.6). Issue #1271 asks what
comes next.

There are three possible targets:

| Target | State upstream | A peer to talk to |
|---|---|---|
| The Spindle-to-Spindle overlay (SPEC §12.6) | Ours. It depends on no text | Any other Spindle with the feature |
| The MSC3995 room version and LPDUs (SPEC §12.4) | A WIP, unchanged since 2023-08-19 | None maintained |
| The MIMI direction | `draft-ralston-mimi-linearized-matrix` expired on 2024-07-14 at `-04`. The working group adopted `draft-ietf-mimi-protocol` (`-07`, 2026-11-02), which uses HTTPS and MLS and is not a Matrix room protocol | None that speaks Matrix |

The IETF dates are from the datatracker on 2026-12-23. The MSC date is from
the check in SPEC §12.0.

## Decision

1. **Keep the Spindle-to-Spindle overlay as the only target.** Measure it
   and review its security. The condition for new protocol surface was a
   benchmark that shows a gain. [It shows one](#the-benchmark) for competing
   state changes only. Each deferred item below also keeps its own condition.
2. **Defer the MSC3995 room version.** A room keeps its version for life. A
   room made at `org.matrix.msc3995` depends on a text that can change, and
   no other server can join it.
3. **Drop MIMI as a target for hub mode.** The linearized draft is expired,
   and the adopted protocol is a different product. MLS stays with
   [docs/mls.md](../mls.md).
4. **Keep `hub-mode` out of release binaries and images** until the
   [bar](#the-bar) is met.

## Who benefits, and what gain

The candidate is an operator, or a group of operators, with two or more
Spindle servers that share busy rooms. A single server gets nothing: its
local rooms are already a chain. A room with other homeservers gets part of
the gain, because those servers can still fork it.

This is what the built code can and cannot improve:

| Cost | Effect of the overlay | Why |
|---|---|---|
| Forks and state resolution | **The one gain**, and only where state changes compete ([counts](#the-benchmark)). Events that the hub places have one parent | Compare-and-append under the room lock |
| Join time | None | The join path is the same. A checkpoint saves a replay of the attestation chain. It does not save the transfer of state |
| Fan-out | **Worse** | The origin still sends the event to every other server, the hub included. In a room of N servers, a participant's event costs the same N-1 deliveries, plus 1 to `submit_attempts` submissions. The hub also sends attestations to the other hub-mode servers |
| Send latency for a participant | **Worse** | Each send waits for a round trip to the hub, and a lost race adds one more |

So the overlay is worth its cost only where case-3 forks are frequent. SPEC §18.3
sets a target of less than 0.1% case-3 forks among federated events. A
deployment that meets that target without a hub has little to gain. An
operator can read the fraction today:
`spindle_fork_resolutions_total{case="3"}` divided by
`spindle_events_appended_total{origin="federated"}`.

The second benefit is evidence, not speed. The hub signs its order, so two
conflicting orders can be proven. A server that holds such a proof against
the current hub stops following that hub, and an admin route shows the proof
(SPEC §13.3, built in [#1288](https://github.com/tuna-os/spindle/pull/1288)).

### The benchmark

The benchmark is a test that counts, not a timing (see
[CONTRIBUTING.md](../../CONTRIBUTING.md)). It is
`crates/spindle-server/tests/hub_cost.rs`, built in [#1282](https://github.com/tuna-os/spindle/pull/1282).

- **Workload.** Two, four and eight servers in one room. In each round,
  every server sends one event before it receives the events of the others.
  Run it with messages only, and again with competing changes to one state
  key. `hold_sends` in `tests/support/hub_rig.rs` holds ordinary `/send`
  traffic and lets hub requests through.
- **Arms.** Hub mode off, hub mode on, and hub mode on with one server that
  does not speak it. All arms use the same binary and the same events.
- **Counts for each arm.** Case-2 and case-3 forks, uncached state
  resolutions (`spindle_state_res_resolutions_total{cached="false"}`),
  events with more than one parent, ordinary fallbacks, submissions,
  outbound federation requests and outbound bytes.
- **Pass.** With all servers in hub mode and connected, there are no case-3
  forks, no uncached resolutions and no fallbacks, in both workloads. For
  competing state changes, the arm with hub mode off must have more than zero
  of the first two. If it has none, that workload is wrong and the run proves
  nothing. This does not apply to messages only: messages do not change
  state, so their forks need no resolution in any arm.
- **Report.** The extra requests and bytes for each event go beside the
  forks saved. The result is the trade, not only the gain.

**Result: it passes** at two, four and eight servers.
[docs/benchmarks.md](../benchmarks.md#hub-mode-what-it-saves-and-what-it-costs-1278-2026-12-23)
has all the counts. These compare hub mode on with hub mode off:

| Servers | Case-3 forks saved, competing state | Uncached resolutions saved, competing state | Both, messages only | Requests, both workloads |
|---|---|---|---|---|
| 2 | 8 | 6 | 0 | 3.0× |
| 4 | 32 | 36 | 0 | 2.0× |
| 8 | 128 | 168 | 0 | 1.5× to 1.6× |

- **Messages alone save no state resolution.** There is none to save, and
  the extra requests are almost the same. A room that has mostly messages
  pays the price and gets little in return.
- **The benchmark does not make submissions race.** Its servers submit one
  after the other, so each event is stale one time and the hub then places
  it. `submit_attempts` is 3 by default. A participant that loses three
  races sends its event in the ordinary way, and that event can fork the
  room. No count shows how frequently this occurs.
- **It does not show how frequently real rooms fork.** Only an operator's own
  metrics show that, so the bar asks for them.

## The bar

There are two steps. The second does not follow from the first. A line with
a tick was met on 2026-12-24. [#1281](https://github.com/tuna-os/spindle/issues/1281)
tracks the lines that are open.

**The feature goes into release builds (the setting stays off)** when all of
these are true:

- [x] The benchmark passes and its counts are in the repository
      ([counts](../benchmarks.md#hub-mode-what-it-saves-and-what-it-costs-1278-2026-12-23), [#1282](https://github.com/tuna-os/spindle/pull/1282)).
- [x] Child issues 2 and 3 are closed ([#1279](https://github.com/tuna-os/spindle/issues/1279)
      by [#1288](https://github.com/tuna-os/spindle/pull/1288), and
      [#1280](https://github.com/tuna-os/spindle/issues/1280) by
      [#1283](https://github.com/tuna-os/spindle/pull/1283)).
- [ ] The maintainer has recorded the result of the
      [security review](#security-review), and no finding from it is open.
      The review is pending.
- [x] A build with the feature and the setting off passes the wire checks of
      `hub_mode_disabled.rs`. The file covers builds with and without the
      feature ([#1286](https://github.com/tuna-os/spindle/pull/1286)).
- [ ] The `hub-mode-interop` job has passed on 30 nights in a row
      ([the job](../../.github/workflows/compliance.yml),
      [its scheduled runs](https://github.com/tuna-os/spindle/actions/workflows/compliance.yml?query=event%3Aschedule)).
- [ ] An operator with two or more Spindle servers asks for it and supplies
      the fork fraction above from their own rooms. No request is recorded.
      An operator asks and supplies the fraction in
      [#1281](https://github.com/tuna-os/spindle/issues/1281).

Until every line of this step has a tick, `FEATURES` in
[`release.yml`](../../.github/workflows/release.yml) and the default in the
[`Dockerfile`](../../Dockerfile) both stay at `mas-import,synapse-import`,
without `hub-mode`. Then they change together, and `[federation.hub] enabled`
stays off by default.

**The documents recommend it for production** when, in addition:

- [ ] That operator has run it for 30 days with no
      `spindle_hub_proofs_total` that lacks an explanation, and no
      `state_mismatch` checkpoint.
- [ ] Their case-3 count fell, by their own metrics.
- [ ] The operations guide says how to set backups, hand the hub over, read
      a proof and turn hub mode off. It has the part on
      [proofs](../operations.md#check-a-proof-against-a-hub).

If no operator asks by 2027-12-31, decide again whether the code stays on
`main`. Code that nobody runs still has to be reviewed and kept building.

## The designed-only items

| Item | Call | Reason | What reopens it |
|---|---|---|---|
| MSC3995 room version and LPDUs | **Defer** | No peer speaks it, and a room cannot leave its version | A second maintained implementation, or a revision of the MSC that settles hub transfer |
| Relayed (star) delivery | **Defer** | It needs the room version above (SPEC §12.6). It moves the N-1 deliveries from the origin to the hub and does not remove them. It also makes the hub necessary for delivery, not only for order | The room version is built, and an operator shows that an origin's outbound requests are the limit |
| Publishing proofs to the room | **Drop** | A room event sends Spindle data to servers that do not speak hub mode and cannot use it. SPEC §12.5 keeps attestations in an EDU for that reason. The event also stays in the history of the room for good | Nothing planned |
| Acting on a proof (in place of publishing) | **Build** (done, [#1288](https://github.com/tuna-os/spindle/pull/1288)) | A proof with no effect protects nobody. The server stops following that hub, and the operator can read the proof (SPEC §13.3) | — |
| Failover by backups after the first | **Defer** | With one claimant there is no tie. A second claimant needs a rule for two claims at one epoch. The room stays live without a hub, so the loss is order only | An operator loses a hub and its first backup together |

## Identifiers and migration

- **Upstream text does not decide our wire format.** The endpoints, EDU,
  error codes, content keys and hub event type are all under `org.spindle`.
  A change to the MSC changes none of them.
- **The hub event is `org.spindle.msc3995.hub`, not `m.room.hub`.** The MSC
  defines `m.room.hub` only inside its own room version and is not merged, so
  the `m.` name is not ours to use in ordinary room versions. The overlay
  used it at first, and [#1283](https://github.com/tuna-os/spindle/pull/1283)
  made the change. `m.room.hub` is now ordinary state. No release build has
  had the feature, so there is no migration and no code that reads both
  names.
- **After the first release build,** a wire change that is not compatible
  raises the version in the capability document (`"attestations": 1`,
  `"checkpoints": 1`). A server treats a peer with an unknown version as one
  that does not speak hub mode (SPEC §12.6, built in
  [#1283](https://github.com/tuna-os/spindle/pull/1283)).
- **If the MSC moves,** its room version is a separate feature with its own
  identifier. Overlay rooms do not convert. They are ordinary rooms and can
  use an ordinary room upgrade.
- **If the MSC is closed,** nothing changes on the wire.
- **The way out** is to turn the setting off. Events in a hub room are
  ordinary events, so the room goes on as an ordinary room. A build without
  the feature refuses to start with `enabled = true`, so remove the setting
  first.

## Security review

The review belongs to the maintainer and must finish before a release build
has the feature. This record gives its scope only. It does not say what the
review found or will find.

| Topic | The rule to check | What the review must decide |
|---|---|---|
| Equivocation | SPEC §13.1 and §13.3: a hub cannot show different histories without detection, and a conflict gives a portable proof | Whether the code meets the rule, and which test shows it |
| Failover | SPEC §13.2, points 1 to 3: who may claim an epoch, when, and from which entry | Whether the checks are sufficient, given that other servers cannot check the timeout |
| Truncation | SPEC §13.2, point 4: a new epoch cannot drop an attested prefix | Whether the code meets the rule, and which test shows it |
| General hardening | SPEC §13.4, and the classes in [SECURITY.md](../../SECURITY.md) | Whether the hub endpoints meet the same rules as the other federation endpoints |

**Findings stay private until they are cleared.** [SECURITY.md](../../SECURITY.md)
applies also to code behind a feature that is off by default:

1. Report each finding with **Security → Report a vulnerability**. Do not put
   it in this record, in a public issue, or in a pull request or commit
   message.
2. The maintainer triages it and plans the fix in the private advisory.
3. This record gets the result, the reviewed commit and links to the
   published advisories only after the coordinated disclosure window.

The review is complete when:

- [ ] The maintainer has a private answer for each topic in the table.
- [ ] Each finding has a private advisory, or a private reason to accept it.
- [ ] Each fix is on `main` with a test that failed before it.

## Child issues

Each issue has its own scope and acceptance checklist. The status is that of
2026-12-24.

| | Title | Issue | Status | Depends on |
|---|---|---|---|---|
| 1 | Count what hub mode saves and costs | [#1278](https://github.com/tuna-os/spindle/issues/1278) | Closed. Built in [#1282](https://github.com/tuna-os/spindle/pull/1282) | — |
| 2 | Stop following a hub when there is a proof against it | [#1279](https://github.com/tuna-os/spindle/issues/1279) | Closed. Built in [#1288](https://github.com/tuna-os/spindle/pull/1288) | — |
| 3 | Move the hub event to our own namespace | [#1280](https://github.com/tuna-os/spindle/issues/1280) | Closed. Built in [#1283](https://github.com/tuna-os/spindle/pull/1283) | — |
| 4 | Decide on release builds with hub mode | [#1281](https://github.com/tuna-os/spindle/issues/1281) | Open. The wire checks are built in [#1286](https://github.com/tuna-os/spindle/pull/1286). The rest waits for [the bar](#the-bar), and the maintainer decides | 1 to 3, and the security review |

The [security review](#security-review) is not in this table. No public
issue, pull request or commit message holds a detail or a finding of the
review. The maintainer does that work in private advisories.

## Options that this decision rejects

- **Turn the feature on in release builds now, because the setting is off.**
  An operator who finds the setting would run code with no recorded security
  review, and would pay for 1.5 to 3 times the requests in the benchmark. No
  operator has asked for that trade or shown that their rooms need it.
- **Build the room version first, because it makes forks impossible.** It
  does so only in rooms that no other homeserver can join.
- **Remove the code now.** It has tests against Synapse, costs a default
  build nothing, and does what it is for: the benchmark has no case-3 forks
  with hub mode on. What is not known is if an operator needs it. The date in
  [the bar](#the-bar) stops this from being permanent.
