# ADR 0011: Direction for linearized Matrix (hub) mode

**Status:** Proposed. No code changes with this record. The work it chooses is in [Child issues](#child-issues). A maintainer does the [security review](#security-review), in private.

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
   and review its security. Add no new protocol surface until the benchmark
   shows a gain.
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
| Forks and state resolution | **The one possible gain.** Events that the hub places have one parent | Compare-and-append under the room lock |
| Join time | None | The join path is the same. A checkpoint saves a replay of the attestation chain. It does not save the transfer of state |
| Fan-out | **Worse** | The origin still sends the event to every other server, the hub included. In a room of N servers, a participant's event costs the same N-1 deliveries, plus 1 to `submit_attempts` submissions. The hub also sends attestations to the other hub-mode servers |
| Send latency for a participant | **Worse** | Each send waits for a round trip to the hub, and a lost race adds one more |

So the overlay is worth its cost only where forks are frequent. SPEC §18.3
sets a target of less than 0.1% case-3 forks among federated events. A
deployment that meets that target without a hub has little to gain. An
operator can read the fraction today:
`spindle_fork_resolutions_total{case="3"}` divided by
`spindle_events_appended_total{origin="federated"}`.

The second benefit is evidence, not speed. The hub signs its order, so two
conflicting orders can be proven. A server records such a proof, but it does
not act on it yet (SPEC §13.3). [Child issue 2](#2-stop-following-a-hub-when-there-is-a-proof-against-it)
changes that.

### The benchmark

The benchmark is a test that counts, not a timing (see
[CONTRIBUTING.md](../../CONTRIBUTING.md)). It extends the rig in
`crates/spindle-server/tests/support/hub_rig.rs`.

- **Workload.** Two, four and eight servers in one room. In each round,
  every server sends one event before it receives the events of the others.
  Run it with messages only, and again with competing changes to one state
  key. The rig must hold ordinary `/send` traffic and let hub requests
  through. Its `partition` cuts both, so it needs a new gate.
- **Arms.** Hub mode off, hub mode on, and hub mode on with one server that
  does not speak it. All arms use the same binary and the same events.
- **Counts for each arm.** Case-2 and case-3 forks, uncached state
  resolutions (`spindle_state_res_resolutions_total{cached="false"}`),
  events with more than one parent, ordinary fallbacks, submissions,
  outbound federation requests and outbound bytes.
- **Pass.** With all servers in hub mode and connected, there are no case-3
  forks, no uncached resolutions and no fallbacks, and the arm with hub mode
  off has more than zero of the first two. If the arm with hub mode off
  makes no forks, the workload is wrong and the run proves nothing.
- **Report.** The extra requests and bytes for each event go beside the
  forks saved. The result is the trade, not only the gain.

`submit_attempts` is 3 by default. With eight servers that send at once, a
participant can lose three races and fall back to an ordinary send. The
benchmark can therefore fail on the current code. That is a result, not a
reason to change the workload.

## The bar

There are two steps. The second does not follow from the first.

**The feature goes into release builds (the setting stays off)** when all of
these are true:

- [ ] The benchmark passes and its counts are in the repository.
- [ ] Child issues 2 and 3 are closed.
- [ ] The maintainer has recorded the result of the
      [security review](#security-review), and no finding from it is open.
- [ ] A build with the feature and the setting off passes the wire checks of
      `hub_mode_disabled.rs`. That file is compiled only without the feature
      today.
- [ ] The `hub-mode-interop` job has passed on 30 nights in a row.
- [ ] An operator with two or more Spindle servers asks for it and supplies
      the fork fraction above from their own rooms.

**The documents recommend it for production** when, in addition:

- [ ] That operator has run it for 30 days with no
      `spindle_hub_proofs_total` that lacks an explanation, and no
      `state_mismatch` checkpoint.
- [ ] Their case-3 count fell, by their own metrics.
- [ ] The operations guide says how to set backups, hand the hub over, read
      a proof and turn hub mode off.

If no operator asks by 2027-12-31, decide again whether the code stays on
`main`. Code that nobody runs still has to be reviewed and kept building.

## The designed-only items

| Item | Call | Reason | What reopens it |
|---|---|---|---|
| MSC3995 room version and LPDUs | **Defer** | No peer speaks it, and a room cannot leave its version | A second maintained implementation, or a revision of the MSC that settles hub transfer |
| Relayed (star) delivery | **Defer** | It needs the room version above (SPEC §12.6). It moves the N-1 deliveries from the origin to the hub and does not remove them. It also makes the hub necessary for delivery, not only for order | The room version is built, and an operator shows that an origin's outbound requests are the limit |
| Publishing proofs to the room | **Drop** | A room event sends Spindle data to servers that do not speak hub mode and cannot use it. SPEC §12.5 keeps attestations in an EDU for that reason. The event also stays in the history of the room for good | Nothing planned |
| Acting on a proof (in place of publishing) | **Build** | SPEC §13.3 has the proof but no action on it. The server must stop following that hub, and the operator must see the proof | — |
| Failover by backups after the first | **Defer** | With one claimant there is no tie. A second claimant needs a rule for two claims at one epoch. The room stays live without a hub, so the loss is order only | An operator loses a hub and its first backup together |

## Identifiers and migration

- **Upstream text does not decide our wire format.** Endpoints, EDU, error
  codes and content keys are already under `org.spindle`. A change to the
  MSC changes none of them.
- **One identifier is not ours.** The overlay reads `m.room.hub` in ordinary
  room versions. The MSC defines that type only inside its own room version
  and is not merged, so the `m.` name is not ours to use. Rename it to
  `org.spindle.msc3995.hub` before a release build has the feature. Until
  then no release can have made such a room, so the change needs no
  migration and no code that reads both names.
- **After the first release build,** a wire change that is not compatible
  raises the version in the capability document (`"attestations": 1`,
  `"checkpoints": 1`). A server treats a peer with an unknown version as one
  that does not speak hub mode. The code does not compare the version today.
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

## Child issues

Each section below is the text of one issue: the heading without its number
is the title. The links are absolute, so that the text can be copied into an
issue as it is. They resolve when this record is on `main`. The issues are
**not filed yet**. When they are filed, put a link to each issue in this
table. Issue #1271 stays open until each row has one.

| | Title | Issue | Depends on | Who |
|---|---|---|---|---|
| 1 | Count what hub mode saves and costs | Not filed | — | Anyone, after the usual approval |
| 2 | Stop following a hub when there is a proof against it | Not filed | — | A person approves it first, because it changes which server is trusted |
| 3 | Move the hub event to our own namespace | Not filed | — | Anyone, after the usual approval |
| 4 | Record the security review of hub mode | Not filed | — | The maintainer |
| 5 | Decide on release builds with hub mode | Not filed | 1 to 4 | The maintainer |

There is no public issue for a security fix. Issue 4 tracks the review
without details, and its fixes are planned in private advisories.

### 1. Count what hub mode saves and costs

**Problem.** Hub mode adds requests to each event and can save forks. No
test measures either, so nothing shows that the trade is good.

**Scope.** The workload, arms and counts of [the benchmark](https://github.com/tuna-os/spindle/blob/main/docs/architecture-decisions/0011-linearized-matrix-direction.md#the-benchmark).
No change to the protocol.

- [ ] The rig can hold ordinary `/send` traffic and let hub requests through.
- [ ] A test runs the workload and the three arms above, and asserts counts
      only.
- [ ] The arm with hub mode off makes forks.
- [ ] `docs/benchmarks.md` has the counts for two, four and eight servers,
      with the extra requests and bytes.
- [ ] If the pass condition fails, the result is published and ADR 0011
      is updated.

### 2. Stop following a hub when there is a proof against it

**Problem.** A server stores an equivocation proof, but acting on it is
designed only (SPEC §13.3).

**Scope.** Local action on a stored proof, and a way for the operator to
see it. Publishing the proof to the room is out of scope: it is dropped.

- [ ] A server that holds an equivocation proof for the current epoch treats
      the room as ordinary, also after a restart.
- [ ] Sends in that room succeed the ordinary way.
- [ ] An admin route lists the proofs of a room, and the operations guide
      says how to check one.
- [ ] A new epoch from a different hub restores hub mode.
- [ ] No event and no EDU about the proof goes to a server that does not
      speak hub mode.

### 3. Move the hub event to our own namespace

**Problem.** The overlay uses `m.room.hub` in ordinary room versions, which
do not define it. See [Identifiers and migration](https://github.com/tuna-os/spindle/blob/main/docs/architecture-decisions/0011-linearized-matrix-direction.md#identifiers-and-migration).

**Scope.** The event type and the version check in the capability document.
No migration, because no release build has the feature.

- [ ] The overlay reads and writes `org.spindle.msc3995.hub`. It treats
      `m.room.hub` as ordinary state.
- [ ] A server compares the versions in the capability document, and a peer
      with an unknown version counts as one that does not speak hub mode.
- [ ] The Complement hub tests pass with the new name.
- [ ] SPEC §12 and §13, the README and `spindle.example.toml` use the new
      name.

### 4. Record the security review of hub mode

**Problem.** Nobody has recorded a security review of the hub-mode code, and
release builds must not have the feature without one.

**Scope.** The topics in [Security review](https://github.com/tuna-os/spindle/blob/main/docs/architecture-decisions/0011-linearized-matrix-direction.md#security-review). The public
issue has no finding in it.

- [ ] The maintainer has a private answer for each topic.
- [ ] Each finding has a private advisory, or a private reason to accept it.
- [ ] Each fix is on `main` with a test that failed before it.
- [ ] After the disclosure window, ADR 0011 has the result, the reviewed
      commit and links to the advisories.

### 5. Decide on release builds with hub mode

**Problem.** Release binaries and images do not have `hub-mode`, and
[the bar](https://github.com/tuna-os/spindle/blob/main/docs/architecture-decisions/0011-linearized-matrix-direction.md#the-bar) says when that can change.

**Scope.** The first step of the bar only. The setting stays off by default.

- [ ] The wire checks of `hub_mode_disabled.rs` also run against a build that
      has the feature, with the setting off.
- [ ] Each line of the first step of the bar has a link to its evidence.
- [ ] `FEATURES` in `release.yml` and the Dockerfile change together, or ADR
      0011 says why they do not.

## Options that this decision rejects

- **Turn the feature on in release builds now, because the setting is off.**
  An operator who finds the setting would run code with no recorded security
  review and no measured gain, and the event name would become hard to change.
- **Build the room version first, because it makes forks impossible.** It
  does so only in rooms that no other homeserver can join.
- **Remove the code now.** It has tests against Synapse, costs a default
  build nothing, and issue 1 can answer the main question cheaply. The date
  in [the bar](#the-bar) stops this from being permanent.
