# ADR 0011: Direction for linearized Matrix (hub) mode

**Status:** Proposed. No code changes with this record. The work it chooses is in [Child issues](#child-issues). A maintainer does the security review.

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

1. **Keep the Spindle-to-Spindle overlay as the only target.** Fix its known
   gaps and measure it. Add no new protocol surface until the benchmark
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
conflicting orders can be proven. The gaps below limit that benefit now.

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
- [ ] Child issues 2 to 6 are closed.
- [ ] The maintainer has recorded the [security review](#security-review).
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
| Acting on a proof (in place of publishing) | **Build** | Today a server records a proof and still follows that hub. The server must stop, and the operator must see the proof | — |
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

The review belongs to the maintainer. This section lists its questions and
the gaps that reading the code on 2026-12-23 found. No release build has
this code. No test reproduces these gaps yet: each child issue starts with
the test that fails.

**Equivocation.** Can a hub show two orders and not be caught?

- Participants do not compare attestations with each other. They ask each
  other only when a backup claims an epoch (`best_attested` in
  `hub/epoch.rs`), and that code takes the highest answer and does not look
  for conflicts. A hub that gives each participant its own order is not
  detected. SPEC §13.1 says it is, which is true only if one server holds
  both signatures.
- A recorded proof has no effect on `designation`, and only a log line and a
  counter show it to the operator.

**Failover.** Can a backup take the hub when it should not?

- No other server can check that the hub was down for `failover_after_ms`.
  The first backup can claim at any time that the power levels allow. The
  review must say if that is acceptable.
- A hub can sign an attestation for any position, and a participant does not
  check that it holds the event. One attestation at a very high position
  makes every later claim look like a truncation, so the room can never
  fail over.

**Truncation.** Can a new epoch drop an attested entry?

- `keeps_attested_prefix` refuses a final entry that is below the held
  attestation, or different at the same position. It accepts a final entry
  **above** it, and nothing checks the attestation in the claim. A backup
  can drop entries and state a higher position that does not exist.
- An outgoing hub keeps its last attested position in memory only. After a
  restart, `highest_proven` returns nothing for its old epoch, so it accepts
  any final entry from the first backup. SPEC §13.2 says that it uses its own last entry.

**Access and limits.**

- `submit` and `handoff` check that the origin is in the room. They do not
  check `m.room.server_acl`, which the other hub room endpoints do.
- The hub endpoints have no rate limit of their own, only the key-fetch
  budget that every request has. `scripts/limits-ledger.py` does not read
  the routes of a build behind a feature.
- A hub can make a participant store one row for each position it signs, with
  no cap.
- Attestations carry no time, and the code checks them with no key validity
  window. The review must say what a rotated or stolen hub key can sign.

## Child issues

File these in order. Numbers 2 to 5 are security work, so a person must
approve them before an agent takes one.

### 1. Count what hub mode saves and costs

- [ ] The rig can hold ordinary `/send` traffic and let hub requests through.
- [ ] A test runs the workload and the three arms above, and asserts counts
      only.
- [ ] The arm with hub mode off makes forks.
- [ ] `docs/benchmarks.md` has the counts for two, four and eight servers,
      with the extra requests and bytes.
- [ ] If the pass condition fails, the result is published and this record
      is updated.

### 2. Check the final entry of a failover claim, and keep it over a restart

- [ ] A failover claim must carry the outgoing hub's attestation of its final
      entry. Each server verifies the signature, the room, the epoch and that
      the entry matches.
- [ ] A test shows that a claim with an invented higher position is refused.
- [ ] A server that holds an attestation still refuses a `null` final entry.
- [ ] An outgoing hub finds its last attested position after a restart. A
      test restarts it and shows that it refuses a truncating claim.

### 3. Stop following a hub when there is a proof against it

- [ ] A server that holds an equivocation proof for the current epoch treats
      the room as ordinary, also after a restart.
- [ ] Sends in that room succeed the ordinary way.
- [ ] An admin route lists the proofs of a room, and the operations guide
      says how to check one.
- [ ] A new epoch from a different hub restores hub mode.
- [ ] No event and no EDU about the proof goes to a server that does not
      speak hub mode.

### 4. Compare attestations between participants

- [ ] Hub-mode participants compare what they hold for an epoch at a fixed
      interval of positions, with a bounded number of requests.
- [ ] A test has one hub sign a different order for each of two participants.
      Both record a proof with no failover.
- [ ] A backup that collects attestations records a conflict as a proof.
- [ ] SPEC §13.1 and §13.3 say what is detected and when.

### 5. Bound and authorize the hub endpoints

- [ ] `submit` and `handoff` refuse a server that the room ACL denies. A test
      shows the refusal.
- [ ] Each hub endpoint has a limit for each origin, and the limits ledger
      covers the routes of the feature.
- [ ] An attestation far above the known head does not become the highest,
      and the rows for each room and epoch have a cap.
- [ ] A test shows that such an attestation does not stop a failover.

### 6. Move the hub event to our own namespace

- [ ] The overlay reads and writes `org.spindle.msc3995.hub`. It treats
      `m.room.hub` as ordinary state.
- [ ] A server compares the versions in the capability document, and a peer
      with an unknown version counts as one that does not speak hub mode.
- [ ] The Complement hub tests pass with the new name.
- [ ] SPEC §12 and the README use the new name.

### 7. Record the security review

- [ ] The maintainer answers each question in [Security review](#security-review).
- [ ] Each finding has an issue or a recorded reason to accept it.
- [ ] The result and the reviewed commit are in this record.

### 8. Decide on release builds

- [ ] Each line of the first step of the [bar](#the-bar) has a link to its
      evidence.
- [ ] `FEATURES` in `release.yml` and the Dockerfile change together, or this
      record says why they do not.

## Options that this decision rejects

- **Turn the feature on in release builds now, because the setting is off.**
  An operator who finds the setting would get the gaps above, and the event
  name would become hard to change.
- **Build the room version first, because it makes forks impossible.** It
  does so only in rooms that no other homeserver can join.
- **Remove the code now.** It has tests against Synapse, costs a default
  build nothing, and issue 1 can answer the main question cheaply. The date
  in [the bar](#the-bar) stops this from being permanent.
