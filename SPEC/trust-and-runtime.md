# Spindle design: trust, runtime and outlook (§13–23, Appendix A)

Part of the [Spindle specification](../SPEC.md). Section numbers are global, so a reference such as §8 names a section in another part.

## 13. Trust model

§13.1 to §13.3 are the rules that hub mode must meet. A security review
against them must be recorded before a release build has the feature
([ADR 0011](../docs/architecture-decisions/0011-linearized-matrix-direction.md#security-review)).

### 13.1 What the hub can and cannot do

| Capability | Hub | Rationale |
|---|---|---|
| Decide event order | Yes | That is its function |
| Delay or drop an event | Yes | Detectable by the originator (no fan-out), not preventable |
| Forge an event from another server | **No** | Origin Ed25519 signature |
| Modify an event's content | **No** | `hashes.lpdu` covers the participant's content and its signature covers the LPDU (§12.2); the reference hash covers the redacted event. This holds only because Spindle follows the I-D here: under the MSC's text alone the answer is yes. In an ordinary room version (§12.6) the participant submits a finished event, so the ordinary content hash and the origin signature cover it |
| Reorder committed history silently | **No** | Chain hash + hub signature per entry (§13.3) |
| Present different histories to different participants | **No, not undetectably** | §13.3 |
| Read E2EE content | **No** | Megolm/MLS; the hub is a transport |

This is strictly the same content-integrity guarantee as DAG Matrix. What is
given up is *liveness independence*: a partitioned participant cannot make
progress without the hub, whereas DAG Matrix would let it fork and merge later.
That is the deliberate trade — forking and merging is exactly the expensive thing.

That trade belongs to the LM room version. In an ordinary room version
(§12.6) it is not made: a participant that cannot reach its hub sends the
event as an ordinary event, and gives up only the hub's ordering of it.

### 13.2 Hub failover

Built (§12.6). The rule is conservative so that a spec can state it:

1. **Who may claim.** Only the first server in the outgoing epoch's
   `org.spindle.backups`. That list is set by the person who set the
   outgoing hub, before any failure. No election takes place and no tie can
   occur. A room with no backups has no failover: it stays live as an
   ordinary room until its hub returns.
2. **When.** The backup's own sends to the hub must have failed with no
   answer for `failover_after_ms` (default 60 s). Other servers cannot
   check this. The real checks are point 3 and the auth rules.
3. **From where.** Before the backup claims, it asks every hub-mode server
   in the room for the highest attestation of the outgoing epoch that it
   holds (`GET .../attested/{roomId}?epoch=N`). It verifies each answer
   against the outgoing hub's key and takes the highest. It fetches that
   entry if it does not have it. Then it sends `org.spindle.msc3995.hub` with
   `failover: true` and that entry as `prev_epoch_final`. The claim is an
   ordinary state event from one of the backup's users, so the room's power
   levels decide whether it can be sent at all.
4. **The invariant: failover cannot truncate an attested prefix.** Every
   server checks every new epoch against the outgoing epoch's highest
   attestation that it holds. When it was the outgoing hub itself, it uses
   its own last attested entry. If `prev_epoch_final` is lower, or names a
   different entry at the same position, the server refuses the epoch. It
   also stores the claim and the attestation together as a proof:
   `{"kind": "org.spindle.msc3995.truncation", "room_id", "hub", "epoch",
   "li", "claim": <the org.spindle.msc3995.hub event>, "attestation": <the outgoing hub's
   signed attestation>}`. The proof is portable. The claim carries its
   sender server's signature, the attestation carries the outgoing hub's
   signature, and the two positions show the drop. For that server the room
   is then ordinary.

The events in a dropped tail are not lost. They are ordinary events in the
DAG, and they merge like any fork. What failover must not do is take back
an order that a hub has already attested.

The MSC's auth rule requires the current hub to sign a hub change, and a hub
that is down cannot. Failover therefore relaxes that rule, only between Spindle
peers and only after the timeout (§12.5). A room with a non-Spindle LM peer has
no failover: it waits for its hub, which is the MSC's own behaviour.

### 13.3 Equivocation detection

The chain hash makes the log a transparency log. If a hub signs two different
entries at the same `li`, or two entries whose chain hashes are inconsistent, any
participant holding both signatures possesses a self-contained, non-repudiable
proof of misbehavior.

Built (§12.6): a participant stores such a pair as
`{"kind": "org.spindle.msc3995.equivocation", "reason":
"conflicting_entries" | "broken_chain", "room_id", "hub", "li",
"attestations": [a, b]}`. Anybody with the hub's public key can verify it.

A server that holds such a proof against the room's current hub stops
following that hub: the room is ordinary on that server, and its sends go
out in the ordinary way. The server reads the proofs from its store, so a
restart does not change this. The proof counts for the epoch it was found
in and for each later epoch that the same server hubs without a break, so a
hub cannot clear a proof by a handoff to itself. A valid epoch from a
different hub restores hub mode. A truncation proof (§13.2) does not count
against the outgoing hub, because it is evidence against the server that
made the claim. If both kinds occur at one position, the server keeps the
equivocation proof.

The action is local. The server does not publish the proof to the room
(§12.7) and sends it to no other server. Its administrator can read it:
`GET /_spindle/admin/v1/rooms/{roomId}/hub_proofs`
([operations guide](../docs/operations.md#check-a-proof-against-a-hub)).

Spindle additionally signs periodic checkpoints carrying `chain[li]` and the
`StateRoot` after it (built, §12.6; sent in the attestation EDU, not as
state events). Because the state root is a hash of the materialized state, a
checkpoint lets a participant verify not only ordering but the resulting
*state* — something DAG Matrix cannot offer without recomputing state
resolution.

### 13.4 General hardening

Per-origin and per-user rate limits on every ingress; hard caps on event size
(65536 bytes per spec), state event count per room, and `/get_missing_events`
recursion depth; strict canonical JSON validation before hashing; signature
verification before any allocation proportional to attacker-controlled input;
media served with `Content-Security-Policy` and `Content-Disposition` per the
spec's media repository requirements, with an antivirus/scanner hook.

---

## 14. Storage engine

### 14.1 Shape

A pluggable `Store` trait over an ordered key-value engine. Default backend is an
LSM tree (RocksDB-class; `fjall` is the preferred pure-Rust option) with the
column families listed in §5.4. A PostgreSQL backend is provided for operators
who require it, at a documented performance cost.

Why not a relational schema as the primary: every hot operation is a sorted-range
scan or a point lookup on a synthetic key. There is no query in Spindle's hot
path that benefits from a planner, and the DAG-era schema's cost was largely in
joins that the linear model deletes outright.

### 14.2 Layout choices

- **`log` is keyed `(room_id, li)` big-endian**, so a room's events are physically
  contiguous and `/messages` is a sequential read.
- **`state_nodes` is content-addressed**, so it is write-once, never updated,
  compaction-friendly, and shared across every snapshot and every room.
- **Blobs are stored out-of-line** above a threshold (blob files / BlobDB) so the
  LSM's compaction moves keys, not message bodies.
- **`stream` is a small fixed-width index**, hot in cache, driving sync catch-up
  and federation catch-up.

### 14.3 Retention and compaction

Because the log is append-only and content-addressed, retention is a truncation:
dropping `li < X` for a room is a range delete plus a mark-and-sweep over
`state_nodes` reachable from retained roots. Media retention is independent.
There is no state-group compaction job, which removes an entire class of
operator toil.

**Status.** The truncation primitive is built (#817). `truncate_room_log`
records a chain checkpoint `(floor, chain[floor - 1])` in its own keyspace,
then deletes the log entries, bodies, stream rows, state-delta rows, relation rows and old
membership rows below the floor. A load, `load_exhaustive` and `spindle
verify` start the chain from the checkpoint (§5.3). The entries of the
current state and of the parents of kept entries stay, without a chain
value, and so do the bodies in the auth chain of kept events. `spindle gc`
frees the state nodes that only the removed roots used. The floor never
passes the head, an extremity or a gap anchor, and a room in hub mode, in a
partial-state join or with a fork is left alone. The `[retention]` policy
(off by default) and the room's `m.room.retention` event (MSC1763) set a
maximum lifetime for each room, and a background job truncates each room
below the events that lifetime has expired. The server limits clamp the
room's choice. `purge_history` truncates when it is sent `"truncate": true`
and otherwise deletes only bodies. Media retention is separate: `[media]
remote_retention_days` sets how long a cached copy of remote media stays,
and a background loop deletes the copies that pass that age.

---

## 15. Concurrency and process model

- **Status.** The next two points are the design, not the code. The server
  has one lock for each open room, a registry lock and several shared maps,
  and request handlers run on the Tokio pool. Rooms have no executors of
  their own.
- **Rooms shard by `hash(room_id) % N`** across `N` executors, `N` = available
  cores. Each executor is a single-threaded async task owning its rooms'
  mutable state: head, state root, hot tail, subscriber list.
- **No locks on the hot path.** Cross-room work is message passing over bounded
  channels; back-pressure is explicit.
- **Per-user structures** (device inbox, account data, push rules) are
  append-only per-user streams, sharded by user, touched by fan-out via the same
  channel mechanism.
- **HTTP layer** is a work-stealing pool (hyper/axum on Tokio) that does parsing,
  auth, and routing, then hands off to the owning executor.
- **Horizontal scale-out** is a v2 concern (§21). The design admits it — rooms
  are independent and the shard key is the room — but v1 targets vertical scale
  on a single node, which is where the interesting comparison lies anyway: the
  point is to make one node do what now needs a worker fleet.

Implementation language is **Rust**, on the `ruma` crate family for spec types:
`ruma-events`, `ruma-client-api`, `ruma-federation-api`, `ruma-common`,
`ruma-signatures`, and `ruma-state-res` (the auth predicate everywhere, and state
resolution wherever an event's parents hold different states, §9.2).
Unstable MSCs are gated behind Cargo features (`hub-mode` for MSC3995,
`unstable-msc3820`, `unstable-msc4186`, `unstable-msc4244`, `unstable-msc4256`),
so nothing experimental compiles into a production binary by accident.

---

## 16. End-to-end encryption

### 16.1 v1: Megolm/Olm, unchanged

The server's role in Matrix E2EE is transport and key storage. Spindle
implements it as specified: device key upload/query, one-time key claim with
correct atomicity, `/sendToDevice` with per-device ordered inbox streams,
cross-signing, key backup (`/room_keys`), dehydrated devices, and
`m.device_list_update` over federation.

The to-device inbox is a per-device append-only stream with its own sync token
component, so a key-distribution burst in a large room does not stall the event
stream.

**No client change is required and no client behavior differs.** Megolm's O(N)
per-sender fan-out is a client-side cost; Spindle does not make it worse, and the
device-list and to-device paths are exactly where a server can make it better
(batched `/keys/query`, incremental `/keys/changes` from the device stream).

### 16.2 v2: MLS mode

RFC 9420 MLS requires a **total order on Commit messages** — two concurrent
Commits fork the TreeKEM epoch and desynchronize the group. This is the same
requirement Spindle's log already satisfies structurally.

The hub is a natural MLS Delivery Service: it already assigns a total order, and
`li` order *is* commit order. Both live proposals put commit ordering on one
server per room. MSC4244 (plain RFC 9420) makes one homeserver the Delivery
Service for commits while every other event stays on the full mesh; MSC4256
(MLS mode Matrix) is a new room version in which a `federation.powers` list
names the servers allowed to commit, and the current commit is an
`m.mls.commit` state event that later events cite in their auth events.
Neither defines an epoch state event; the epoch lives in the MLS group state.

Spindle's v2 plan is to implement MLS behind `unstable-msc4244` or
`unstable-msc4256` once one of them stabilizes, with the ordering server
rejecting Commits that do not build on the current commit — a single trie
lookup. Key backup for MLS would follow MSC4038, which was written for the
decentralised variant (MSC2883); MSC4256 forbids key backup outright.
[docs/mls.md](../docs/mls.md) is the go/no-go review: the gates, the state of
each proposal and implementation, and what reopens the question.

This is deliberately *not* v1 work. The MSCs are unstable, no shipping client
implements them, and G1 (unmodified existing clients) forbids depending on them.

---

## 17. Operational surface

### 17.1 Configuration

Single TOML file, no external dependencies required for a default deployment
(embedded store, embedded media, no separate cache tier). Explicit knobs for
everything this document names a default for:
`durability`, `hot_tail_len`, `presence.enabled`, `shard_count`,
`hub_failover_timeout`, retention.

### 17.2 Observability

Per-room and per-shard metrics: append latency histogram, fork-window
occurrences by case (the class-1/2/3 split in §9.2 is the single most important
health metric — case 3 should be near zero), state trie node cache hit rate,
federation queue depth per destination, sync subscriber count, watermark lag.
OpenTelemetry traces spanning client request → executor → commit → fan-out.

### 17.3 Media

Authenticated media (Matrix 1.11: `/_matrix/client/v1/media/*` and
`/_matrix/federation/v1/media/*`) is the primary path; legacy unauthenticated
`/_matrix/media/v3` endpoints are supported for older clients and freezable per
the spec's deprecation guidance. Content-addressed storage by SHA-256 with
pluggable backends (filesystem, S3-compatible). Thumbnailing on demand with a
cache; URL previews behind an allowlist and off by default.

### 17.4 Admin and moderation

Room and user admin API, server ACLs (`m.room.server_acl`) enforced at ingest
before signature verification where possible, spam-checker and event-hook
extension points, and report/quarantine flows. Because state is a trie root,
"what did this room look like at 14:03" is a first-class admin query rather than
a forensic exercise.

---

## 18. Performance model

### 18.1 Complexity comparison

Where the middle column differs between implementations, it describes
conduwuit-lineage, which is what this project benchmarks against; §3 separates
the rows where Synapse and the Rust servers diverge.

| Operation | DAG homeserver | Spindle (class L/H/P) |
|---|---|---|
| Append local message | State group lookup, auth chain check, extremity update, multi-table txn | ≤6 trie lookups + hash + append |
| Append state event | Above, plus state group allocation/delta | Above, plus O(log n) path copy |
| Current state lookup | State group resolution | O(log n) in-memory |
| Historical state at event | Walk state group deltas | One index seek + O(log n) |
| `/messages` page | Range scan on a write-time counter, possible backfill — the one row where a DAG homeserver already does what we do | Sequential range scan |
| `/sync` incremental (active client) | Stream queries per stream type | Ring-buffer slice, no storage read |
| Join room with S state events | Fetch + state res over S | Fetch + S folds, no state res |
| Federation catch-up after outage | Graph walk to find what to resend | Sequential scan of `stream` |
| Concurrent-send merge | State res v2 over the conflicted set | Identical parent states: none. Otherwise the same algorithm, over snapshots in hand, with a cached auth DAG and resolution cache (§9.2, ADR 0005) |

### 18.2 Latency budget, local send, class L

| Step | Expected order |
|---|---|
| HTTP parse, auth token, rate limit | ~µs |
| Channel hand-off to room executor | sub-µs |
| Auth (≤6 resident trie lookups) | hundreds of ns |
| Canonical JSON + SHA-256 (typical event) | ~1 µs |
| `apply()` if state event | ~1 µs |
| WAL append (amortized, group commit) | dominated by the ≤1 ms commit window |
| Fan-out to local subscribers | O(subscribers), ~ns each |

Ed25519 signing — the largest single CPU cost in the path — is off the critical
path in class L per §8.4, and remains on it in classes H/P/D.

### 18.3 Design targets

These are **targets to be validated by the benchmark harness in §19.4**, not
measurements. They exist so the design can be falsified.

| Metric | Target |
|---|---|
| Local send p50 / p99 (class L, `group` durability, warm) | < 2 ms / < 10 ms |
| Sustained local events/sec, single node, 16 cores | ≥ 20,000 |
| `/sync` incremental response, active client | < 5 ms p99 |
| `/messages` page of 50, warm room | < 3 ms p99 |
| Join a 10,000-member remote room (state materialization only, excluding network) | < 2 s |
| Resident memory per active room, 1k state events | < 2 MB |
| Case-3 fork resolutions as a fraction of federated events | < 0.1% |

### 18.4 Presence

Presence is the single largest source of federation traffic in the Matrix
network and delivers little. It is switchable (`[presence] enabled`), and on
by default because clients render an online indicator and Synapse ships it
on; an operator who would rather not carry the traffic turns it off, and the
server then answers `PUT /presence` without storing it, sends no `presence`
section in `/sync`, and neither sends nor applies `m.presence`. When on, a
change is announced only to servers sharing a room with the user, a sync's
activity rewrites the row at most once a minute, and only visible changes
(state, message, currently-active) take a stream position or an EDU. The
EDUs ride the ephemeral queue one per change; they are not yet coalesced per
destination, which is the next step if the volume measured by
`spindle_federation_edus_sent_total{edu_type="m.presence"}` calls for it.

---

## 19. Correctness strategy

The performance argument is worthless if the semantics drift. Four layers:

### 19.1 Conformance suites

**Complement** (the current Matrix conformance suite) and **sytest** run in CI
against every commit. The target is not "most tests pass" — it is a documented,
shrinking list of known failures with a reason for each. Any test that fails
because Spindle is faster-but-different is a bug in Spindle.

### 19.2 Differential property testing — the core safety net

The load-bearing claims of this design are the fold (§6) and §9.2's resolver.
They are tested directly:

```
property linear_fold_matches_state_res:
    for arbitrary chain DAG D:
        assert fold_state(D) == ruma_state_res_v2(D)

property live_resolver_matches_reference:
    for arbitrary contested fork F, in every room-version family:
        assert RoomResolver(F) == ruma_state_res(F, full auth chains)

property linearization_is_valid_topological_order:
    for arbitrary DAG D:
        assert is_topological_order(li_order(D), D)
```

Generated with a DAG generator that produces adversarial shapes: deep forks,
wide fan-in, power-level races, ban/unban races, concurrent membership on the
same target, restricted-join edge cases. `ruma-state-res` is the reference
implementation on the right-hand side — the same code Conduit and others run in
production, used here as an oracle.

### 19.3 Client compatibility matrix

Automated end-to-end runs against Element Web, Element X (iOS/Android), Cinny,
Nheko, and Fluffychat for: login, room creation, invite/join, message send/edit/
redact, threads, E2EE with cross-signing and key backup, device verification,
back-pagination past a gap, spaces, and media upload/download. Element X
specifically exercises Simplified Sliding Sync, which is the newest surface and
the most likely to expose divergence.

### 19.4 Benchmark harness

Reproducible load generation with published methodology and hardware, covering:
single-room burst, many-room steady state, large-room join, back-pagination
sweep, federation catch-up after simulated partition, and a fork-injection
harness that forces §9's three cases at controlled rates. Results published as
ranges with the harness, so they can be reproduced or refuted.

### 19.5 Fuzzing

Continuous fuzzing of: canonical JSON serialization (must be byte-identical to
the reference for all inputs), signature verification, PDU parsing, and the HAMT
(differential against a `BTreeMap` model).

---

## 20. Migration and interoperability

### 20.1 Importing an existing homeserver

A one-shot importer for Synapse (PostgreSQL) and Dendrite:

1. Read events per room; topologically sort (once, offline).
2. Assign `li` in that order.
3. Fold state forward, writing `state_roots`.
4. Verify: recompute each event's reference hash and confirm the event ID;
   compare the final materialized state against the source server's current
   state and abort on any divergence.
5. Copy media, devices, keys, account data, push rules, receipts.

Step 4 is a hard gate. An import that changes any room's current state is a
failed import, not a warning.

Because event IDs, signatures, and room IDs are preserved, the imported server is
the *same* homeserver from the network's point of view; federation continues
uninterrupted.

### 20.2 Coexistence

Spindle can be introduced as an additional homeserver in an existing deployment's
federation, or behind the same domain via `.well-known` delegation during a
cutover. Rooms whose members are all migrated become class L automatically and
immediately stop paying DAG costs — no upgrade, no tombstone, no new room.

### 20.3 What existing peers experience

Nothing. That is the point of §11.1. A Synapse admin federating with a Spindle
server sees a homeserver that answers `/state_ids` quickly and never has 400
forward extremities.

---

## 21. Risks and open questions

| # | Risk | Assessment / mitigation |
|---|---|---|
| R1 | **Case-3 forks are more common than assumed.** If real federation produces frequent conflicting concurrent state changes, the exception path becomes the normal path. | Instrumented from day one (§17.2). The exception path is the room version's resolver (§9.2, ADR 0005), so a frequent case 3 is slower, never incorrect: parents with equal state roots skip it, and its results are cached by input roots, so the merging send, current state and a peer's event over the same tips pay for one resolution. If the assumption is wrong, the design degrades to a well-optimized DAG server — still a net improvement, but the headline claim would need retracting. |
| R2 | **Hub liveness.** A partitioned participant cannot send. DAG Matrix can. | Explicit trade (§13.1). Failover in 60 s (§13.2); clients already retry sends. Deployments that require partition-tolerant writes should keep class-D rooms. |
| R3 | **A deep fork.** A long partition with a busy legacy peer leaves a fork far deeper than usual. | There is no fork-window cap and no fallback (ADR 0005): resolution takes the parents' whole states, which every entry addresses by root (§6), at any depth. Depth costs the auth-difference walk and store reads for states older than `resident_window`; `RoomLog::fork_window` is diagnostic only. Every resolution is counted (`spindle_fork_resolutions_total{case="3"}`) and logged with its duration. |
| R4 | **Pre-rendered `client_json` doubles event storage and must be regenerated when spec rendering changes.** | Versioned; regeneration is a background range scan. Storage is the cheapest resource in the system. |
| R5 | **Spec drift.** Matrix moves; a from-scratch server must keep up. | Ruma tracks the spec and is used by multiple servers; Complement is the gate. Budget continuous spec-tracking work, not a one-time implementation. |
| R6 | **Client dependence on Synapse-specific behavior** not covered by the spec. | §19.3 finds it empirically; each instance is a Spindle bug. This is the historical failure mode for every alternative homeserver and should be assumed to cost real time. |
| R7 | **MSC3995 and MSC4244 are unstable and may change.** | Gated behind Cargo features and unstable prefixes; nothing in the v1 critical path depends on them (native rooms are plain v11). |
| R8 | **Single-node scale ceiling.** | v1 targets vertical scale. The shard-by-room design admits horizontal partitioning, but cross-node room migration and a distributed stream watermark are genuine v2 work, not a config flag. |
| R9 | **The live resolver disagrees with the reference algorithm in some edge case.** `RoomResolver` computes the auth difference and v2.1's conflicted subgraph itself and caches by input roots (§9.2); a mistake in either diverges from peers. | §19.2 tests it against ruma over full auth chains in every room-version family, and the partition tests and Complement compare its result with other servers'. A counterexample is a release blocker, not a bug report. |

---

## 22. Roadmap

| Milestone | Contents | Exit criterion |
|---|---|---|
| **M0 — Core** | Linear log, HAMT state, auth rules, room v11 event construction, storage engine | §19.2 properties pass; can create a room and append 1M events |
| **M1 — Client API, local only** | Login/register, createRoom, send, `/sync` v3, `/messages`, `/state`, receipts, account data, push rules | Element Web fully usable against a class-L-only server |
| **M2 — E2EE + modern sync** | Device/key APIs, to-device, cross-signing, key backup, Simplified Sliding Sync, authenticated media, threads, spaces | Element X fully usable; Complement E2EE and sync suites green |
| **M3 — Federation** | Full S2S API, class D, §9 fork handling, backfill, faster joins, EDUs | Complement federation suites green; interoperates with Synapse in a live room |
| **M4 — Linearized mode** | `org.spindle.msc3995.hub`, proposal endpoint, epochs, failover, chain attestations, checkpoints | Two Spindle servers run a class-H room; hub failover under induced partition |
| **M5 — Production** | Import from Synapse, admin API, observability, benchmark harness with published results, appservices | A real deployment migrated with §20.1 step 4 passing |
| **M6 — MLS track** | MSC4244/MSC4256 behind feature flags, MSC4038 key backup | Interop with a reference MLS implementation |

---

## 23. Prior art and relationship to it

- **MSC3995 / `draft-ralston-mimi-linearized-matrix`** — the source of the
  linearized model, the hub topology, and dual representation. Both are
  stalled: the MSC is a WIP last updated in 2023, the draft expired at `-04`,
  and MIMI adopted an MLS protocol instead (§12.0). Spindle's
  contribution is applying it as an internal storage strategy for *all* rooms,
  including non-federated ones, rather than only as a federation profile for
  thin third-party implementations.
- **MSC3820 (room version 11)** and its component MSCs — the wire format Spindle
  defaults to.
- **conduwuit / Conduit** — demonstrated that a Rust homeserver on an embedded
  KV store is dramatically lighter than Synapse. Spindle takes the same
  substrate and additionally deletes the state-resolution hot path rather than
  optimizing it.
- **Synapse's state groups and faster joins** — the state of the art in making
  DAG state tractable, and the direct source of the cost model in §3. Faster
  joins are adopted wholesale (§11.5).
- **Certificate Transparency / verifiable logs** — the chain-hash and checkpoint
  construction in §5.3 and §13.3.
- **RFC 9420 (MLS)** — the cryptographic direction that *wants* a total order,
  which is the strongest external argument that linearization is the right
  long-term shape.
- **`ruma`** — the type layer, and `ruma-state-res` as both the fallback
  implementation and the correctness oracle.

---

## Appendix A — glossary

| Term | Meaning |
|---|---|
| `li` | Linear index; a room's total ordering key, `i64` |
| Room class | L (local), H (hub), P (participant), D (DAG) — §4 |
| Fork window | `(A, head]`, the range between an incoming event's newest ancestor and our head — §9.1 |
| HAMT | Hash-array-mapped trie; the persistent state structure — §6 |
| `StateRoot` | 32-byte content hash identifying a materialized room state |
| Chain hash | `SHA-256(chain[li-1] || event_id[li])`; makes the log verifiable — §5.3 |
| Epoch | Monotonic hub generation, incremented on hub change — §12.1 |
| Hot tail | In-memory ring of recent pre-rendered events per room — §10.3 |
| Watermark | Highest contiguous committed `stream_id`; the sync visibility boundary — §10.2 |
