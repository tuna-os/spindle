# The divergence seam

Where Spindle's implementation should differ from the projects it builds on —
and, more importantly, where it should not.

Spindle sits downstream of four things: the Matrix specification, [ruma],
two sibling Rust homeservers ([tuwunel] and [continuwuity]), and
[Complement]. Every line we write is either inherited from one of them or
deliberately ours. Confusing the two is the main way this project could fail:
diverge where we should inherit and we acquire a permanent spec-tracking
liability; inherit where we should diverge and we have rebuilt conduwuit with
extra steps and no reason to exist.

This document draws that line. It complements [ADR 0001] (linear storage,
DAG overlay) and [ADR 0002] (the ruma-free core), which decided two specific
pieces of it; this is the whole map, and it is expected to change per
milestone.

[ruma]: https://github.com/ruma/ruma
[tuwunel]: https://github.com/matrix-construct/tuwunel
[continuwuity]: https://forgejo.ellis.link/continuwuation/continuwuity
[Complement]: https://github.com/matrix-org/complement
[ADR 0001]: architecture-decisions/0001-linear-storage-dag-overlay.md
[ADR 0002]: architecture-decisions/0002-ruma-dependency-policy.md

## 1. The one-line answer

**We diverge below the wire and nowhere above it.**

Everything a client or a peer homeserver can observe — event JSON, room
versions, auth rules, canonical JSON, signatures, CS and SS endpoint shapes —
is the Matrix specification's, taken from ruma, and must be
byte-for-byte what Synapse would produce. Everything on our side of the
socket — how events are ordered, how state is stored, how state is reached,
what the disk format is — is ours to redesign, and that is where every
performance claim in [SPEC](../SPEC.md) comes from.

A useful test for any proposed change: *could a peer detect it?* If yes, it is
not a divergence, it is a bug or a spec proposal. If no, it is fair game.

## 2. Posture toward each upstream

| Upstream | What we take | What we never take | Fork? |
|---|---|---|---|
| **Matrix spec** | All of it, as the compatibility contract | — | Never. Extensions go through the MSC process. |
| **ruma** | Event schemas, canonical JSON, redaction, reference hashes, Ed25519, room-version rules, `ruma-state-res` as oracle and fallback | Its data structures inside our core (ADR 0002) | No. Tuwunel maintains one; we should not inherit that cost. |
| **tuwunel / continuwuity** | Ideas, and their hard-won operational knowledge (see §5) | Their code, their storage design, their ingest architecture | N/A — not dependencies. |
| **Complement** | The suite, unmodified, plus per-image federation config | — | No, unless we hit a concrete blocker with no upstream path. |

The asymmetry is deliberate. Ruma is a *library* and we depend on it. Tuwunel
and continuwuity are *peers* — we read them to learn what Matrix actually
demands in production, and we deliberately do not converge with them on the
parts we exist to do differently.

## 3. The seam, layer by layer

Reading top to bottom: the further down, the more of it is ours.

| Layer | Source | Ours? |
|---|---|---|
| CS API endpoint shapes, error codes | ruma-client-api (M1, #7/#10/#11) | No |
| SS API endpoint shapes | ruma-federation-api (M3, #14/#15) | No |
| Event JSON, room version rules, redaction | ruma | No |
| Canonical JSON, reference hash, Ed25519 signing | ruma | No |
| Auth rules (the predicate) | `ruma`'s `auth_check` — same rules the siblings call | No |
| **Where the state fed to `auth_check` comes from** | — | **Yes** |
| **Event ordering and pagination** | — | **Yes** — the linear index |
| **State representation** | — | **Yes** — content-addressed HAMT |
| Federation-fork state resolution | ruma-state-res (v2, v2.1); `state_res_v1` for room v1 — the algorithm the siblings and Synapse run | No (ADR 0005) |
| **Inputs to that resolution** | — | **Yes** — materialized states, a ranked auth DAG, a root-keyed cache |
| **On-disk format** | — | **Yes** — `spindle-store` |
| **Integrity/audit construction** | — | **Yes** — the log chain |

The single most important row is the sixth. Both siblings call ruma's
`auth_check` on the local send path (`service/rooms/timeline/create.rs` in
each), and so do we — `server/src/authorize.rs`, called from `rooms.rs`
before anything is appended. The *rules* are not a divergence and must not
become one; that module deliberately contains no authorization logic at all,
only the conversion into the shape `ruma-state-res` reads. What differs is
that the siblings compute or look up the state to check against, and we index
into a snapshot already hanging off the previous log entry. Same predicate,
different cost to reach its inputs. That is the project's thesis in one row.

One decision sits outside the predicate, and the spec puts it there. A
restricted room (MSC3083) admits a user because of their membership in
*another* room, which `auth_check` — judging one room's state — cannot see.
So the spec has the server that can see both rooms decide, and record the
decision on the event as `join_authorised_via_users_server`, naming a member
who could have invited the joiner; the rules then check that nomination, and
so does every server the event reaches. `Rooms::restricted_join_nominee`
makes it, and makes only it: whether the nominee actually outranks the room's
invite level is `auth_check`'s call, unread here. It is worth naming because
a reader auditing the row above will find rooms.rs reading join rules and
power levels, and the distinction between filling in a field the rules
require and deciding what the rules decide is the whole of why that is not a
divergence.

## 4. What is genuinely ours today

The load-bearing pieces are in `spindle-core` and `spindle-store`; since M1
landed, `spindle-server` carries divergences of its own (§4.6–4.8). All of it
is invisible to peers. Nothing here changes a byte on the wire.

### 4.1 The linear index (`core/src/log.rs`, SPEC §5.1)

Every accepted event gets one monotonic `i64`. Forward from 1 for live events,
backward from 0 for backfill, so history can be prepended without renumbering.
This is the storage, pagination and client-timeline order. The signed
`prev_events` are retained verbatim and remain the federation truth; `li` is
never on the wire.

**Siblings:** order by `(depth, event_id)` derived from the DAG at read time.

### 4.2 The materialized state trie (`core/src/state.rs`, SPEC §6)

A 32-way bitmap-indexed HAMT, keyed by `(type, state_key)`, with every node
addressed by the BLAKE3 hash of its contents. Path copying gives a persistent
snapshot per event for a bounded number of new nodes, independent of state
size — asserted, not assumed, by `tests/state_sharing.rs`.

**Siblings:** a `state_compressor` layering diffs over `shortstatehash`
chunks, walked at read time to reconstruct a state map.

Note that [`docs/benchmarks.md`](benchmarks.md) found the `im` crate *faster*
than our HAMT at small and medium update counts. The hand-rolled trie is
justified by content addressing — which is what makes `delta_nodes`,
persistence and corruption detection possible — not by speed. A divergence
that survives on architectural grounds after losing on its original grounds is
one to keep honest, not one to quietly restate.

### 4.3 Fork resolution (`server/src/state_res.rs`, SPEC §9, ADR 0005)

This row used to be a divergence of algorithm: SPEC §9.2 merged a fork itself
when the branches moved different state slots, and only a same-slot conflict
was to reach `ruma-state-res`. That merge is not state resolution. A ban on one
branch voids the other branch's write under state resolution and not under the
merge, and a branch whose server's clock runs behind loses a slot under state
resolution and keeps it under the merge
(`core/tests/state_res_equivalence.rs`). Either leaves Spindle and every
Synapse in the room on different state forever. The same-slot case was never
resolved at all; the contesting tip was set aside (#225).

So the algorithm is no longer ours. Whenever an event's parents, or the room's
forward extremities, hold different states, Spindle runs the room version's
algorithm, as the siblings do (`event_handler/resolve_state.rs`,
`state_at_incoming.rs` in continuwuity). The receipt checks — auth events,
state before, current state; reject or soft-fail — are the spec's, in the
spec's order.

What stays ours is the cost of the inputs:

- the states are snapshots every entry already has (§4.2), so "the state at
  this event" is not a computation;
- parents with identical state roots skip resolution, which is the one case
  the old merge provably shared with every version's algorithm;
- the auth difference is Synapse's walk over a per-room auth DAG ranked once
  and kept, not full chains handed to ruma;
- resolutions are cached by their inputs' content addresses.

The oracle is ruma's own resolver, run the slow way with full chains, on
generated contested forks in every room-version family
(`server/src/state_res_tests.rs`). The corpus harness also compares live state
with the state groups from Synapse. Issue #563 tracks the complete rehearsal.

### 4.4 The log chain (`core/src/log.rs`, SPEC §5.3)

`chain[li] = BLAKE3(DOMAIN || chain[li-1] || event_id[li])` — a transparency-log
construction over our own ordering, so a server's claimed order can be audited
rather than trusted. Nothing in Matrix requires this; it exists because
linearization concentrates ordering authority (SPEC §13.3), and concentrated
authority should be checkable.

### 4.5 Key encoding and store codec (`core/src/keys.rs`, `store/src/codec.rs`)

Order-preserving `i64` encoding (sign-bit flip, so byte order matches numeric
order across zero), keyspace-tagged and room-prefixed; a hand-written versioned
record format over Fjall. Purely internal, versioned from day one so the format
can move without a flag day.

### 4.6 Read paths as index arithmetic (`server/src/rooms/`)

The M1 endpoints lean on the linear index instead of maintaining derived
tables. The unread count (`rooms/unread.rs`, with the receipts that set its
floor) is `head − max(receipt, own join)` filtered over a contiguous range; `/context` is a window either side of one `li` plus the
event's own state snapshot; `/relations` is a prefix scan whose key *ends* in
`li`, so results arrive in timeline order with nothing sorting them.

That last one is a recorded departure from our own SPEC §7, whose key shape
`(room, target, rel_type, li)` cannot serve the type-less `/relations` arity
in timeline order — the length-prefixed `rel_type` sorts by *length* before
bytes. The type moved into the value; the narrowed arities filter on read.

**Siblings:** Synapse maintains `event_push_actions` (written per event, per
user, summarised by a background job) for unread counts, and orders relations
with a stream-ordering sort at read. Ours are computed at read from the index;
the trade is write-time work and storage against a read cost proportional to
how far behind the reader is — cheap here because "which events follow this
one" is subtraction, not a graph walk.

### 4.7 Media: content-addressed blobs, opaque IDs (`server/src/media.rs`)

Blobs are stored under their BLAKE3 hash — upload deduplication for free —
but addressed by a random 128-bit ID, because a hash-addressed URL is an
existence oracle. Content addressing is a storage decision that must not
become an addressing one. The unauthenticated legacy download surface is
absent by decision, not omission.

**Siblings:** Synapse stores one file per upload under a random ID (no
dedup); conduwuit/tuwunel key media by ID in the database. Neither content
addresses; none of the three serves unauthenticated media any more, so there
we agree.

### 4.8 Ephemeral state that is never an event (`server/src/typing.rs`)

Typing lives in memory, expires by being read (no sweeper), and wakes the
`/sync` long-poll only when the *set of typists changes* — a refresh of an
existing notice wakes nobody, which is what keeps a room of phones from
polling in lockstep while someone types. A restart forgets it, correctly.

**Siblings:** Synapse tracks typing in a replicated stream with serial
numbers, because workers must share it. We have one process; the divergence
is having less machinery, and it holds only until scale-out (#24) reopens it.

### 4.9 Partial-state joins filled in place (`server/src/rooms/partial.rs`, SPEC §11.5)

A remote join asks `send_join` for `omit_members` (MSC3706, spec v1.6).
The resident can leave the roster out. Then the snapshots of the new room
lack most member events.

A background resync gets the state at the join. It fills each member slot
that a snapshot from the join on does not hold. It changes only the state
root of each entry (`RoomLog::fill_partial_state`). No event moves, and the
chain stays the same. The fill never replaces a slot that an event at or
after the join wrote.

**Siblings:** Synapse is the model. It differs in three places:

- A partial room in Synapse resolves the claimed auth events of an event
  against its partial state. Spindle takes from the claimed auth events
  only the member slots that the partial state lacks. Thus a ban or a
  leave that Spindle holds always wins.
- Synapse keeps a partial room out of a `/sync` without lazy members until
  the resync ends. Spindle sends the room with the state that it has. After
  the resync, the next incremental sync sends the room again, with the full
  roster.
- Synapse checks the auth of each event again after the resync, and it can
  reject an event after the fact. Spindle does not do this. The log gave
  that event to clients already, and it cannot take the event back.
  Synapse also gave its clients those events before it checked them again.

conduwuit-lineage servers do not ask for partial joins.

### 4.10 Sliding-sync connections written behind (`server/src/sliding.rs`)

The server keeps each MSC4186 connection in memory, and a copy of it in
the store (#897). A request reads and writes only the memory. Every 15
seconds, one batch writes the connections that changed. A graceful stop
writes the remaining changes. A `pos` that the memory does not hold comes
from the store.

Thus a client keeps its connection across a restart, and its room list does
not reload. A connection stays for seven days without a request, and stays
in memory for one hour of them.

**Siblings:** Synapse writes each connection to its database in the
request that changes it, and keeps it for seven days. Spindle does not
write in the request, because the room record is large and a long-poll
answers every few seconds. The cost is a crash: a client that holds a
`pos` from the last 15 seconds before the crash gets `M_UNKNOWN_POS`, and
starts its connection again. Before #897, every restart had that cost.

## 5. What we take from the siblings without taking their code

Tuwunel and continuwuity have run real Matrix traffic; we have not. Their
operational findings are worth more to us than their architecture, and copying
them costs nothing:

- **Ruma by git revision, not crates.io** — all three serious Rust Matrix
  projects do it. We will too, when M1 needs endpoint types the release does
  not expose (ADR 0002, decision 2).
- **Interop as a separate report-only board**, diffed against the homogeneous
  baseline, run in both directions — tuwunel's approach, adopted wholesale in
  [`conformance-testing.md`](conformance-testing.md) §5.1.
- **Lowercasing the `COMPLEMENT_BASE_IMAGE_*` suffix**, because upstream's
  documented uppercase form is silently ignored and leaves the run
  homogeneous — a bug we only found because tuwunel's runner works around it.
- **MatrixRTC groundwork** — conduwuit-lineage work on MSC4140 delayed events
  is the closest prior art to #36, and worth reading before writing ours.

Reading their code to learn what the spec really demands is not divergence
debt. Vendoring it would be.

## 6. Where we deliberately do not diverge

Stated explicitly, because each is a place where a plausible-sounding
optimization would break compatibility:

- **Event format and hashing.** Not "compatible", identical. Anything else
  fails signature verification at every peer.
- **Auth rules.** The predicate is the spec's. We change when it is cheap to
  evaluate, never what it decides.
- **Room versions.** We speak the versions the ecosystem speaks; we do not
  invent one to make our life easier. Spindle serves versions 1 to 12. Each
  room uses the rules of its own version. Ruma has no state resolution for
  version 1, so `server/src/state_res_v1.rs` follows the spec and Synapse.
  It agrees with Synapse on every fork of a real v1 room, and since ADR 0005
  it is what a v1 room's forks are resolved with on the live path.
  (The v11-vs-v12 default is still open —
  SPEC §11.6 — but that is a choice *between* real versions.)
- **CS/SS endpoint semantics.** Sync tokens are opaque to clients, which is
  exactly why §10.2 is free to put a linear stream position inside one. Opaque
  is the seam; the endpoint contract is not.
- **Megolm/Olm.** E2EE stays unchanged (SPEC §16.1). MLS is #23 and explicitly
  gated behind shipping Megolm compatibility first.

## 7. Divergence that has not happened yet

Worth being blunt, because the project's name invites the opposite assumption:

**A default build has no MSC3995 protocol code.** What it has is
linear *storage*, which peers cannot observe — Spindle emits ordinary room
v11 PDUs and federates as a normal homeserver. Linearized Matrix hub mode is
#22, milestone M6. It is behind the `hub-mode` Cargo feature,
which is off by default and off in production. It works only between
Spindle servers that turn it on, and a server without it sees an ordinary
room. SPEC §12.6 has the design, and `hub_mode_disabled.rs` is the test that
a default build, and a build with the feature and the setting off, serve none
of it.

The performance claims come from the implementation, not the protocol. That
ordering is the plan, not an accident of what got built first: the storage
divergence is testable against Synapse today, whereas the protocol divergence
needs a peer that speaks it, and today there isn't one.

Deferred, in order: MSC3995 hub mode (#22, M6), MLS (#23, M6), horizontal
scale-out (#24).

## 8. Rules for adding a divergence

Before writing something the upstreams already do:

1. **Can a peer or client detect it?** If yes, stop — it is a spec change, and
   spec changes go through the MSC process, not through us.
2. **Is it in the core?** If yes, it must not use ruma types (ADR 0002).
   Otherwise our benchmarks against ruma become circular and our core stops
   being testable in isolation.
3. **What is the oracle?** Every divergence needs something to be differentially
   tested against — the reference resolver, a Synapse peer, or a naive
   implementation of the same thing. A divergence with no oracle is a guess.
4. **What is the exit?** Name the condition under which the divergence stops
   being worth it, as §4.2 does for the HAMT. A divergence nobody will ever
   reconsider is a divergence nobody is measuring.

And the inverse: before inheriting something, check it is not one of the four
rows in §3 that we exist to do differently. Reaching for `state_res::resolve`
on an ingest path is no longer a mistake: since ADR 0005 it is the call
whenever an event's parents hold different states, as in both sibling
projects. What remains ours is never calling it when they do not.
