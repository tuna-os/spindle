# Spindle design: the log, state and ingest (§1–9)

Part of the [Spindle specification](../SPEC.md). Section numbers are global, so a reference such as §12 names a section in another part.

## 1. Summary

Matrix's room model is a Directed Acyclic Graph replicated across homeservers.
Every design decision downstream of that — state groups, `auth_chain_difference`,
State Resolution v2, topological ordering for pagination, backfill — exists to
answer one question: *given several concurrent branches, what is the room state?*

In the overwhelming majority of real traffic there are no concurrent branches.
A room owned by one server, or a room whose events all flow through one
serializing node, has a DAG that is a **chain**: every event has exactly one
`prev_event`, and there is never more than one forward extremity. On a chain,
state resolution is the identity function.

The current Rust homeservers know this and already skip the algorithm on a
fork-free event (§3). What they cannot skip is the *bookkeeping* the algorithm
needs in order to be available: the extremity set that must be read, pruned and
rewritten on every append; the state-group delta stack that must be walked to
answer what the state was. That machinery is maintained per event whether or not
the room ever forks, and it is what a linear log removes.

Spindle takes the Linearized Matrix insight (MSC3995 / `draft-ralston-mimi-linearized-matrix`)
and applies it *inward*, as a server implementation strategy, rather than only
outward as a federation profile:

1. **Rooms are stored as a linear log.** Order is assigned once, at ingest, by
   the room's serializing authority. `(room_id, li) -> event`, `li` a signed
   64-bit linear index.
2. **State is materialized, not computed.** Room state at any point is a
   persistent hash-array-mapped trie with structural sharing. Advancing state by
   one event copies ~3 nodes. State at an arbitrary historical point is a single
   pointer lookup.
3. **State resolution is an exception path.** It runs only when a legacy DAG
   peer forks and the branches' states differ, it is the room
   version's own algorithm when it does (§9, ADR 0005), and in a non-federated
   room it never runs at all.
4. **Wire format is unchanged.** Native Spindle rooms are ordinary **room
   version 11** rooms. A chain is a valid DAG. Existing clients and existing
   homeservers cannot tell the difference, which is what makes "completely
   support existing Matrix clients and API" achievable rather than aspirational.
5. **The MSC3995 hub protocol is an optimization on top**, negotiated per room
   via `org.spindle.msc3995.hub`. When peers support it, forks become
   structurally impossible and the exception path is dead code. When they
   don't, we fall back to tolerating rare forks cheaply.

The result: the fast path for a message in a local or hub-owned room is an
in-memory authorization check, a hash, a log append, and a push to subscribers.
No transaction spanning multiple tables, no state group allocation, no
topological sort, no auth chain walk.

---

## 2. Goals and non-goals

### Goals

| # | Goal |
|---|---|
| G1 | Unmodified Element Web/Desktop, Element X, Fluffychat, Cinny, Nheko, and any spec-compliant client work against Spindle with no client changes and no capability negotiation beyond what the spec already defines. |
| G2 | Full Matrix Client-Server API v1.16 surface, including E2EE plumbing, threads, spaces, authenticated media, and both `/sync` and Simplified Sliding Sync (MSC4186). |
| G3 | Federate with Synapse, Dendrite, Conduit/conduwuit and any other spec-compliant homeserver over the unmodified Server-Server API, for room versions 6–11. |
| G4 | Zero state-resolution work, zero auth-chain traversal, and zero topological sorting on the ingest and read paths for rooms with no DAG peers. |
| G5 | Per-room throughput and latency that scales with cores by sharding rooms across single-writer executors, with no cross-room coordination on the hot path. |
| G6 | Ordering authority (the hub) is trusted for *sequence*, never for *content*: every event remains origin-signed and hash-chained, and hub equivocation is detectable and provable. |
| G7 | Offer MSC3995-style linearization as an opt-in federation mode between Spindle peers (§12.7), with a path to MLS (MSC4244 / MSC4256) once those stabilize. The IETF MIMI protocol is not a target. |

### Non-goals

- **Not** a new client protocol. No client SDK changes, no bespoke API.
- **Not** peer-to-peer or serverless Matrix.
- **Not** a replacement for the DAG in rooms that genuinely need leaderless
  operation. Those rooms keep the full DAG semantics; they just don't
  subsidize the ones that don't.
- **Not** an MLS implementation in v1. Megolm/Olm are supported unchanged
  (the server is largely oblivious to either). MLS is a v2 track, §16.
- **Not** a bridge, identity server, or push gateway, though it speaks to all
  three.

---

## 3. Design thesis: where the time actually goes

The costs Spindle is designed to eliminate — and, equally, the ones the current
Rust homeservers have already eliminated for themselves. An earlier revision of
this section measured every row against Synapse and presented the result as an
advantage over DAG homeservers generally. That was wrong for three of the seven
rows, and this table separates the two so each claim names who it is about
(#57).

"conduwuit-lineage" below means Tuwunel and Continuwuity, the servers this
project actually benchmarks against.

| Mechanism | Why the DAG needs it | Synapse | conduwuit-lineage | Spindle |
|---|---|---|---|---|
| State Resolution v2 | Merge divergent state across concurrent branches | O(conflicted state × auth chain); the pathological cases are the "state reset" bugs operators know by name | **Already skipped on the fork-free path** — a PDU with one `prev_event` takes a special case that does not resolve at all | Runs only over a bounded fork window; never in class L/H/P |
| `auth_chain_difference` | Input to state res v2 ordering | Graph reachability over the whole auth chain; the single hottest query in large rooms | **Already avoided** — computed only inside `resolve()`, so never on the fork-free path, and auth chains are persistently cached | Never computed globally; window-bounded, and unnecessary under MSC3995 |
| Topological ordering | `/messages` must paginate in DAG order, which is not insertion order | Maintained `topological_ordering`/`stream_ordering` pairs | **Already solved the same way we do** — a monotonic counter assigned at append, used as the PDU ID, no read-time sort | `li` **is** the topological order, assigned once at write |
| Forward extremity management | Multiple heads must be tracked and merged | Extremity table growth is a known pathology | **Suffers it too**, by their own account: soft-failed events do not prune their predecessors, extremities build up, and synthetic "dummy events" get written to squash the references. Every append reads the whole extremity set, issues a reference query per member, and walks prev events past soft-fails | Exactly one extremity in classes L/H/P; in class D a stale peer PDU adds one transiently, and the next local event merges it away (§4) |
| State groups + deltas | Avoid storing full state per event | Chains of deltas that must be walked; periodic compaction; unbounded growth on fork-heavy rooms | Same shape: a layered `shortstatehash` diff stack walked at read time | Persistent HAMT with content-addressed nodes; O(log n) copy per update, O(1) historical lookup |
| Full state on join | `/send_join` returns the whole room state | 10k-member room = tens of MB and a state res over it | Same: no partial-state or faster-join support | Materialize once into a HAMT root; faster joins (MSC3706/MSC3902) for large rooms |
| Backfill + `/get_missing_events` | Reconstruct ancestors of a received event | Recursive fetch, re-auth, re-state | Same | Still needed for legacy peers; linearized once at ingest, never re-derived |

### 3.1 What the thesis actually is

The rows are ordered by how much they still distinguish us, and the first three
do not. **A DAG homeserver does not run state resolution on a fork-free event.**
Both siblings dispatch on `prev_events` count and take a path documented as
needing no resolution; both compute `auth_chain_difference` only inside
`resolve()`; both already paginate on a write-time counter rather than sorting.
Any framing of this project as "we skip state resolution and they don't" is
false, and #56 measures the consequence: on a real fork our advantage over
`ruma-state-res` is a flat 2.2–3.1× constant factor across the whole range out
to a 512-event fork, the window cap §9.1 then had — not the superlinear gap the
cost column invites a reader to expect.

What survives is the bottom four rows, and they have one thing in common:
**they are bookkeeping, not algorithms.** Maintaining the extremity set,
walking the state-group diff stack, materializing full state on join — this is
the cost of keeping a DAG's shape available for questions that may never be
asked. It is paid per event, on every event, whether or not the room ever
forks.

So the thesis is not that Spindle removes an expensive algorithm. It is that
**linear storage removes the bookkeeping the algorithm needs to exist.** A room
with exactly one forward extremity has no extremity set to prune, no reference
query per member on append, and no dummy events to write when pruning fails. A
materialized content-addressed state root has no diff stack to walk. The
algorithm the bookkeeping was for is still there, in §9, for the bounded case
that genuinely needs it.

The observation that makes this tractable is still the one this section opened
with, restated to survive contact with what the siblings do: **these are all
federation mechanisms**, and a homeserver running a room whose members are all
local is maintaining the machinery for a problem it does not have.

---

## 4. Room classes and the linearity invariant

Every room on a Spindle server is in exactly one class. Class is derived state,
recomputed on membership change, and stored in room metadata.

| Class | Definition | Serializer | State res | Signing |
|---|---|---|---|---|
| **L — Local** | Every joined/invited member is local. No remote server in the room. | This server | Never | Lazy (§8.4) |
| **H — Hub** | This server holds `org.spindle.msc3995.hub`; all remote participants are LM-capable. | This server | Never | Eager |
| **P — Participant** | Another server holds `org.spindle.msc3995.hub`; we submit proposals to it. | Remote hub | Never | Eager (origin signature) |
| **D — DAG** | At least one participant is a legacy homeserver that authors its own `prev_events`. | This server for local events; forks possible | Bounded window only (§9) | Eager |

**Linearity invariant (LI):** *storage order is always linear — every accepted
event receives exactly one monotonic `li` — and the federation overlay is
normally, but not always, a chain.*

In classes L, H and P the whole room is a chain: this server authors every event
with exactly one `prev_event`, the current head, because nobody else appends.

Class D is the exception, and it is why the invariant is stated about storage
order rather than about `prev_events`. When a legacy peer sends a PDU naming a
stale predecessor, that PDU **cannot be rewritten** — its signature covers
`prev_events` — so the room briefly holds more than one forward extremity. The
next locally authored event references *every* current extremity, up to Matrix's
limit of 20, which collapses the DAG back to a single head.

The naive alternative — appending after our own head and ignoring the stale
event — does not merge anything: the stale event remains a forward extremity
indefinitely, and the two heads can carry different state. See
[ADR 0001](../docs/architecture-decisions/0001-linear-storage-dag-overlay.md), which
records this correction and is the normative statement where it and this section
disagree.

### 4.1 Class transitions

```
L ──first remote member joins, peer advertises LM──▶ H
L ──first remote member joins, peer is legacy─────▶ D
H ──legacy server joins──────────────────────────▶ D
H ──we hand off the hub event────────────────────▶ P
P ──we are elected hub───────────────────────────▶ H
D ──last legacy server leaves────────────────────▶ H  (requires quiescence, §9.4)
* ──last remote member leaves─────────────────────▶ L
```

Each transition is recorded in the log, so the class at any `li` is
recoverable. The record is local: a store row keyed by `(room, li)`
(`Keyspace::RoomClassTransition`), written under the room lock by the append that
changed the class, and never sent to a peer. A state event would reach every
server in the room, and an ordinary room must stay an ordinary Matrix room. The
class at `li` is the newest row at or below it, and a room with no row is L.
Class D is not modelled: nothing tells a legacy peer from another, and hub mode
is an overlay (§12.6), so a room with remote members and no `org.spindle.msc3995.hub` is
recorded as plain remote. `D → H` demotion is the only transition that requires care: we must
be certain no in-flight legacy PDU can still arrive. We require a quiescence
period of `2 × federation_timeout` after the last legacy server's `m.room.member`
leave is committed before the room may be treated as fork-free.

The critical consequence: **the class-D machinery is entirely absent from the
class-L and class-H hot paths.** It is not a branch that evaluates to false; the
executor for those rooms does not contain the code.

---

## 5. Core data model: the linear log

### 5.1 The linear index

Each room has an ordering key `li: i64` and two monotonic counters in room
metadata:

- `next_forward: i64`, starting at `1`, incremented for every appended event.
- `next_backward: i64`, starting at `0`, decremented for every backfilled event.

Live events get ascending positive `li`. History fetched by backfill gets
descending non-positive `li`. Backfill always proceeds strictly backwards from
the current earliest known event, so no insertion *between* two stored events is
ever required and a plain integer key suffices — no fractional indexing, no
rebalancing.

The one exception is history missing from the *middle* of the log: a server
that was offline longer than dependency recovery can span accepts the room's
next event across a gap, and the history between its old head and that
event has no `li` to take. It is stored as a *gap segment* outside the log
(§6.6), not by renumbering it.

`li` is the room's topological ordering by construction. `/messages` pagination
is a reverse range scan. `prev_batch`/`next_batch` tokens are `t{li}`.

### 5.2 Event record

```rust
struct LogEntry {
    li: i64,                      // ordering key, primary
    event_id: EventId,            // $ + unpadded-b64url(reference_hash)
    prev_li: i64,                 // doubly-linked: predecessor's li
    kind: EventKind,              // Message | State | Ephemeralized | Rejected
    state_key_slot: Option<u32>,  // interned (type, state_key) id, state events only
    sender: UserId,
    origin_server_ts: u64,
    depth: u64,                   // maintained for DAG projection only
    state_root: Option<StateRoot>,// present iff this entry changed state
    flags: u16,                   // redacted, soft_failed, outlier, locally_authored, ...
    federation_json: Blob,        // canonical JSON PDU, exactly as signed
    client_json: Blob,            // pre-rendered client-format event (§10.6)
}
```

Two rendered forms are stored. The read:write ratio in a chat server is
enormous — every message is written once and read by every member, on every
device, plus every reconnect and every back-scroll. Rendering the client
representation at write time turns `/messages` and `/sync` timeline assembly
into a framing operation over blobs, with no JSON reparse and no re-serialization.
The cost is disk, which is cheap, and a rebuild step on format changes, which is
a versioned migration.

`federation_json` is the byte-exact canonical JSON that was signed. It is never
regenerated, because regenerating it risks a different byte sequence and a
signature that no longer verifies.

### 5.3 The hash chain

Beyond the standard Matrix `prev_events`/reference-hash linkage, the serializing
server maintains a **log chain**: a running hash

```
chain[li] = BLAKE3( DOMAIN || chain[li-1] || event_id[li] )
```

seeded from `BLAKE3(DOMAIN)`, where `DOMAIN` is `"spindle-log-chain-v1\0"`. The
serializer signs `(room_id, li, event_id, chain[li])` with its Ed25519 server
key and stores that signature. This is a transparency-log construction, and it
is what upgrades "trust the hub for ordering" into "detect the hub cheating
about ordering" (§13.3).

Two properties are load-bearing and are tested as such. Each value commits to
the *entire* ordered history before it, so the same events in a different order
produce a different chain — attesting to sequence, not merely to membership.
And a divergence never re-converges: two histories that differ at one index
disagree at every index after, even where later events are identical, so the
first differing value localises the change.

**A truncated room restarts the chain from a checkpoint.** Retention (§14.3)
deletes the entries below a floor. The room then stores `chain[floor - 1]`
beside the floor, and every restore seeds the chain from it instead of from
the domain seed. The checkpoint is written before the first delete, so an
interrupted truncation still loads. Entries kept below the floor carry no
chain value, like backfilled history.

**Only forward-appended entries carry a chain value.** Backfilled history was
sequenced by another server and arrives with its own provenance; attesting to
an order we did not choose would be a claim we cannot back. A server's chain
covers what it ordered.

An earlier revision specified SHA-256 here. BLAKE3 is used instead, for
consistency with the state trie's content addressing (§6.1) and its
domain-separation convention: one hash function and one input-framing rule
across the codebase means no construction's value can be replayed as another's.
Nothing in Matrix constrains this choice — the chain is Spindle's own
attestation, not a spec-defined wire hash — but if it is ever standardised for
cross-implementation equivocation proofs, the algorithm becomes an interop
concern and should be revisited then.

### 5.4 Indexes

| Index | Key → Value | Purpose |
|---|---|---|
| `log` | `(room_id, li)` → `LogEntry` | Primary; range scans for pagination |
| `event_index` | `event_id` → `(room_id, li)` | `/event`, `/context`, redaction targets |
| `state_nodes` | `node_hash` → `HamtNode` | Content-addressed state trie (§6) |
| `state_roots` | `(room_id, li)` → `StateRoot` | Sparse: only at state-changing `li` |
| `relations` | `(room_id, target_event_id, li)` → `(rel_type, event_id)` | Threads, edits, reactions. *Amended from `(…, rel_type, li)`: with the type ahead of `li`, the type-less `/relations` arity cannot return timeline order — a length-prefixed `rel_type` sorts by length before bytes. Found by test; see `docs/divergence.md` §4.6.* |
| `membership` | `(room_id, user_id)` → `(membership, li)` | Fan-out, ACL, room lists |
| `user_rooms` | `(user_id, room_id)` → `membership` | Room list, sliding sync |
| `stream` | `stream_id` → `(room_id, li)` | Global order for `/sync` catch-up (§10.2) |
| `chain_sigs` | `(room_id, li)` → `Signature` | Log-chain attestations |

All of these are ordinary sorted-key ranges. There is no join, no recursive CTE,
and no graph traversal in any read path.

---

## 6. State without state resolution

### 6.1 The structure

Room state is a map `(event_type, state_key) -> event_id`. Spindle represents it
as a **persistent hash-array-mapped trie** (HAMT), 32-way branching, keyed by a
64-bit hash of the interned `(type, state_key)` pair.

- Nodes are **content-addressed**: a node's identity is the BLAKE3 hash of its
  serialized contents. Identical subtrees across snapshots, across rooms, and
  across restarts deduplicate automatically in the `state_nodes` column family.
- Updating one key is **path copying**: allocate a new leaf and ~`log32(n)` new
  internal nodes, reusing every untouched subtree. For a 30,000-state-event room
  that is 3–4 node writes, roughly 500 bytes.
- A `StateRoot` is a 32-byte hash. Storing the full room state at every
  state-changing event costs 32 bytes plus the path copy.

### 6.2 The two operations

```
apply(root, event) -> root'          // fold one state event; O(log n) node copies
lookup(root, type, state_key)        // O(log n) pointer chases, all in memory when hot
```

That is the entire state subsystem for classes L, H and P. There is no state
group table, no delta chain to walk, no compaction job, no `state_group_edges`,
no "prune the state groups" cron, and no way to produce a state reset — because
there is nothing to resolve.

### 6.3 State at an arbitrary point

```
state_at(room, li) = state_roots.range(..=(room, li)).next_back()
```

One reverse seek in a sorted index, then O(log n) lookups in the trie. This
makes historical state — which Synapse pays for with state groups and which
drives a large fraction of its storage — effectively free, and it makes
`/messages` with `lazy_load_members`, `/context`, and `/state` at a point all
trivial.

### 6.4 In-memory representation

Each active room's executor holds `Arc<HamtNode>` for the current state root,
fully resident. Cold subtrees are loaded on demand from `state_nodes` and cached
globally (content addressing means one shared cache serves all rooms).
A room with 50k state events holds on the order of a few MB resident; rooms
evict to disk under an LRU keyed by last activity, retaining only the 32-byte
root.

**Status.** Eviction of idle rooms is built as a count budget:
`[storage] max_resident_rooms` (default 4096) drops the rooms untouched for
longest when a load takes the open count past it. A room that something still
holds, a partial-state room and a room with an unmerged fork are kept. Eviction
drops the whole room, not "all but the root". While a room is resident, its
entry index is a tail window: the newest `log_tail_window` entries stay in
memory and older entries are read back from the store on demand. The
event-to-position index windows with the entries: the store keeps a
position row for every entry, written in the entry's own batch and deleted
with it, so a position outside the window is read back from the store like
the entry itself. A store written before the index existed gains the rows
on the first load that windows the room, filled from the log that load
restored; a marker row records the fill, and a fill interrupted before the
marker lands is repeated by the next load. Per-room memory is therefore
the windowed entries and their positions, and nothing that grows with the
room (#816).
The snapshot window below is built, and loads use a chain checkpoint: the list
at the end of this section says how.

Within a room the same rule applies per entry. Every log entry keeps its state
root — 32 bytes, forever — but the materialized snapshot it names is held only
while something can still ask for it. Retaining one snapshot per entry sounds
free, because the trie shares structure perfectly, but it is not: each append
path-copies `O(log n)` nodes and keeping every root alive keeps every version of
every copied path alive with it, so memory grows with the length of the log
rather than with the size of the state.

Snapshots are therefore retained for:

- the most recent `resident_window` entries (512 by default). This window
  limits memory only. Spindle can still resolve a fork of any depth. If a
  resolution needs the state of an older parent, Spindle reads it from the
  store by its root. The window decides only which forks pay for that read;
- every forward extremity, at any age. A class-D stale peer event can leave an
  extremity arbitrarily far back (ADR 0001), and the next local event has to
  merge that extremity's state with the head's;
- the entry just written, so a backfill prepend — which takes an index far
  below the window floor — can hand its `/state_ids` state to the store before
  it is dropped.

Anything else is rehydrated from `state_nodes` by its root, which is `O(log n)`
in the size of the state. The bound is asserted rather than assumed: a room
whose resident count tracks its length has lost it.

**Status.** The number of resident rooms is bounded. The entry payloads and
the event positions kept per resident room are bounded by the tail window.

- `[storage] max_resident_rooms` (default 4096, `0` for no limit) caps the
  open rooms. When a load or a new room takes the count past it, the rooms
  untouched for longest are dropped. The metrics are
  `spindle_rooms_resident` and `spindle_rooms_evicted_total`.
- `[storage] log_tail_window` (default 8192, `0` for the whole log) caps the
  entries a resident room's log keeps in memory. An entry past the window is
  read from the store when something asks for it, and answers as a resident
  one does. Its position is read from the store the same way.
- A room is dropped only when nothing holds it: no reader, writer or
  federation task has its lock, no load is in flight for it, it is not
  mid-resync (partial state), and it has no unmerged fork. A busy room
  keeps the count above the limit until it is idle.
- A dropped room loads from the store like a restart. Every cache kept for
  it is cleared with it. Only `receipt_marks` and the extremity merge
  bookkeeping stay, because the store cannot rebuild them.
- A resident room keeps a tail window of its entry index in memory
  (`entries` in `RoomLog`), not the whole index. `positions` is held in full:
  no stored index maps an event to its position, so the log cannot read it
  back. That is the part of #816 that remains.
- Appends record the chain value every 1024 sequenced entries, in the same
  batch as the entry it belongs to. A load starts its chain check from the
  newest record and checks only the entries above it. If the record and the
  rows disagree, the load ignores the record and checks every row. The
  exhaustive load never uses the record: it checks every value there is.
- The retention rule in the first paragraph is therefore only half true
  today: rooms evict, but the log index of a room that stays open does not.

### 6.5 Backfilled history

Backfilled events have `li <= 0` and their state must be established backwards.
Rather than computing state per event, Spindle backfills in chunks:

1. Fetch a chunk via `/_matrix/federation/v1/backfill` (descending).
2. Reverse it to ascending order.
3. Fetch `/_matrix/federation/v1/state_ids/{roomId}?event_id=` **once**, at the
   oldest event of the chunk.
4. Materialize that state into a HAMT root.
5. Fold forward across the chunk, writing `state_roots` as it goes.

One `/state_ids` round trip per chunk rather than per event, and one materialize
rather than a state res per event. Fetching state for backfilled ranges is
asynchronous and does not block `/messages`: events are served with their
`li` order immediately, and lazy-loaded member state resolves as the chunk's
state materializes.

### 6.6 Gap segments: history missing from the middle

An event accepted across a federation gap (`append_across_gap`) is placed at
`li = G`, directly above this server's old head; the room's history between
the two is missing, and a durable gap marker names the predecessors `G` cites
that this server lacks. A background task fills it, one chunk at a time, by
the §6.5 procedure walked from the marker instead of from the earliest event:

1. `/backfill` from the walk's frontier (initially the marker's missing
   predecessors), keeping only events the walk asked for — the frontier and,
   transitively, their `prev_events`. Event IDs are reference hashes, so
   everything kept is pinned by `G`'s signature; a branch ends where it meets
   an event this server holds.
2. Verify each event (hash, signatures, ID); fetch, verify and authorize any
   auth event this server lacks.
3. `/state_ids` **once per chunk**, at its oldest event; fold that state
   forward across the chunk, judging each event against its auth events and
   the folded state before it. An event that fails is walked through but
   kept out of the timeline.
4. Store the chunk and the walk's new frontier (in the marker) in one atomic
   write. A forged or refused chunk stores nothing; a restart resumes from
   the last stored chunk. The marker is removed when the frontier is empty.

There is no `li` between `G - 1` and `G`, so the chunk is not given one. Each
gap's events are a **segment** keyed by its anchor `G`: positions in a band
reserved far below every `li` (`-2^62 + G·2^20 + seq`), `seq` counting down
from just below `G` as the walk goes back, so one segment's positions are
contiguous and in order. Pagination reads the room in *stitched* order — the
log's, with each segment spliced in directly below its anchor:

    … G+1, G, [segment of G, newest first], G-1, G-2 …

`/messages` tokens remain `t{position}`; a token inside a segment names a band
position, and the walk resumes there in either direction. `/context` stitches
the same way and returns the state stored with the segment event. A room
with no segment pages by the plain range scan of §10.4.

Segment events are outside the log by design: they take no stream position
(so `/sync` never fans them out and push never sees them), never become
forward extremities, and never change the room's current state. They are
served to clients and over `/event`, but not over `/backfill` or
`/get_missing_events`, are not searchable, and have no relation index. A
segment is visible to a reader who may see both sides of the gap (`G - 1`
and `G`). Redactions apply as they would have live: one inside the segment
rewrites its target, and one whose target has not arrived yet is held
until backfill brings the target in.

Peers are chosen as for recovery — the server that served `G`'s state, `G`'s
origin, then the servers with the most joined members — leaving out any still
cooling down from a 429 or a 403 for that room. Only a server with a member
joined now is asked. A server whose users all left is not asked, and a gap
with no such server waits. The ranking comes from the membership index and is
cached against the state root. In a partial-state room, the resident's
`servers_in_room` follow the ranked servers. Chunks are paced
(`gap_backfill_interval_ms`), a failed gap backs off, and a gap that outgrows
`gap_backfill_max_events` is left truncated rather than fetched without end.

A remote join leaves a gap of the same kind. The `send_join` response has the
room's state and auth chain, but not its history (§11.5). The join is the
anchor, and its `prev_events` are the first frontier. The events that the join
put into the log are state, not history. Thus the walk goes through them and
does not stop, and it folds their state into the chunk's state. The walk stops
at the create event, or after 1,000 events.

---

## 7. Authorization

Authorization is unchanged from the Matrix spec — the same rules, evaluated in
the same order, producing the same accept/reject/soft-fail outcomes. What
changes is how the inputs are obtained.

### 7.1 Auth on the fast path

For an event authored locally or received into a linear room, the auth check is:

1. `lookup(current_state_root, "m.room.create", "")`
2. `lookup(current_state_root, "m.room.power_levels", "")`
3. `lookup(current_state_root, "m.room.member", sender)`
4. For `m.room.member`: also `("m.room.member", state_key)`,
   `("m.room.join_rules", "")`, `("m.room.third_party_invite", token)`, and for
   restricted joins the `join_authorised_via_users_server`'s member event.

At most six trie lookups against an in-memory structure, then the auth rules.
**No auth chain is traversed.** The DAG's auth chain exists to let a server
verify an event against state it may not have; a serializer that holds the
authoritative current state does not need it.

`auth_events` is still *written into* the event, derived from the same lookups,
because the DAG projection and every legacy peer expect it. Deriving it is free —
it is the same six lookups.

### 7.2 Rejection and soft-fail

Both are retained exactly per spec (§9.3). A received event is checked against
its auth events, against the state before it — its parents' states, resolved
when they differ — and against the room's current state. A rejected event
changes no state; a soft-failed one keeps its own write for any child that
names it. Neither is sent to clients nor becomes a forward extremity, and both
remain valid DAG ancestors. *Amended (ADR 0005):* they are kept as sidelined
entries beside the log rather than flagged inside it, so no timeline reader
can show one by forgetting a flag.

### 7.3 Power level changes

A `m.room.power_levels` change is a single `apply()`. Nothing is recomputed for
existing events — Matrix authorizes events against the state *at* the event, not
current state, and `state_at(li)` is already O(1). This is the case that
produces the worst state-group behavior in DAG servers and it is uneventful here.

---

## 8. The ingest pipeline

### 8.1 Local event, class L or H — the hot path

```
client PUT /_matrix/client/v3/rooms/{r}/send/{type}/{txn}
  │
  ├─ 1. transaction-id dedup (per-device LRU + durable table)
  ├─ 2. route to room executor for shard(r)          ── no lock; mpsc to owner
  │
  │  ── inside the room executor, single-threaded, no contention ──
  ├─ 3. auth check: ≤6 HAMT lookups against resident state_root
  ├─ 4. li = next_forward++;  prev_event = head_event_id
  ├─ 5. build PDU: auth_events from step 3, depth = head.depth + 1
  ├─ 6. canonical JSON (streaming, no intermediate Value)
  ├─ 7. content hash (SHA-256); redact; reference hash → event_id
  ├─ 8. render client_json
  ├─ 9. if state event: state_root' = apply(state_root, e)
  ├─ 10. append to WAL  ─────────────────────────────▶ group commit (§8.3)
  ├─ 11. head = (li, event_id, state_root'); chain[li] = H(chain[li-1] || id)
  └─ 12. publish (room, li) to the room's subscriber list  ──▶ §10.3
```

Steps 3–9 are pure CPU on resident data. Step 10 is a sequential append. Step 12
is a slice iteration over local subscribers. Nothing in this path touches
another room, another shard, or a shared mutable structure.

Note what is *absent*: no state group allocation, no `event_auth_chains`
insertion, no forward-extremity update, no topological ordering computation, no
`current_state_delta_stream` maintenance, no cross-table transaction.

### 8.2 Federation ingest, class D or H

```
POST /_matrix/federation/v1/send/{txnId}
  │
  ├─ 1. X-Matrix auth; reject unsigned/unknown origin
  ├─ 2. structural validation, size caps, per-origin rate limit
  ├─ 3. batch-verify Ed25519 signatures across all PDUs in the transaction
  ├─ 4. durable enqueue of raw PDUs, partitioned by room
  ├─ 5. respond 200 with per-PDU results
  └─ 6. per-room executors drain their partitions:
         ├─ prev_events all known?  ── no ──▶ /get_missing_events, then retry
         ├─ state before = parents' states, resolved if they differ (§9.2)
         ├─ receipt checks: auth events, state before, current state (§9.3)
         └─ append at tail (§8.1 steps 3–12), or sideline if refused
```

Step 3 uses batched Ed25519 verification, which amortizes the dominant per-PDU
cost across a transaction of up to 50 PDUs. Step 5 acknowledges after durable
enqueue rather than after full processing; this is the difference between a
federation `/send` that responds in single-digit milliseconds and one that
blocks a remote server's whole outbound queue behind our slowest room.

### 8.3 Durability

WAL append with **group commit**: the fsync is batched across all rooms on a
shard, flushed on whichever comes first of `N` pending entries or `T`
microseconds. Three configurable modes:

| Mode | Behavior | Use |
|---|---|---|
| `strict` | fsync before responding to the client | Regulated / single-node deployments |
| `group` *(default)* | fsync batched, ≤1 ms window, response after batch | General |
| `relaxed` | OS page cache, periodic fsync | Ephemeral / test |

**Status.** All three modes are built. `[storage] durability` chooses one, and
`group` is the default. The mode applies to room commits. Account, token,
device, one-time key and signing key writes never fall below `group`: `strict`
raises them to `strict`, and `relaxed` leaves them at `group`. Under `relaxed`
a timer fsyncs the journal every `[storage] relaxed_sync_interval_ms` (1 s by
default), so a crash loses at most that window. A batch can now delete as well
as write. There is one journal for the whole store, not one for each shard.

Because ordering is decided before durability, a crash can only lose a suffix of
the log — never reorder it, never fork it. Recovery truncates to the last
complete chain-hash entry and resumes; any client whose event was in the lost
suffix retries with the same transaction ID and gets a fresh `li`.

### 8.4 Lazy signing

The Matrix reference hash (and therefore the event ID) is computed over the
**redacted event with `signatures`, `age_ts` and `unsigned` removed**. Signing
therefore does not affect the event ID.

In class-L rooms, Spindle computes the event ID and appends immediately, and
signs asynchronously (or not at all until the room first federates). Ed25519
signing is the single most expensive operation in the local send path; deferring
it off the latency path is a meaningful win for the most common room type on any
private deployment. Signatures are backfilled over the log — in `li` order,
which the chain hash makes verifiable — at room promotion `L → H` or `L → D`.

---

## 9. Fork handling: the only place state resolution survives

Forks are possible only in class D, only from legacy peers, and only when a peer
authors an event whose `prev_events` are not our head — i.e. it sent concurrently
with us or was partitioned.

*Amended by ADR 0005 (#563).* The fork merge this section first specified —
three cases, two of them resolved without state resolution — does not equal
Matrix state resolution, and a server whose state disagrees with its peers'
after a fork never converges with them. What follows is what Spindle does
instead; the counterexamples are in ADR 0005 and in
`spindle-core/tests/state_res_equivalence.rs`.

### 9.1 The window

Let `A` be the greatest `li` such that every `prev_event` of the incoming event
is at `li <= A`. The **fork window** is `(A, head]`. In practice `|window|` is
bounded by the network round trip times the room's event rate: single digits in
almost every real case.

The window is found by a bounded reverse breadth-first search from the tips
that stops as soon as the frontiers meet, with the budget applied to nodes
*visited* (`RoomLog::fork_window`). It no longer feeds resolution — resolution
takes whole states, which every entry already has (§6) — and stays as the
bounded ancestry measurement it is, for diagnostics and the benchmarks.

### 9.2 One rule: resolve whenever the parents' states differ

Wherever Spindle needs one state from several — the state before an event
(received, authored here, or asked for by `/state_ids`), and the room's current
state over its forward extremities — it compares the parents' state roots:

- **One parent, or parents with identical state:** that state. No resolution.
  This is the common case by far: a fork of messages, a non-state event on a
  stale parent, and every event of a linear room. It is also the only case in
  which the old fork merge provably equals state resolution: with identical
  inputs the conflicted set is empty in every room version's algorithm, and
  each returns the input unchanged.
- **Parents with different states:** the room version's algorithm — v1 for
  room version 1 (`state_res_v1`), v2 for versions 2–11, v2.1 for version 12
  — over the parents' materialized states (`spindle_server::state_res`).

Cost is the fork's, not the room's. Inputs are snapshots in hand; the auth
difference is Synapse's walk over a ranked, cached auth DAG, stopping as soon
as every set reaches what is left; resolutions are cached by the content
addresses of their inputs, so the next local event, the room's current state
and a peer's event over the same tips share one. ADR 0005 has the details.

### 9.3 Receipt checks and the current state

A received PDU passes the spec's checks in the spec's order: against its auth
events, against the state before it (§9.2), and — unless its parents are
exactly the forward extremities — against the room's current state. Failing
either of the first two rejects it; failing only the third soft-fails it. Both
are kept outside the linear log (`SidelinedEntry`): a later event may name
them, and its state is computed through them, but they have no `li`, no stream
position and no client-visible body, and neither is a forward extremity.

The room's current state is its forward extremities' states resolved
(`RoomLog::current_state`): with one extremity, that event's state; with
several, recorded after every append and recomputed once when a room reopens
with a fork open. It — not the state after the newest entry, which after a fork
is one branch's — is what local events are authorized against and what
clients are told.

### 9.4 Making forks impossible

Forks exist only because legacy peers author their own `prev_events`. Under
MSC3995 (§12) participants submit Linearized PDUs and the hub assigns
`prev_event`, so a fork cannot be constructed. For rooms where every peer is
LM-capable, the class is H, and §9 is unreachable code.

---

