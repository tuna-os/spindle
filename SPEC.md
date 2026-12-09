# Spindle — a linearized Matrix homeserver

**Status:** design specification, v0.1
**Scope:** a Matrix homeserver whose internal room model is an append-only linear
log rather than a DAG, which speaks the unmodified Matrix Client-Server API to
existing clients and the unmodified Server-Server API to existing homeservers,
and which pays the cost of state resolution only in the narrow cases where a
peer actually forces a fork.

---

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
   via `m.room.hub`. When peers support it, forks become structurally impossible
   and the exception path is dead code. When they don't, we fall back to
   tolerating rare forks cheaply.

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
| G7 | Interoperate with the IETF MIMI direction: MSC3995 linearization as a first-class federation mode, with a path to MLS (MSC4244 / MSC4256) once those stabilize. |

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
| **H — Hub** | This server holds `m.room.hub`; all remote participants are LM-capable. | This server | Never | Eager |
| **P — Participant** | Another server holds `m.room.hub`; we submit proposals to it. | Remote hub | Never | Eager (origin signature) |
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
[ADR 0001](docs/architecture-decisions/0001-linear-storage-dag-overlay.md), which
records this correction and is the normative statement where it and this section
disagree.

### 4.1 Class transitions

```
L ──first remote member joins, peer advertises LM──▶ H
L ──first remote member joins, peer is legacy─────▶ D
H ──legacy server joins──────────────────────────▶ D
H ──we hand off m.room.hub───────────────────────▶ P
P ──we are elected hub───────────────────────────▶ H
D ──last legacy server leaves────────────────────▶ H  (requires quiescence, §9.4)
* ──last remote member leaves─────────────────────▶ L
```

Transitions are themselves state events in the log, so the class at any `li` is
recoverable. `D → H` demotion is the only transition that requires care: we must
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

## 10. Client-Server API compatibility

**The contract is the published spec, not a subset.** Every mapping below exists
to make the standard endpoint behave exactly as specified while exploiting the
linear log underneath.

### 10.1 Compliance surface

| Area | Endpoints | Notes |
|---|---|---|
| Auth | `/login`, `/logout`, `/refresh`, `/register`, UIA flows, `/account/*` | Password + SSO; MSC3861 (OAuth 2.0 / next-gen auth) as a delegated mode |
| Sync | `/sync` (v3), `/sync` Simplified Sliding Sync (MSC4186) | Both, §10.2–10.3 |
| Rooms | `/createRoom`, `/join`, `/knock`, `/invite`, `/leave`, `/forget`, `/kick`, `/ban`, `/upgrade` | Room versions 6–11; native rooms are v11 |
| Events | `/send`, `/state`, `/event`, `/context`, `/messages`, `/relations`, `/redact` | §10.4–10.5 |
| Threads | `/relations/{id}/m.thread`, `m.thread` aggregation, `/threads` (MSC3856) | Server-side aggregation from the `relations` index |
| Receipts | `/receipt`, `/read_markers`, `m.fully_read` | Ephemeral stream |
| Typing / presence | `/typing`, `/presence` | Presence switchable, on by default (§18.4) |
| E2EE | `/keys/upload`, `/keys/query`, `/keys/claim`, `/keys/changes`, `/sendToDevice`, `/room_keys/*`, cross-signing, key backup, dehydrated devices | Server is a transport; §16 |
| Media | `/_matrix/client/v1/media/*` (authenticated media, Matrix 1.11) with legacy `/_matrix/media/v3` for compatibility | §17.3 |
| Spaces | `/hierarchy`, `m.space.child`, `m.space.parent` | Hierarchy walked from the `relations` and state indexes |
| Push | `/pushrules/*`, `/pushers/*`, push gateway protocol | Rule evaluation at fan-out |
| Capabilities | `/capabilities`, `/versions` | Advertises supported spec versions and room versions honestly |
| Admin/AS | Application Service API v1, `/_synapse/admin`-equivalent under `/_spindle/admin` | AS transactions ordered by the same stream |

Anything a spec-compliant client may call, Spindle answers. Where a client
depends on Synapse-specific behavior that is not in the spec, that is tracked as
a compatibility bug against Spindle, not as client breakage.

### 10.2 Sync tokens and the global stream

`/sync` requires a total order across rooms. Spindle assigns each committed event
a server-global `stream_id` from a sharded atomic counter, indexed by
`stream -> (room_id, li)`.

Because commits complete out of order, the *visible watermark* is the highest
contiguous committed `stream_id`: an id is publishable only when every lower id
has been durably committed. In-flight ids are tracked in a small interval set per
shard. This is the standard multi-writer stream problem and it is solved the
standard way; the important part is that it is a per-shard integer structure, not
a database query.

Sync tokens are opaque multipart strings:

```
s{events}_{receipts}_{account_data}_{to_device}_{device_lists}_{presence}
```

Each component is an independent stream position, so a burst on one stream
cannot stall another.

#### Current-state deltas

A client folds the timeline into its state, and the timeline is in arrival
order. That is wrong when an event is not the newest word on its key. An event
on a stale parent can lose state resolution. A fork can put a key back to an
older event. An event accepted across a gap brings the peer's state with it.

When an append moves the room's current state by more than the event itself,
the server writes a delta row under the event's stream id, keyed
`(room_id, stream_id)`. It lists each `(type, state_key, event_id)` that
changed. The row is written before the stream id is released, so a sync that
reads the event also reads the delta. A linear append has no row.

An incremental `/sync` takes the current event of every key that its events or
its deltas touched. With `use_state_after` that is the `state_after` block.
Without it, events the timeline already carries are left out of `state`.
Sliding sync counts the events a delta names as changed. A classic client still
folds a losing event that sits inside its own timeline window, because the
protocol gives it no way to undo that.

### 10.3 Sync as push, not poll

Every long-polling `/sync` and every sliding-sync connection registers with the
subscriber list of each room it watches. Step 12 of §8.1 pushes `(room, li)`
directly to those subscribers. The response is assembled from the room's **hot
tail** — an in-memory ring buffer of the last N (default 512) entries holding
pre-rendered `client_json`.

For an active client, a `/sync` response involves no storage read at all: the
events are in the ring, the state is in the resident trie, and the response is
a framing of existing byte slices.

Storage is touched only for catch-up (a client returning after being offline),
which is a range scan over `stream` and then over `log`, both sequential.

Simplified Sliding Sync (MSC4186) is the preferred path and what Element X will
use: connection state (the client's list ranges, subscriptions, and per-room
`timeline_limit`) is held in memory keyed by `conn_id`, with a durable cursor so
a server restart degrades to a re-initial-sync rather than a wrong answer.

### 10.4 Pagination

`/messages` is a reverse range scan of `log` between two `li` values. Tokens are
`t{li}`. That is the whole implementation.

This is worth stating plainly because it is the endpoint that most visibly
misbehaves on DAG servers: back-paginating a large room needs topological
ordering over a graph that may need backfilling mid-scan. Here, ordering was
decided at write time, and a gap in history is a contiguous `li` range that is
either present or not.

A room with a filled federation gap is the one exception: its scan splices
each gap segment in below the event accepted across the gap (§6.6). Paging
back into a gap still being filled moves that room to the front of the
backfill queue; the page is served from what is held and does not wait.

`limit`, `filter`, and `dir` apply as specified. Filters that exclude by type or
sender are evaluated against the fixed-width header fields of `LogEntry` without
deserializing `client_json`.

### 10.5 `/context` and `/event`

`event_index` gives `(room, li)`; `/context` is a symmetric scan around it and
`state_at(li)` for the state block. `lazy_load_members` intersects the senders in
the returned window with the member state at that root.

### 10.6 Pre-rendered client JSON

`client_json` is the event as a client sees it — `event_id`, `sender`, `type`,
`content`, `origin_server_ts`, `room_id`, `state_key`, and `unsigned` minus the
per-request fields. `unsigned.age` and `unsigned.transaction_id` are
request-dependent and are patched in at framing time by a byte-level splice into
the stored object, avoiding a parse.

Redaction rewrites `client_json` in place and marks the flag;
`federation_json` is retained unmodified because the redacted-original must
still verify. Edits (`m.replace`) are aggregated at read time from the
`relations` index, as the spec requires — the original event is not mutated.

---

### 10.6 Registration approval (MSC3866)

With `[registration] require_approval = true`, a registration that
finishes its UIA stages creates the account with `pending_approval` set.
Spindle follows the MSC where it says that the account exists and that a
login answers with a dedicated errcode. It departs in these places:

- **Errcode.** The MSC has no stable errcode, so a login answers 403
  `ORG.MATRIX.MSC3866_USER_AWAITING_APPROVAL`, as Synapse does. The errcode
  comes only after the right password, so it does not tell a stranger which
  names exist.
- **No session at registration.** The response carries `user_id` and no
  `access_token`, as for `inhibit_login`. The one place that mints a session
  (`Accounts::create_session`) refuses a pending account, so no login path
  (password, login token, OIDC) can skip the check.
- **Admin API.** Spindle uses its own routes, not the Synapse user PUT:
  `GET /_spindle/admin/v1/registrations/pending` (also under `/_synapse/admin/v1`), and `POST` to
  `.../pending/{user_id}/approve` and `.../reject`. Both actions are written
  to the audit log. A rejection deactivates the account. The name stays
  taken, as for any deactivation, because releasing it would let a stranger
  inherit the identity.
- **Not built.** The operator console page, and the `approval_notice_medium`
  hint in the login error.

## 11. Federation: the Server-Server API

Spindle implements the full S2S API. The linear log is projected into DAG form
on the way out and linearized on the way in; peers see an ordinary homeserver.

### 11.1 The DAG projection

For any log entry, the federation representation is `federation_json` verbatim —
the bytes that were signed. `prev_events` is the array written at ingest — one
element in a fork-free room, or the merged extremity set described in §4 — `auth_events` the derived set, `depth` the monotonic counter. A remote
server receiving our events sees a room whose DAG is a chain, which is a
perfectly ordinary DAG that happens never to require state resolution. Nothing
about it is non-standard, and no peer needs to know Spindle exists.

### 11.2 Endpoints

| Group | Endpoints |
|---|---|
| Transport | `PUT /send/{txnId}`, `/_matrix/key/v2/server`, `.well-known/matrix/server`, SRV resolution |
| Membership | `/make_join`, `/send_join` (v2), `/make_leave`, `/send_leave` (v2), `/invite` (v2), `/make_knock`, `/send_knock` |
| State | `/state/{roomId}`, `/state_ids/{roomId}`, `/event_auth/{roomId}/{eventId}` |
| History | `/backfill/{roomId}`, `/get_missing_events/{roomId}`, `/event/{eventId}`, `/timestamp_to_event` |
| Directory | `/query/directory`, `/query/profile`, `/publicRooms`, `/hierarchy/{roomId}` |
| Devices/keys | `/user/devices/{userId}`, `/user/keys/query`, `/user/keys/claim` |
| Media | `/_matrix/federation/v1/media/download`, `/media/thumbnail` (authenticated media) |
| Misc | `/openid/userinfo`, `3pid/onbind`, `/exchange_third_party_invite` |
| EDUs | `m.typing`, `m.receipt`, `m.presence`, `m.direct_to_device`, `m.device_list_update`, `m.signing_key_update` |

**Status.** Two parts of this table are designed only. The server does not
serve `3pid/onbind` or `/exchange_third_party_invite`
([spec-gaps.md](docs/spec-gaps.md)). The client `/hierarchy` and room summary
read only rooms that this server holds, and they do not ask other servers
(#823).

### 11.3 Outbound

One ordered queue per destination, drained by a dedicated task: up to 50 PDUs
and 100 EDUs per transaction, one transaction in flight per destination as the
spec requires. Exponential backoff on failure, capped at about a minute
while the outage is young; after ten minutes each wait is as long as the
outage so far, up to a day, and a request from the destination ends it. The
backoff is stored, so a restart resumes it. On recovery from a long outage,
catch-up sends the newest events of each room rather than the backlog, and
the peer fetches the gap through `prev_events`; to-device messages and
device-list updates are never dropped (#801).

Hub fan-out in class H broadcasts to all participant destinations in parallel
from the room's executor, with the per-destination queues absorbing slow peers.

### 11.4 Inbound `/send` and head-of-line blocking

The spec permits per-PDU results, and Spindle uses that: signature verification
and structural validation happen synchronously (so a malformed transaction is
rejected immediately), and semantic processing happens in the room executor.
A transaction touching ten rooms is fanned into ten partitions and never blocks
on the slowest.

Rate limiting is per-origin and per-room, with a separate budget for events that
trigger `/get_missing_events` — the classic amplification vector. Accepting an
event across a gap (§6.6) fetches a room's state and auth chain, so it is
capped separately, per room and per origin over a window
(`gap_acceptances_per_room`, `gap_acceptances_per_origin`). When a dependency
fails verification, Spindle does not get it again for
`dependency_failure_ttl_secs`. In that time, Spindle refuses at once each event
that names it, and sends no request to a peer.

### 11.5 Joining an existing large room

`/send_join` may return megabytes of state. Spindle:

1. Streams the response, materializing state directly into a HAMT root without
   building an intermediate map (each state event is one `apply()`).
2. Verifies signatures in batches during the stream.
3. Sets `li = 1` at the join point, `next_backward = 0`, and starts serving
   immediately.
4. Records the history before the join as a gap at the join, and fills it
   in the background per §6.6.

Faster room joins (MSC3706, spec v1.6) are built on both sides. Every remote
join asks `send_join` for `omit_members`; a resident that answers
`members_omitted` hands over the non-member state, the joiner's own member
event and, in an unnamed room, the heroes', with `servers_in_room`. The join
returns with the room marked partial (a persisted record), usable at once for
reading and sending: this server's events also go to `servers_in_room`, and an
incoming event takes a member slot the partial state lacks from its own,
already verified auth events. Membership-dependent operations wait instead:
`/members`, `/joined_members` and a membership change aimed at another
server's user. A background resync asks the joined-through server, then the
others, for `/state_ids` at the join, fetches what it lacks (one `/state` when
that is a tenth or more), verifies and authorizes it, and fills the missing
member slots of every snapshot from the join on in place, in one batch. An
incremental `/sync` spanning the resync tells its client the room afresh, and
a sync's state block carries any slot of the current state that neither the
state before its window nor an event in it set -- the filled members, when the
history before the join has not been backfilled. A restart resumes an
unfinished resync. As a resident, Spindle serves
`omit_members` the way Synapse does. `docs/divergence.md` §4.9 records where
the joining side differs from Synapse's.

### 11.6 Room versions

| Version | Support | Notes |
|---|---|---|
| 1–5 | Full | v1/v2 events carry `$opaque:server` IDs and link parents by `[id, {"sha256": hash}]` pairs; v1 resolves forks with the original algorithm (`state_res_v1`, ruma has none); v1/v2 same-server redaction rule; v3 standard-base64 IDs (escaped in federation paths); v5 key validity enforced from v5 on |
| 6–10 | Full | Served at their own rules: two-server join, event exchange and redaction tested per version; v7 knocks, v8/v9 restricted joins, v1–v9 string power levels |
| **11** | **Full** | `MSC3820` cleanups: no top-level `origin` (MSC3989), no `creator` in create content (MSC2175), `redacts` in content (MSC2174), updated redaction algorithm (MSC2176/MSC3821) |
| **12** | **Full; default candidate — see below** | Current stable version; supported by Ruma 0.16 and by both surveyed Rust homeservers |
| `org.matrix.msc3995` | Designed, not built | MSC3995's LM room version, v10-based, with hub-assigned `prev_event` (§12.4); would be behind the `hub-mode` feature |

The load-bearing decision is **not which version number** — it is that native
rooms use an *ordinary* room version. A room whose DAG is a chain needs no new
room version, no client capability and no peer negotiation, while still
delivering every performance property in this document. The LM room version
(§12.4) is needed only to make forks structurally *impossible*, which is an
optimization, not a requirement.

**Open decision: v11 or v12 as the creation default.** The ecosystem is split.
Continuwuity defaults to v12; Tuwunel supports v12 but still defaults to v11.
Both treat v6–v12 as stable, and Ruma 0.16 implements through v12. Spindle must
*support* v12 regardless — a server that cannot join a v12 room is not
interoperable in 2026 — so the only live question is which version
`/createRoom` picks when a client does not ask. Resolve this before M3 against
the version the reference clients and the majority of federating peers actually
create, and record it as an ADR rather than leaving it implied here.

---

## 12. Linearized Matrix mode (MSC3995)

Class H/P is the MSC3995 star topology: participants send to the hub, the hub
orders and fans out.

### 12.0 Where the proposal stands

Checked on 2026-10-02, and again on 2026-10-08 before the first wire code
landed (#22): the MSC's head is still `ad2b46f`, last updated 2023-08-19.

- **[MSC3995](https://github.com/matrix-org/matrix-spec-proposals/pull/3995)**
  is open, titled "[WIP] Linearized Matrix", labelled `needs-implementation`,
  and has not been updated since 2023-08-19. Its text describes "Linearized
  Matrix v2", warns that it is "going through extremely rapid iteration", and
  leaves hub transfers, DAG usage attestation and `insert_after` validation as
  TODOs or open problems.
- **[`draft-ralston-mimi-linearized-matrix`](https://datatracker.ietf.org/doc/draft-ralston-mimi-linearized-matrix/)**
  stopped at `-04` (January 2024) and is expired. It is the more complete of
  the two texts: it fixes the participant content hash that the MSC leaves
  open (`hashes.lpdu`), and specifies the transport. Hub transfer is still a
  TODO there.
- **The MIMI working group did not adopt it.** Its adopted protocol is
  [`draft-ietf-mimi-protocol`](https://datatracker.ietf.org/doc/draft-ietf-mimi-protocol/)
  (HTTPS and MLS; `-06`, April 2026), which is not a Matrix room protocol.
- **No interoperable peer exists.** Both texts name unstable identifiers for
  testing against "other Linearized Matrix implementations"; none is
  maintained today.

So "the actual proposal" is two stalled drafts that disagree in places. This
section follows them where they agree, follows the I-D where only it has an
answer, says which it follows and why where they conflict, and marks
everything else as a Spindle extension (§12.5). Hub mode is still the plan.
What changed is the expectation that another implementation will speak it,
which is why every Spindle-specific field below is kept out of the ordinary
Matrix namespace.

| This section said | The proposal says | Now |
|---|---|---|
| Room version `org.matrix.msc3995.v1`, room version 11 plus two rules | MSC: `org.matrix.msc3995`, based on **v10** plus MSC2174/2175/2176/3821/3989 (which v11 already contains) and MSC1767, with `depth` removed. I-D: `I.1`, tested as `org.matrix.i-d.ralston-mimi-linearized-matrix.02` | §12.4 |
| A new `PUT .../org.matrix.msc3995/send_event/{roomId}` endpoint | MSC: none. Participants put Linearized PDUs (LPDUs) in the ordinary `/send` transaction. I-D: `PUT /_matrix/federation/v2/send/{txnId}`, tested at `PUT /_matrix/federation/unstable/org.matrix.i-d.ralston-mimi-linearized-matrix.02/send/{txnId}` | §12.2 (the MSC's) |
| A "proposal" with an origin signature | An LPDU: a top-level `hub_server`, no `auth_events`, `prev_events` or top-level `hashes`, and (I-D only) a `hashes.lpdu` content hash, signed by the origin | §12.2 |
| `m.room.hub` content carries `server_name`, `epoch` and the previous epoch's final chain entry | The hub is the server of the `sender` of `m.room.hub`, or of `m.room.create` when there is none. The event must be signed by the current hub. No content schema is defined | §12.1 |
| The hub signs `(room_id, li, event_id, chain[li])` | The hub signs the finished PDU in the ordinary way. No chain, `li` or attestation exists in either text | §12.5 |
| Peers advertise LM support | MSC: `"m.linearized": true` on `/_matrix/key/v2/server`, marked as not what implementations do; they treat a join carrying `hub_server` as LM | §4.1 |
| Legacy members make a hub room class D | Agrees. The MSC routes DAG-server events to the hub through one chosen DAG-capable server, with an `insert_after` key in `unsigned` that the hub cannot verify | §12.3 |

### 12.1 Hub designation

The hub is named by the `m.room.hub` state event (empty state key). Per the
MSC, and sketched the same way in a TODO in the I-D, the **current hub is the server of that event's `sender`**, or the
server of the `m.room.create` sender when the room has no `m.room.hub`. The
MSC adds two auth rules for the room version:

1. an event carrying `hub_server` is rejected unless it names the current hub;
2. an `m.room.hub` event is rejected unless the current hub signed it, and,
   like every event, the sender's server signed it too.

A transfer therefore needs the outgoing and incoming hubs to both sign the
event. Neither text defines how that dual signature is requested, who sends
the event, or what happens when the outgoing hub is down; the MSC lists all
three as open problems. Spindle's answer is the epoch scheme, carried in the
event's content under its own namespace:

```json
{
  "type": "m.room.hub",
  "state_key": "",
  "sender": "@admin:hub.example.org",
  "content": {
    "org.spindle.epoch": 7,
    "org.spindle.prev_hub_event": "$the m.room.hub of epoch 6",
    "org.spindle.prev_epoch_final": {"li": 10432, "event_id": "$...", "chain": "base64(chain[10432])"},
    "org.spindle.backups": ["backup.example.org"]
  }
}
```

The hub is still the `sender`'s server, so a peer that knows only the MSC
reads the same hub from this event. The epoch is monotonic, and the stated
final entry commits the new epoch to everything the old hub attested: no
new epoch may start below an entry that a participant holds an attestation
for (§13.2). §12.6 has the full rules as built. A deposed hub
that is down cannot co-sign its own replacement, so failover (§13.2) is a
departure from the MSC's auth rule and works only between Spindle peers.

### 12.2 Event submission

A participant does not author `prev_events` or `auth_events`. It sends the
hub a Linearized PDU in the `pdus` array of an ordinary federation
transaction, as the MSC says:

```
PUT /_matrix/federation/v1/send/{txnId}
```

The I-D's `v2/send` path is not used. The room version (§12.4) is the MSC's,
an LPDU is only valid in a room of that version, and so the room version
already gates the unstable behaviour without a second endpoint. A build
without `hub-mode` rejects such a room before it reads an LPDU.

This section and §12.4 describe the LM room version, which is designed and
not built. What is built is hub mode in an ordinary room version (§12.6),
where a participant submits a finished PDU instead of an LPDU.

The LPDU is a PDU with `hub_server` set to the current hub and without
`auth_events`, `prev_events` and the top-level `hashes`. Spindle follows the
I-D and requires `hashes.lpdu`, a content hash over the partial event, which
the participant computes and then signs. The MSC has no such hash and says
the hub can therefore change an LPDU's content; that is the gap §13.1 depends
on being closed.

The hub:
1. verifies the origin signature and `hashes.lpdu` over the LPDU;
2. authorizes it against current state (§7.1);
3. assigns `li`, the single `prev_event` (its head), and `auth_events`;
4. adds the top-level `hashes`, its own signature and the chain attestation
   (§12.5);
5. fans the completed PDU out to every server in the room, including the
   originator.

The originator learns its event's final `event_id` from the fan-out.
Clients see the standard `/send` response semantics because the originating
server holds the client transaction open across the hub round trip, exactly
as it already does for any event requiring remote authorization.

### 12.3 Dual representation

A hub emits ordinary PDUs. A legacy homeserver in the room consumes them as
a normal DAG and is unaware of the hub. An LM-only participant consumes the
same PDUs as a linked list and never does state resolution. This is
MSC3995's dual-representation property, and it is what allows a room to
contain both kinds of peer simultaneously — at the cost of readmitting the
class-D fork path, which is why `m.room.hub` rooms with legacy members are
class D, not class H.

The MSC goes further than Spindle needs: it has the hub delegate
linearization to one DAG-capable server, which marks each event's position
with `unsigned.insert_after` and re-sends it when state resolution moves it.
Spindle as a hub is itself DAG-capable (§9), so it never delegates, and it
does not accept `insert_after` from a peer: the field is unsigned, and the
MSC itself lists "how does a participant prove the hub didn't modify it" as
unanswered.

### 12.4 The LM room version

The room version that makes forks structurally impossible is the one part of
hub mode that is a wire format, so Spindle uses the MSC's own unstable
identifier and accepts its rules as written rather than inventing a v11
variant:

- `org.matrix.msc3995` — room version 10 plus MSC2174, MSC2175, MSC2176,
  MSC3821 and MSC3989, `depth` removed from the event format, and the two
  auth rules of §12.1. It also lists MSC1767 (extensible events), a content
  format rather than a room algorithm.
- Every event carrying `hub_server` MUST have exactly one `prev_event` (the
  I-D's rule), and its `auth_events` MUST include the current `m.room.hub`
  (the MSC's auth events selection change).
- `hub_server` is preserved by redaction; `depth` is not.

A room created at this version cannot fork while every event goes through
the hub. Legacy servers cannot join it, which is the trade — hence rooms
default to an ordinary version (§11.6) and use this one only where every
peer is known to support it (federated MIMI/DMA interop deployments, or
single-operator multi-server fleets). The I-D's `I.1` and its test string
are not supported: the I-D is expired and no peer speaks either.

### 12.5 Spindle extensions

Everything in this list is in neither text. Each one is Spindle-namespaced on
the wire, is negotiated only between Spindle peers, and must be absent from
a build without the `hub-mode` feature (§15). A peer that knows only
the MSC sees ordinary LM events with extra, ignorable keys.

| Extension | Where | Why the proposal is not enough |
|---|---|---|
| Epochs, `prev_hub_event`, `prev_epoch_final` and `backups` on `m.room.hub` (**built**, §12.6) | §12.1 | The MSC has no answer for a transfer away from a hub that is down |
| Chain attestation: the hub signs `(room_id, hub, epoch, li, event_id, chain[li])` and sends it in an `org.spindle.msc3995.attestations` EDU to hub-mode peers only (**built**, §12.6) | §13.3 | The MSC's "participants don't know what they don't know" problem has "no current solutions"; a signed chain makes withheld or reordered history provable |
| Capability probe `GET /_matrix/federation/unstable/org.spindle.msc3995/capabilities` (**built**, §12.6) | §12.6 | The MSC's `m.linearized` flag means "not DAG-capable", which Spindle is not |
| Compare-and-append submission `POST .../org.spindle.msc3995/submit/{roomId}` (**built**, §12.6) | §12.6 | The MSC's LPDU needs its own room version; this works in any room version |
| Checkpoints: signed `(li, chain[li], state_root)` in the attestation EDU (**built**, §12.6) | §13.3 | No equivalent |
| Failover at `epoch + 1` by the first listed backup, without the outgoing hub's signature (**built**, §13.2) | §13.2 | Contradicts the MSC's dual-signature rule, so it only works between Spindle peers |

An earlier draft of this section put the attestation in the PDU's
`unsigned`. The built slice sends it in an EDU instead: `unsigned` is part
of what every server in the room receives, and a server that does not speak
hub mode must receive nothing namespaced for it. The attestation carries its
own signature, so it needs no PDU to vouch for it.

### 12.6 What is built: hub mode in an ordinary room version (#22)

Hub mode is behind the `hub-mode` Cargo feature (off by default) and
then behind `[federation.hub] enabled` (off by default). It works in **any
ordinary room version**, so a room can have a hub and Synapse members at the
same time. That is the requirement for a room that is still a normal Matrix
room. The MSC's own room version (§12.4) is still designed only.

**Designation and epochs.** As in the MSC, the hub is the server of the
sender of the room's current `m.room.hub` state event. A room with no
`m.room.hub` is ordinary. That is a change from the MSC, where the creator
is the hub by default: in an ordinary room version, hub mode is opt-in.

The first `m.room.hub` opens epoch 0 and must come from the server that
sent `m.room.create`. Each later one opens the next epoch, and its content
has these keys:

```json
{
  "org.spindle.epoch": 1,
  "org.spindle.prev_hub_event": "$the m.room.hub of epoch 0",
  "org.spindle.prev_epoch_final": {"li": 41, "event_id": "$...", "chain": "base64"},
  "org.spindle.backups": ["backup.example.org"],
  "org.spindle.failover": true
}
```

`prev_epoch_final` is the outgoing hub's last attested entry, or `null` if
it attested none. `backups` names the servers that may claim the epoch after
this one if this hub fails; only the first may. `failover` is present on a
failover claim only. A server reads the chain of `m.room.hub` events back
to epoch 0 and accepts each step only if it is one of the following:

- **A handoff.** The outgoing hub co-signed the event. This is the MSC rule
  that the current hub signs a hub change. A client on the incoming hub's
  server sends `m.room.hub`. Its server adds the epoch keys and
  `POST`s the event to
  `/_matrix/federation/unstable/org.spindle.msc3995/handoff/{roomId}`. The
  outgoing hub attests everything up to its head. Then it checks, under the
  room lock, that the event names its head and that `prev_epoch_final` is
  its last entry. It co-signs the event, sequences it, and answers with the
  co-signed event (or `409` with the head or with the correct final entry).
- **A failover claim.** It has `failover: true` and comes from the first
  backup of the outgoing epoch (§13.2).

Each step must also keep the attested prefix (§13.2). If any step fails,
the room is ordinary on that server: a server never follows a hub that it
cannot trust. Power is the room's ordinary business: `m.room.hub` is a
state event, and the auth rules decide who can send one.

**Discovery.** A peer is asked
`GET /_matrix/federation/unstable/org.spindle.msc3995/capabilities`. A
definite answer is kept for `capability_ttl_ms`. Synapse's
`404 M_UNRECOGNIZED` is a definite "no". No answer is kept as "no" for ten
seconds.

**Ordering (compare-and-append).** A participant builds the event as it
always does: on its own head, with its own `prev_events`, `auth_events`,
hashes and signature. It then sends the event to the hub before any other
server sees it:

```
POST /_matrix/federation/unstable/org.spindle.msc3995/submit/{roomId}
{"pdu": { ...the finished event... }}
```

The hub verifies the signature and the content hash, and it refuses a bad
hash. It does not redact. Then, under the same room lock that its own
appends take, it appends the event only if `prev_events` is exactly its
current head. If so, it answers `200 {"event_id", "li", "attestation"}`. If
not, it answers `409 ORG.SPINDLE.MSC3995_STALE_HEAD` with its head and up to
50 events the participant does not have. The participant takes those
events, builds the event again and tries again (`submit_attempts`). Every
event that the hub accepts extends the one chain, so hub-ordered events
cannot fork.

**Dual ordinary-PDU projection.** The submitted event is already an
ordinary PDU, so the projection is the identity. After the hub places the
event, its origin commits it and sends it to every server in the room, the
hub included, in the ordinary way. The hub does not relay it. A server that
does not speak hub mode gets ordinary events from their own origins, each
with one parent. The MSC's star delivery, where the hub relays all events,
needs relayed-PDU acceptance and the LM room version. It is designed only.

**Attestations.** After every event it sequences, local or submitted, the
hub signs `{room_id, hub, epoch, li, event_id, chain}` for each new entry.
An epoch's attestations start at that epoch's `m.room.hub` event. A
participant keeps them by `(room, epoch, li)`. It accepts an attestation
only from the hub of the epoch that the attestation names.
It sends these in an `org.spindle.msc3995.attestations` EDU to the
hub-mode servers in the room, and to no other server. It attests events
from servers without hub mode as well, because it vouches for its order
and not for their content. A participant verifies each attestation against
the hub's key and keeps it. It checks that `chain[li] =
BLAKE3(domain || chain[li-1] || event_id)` holds with each neighbour that it
holds. A second, different attestation for a position it already holds is
not stored. Together with the first, it is kept as a proof. A broken chain
step is also kept as a proof (§13.3).

**Failure.** If the hub cannot place an event (it is unreachable, too slow,
too often stale, or it refuses), the participant commits the event that it
already built and sends it in the ordinary way. It never builds a second
event, so a submission whose answer was lost does not become two messages.
The room then heals in the ordinary way: a fork that the next event merges.
In an ordinary room version, liveness is never given up for ordering. This
is the opposite of the MSC's trade (§13.1), and it is correct here.

| Spindle already has | Gives hub mode, without new wire format |
|---|---|
| The signed linear index `li` (§5.1) | The sequence number in each attestation, and the position a stale participant catches up from |
| The chain value `chain[li]` (§5.3), computed at append for live entries | The attestation's commitment. The hub signs it, and does not compute it again |
| One write lock per room on every append (§15) | Compare-and-append is a check under that lock. No new concurrency control |
| Ordinary PDUs, fork merging and state resolution (§9) | The fallback, and every room with a member that does not speak hub mode |

| New, and Spindle-namespaced | Why |
|---|---|
| The capability probe | The MSC has no advertisement for a DAG-capable hub |
| The submit endpoint and its `409` | An ordinary room version cannot carry an LPDU |
| The attestation EDU and its format | Neither text has attestations |
| The epoch keys in `m.room.hub` content, and the handoff endpoint | The MSC has no transport for the dual signature, and no answer for a hub that is down |
| `GET .../attested/{roomId}?epoch=N` and `GET .../checkpoint/{roomId}` | A backup collects the highest attestation in the room; a new participant gets an anchor |
| Checkpoints in the attestation EDU | Neither text has them |

**Checkpoints.** Every `checkpoint_interval` entries (default 1000), the hub
also signs a checkpoint: the attestation's fields plus `state_root`, the
content address of the room state after the entry (§6.1). A participant
that holds nothing for the current epoch first asks the hub for a fresh
checkpoint of its head and anchors on it. Every later attestation chains
from the anchor, so it does not have to replay the room to check the chain.
Where the participant sequenced the same entry itself, it compares the
state root with its own. A mismatch is logged and counted, because the
two servers disagree about the room's state.

**Metrics.** These counters are on `/metrics`, and each label takes one of
a small, fixed set of words. No room, server or event becomes a label:

- `spindle_hub_submissions_total{result}`
- `spindle_hub_sequenced_total{result}`
- `spindle_hub_attestations_total{result}`
- `spindle_hub_proofs_total{kind}`
- `spindle_hub_checkpoints_total{result}`
- `spindle_hub_handoffs_total{result}`
- `spindle_hub_failovers_total{result}`

**Interop.** The `hub-mode-interop` job in `compliance.yml` runs nightly and
on demand. It builds the Complement image with `SPINDLE_FEATURES=hub-mode`
and `SPINDLE_HUB_MODE=1`. `TestHubModeRoomStaysOrdinary` runs beside both a
second hub-mode Spindle and Element's Synapse image. A three-server
`TestHubModeFailoverWithSynapse` then pauses the Spindle hub, has its Spindle
backup claim the next epoch while Synapse remains in the room, and requires
all three servers to converge after the old hub returns. Every run must pass.

Still designed only: the LM room version and LPDUs (§12.4), relayed (star)
delivery, publishing proofs to the room, and backups after the first
(only the first listed backup can claim, in this version).

---

## 13. Trust model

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
   entry if it does not have it. Then it sends `m.room.hub` with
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
   "li", "claim": <the m.room.hub event>, "attestation": <the outgoing hub's
   signed attestation>}`. The proof is portable. The claim carries its
   sender server's signature, the attestation carries the outgoing hub's
   signature, and the two positions show the drop. For that server the room
   is then ordinary.

The events in a dropped tail are not lost. They are ordinary events in the
DAG, and they merge like any fork. What failover must not do is take back
an order that a hub has already attested.

The MSC's auth rule requires the current hub to sign `m.room.hub`, and a hub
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
Publishing the proof to the room, and acting on it, is designed only.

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
[docs/mls.md](docs/mls.md) is the go/no-go review: the gates, the state of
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
| **M4 — Linearized mode** | `m.room.hub`, proposal endpoint, epochs, failover, chain attestations, checkpoints | Two Spindle servers run a class-H room; hub failover under induced partition |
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
