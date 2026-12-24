# Spindle design: client, federation and linearized mode (§10–12)

Part of the [Spindle specification](../SPEC.md). Section numbers are global, so a reference such as §8 names a section in another part.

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

A `/sync` token is also a position in every room's timeline (MSC4492). A
pagination endpoint reads `s{events}` as the room's gap after its newest event
at or below that stream id, through the `(room_id, stream_id) -> li` index. The
reverse is closed: `/sync` `since` takes only `/sync` tokens, and a `t{li}`
token there is a 400.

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

Pagination tokens are directionless (MSC4492). A token from `/sync`
(`next_batch`), `/messages`, `/relations`, `/context` or a `/search` result's
`context` is valid as the `from` or `to` of `/messages` and `/relations` in the
same room, and only `dir` sets the direction. A `t{li}` token is a gap just
below the entry at `li`. An `s{stream}` token resolves to the gap after the
room's newest event at or below that stream id. A position before the room's
first event is the start of the room, and one past its head is the head.
Nothing binds a token to a room, so a token used in another room is not
defined. `/relations` takes `from` and `to` and returns `next_batch` and
`prev_batch` as gaps in the same index.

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
- **Operator console.** The console's pending-registrations page lists the
  accounts and lets an Approver approve or reject one. This is the one write
  in the otherwise read-only homeserver module of the operator: the operator
  calls the homeserver's approve or reject route, and only after the
  homeserver accepts it appends a `RegistrationDecided` event to its journal.
  The routes need the Approver role and the CSRF token.
- **Not built.** The `approval_notice_medium` hint in the login error.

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
([spec-gaps.md](../docs/spec-gaps.md)). The client `/hierarchy` and room summary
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

**Incoming JSON (MSC4458).** Spindle parses each federation body into a
`serde_json::Value` first. The hash, the signature and the stored form come
from the Canonical JSON of that value, never from the bytes on the wire. A
repeated object key is dropped at parse time and the last value stays, so the
choice is "drop", not "reject": the one remaining form is what the hash and
signature checks see, and a peer cannot make two readers see two values. A
float, an exponent, an integer outside the Canonical JSON range and an unpaired
UTF-16 surrogate are refused. A valid surrogate pair decodes to its codepoint.
`crates/spindle-server/tests/inbound_json.rs` runs the proposal's vectors and
the same cases through `PUT /send`.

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
The two IETF drafts, and not the MSC, were checked again on 2026-12-23.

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
  (HTTPS and MLS; `-07`, November 2026), which is not a Matrix room protocol.
- **No interoperable peer exists.** Both texts name unstable identifiers for
  testing against "other Linearized Matrix implementations"; none is
  maintained today.

So "the actual proposal" is two stalled drafts that disagree in places. This
section follows them where they agree, follows the I-D where only it has an
answer, says which it follows and why where they conflict, and marks
everything else as a Spindle extension (§12.5). Hub mode is still the plan,
as an overlay between Spindle peers (§12.7).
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

The MSC names the hub with the `m.room.hub` state event (empty state key). It
defines that type only inside its own room version (§12.4) and is not merged,
so in an ordinary room version Spindle uses `org.spindle.msc3995.hub` instead
and treats `m.room.hub` as ordinary state. Per the MSC, and sketched the same way in a TODO in the I-D, the **current hub is the server of that event's `sender`**, or the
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
  "type": "org.spindle.msc3995.hub",
  "state_key": "",
  "sender": "@admin:hub.example.org",
  "content": {
    "org.spindle.epoch": 7,
    "org.spindle.prev_hub_event": "$the org.spindle.msc3995.hub of epoch 6",
    "org.spindle.prev_epoch_final": {"li": 10432, "event_id": "$...", "chain": "base64(chain[10432])"},
    "org.spindle.backups": ["backup.example.org"]
  }
}
```

The hub is still the `sender`'s server, as in the MSC, but a peer that knows
only the MSC reads this event as ordinary state. The epoch is monotonic, and the stated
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

This section and §12.4 describe the LM room version, which is designed, not
built, and deferred (§12.7). What is built is hub mode in an ordinary room version (§12.6),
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
class-D fork path, which is why `org.spindle.msc3995.hub` rooms with legacy members are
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
peer is known to support it (single-operator multi-server fleets). The I-D's `I.1` and its test string
are not supported: the I-D is expired and no peer speaks either.

### 12.5 Spindle extensions

Everything in this list is in neither text. Each one is Spindle-namespaced on
the wire, is negotiated only between Spindle peers, and must be absent from
a build without the `hub-mode` feature (§15). A peer that knows only
the MSC sees ordinary LM events with extra, ignorable keys.

| Extension | Where | Why the proposal is not enough |
|---|---|---|
| The hub event type `org.spindle.msc3995.hub` (**built**, §12.6) | §12.1 | The MSC defines `m.room.hub` only inside its own room version |
| Epochs, `prev_hub_event`, `prev_epoch_final` and `backups` on `org.spindle.msc3995.hub` (**built**, §12.6) | §12.1 | The MSC has no answer for a transfer away from a hub that is down |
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
sender of the room's current `org.spindle.msc3995.hub` state event. A
room with none is ordinary. That is a change from the MSC, where the creator
is the hub by default: in an ordinary room version, hub mode is opt-in.

The first `org.spindle.msc3995.hub` opens epoch 0 and must come from the server that
sent `m.room.create`. Each later one opens the next epoch, and its content
has these keys:

```json
{
  "org.spindle.epoch": 1,
  "org.spindle.prev_hub_event": "$the org.spindle.msc3995.hub of epoch 0",
  "org.spindle.prev_epoch_final": {"li": 41, "event_id": "$...", "chain": "base64"},
  "org.spindle.backups": ["backup.example.org"],
  "org.spindle.failover": true
}
```

`prev_epoch_final` is the outgoing hub's last attested entry, or `null` if
it attested none. `backups` names the servers that may claim the epoch after
this one if this hub fails; only the first may. `failover` is present on a
failover claim only. A server reads the chain of `org.spindle.msc3995.hub` events back
to epoch 0 and accepts each step only if it is one of the following:

- **A handoff.** The outgoing hub co-signed the event. This is the MSC rule
  that the current hub signs a hub change. A client on the incoming hub's
  server sends `org.spindle.msc3995.hub`. Its server adds the epoch keys and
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
cannot trust. The same is true if the server holds an equivocation proof
against the current hub (§13.3). Power is the room's ordinary business: `org.spindle.msc3995.hub` is a
state event, and the auth rules decide who can send one.

**Discovery.** A peer is asked
`GET /_matrix/federation/unstable/org.spindle.msc3995/capabilities`. A
definite answer is kept for `capability_ttl_ms`. Synapse's
`404 M_UNRECOGNIZED` is a definite "no". The document states the version of
the attestation format (`attestations`) and of the checkpoint format
(`checkpoints`), both `1` today. A peer with another version for either, or
with none, counts as one that does not speak hub mode. No answer is kept as
"no" for ten seconds.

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
An epoch's attestations start at that epoch's `org.spindle.msc3995.hub` event. A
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
step is also kept as a proof. A server that holds such a proof against the
current hub treats the room as ordinary until a different server becomes the
hub (§13.3). It still accepts and serves that hub's attestations, because
they are evidence for the attested-prefix check, and it can still ask that
hub to co-sign a handoff.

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
| The epoch keys in `org.spindle.msc3995.hub` content, and the handoff endpoint | The MSC has no transport for the dual signature, and no answer for a hub that is down |
| `GET .../attested/{roomId}?epoch=N` and `GET .../checkpoint/{roomId}` | A backup collects the highest attestation in the room; a new participant gets an anchor |
| Checkpoints in the attestation EDU | Neither text has them |
| `GET /_spindle/admin/v1/rooms/{roomId}/hub_proofs` | An admin lists the proofs that this server holds, and sees which hub it trusts |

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
(only the first listed backup can claim, in this version). §12.7 says what
becomes of each.

### 12.7 Direction

[ADR 0011](../docs/architecture-decisions/0011-linearized-matrix-direction.md)
is the decision record (#1271). In short:

- **Target.** The Spindle-to-Spindle overlay of §12.6. The LM room version
  (§12.4) is deferred until a second maintained implementation exists or the
  MSC settles hub transfer. MIMI is not a target of hub mode.
- **Designed-only items.** The room version, LPDUs, relayed delivery and
  backups after the first are deferred. Publishing proofs to the room is
  dropped. In its place, a server stops following a hub that it holds an
  equivocation proof against, and shows the proof to its administrator
  (built, §13.3).
- **Gain.** Fewer forks and state resolutions is the only gain in cost. The
  overlay does not make a join faster, and it adds requests to the fan-out.
  `tests/hub_cost.rs` counts both sides, and
  [docs/benchmarks.md](../docs/benchmarks.md#hub-mode-what-it-saves-and-what-it-costs-1278-2026-12-23)
  has the result: with all servers in hub mode there are no case-3 forks, for
  about 1.5 to 3 times the requests. Messages alone cause no case-3 forks, so
  for them hub mode saves no state resolution.
- **Identifiers.** The hub event is `org.spindle.msc3995.hub` and not
  `m.room.hub` (built, §12.1), because an ordinary room version does not
  define the `m.` name.
- **Release builds.** They do not have the feature. The ADR has the bar, and
  #1281 tracks what is still open.
- **Security review.** The maintainer reviews equivocation, failover and
  truncation against §13 before a release build has the feature. Findings
  follow [SECURITY.md](../SECURITY.md) and are not in the ADR.

---

