//! Order-preserving key encodings for the durable log.
//!
//! The storage engine is an ordered key-value store, so a range scan over a
//! room's history is only correct if **byte order equals numeric order**. That
//! is not free for `LinearIndex`: it is an `i64`, backfilled history is
//! negative, and two's-complement negative numbers have their high bit set, so
//! a naive big-endian encoding sorts every backfilled event *after* every live
//! one — silently, with no error, producing a room whose history pages
//! backwards.
//!
//! Flipping the sign bit fixes it: `i64::MIN` maps to all-zero bytes and
//! `i64::MAX` to all-ones, and the mapping is monotonic across zero.

use crate::LinearIndex;

/// On-disk key schema version.
///
/// Bumped whenever an encoding below changes shape, and written as the first
/// byte of every key so two layouts can never be confused for one another.
///
/// It does **not**, on its own, let a binary detect a version it does not
/// speak. A scan is a prefix scan: a binary looking under version 1 for a store
/// written at version 2 finds no keys, and reports an empty store rather than a
/// wrong one. That is a quieter failure than a misread, not a safer one — which
/// is why the store also carries a single version marker, read when it is
/// opened, so a mismatch is an error rather than an absence.
///
/// The marker key must never collide with a key produced here, which holds as
/// long as this constant is non-zero: [`store_marker`] is the all-zero prefix.
pub const KEY_SCHEMA_VERSION: u8 = 1;

/// The one key holding the store's schema versions.
///
/// Deliberately outside every [`Keyspace`]: it has to be readable *before* the
/// binary knows whether it understands the layout the rest of the store uses,
/// so it cannot itself be versioned by the scheme it describes. Its bytes are
/// frozen forever — a marker that moved between versions could not be found by
/// the binary that needs it most.
#[must_use]
pub fn store_marker() -> Vec<u8> {
    vec![0x00, 0x00]
}

/// The prefix of the migration ledger: one row per applied step, keyed by
/// the step's id (#661).
///
/// Beside the marker and outside every [`Keyspace`] for the marker's reason:
/// a step can change the key schema, so the record that it ran cannot be laid
/// out by the schema it moves. The zero first byte keeps it clear of every
/// keyspace (see the assertion below), and the second byte keeps it clear of
/// the marker.
#[must_use]
pub fn migration_ledger_prefix() -> Vec<u8> {
    vec![0x00, 0x01]
}

/// The ledger row recording that migration step `id` was applied.
#[must_use]
pub fn migration_applied(id: &str) -> Vec<u8> {
    let mut key = migration_ledger_prefix();
    key.extend_from_slice(id.as_bytes());
    key
}

/// The progress of the one step a `spindle migrate` run has not finished
/// (#656). One key, not one per step: steps run in order, so at most one is
/// ever part way through.
#[must_use]
pub fn migration_progress() -> Vec<u8> {
    vec![0x00, 0x02]
}

/// Present while a `spindle restore` is writing rows, and absent before and
/// after (#811).
///
/// Beside the marker and outside every [`Keyspace`], for the marker's reason.
/// A restore writes rows as it reads them and checks the trailer last, so a
/// crash or a failed check leaves a prefix of the backup with a valid schema
/// marker: a store that opens, looks healthy and misses its tail. This row
/// is written first and removed only after the last row is synced, and
/// opening a store that holds it is refused.
#[must_use]
pub fn restore_in_progress() -> Vec<u8> {
    vec![0x00, 0x03]
}

/// The marker's non-collision is a compile-time property, so it is checked at
/// compile time: a zero `KEY_SCHEMA_VERSION` would put room keys in the
/// marker's range, and that must fail the build rather than a test run.
const _: () = assert!(
    KEY_SCHEMA_VERSION != 0,
    "the store marker relies on no key starting with a zero byte"
);

/// Which index a key belongs to. Distinct prefixes keep the keyspaces from
/// interleaving even when they share a backing tree.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
#[repr(u8)]
pub enum Keyspace {
    /// `(room_id, li)` -> log entry.
    Log = 0x01,
    /// `event_id` -> `(room_id, li)`.
    EventIndex = 0x02,
    /// `node_hash` -> HAMT node.
    StateNode = 0x03,
    /// `(room_id, li)` -> state root, sparse.
    StateRoot = 0x04,
    /// `room_id` -> room metadata.
    RoomMeta = 0x05,
    /// `localpart` -> account record.
    Account = 0x06,
    /// `(localpart, device_id)` -> device record.
    Device = 0x07,
    /// `token_hash` -> access-token record.
    AccessToken = 0x08,
    /// `token_hash` -> refresh-token record.
    RefreshToken = 0x09,
    /// `key_id` -> this server's signing key.
    ServerKey = 0x0a,
    /// `stream_id` -> `(room_id, li)`.
    ///
    /// SPEC §10.2: `/sync` needs a total order *across* rooms, and the linear
    /// index only orders within one. This is the one index that exists purely
    /// because a per-room order is not a server order.
    Stream = 0x0c,
    /// `(room_id, user_id, receipt_type)` -> receipt.
    Receipt = 0x0d,
    /// `(room_id, target_event_id, rel_type, li)` -> `event_id` (SPEC §7).
    ///
    /// The key ends in `li`, so a scan returns a target's relations already in
    /// the order they were sent. Nothing sorts them: the ordering was decided
    /// once at write, which is the same property `/messages` rests on.
    Relation = 0x0e,
    /// `(user_id, room_id)` -> membership.
    ///
    /// Indexed by user rather than by room so that "which rooms is this user
    /// in" is a prefix scan over that user's rooms, not a walk of every room
    /// the server knows. `/joined_rooms` is the first call most clients make.
    Membership = 0x0b,
    /// `(user_id, room_id)` -> nothing; presence is the whole value.
    ///
    /// Forgetting is per-user and does not touch the room: the log keeps the
    /// leave event, so anyone else's view of who left is unchanged, and a
    /// later join simply deletes the marker. Kept out of [`Self::Membership`]
    /// so that forgetting cannot overwrite *why* the user is not in the room
    /// -- "left" and "banned" have to stay distinguishable underneath.
    Forgotten = 0x0f,
    /// `(user_id, room_id, event_type)` -> account data, with an empty
    /// `room_id` for the global kind.
    ///
    /// One keyspace for both kinds rather than two, because `/sync` wants all
    /// of a user's account data and would otherwise scan twice. The two stay
    /// distinguishable because the room ID is length-prefixed: a global key
    /// carries a zero length, which no room key can, so a scan for the global
    /// kind cannot walk into a room's.
    AccountData = 0x10,
    /// `room_alias` -> the room it names, plus who claimed it.
    ///
    /// Keyed by the alias rather than by the room, because resolving one is
    /// the hot direction: every `/join/#room:server` is a point lookup here,
    /// while listing a room's aliases is rare enough to pay for a scan.
    Alias = 0x11,
    /// `(user_id, filter_id)` -> a stored `/sync` filter.
    Filter = 0x12,
    /// `media_id` -> what was uploaded under it.
    ///
    /// The blob itself is not here: bytes belong on a filesystem or in an
    /// object store, not in the key-value store the log lives in. This holds
    /// the mapping from the opaque ID a client is given to the content hash
    /// the bytes are filed under.
    Media = 0x13,
    /// `(user_id, device_id, txn_id)` -> the event ID minted the first time.
    ///
    /// The spec scopes transaction IDs to a device, not a user: two devices
    /// may reuse an ID and mean different sends. Stored durably rather than
    /// in memory because the retry that matters most is the one that arrives
    /// after a crash -- the case where the client cannot know whether its
    /// send landed is exactly the case where the server must.
    Transaction = 0x14,
    /// `(user_id, device_id)` -> the device's identity keys, as uploaded.
    DeviceKeys = 0x15,
    /// `(user_id, device_id, key_id)` -> one one-time key.
    ///
    /// Claiming is a take: the row is deleted as it is handed out, because a
    /// one-time key used twice is the compromise Olm's forward secrecy exists
    /// to prevent. The count a client sees is a scan of what remains.
    OneTimeKeys = 0x16,
    /// `(user_id, device_id, seq)` -> one pending to-device message.
    ///
    /// `seq` is drawn from the same global stream counter `/sync` tokens
    /// position against. That identity is the deletion protocol: a client
    /// presenting `since` has durably received every batch up to it, so every
    /// message with `seq <= since` is acknowledged and can be dropped.
    ToDevice = 0x17,
    /// `(user_id, device_id, algorithm)` -> the device's fallback key.
    ///
    /// The value carries a `used` flag rather than the row being deleted on
    /// claim: a fallback key is exactly the key that must survive being
    /// handed out, so that a device that runs out of one-time keys keeps
    /// receiving sessions. The flag exists so `/sync` can tell the device
    /// its fallback has been consumed and should be rotated.
    FallbackKeys = 0x18,
    /// `user_id` -> the stream position of the user's last device-list change.
    ///
    /// One row per user, overwritten on every change, because the question
    /// `/sync` asks is "who changed since my token" — a watermark answers it
    /// and a history would only say the same name more times.
    DeviceListChange = 0x19,
    /// `(user_id, version)` -> a key backup version's metadata.
    ///
    /// `version` is big-endian so the latest is the last row of a prefix
    /// scan. Deleting a version keeps the row as a tombstone: version
    /// numbers must never be reused, because a client still holding the
    /// deleted version's number must get "gone", not someone new wearing it.
    KeyBackup = 0x1a,
    /// `(user_id, version, room_id, session_id)` -> one backed-up room key.
    ///
    /// The server cannot read these (they are encrypted to the backup's
    /// recovery key); what it enforces is the *replacement rule* — a stored
    /// key is only overwritten by a strictly better one — so a malicious or
    /// confused client cannot degrade a backup it can write to.
    KeyBackupData = 0x1b,
    /// `(user_id, key_type)` -> a cross-signing key (master, self, user).
    CrossSigning = 0x1c,
    /// `blake3(url)` -> a cached URL preview.
    ///
    /// Hashed rather than raw because the URL is unbounded and user-chosen,
    /// and keys should be neither. Cache-global, not per-user: the preview
    /// of a public page is the same for everyone, and a per-user copy would
    /// multiply fetches of third-party sites by the user count.
    UrlPreview = 0x1d,
    /// `server_name` -> a peer's cached `/key/v2/server` document.
    ///
    /// Cached because every inbound federation request needs the origin's
    /// key, and refetching per request would let a peer's key server rate
    /// our whole inbound path; bounded by `valid_until_ts` capped at seven
    /// days, so a compromised key ages out of the cache regardless of what
    /// its owner claims.
    ServerKeys = 0x1e,
    /// `(origin, txn_id)` -> the response a federation transaction got.
    ///
    /// Same contract as the client-side replay table: a retried `/send`
    /// must answer what the first delivery answered, not process twice —
    /// at-least-once delivery is the sender's retry loop, and this row is
    /// what makes redelivery idempotent on our side.
    FederationTxn = 0x1f,
    /// `(destination, seq)` -> one PDU awaiting delivery to a peer.
    ///
    /// The outbound half of at-least-once: rows are deleted only after the
    /// destination acknowledged the transaction that carried them, so a
    /// crash between send and acknowledgement re-sends — and the
    /// transaction ID being derived from the first row's sequence means
    /// the peer's replay table absorbs the duplicate.
    FederationOutbox = 0x20,
    /// `event_id` -> `room_id`.
    ///
    /// Federation asks for events by ID alone (`GET /event/{eventId}`,
    /// `/get_missing_events`), and the body rows are room-scoped; without
    /// this reverse index answering would mean scanning every room.
    EventRoom = 0x21,
    /// `(user_id, room_id)` -> `{origin, invite_state}` for an invite into a
    /// room this server holds no log for.
    ///
    /// A federated invite arrives before (and possibly without) any room
    /// history: the inviting server hands over stripped state so the invite
    /// can be rendered, and its own name is the one server known to hold the
    /// room when the user accepts. Both go stale the moment a real membership
    /// row for the pair is written, which is when this row is deleted.
    PendingInvite = 0x22,
    /// `user_id` -> `{displayname, avatar_url}`.
    ///
    /// The global profile, distinct from any room's member event: the spec
    /// has the member events *copy* it at set time, so this row is the
    /// source and the rooms are the propagation. Keyed by the full user ID
    /// because federation asks by full user ID.
    Profile = 0x23,
    /// `appservice_id` -> big-endian `u64` position in the global stream.
    ///
    /// The durable half of the appservice transaction push: the row
    /// advances only after the service acknowledged the transaction
    /// carrying everything up to that position, so a crash between send
    /// and acknowledgement re-delivers — at-least-once, made idempotent
    /// on the service's side by the transaction ID.
    AppserviceCursor = 0x24,
    /// `(seq: u64 be)` → one audit record.
    ///
    /// Every mutating admin request appends one. Its own keyspace rather
    /// than a room, because an admin action is not a Matrix event —
    /// modelled as one it would sit in a timeline and federate. Exempt
    /// from purge: the record of deletions must survive the deletions.
    AuditLog = 0x25,
    /// `client_id` → a dynamically registered OAuth 2.0 client (#159).
    OidcClient = 0x26,
    /// `room_id` → the first `li` NOT covered by a history purge (i64 be).
    ///
    /// The watermark is what lets a reader tell "purged" from "never
    /// existed": an entry below it whose body is gone was deleted on
    /// purpose, and is rendered as a marker rather than a hole (#83 §3).
    /// It only ever moves forward.
    PurgeWatermark = 0x27,
    /// `room_id` → why an administrator blocked the room (JSON).
    ///
    /// A blocked room refuses every join, local or federated, until the
    /// block is lifted. Its presence is the block; the value records who
    /// and when, for the audit trail's benefit.
    RoomBlock = 0x28,
    /// `room_id` → the room is published in this server's room directory.
    ///
    /// Presence is the publication; the value records who published it and
    /// when. Visibility is deliberately *not* room state: it is one server's
    /// decision about its own directory, not a fact about the room, and two
    /// servers sharing a room are each entitled to a different answer.
    PublishedRoom = 0x29,
    /// `(room_id, stream_id)` -> `li`: the [`Self::Stream`] index, read the
    /// other way round.
    ///
    /// [`Self::Stream`] answers "what is the *server's* n-th event", which is
    /// the question `/sync`'s token is written in. But no client asks that
    /// question -- each one asks "what happened in *my* rooms since my token",
    /// and answering it from a server-wide order means reading every event
    /// anyone sent anywhere in between and discarding the ones that were not
    /// theirs. A user in one quiet room got slower `/sync`s because strangers
    /// were talking.
    ///
    /// The room comes first in the key so one room's rows are contiguous, and
    /// the stream id is big-endian after it so a scan can start at the
    /// client's token instead of at the room's creation. The value is the
    /// linear index, which is all the caller wanted from the forward row.
    RoomStream = 0x2a,
    /// `(fire_at_ms, delay_id)` -> a delayed event awaiting its moment
    /// (MSC4140).
    ///
    /// Keyed by *when* rather than by id, because the question asked
    /// constantly is "is anything due", and the question asked rarely is
    /// "where is delay X". A scan of everything pending on every tick is the
    /// shape this ordering exists to avoid: due rows are a prefix of the
    /// keyspace, so a tick that finds nothing reads one row and stops.
    DelayedEvent = 0x2b,
    /// `delay_id` -> the `fire_at_ms` its [`Self::DelayedEvent`] row is filed
    /// under.
    ///
    /// Eight bytes, and the only reason it exists: the primary key is a time
    /// the caller does not know, so without this, acting on a delay by id
    /// means scanning every delay on the server. Written and deleted in the
    /// same batch as the row it points at -- an index surviving its row would
    /// send a caller looking for something that is not there.
    DelayedEventById = 0x2c,
    /// One delayed event that has been finalised -- sent, or refused when it
    /// came due -- kept so `/sync` can report the outcome to a client that
    /// was not watching (MSC4309).
    ///
    /// Keyed by the stream position at which it finalised, so an incremental
    /// sync answers "what finished since my token" as a range read rather
    /// than a scan, exactly as the timeline does.
    FinalisedDelay = 0x2d,
    /// One user's presence: whether they are online, and what they said
    /// about it. Keyed by user because presence is a property of the user
    /// rather than of any room they are in.
    Presence = 0x2e,
    /// `(user_id, app_id, pushkey)` -> a registered pusher.
    ///
    /// The app ID is length-prefixed ahead of the pushkey for the reason
    /// [`account_data`] gives: without it two different (app, key) pairs
    /// could spell the same bytes.
    Pusher = 0x2f,
    /// `(user_id, room_id, li)` -> the membership `user_id` took at `li`.
    ///
    /// A user's membership *history* in a room, one row per member event,
    /// ordered by position. `joined` and `invited` history visibility ask
    /// what the caller's membership was as of each event, which the
    /// current membership cannot answer for anyone who joined, left and
    /// joined again -- and a scan of the room to reconstruct it is exactly
    /// the whole-room read every hot path here avoids.
    MemberHistory = 0x30,
    /// The one row holding the push delivery cursor: a big-endian `u64`
    /// position in the global stream.
    ///
    /// One cursor for every pusher rather than one per pusher, because the
    /// walk it guards is the expensive half -- reading the stream, finding
    /// each event's readers and asking their rules -- and doing that once
    /// per registered device would multiply it by the number of phones.
    /// It advances when a batch has been *computed*, not delivered: what a
    /// gateway has not yet acknowledged waits in memory, per gateway, so
    /// one dead gateway holds up nobody else's notifications.
    PushCursor = 0x31,
    /// `(user_id, room_id)` -> `{origin, knock_state}` for a knock on a room
    /// this server holds no log for.
    ///
    /// The same shape as [`Keyspace::PendingInvite`] and deliberately not the
    /// same row: a knock is a request the room has not answered, and an
    /// invite is an answer. Filed together, a client would be shown a room
    /// it may enter when nobody has said it may — so the two never share a
    /// key, and `stripped_state` reads whichever one stands.
    PendingKnock = 0x32,
    /// `(expires_at_ms, token_hash)` -> the user an `OpenID` token vouches for.
    ///
    /// An `OpenID` token (`/openid/request_token`) is a short-lived bearer
    /// credential a client hands to a third party -- a `LiveKit` JWT
    /// service, an integration manager -- which redeems it against this
    /// server's `/openid/userinfo` to learn who the client is. Keyed by
    /// expiry first, as [`Self::DelayedEvent`] is by deadline, so that
    /// "everything expired" is a bounded range read from the front rather
    /// than a scan of every token ever minted; the token carries its own
    /// expiry so a lookup can still address one row directly.
    OpenIdToken = 0x33,
    /// MSC4354 sticky events, per room, ordered by expiry:
    /// `room_prefix ++ expires_ms (u64 BE) ++ event_id`, valued with the
    /// stream id the event was persisted under, so `/sync` can tell which
    /// sticky events are news to a client since its token.
    Sticky = 0x34,
    /// `(seq: u64 be)` → one event report a user filed (#83).
    ///
    /// Its own keyspace rather than a row in [`Self::AuditLog`]: a report
    /// is filed by anyone, an audit record by an operator, and a
    /// moderation queue an admin walks by id is a different thing from a
    /// log of what admins did. The sequence number is the report's id.
    EventReport = 0x35,
    /// MSC3814: the one dehydrated device a user may park, keyed by user:
    /// which device it is and the encrypted `device_data` that rehydrates
    /// it. The device's keys and queue live in the device keyspaces like
    /// any other device's.
    DehydratedDevice = 0x36,
    /// `(user_id, event_id)` -> `(device_id, txn_id)`: the inverse of
    /// [`Keyspace::Transaction`], so an event can be handed back to the
    /// device that sent it with the `unsigned.transaction_id` the spec
    /// promises that device, and no other.
    TransactionEcho = 0x37,
    /// An `mxc://` URI minted ahead of its bytes (`POST /media/v1/create`,
    /// spec v1.7): who reserved it and when the reservation lapses. The
    /// row is deleted when the upload lands under [`Keyspace::Media`].
    MediaReservation = 0x38,
    /// A single-use login token (`POST /login/get_token`, spec v1.7): the
    /// user it logs in and when it stops working. Deleted on use.
    LoginToken = 0x39,
    /// A registration token (`m.login.registration_token`, spec v1.2):
    /// how many uses it allows, how many it has had, and when it lapses.
    /// Keyed by the token itself. 0x38 and 0x39 are taken by the media
    /// reservation and login-token rows.
    RegistrationToken = 0x3a,
    /// `user_id` -> the room this server sends its notices to that user
    /// in, so a second notice lands in the same room as the first.
    ServerNoticeRoom = 0x3b,
    /// `(user_id, room_id, event_type)` -> the global stream position of the
    /// latest account-data write. Kept beside [`Self::AccountData`] rather
    /// than inside its value so existing stored JSON remains its own format.
    AccountDataStream = 0x3c,
    /// `(room_id, event_id)` -> a soft-failed or rejected event held for
    /// the room's DAG but kept out of its timeline (`spindle_core::Sideline`):
    /// its parents, depth, verdict and the root of the state after it.
    Sidelined = 0x3d,
    /// Preserved rejection decisions from imported Synapse history. 0x40
    /// is reserved for the account-erasure policy marker.
    HistoricalRejection = 0x41,
    /// Imported auth PDUs retained outside the accepted client timeline.
    ImportedAuthOnly = 0x42,
    /// Fresh offline-import notification boundary, separate from the live cursor.
    ImportNotificationFence = 0x43,
    /// `(room_id, event_id)` -> a federation gap: a forward event accepted
    /// on a peer's `/state_ids` because its predecessors could not be
    /// recovered, with the predecessors it named that this server lacks.
    /// What a later backfill reads to know where history is missing.
    FederationGap = 0x44,
    /// `id` -> one interned `(event_type, state_key)` pair (#79).
    ///
    /// The state trie's leaves hold `u64` ids, not strings, and the ids
    /// are only stable while the table that minted them lives. This row
    /// is what makes them stable across restarts: id zero is never
    /// assigned, and every other id holds its pair as two length-framed
    /// strings. Loaded whole at open -- a room's distinct keys number in
    /// the thousands, not the millions, and the next id to mint is one
    /// past the highest row the scan finds. New pairs join the caller's
    /// batch with the nodes that reference them, never outside it: a
    /// row the batch does not hold is a row a crash can separate from
    /// the node that needs it.
    StateKeyIntern = 0x59,
    /// Highest global position issued to a client, retained after queue drains.
    StreamCheckpoint = 0x5a,
    /// `(destination, seq)` -> one EDU that must reach the peer: a
    /// to-device message, a device-list update or a cross-signing key
    /// update (#739).
    ///
    /// The EDU half of [`Self::FederationOutbox`]'s at-least-once: these
    /// three carry key material and messages a client is waiting on, and
    /// a peer that missed one does not ask again, so a failed transaction
    /// or a restart must not lose them the way it loses typing. Deleted
    /// only once the destination acknowledged the transaction carrying the
    /// row; `seq` is per destination and keeps them in the order queued.
    /// The bare `destination` key holds the next `seq`, kept after the
    /// queue drains so a sequence is never issued twice ([`edu_outbox_next`]).
    EduOutbox = 0x5b,
    /// `seq` -> one push notification judged and not yet acknowledged by
    /// its gateway, with the gateway's URL (#739).
    ///
    /// Written in the same batch that advances [`Self::PushCursor`] past
    /// the event that produced it, so a crash leaves either both or
    /// neither; deleted once the gateway answers or the notification is
    /// given up on.
    PushPending = 0x5c,
    /// `(position, user_id)` -> nothing: the stream position at which a
    /// user's presence last visibly changed (#745).
    ///
    /// Position first, so an incremental `/sync` reads "whose presence
    /// changed since my token" as one range rather than a scan of every
    /// user who ever set one. At most one live row per user: the
    /// [`Self::Presence`] row names its current position, and a row whose
    /// position disagrees is a superseded one a reader skips.
    PresenceStream = 0x5f,
    /// `room_id` -> the record of a partial-state join (MSC3706, #746): the
    /// join that `send_join` answered with `members_omitted`, the server it
    /// went through and the resident's `servers_in_room`. Present for as
    /// long as the room's state lacks the member events the resident left
    /// out; the background resync deletes it once the full state is folded
    /// in, and a restart finds it here and resumes the resync.
    PartialStateRoom = 0x61,
    /// `room_id` -> where a partial-state room's resync completed: the
    /// room and the stream position, as JSON. An incremental `/sync`
    /// spanning that position tells its client the room afresh, with the
    /// state the resync filled in: the member events it brought were never
    /// timeline events, so nothing else would carry them.
    PartialStateResynced = 0x62,
    /// `(localpart, device_id)` -> nothing: a delegated user's device that
    /// this server ended on its own authority (#615) -- the admin API, the
    /// client API's device deletion or logout -- while the provider may
    /// still vouch for the session. Introspection provisions a missing
    /// device on first sight, so without this row the provider's next
    /// "active" would bring the device back and the ended session with it.
    /// Deleted when the device row is written again.
    RevokedDevice = 0x63,
    /// `room_id` -> the resolution of the room's open fork: the digest of
    /// what it resolved (`RoomLog::current_inputs`) and its state's root,
    /// whose nodes are stored like any other state's.
    ///
    /// A cache, not a record of the room: the log alone determines the
    /// answer. It exists because the answer can cost seconds -- a large
    /// room's thirteen-tip fork, resolved again at every restart (#724) --
    /// and a reopened room whose tips, their states and its rejections
    /// match the digest takes it instead. One that does not match is
    /// ignored and overwritten by the next resolution.
    CurrentState = 0x64,
    /// `destination` -> how the federation outbox stands with a server
    /// whose last delivery failed: the failures in a row, when they began,
    /// when the next attempt is due, and whether it is catching up (#801).
    ///
    /// Kept so a restart resumes each dead server's backoff rather than
    /// retrying thousands of them at once and starting every one's
    /// schedule over -- Synapse's `destinations` table, for the same
    /// reason. Written at each failed attempt and each reset, deleted on
    /// the first acknowledged transaction; a healthy destination has no
    /// row.
    DestinationRetry = 0x65,
    /// `(room_id, stream_id)` -> the change an append made to the room's
    /// *current* state beyond the event itself (#819).
    ///
    /// Written in the batch of the event that caused it, under that event's
    /// stream id, and only when a fork, a merge or a gap acceptance moved the
    /// current state by more than the event. The value is JSON: the log index
    /// of the event, and the `(type, state_key, event_id)` of every key whose
    /// current event it set. A linear append has no row, because the event is
    /// the whole change and the timeline carries it. Absent from a store
    /// written before it existed, which then reads as "nothing but the events".
    RoomStateDelta = 0x66,
    /// `(room_id, position)` -> one event of a filled federation gap: its
    /// ID and the root of the state after it. History backfilled into the
    /// *middle* of a room's timeline -- between the head this server held
    /// and an event accepted across a gap -- has no linear index of its
    /// own (SPEC §6.5), so it lives in a band of positions below every
    /// linear index, keyed so that one gap's events sort together and in
    /// order; `/messages` stitches them in just below the gap event.
    FederationGapEvent = 0x45,
    /// `(room_id, event_id)` -> the position of a backfilled gap event,
    /// the inverse of [`Self::FederationGapEvent`]: what `/context` and a
    /// redaction look an event up by.
    FederationGapPosition = 0x46,
    /// `(room_id, anchor li)` -> the range of positions a gap's backfilled
    /// events occupy below the event accepted across it. Outlives the
    /// [`Self::FederationGap`] marker, which is deleted once the gap is
    /// filled; this is what pagination reads to know a segment is there.
    FederationGapSpan = 0x47,
    /// `(room_id, target event_id)` -> the redaction naming an event this
    /// server did not hold when the redaction arrived, in a room with a gap
    /// still open: applied when backfill brings the target in, so history
    /// filled late is never served unredacted.
    PendingRedaction = 0x48,
    /// `(upstream provider id, subject)` -> the localpart that upstream
    /// identity signs in as (#610): the account link, as MAS keeps it in
    /// `upstream_oauth_links`. Keyed by the provider's configured id
    /// rather than its issuer, so an operator can move a provider to a new
    /// URL without orphaning every link.
    UpstreamLink = 0x49,
    /// `(room_id, event_id)` -> a pushed PDU this server refused for
    /// missing dependencies without storing a verdict (#822): its body, the
    /// server that sent it, and how often it was tried again. The
    /// gap-backfill loop retries each until it is applied or given up on,
    /// so the newest event of a room that then goes quiet is not lost.
    OwedEvent = 0x4b,
    /// `(user_id, device_id, conn_id)` -> what one Simplified Sliding Sync
    /// (MSC4186) connection held at its newest positions (#897): a format
    /// byte, then JSON. The server's memory is the hot path, and this row
    /// is how a connection survives a restart or a long idle. It is written
    /// behind the requests, so it can lag them. A missing or unreadable row
    /// only costs the client one initial response, as before.
    SlidingConnection = 0x4c,
    /// `(user_id, device_id, conn_id)` -> when the connection's row was last
    /// written, in Unix milliseconds (big-endian `u64`).
    ///
    /// Apart from [`Self::SlidingConnection`] so that a start reads eight
    /// bytes for each stored connection, not its whole room record, to know
    /// which rows exist and which have expired.
    SlidingConnectionUsed = 0x4d,
    /// `(room_id, synapse_stream_ordering)` -> the linear index the
    /// importer gave that event (#568). Lets a Synapse pagination token
    /// a client kept across the migration name a place in this room.
    SynapsePosition = 0x3e,
    /// Imported Synapse room order, keyed by depth and stream.
    SynapseTopologicalPosition = 0x3f,
    /// Global marker: accounts may carry an erasure policy.
    ErasurePolicy = 0x40,
    /// The built-in provider's browser sessions (#607): the BLAKE3 digest
    /// of the session cookie -> who it signs in, its CSRF secret and when
    /// it lapses. The digest, never the cookie, so a copy of the store
    /// signs nobody in. Numbered from 0x50 to leave 0x44.. to the
    /// importer's and federation's keyspaces.
    BrowserSession = 0x50,
    /// An emailed link (#608): the BLAKE3 digest of its token -> what it
    /// does (verify an address, reset a password), for whom, and when it
    /// lapses. Deleted when used.
    EmailToken = 0x51,
    /// `(localpart, address)` -> a confirmed email address on an account.
    UserEmail = 0x52,
    /// `address` -> the localpart it is confirmed on: the reverse of
    /// [`Keyspace::UserEmail`], so an address belongs to one account.
    EmailOwner = 0x53,
    /// `localpart` -> the account's one-time recovery codes, each as a
    /// salt and the BLAKE3 digest of salt and code; never the codes.
    RecoveryCodes = 0x54,
    /// `task_id` -> one administrative background task (a room deletion
    /// started through Synapse's v2 `DELETE /rooms/{roomId}`) and how it
    /// ended, as `GET /scheduled_tasks` reports it. Numbered from 0x58 to
    /// leave 0x55.. to the built-in provider's keyspaces.
    AdminTask = 0x58,
    /// `delay_id` -> the user and stream position of its
    /// [`Self::FinalisedDelay`] row.
    ///
    /// MSC4140 as merged keeps a finished delay answerable by id: a `GET`
    /// reports how it ended, and an action repeated after the fact succeeds
    /// when it agrees with that ending and is refused with 409 when it does
    /// not. The id is all the token-less management route has, so without
    /// this a finished delay is a scan of every user's history away.
    /// Written and pruned with the row it points at.
    FinalisedDelayById = 0x55,
    /// `(user_id, event_id)` -> the `delay_id` that event was sent from.
    ///
    /// MSC4140 puts the delay id in the `unsigned` of the event a delay
    /// became, for its sender only -- the same shape as
    /// [`Self::TransactionEcho`], and read at the same point.
    DelayEcho = 0x56,
    /// `user_id` -> the `stream_id` of the newest `m.device_list_update`
    /// this server minted for one of its own users (big-endian `u64`).
    ///
    /// The head of the user's device-list chain: the next update names it
    /// as `prev_id`, and `GET /user/devices` serves it as `stream_id`, so a
    /// peer that resynced from the snapshot recognises the next update as
    /// following it. Unlike [`Self::DeviceListChange`] this is per user, not
    /// a global stream position: two changes that share a sync position
    /// (a batch device deletion) still need two links.
    DeviceListOutbound = 0x5d,
    /// `user_id` -> the newest device-list `stream_id` this server has
    /// accounted for, for a user on another server (big-endian `u64`).
    ///
    /// An inbound update whose `prev_id` names something newer was preceded
    /// by one that never arrived, and the user's device copy is refetched.
    /// Left behind after a failed refetch, so the gap stays visible to the
    /// next update rather than being papered over by it.
    DeviceListInbound = 0x5e,
    /// `(room_id, epoch, li)` -> a hub's signed chain attestation for the
    /// entry it sequenced at `li` in that epoch (SPEC section 12.6, #22).
    /// Written only by a build with the `hub-mode` feature.
    ///
    /// `0x70` rather than the next free value, so the hub's keyspaces sit
    /// apart from the run other branches allocate from.
    HubAttestation = 0x70,
    /// `(room_id, epoch, li)` -> a portable proof against a hub: two
    /// attestations that cannot both be true, or a new epoch that drops an
    /// attested entry (SPEC section 13.3).
    HubEquivocation = 0x71,
    /// `(room_id, epoch, li)` -> a hub's signed checkpoint: the chain value
    /// and the state root at `li` (SPEC section 13.3).
    HubCheckpoint = 0x72,
    /// The one row of the deny list an operator edits through the admin
    /// API (#827): a JSON array of server-name globs. It adds to
    /// `[federation] deny`, which a restart still reads from the file, so
    /// the file stays the floor and the admin API can only add to it.
    FederationDenyList = 0x73,
    /// `room_id` -> where a truncated room's hash chain restarts: the first
    /// `li` the room still holds a chain for (i64 be) and `chain[li - 1]`,
    /// the value the chain had just before it (32 bytes).
    ///
    /// Retention (#817) deletes the log entries below a watermark, and
    /// `ChainHash::extend` needs the value before the first retained entry.
    /// A load seeds the chain from this row instead of from the domain
    /// seed. The row is written before the first delete, so a crash leaves a
    /// room that reads as already truncated.
    ChainCheckpoint = 0x67,
    /// `(room_id, token, li)` -> nothing: one row for each word of an
    /// event's `content.body`. Derived data, written in the event's own
    /// batch when `[search] index` is on; the log is the truth. A row
    /// outliving its body is harmless, because a search verifies every
    /// candidate against the body.
    ///
    /// `0x80` and up, apart from the run other branches allocate from.
    SearchPosting = 0x80,
    /// `(room_id, token)` -> nothing: the words a room's postings use, so
    /// a part of a word can find the words that contain it. Never pruned
    /// by a redaction: a stale word only costs one empty posting scan.
    SearchVocab = 0x81,
    /// `room_id` -> the highest `li` below which every entry is indexed
    /// (big-endian, order-preserving `i64`). A room without the row is
    /// not indexed and is searched by scanning.
    SearchMarker = 0x82,
    /// `(room_id, event_id)` -> the entry's `li` (big-endian `i64`): the
    /// stored half of the log's event-to-position index (#816). The
    /// `Log` rows are keyed by position, so without this an event's
    /// position exists only in the resident log; with it, a windowed log
    /// serves the positions of entries it no longer holds. Written in
    /// the entry's own batch and deleted with the entry, so a row is
    /// there exactly while the entry is.
    ///
    /// `0x83` and up, with the search rows: the other stored index over
    /// a room's log, apart from the run other branches allocate from.
    EventPosition = 0x83,
    /// `room_id` -> the `li` a room's position fill reached (big-endian
    /// `i64`). A store written before the index existed holds no
    /// [`Self::EventPosition`] rows; the first load that windows such a
    /// room fills them from its log rows and writes this row last, so a
    /// room with the row has a complete index, and a room without one is
    /// filled again -- a fill interrupted before this row lands is
    /// repeated, and its rows rewrite identically.
    PositionMarker = 0x84,
    /// `(room_id, li)` -> one byte: the room class (SPEC section 4.1) the
    /// room entered at `li`. Local to this server and never sent on the
    /// wire: a room that never leaves class L has no row, and the class at
    /// any position is the newest row at or below it.
    RoomClassTransition = 0x74,
    /// `room_id` -> how far `spindle recover-synapse-rooms apply` got with the
    /// room, and the stream positions its events took so far.
    ///
    /// Two readers. A repeated `apply` resumes the room or leaves it alone,
    /// and the delivery walks of the global stream pass over the positions:
    /// what they hold is years old, and is nobody's news.
    RecoveredRoom = 0x75,
}

impl Keyspace {
    /// Every keyspace, in declaration order. `spindle stats` walks it to name
    /// the rows it counts; a test holds it to the enum above.
    pub const ALL: [Self; 109] = [
        Self::Log,
        Self::EventIndex,
        Self::StateNode,
        Self::StateRoot,
        Self::RoomMeta,
        Self::Account,
        Self::Device,
        Self::AccessToken,
        Self::RefreshToken,
        Self::ServerKey,
        Self::Stream,
        Self::Receipt,
        Self::Relation,
        Self::Membership,
        Self::Forgotten,
        Self::AccountData,
        Self::Alias,
        Self::Filter,
        Self::Media,
        Self::Transaction,
        Self::DeviceKeys,
        Self::OneTimeKeys,
        Self::ToDevice,
        Self::FallbackKeys,
        Self::DeviceListChange,
        Self::KeyBackup,
        Self::KeyBackupData,
        Self::CrossSigning,
        Self::UrlPreview,
        Self::ServerKeys,
        Self::FederationTxn,
        Self::FederationOutbox,
        Self::EventRoom,
        Self::PendingInvite,
        Self::Profile,
        Self::AppserviceCursor,
        Self::AuditLog,
        Self::OidcClient,
        Self::PurgeWatermark,
        Self::RoomBlock,
        Self::PublishedRoom,
        Self::RoomStream,
        Self::DelayedEvent,
        Self::DelayedEventById,
        Self::FinalisedDelay,
        Self::Presence,
        Self::Pusher,
        Self::MemberHistory,
        Self::PushCursor,
        Self::PendingKnock,
        Self::OpenIdToken,
        Self::Sticky,
        Self::EventReport,
        Self::DehydratedDevice,
        Self::TransactionEcho,
        Self::MediaReservation,
        Self::LoginToken,
        Self::RegistrationToken,
        Self::ServerNoticeRoom,
        Self::AccountDataStream,
        Self::Sidelined,
        Self::HistoricalRejection,
        Self::ImportedAuthOnly,
        Self::ImportNotificationFence,
        Self::FederationGap,
        Self::StateKeyIntern,
        Self::StreamCheckpoint,
        Self::EduOutbox,
        Self::PushPending,
        Self::PresenceStream,
        Self::PartialStateRoom,
        Self::PartialStateResynced,
        Self::RevokedDevice,
        Self::CurrentState,
        Self::DestinationRetry,
        Self::RoomStateDelta,
        Self::FederationGapEvent,
        Self::FederationGapPosition,
        Self::FederationGapSpan,
        Self::PendingRedaction,
        Self::UpstreamLink,
        Self::OwedEvent,
        Self::SlidingConnection,
        Self::SlidingConnectionUsed,
        Self::SynapsePosition,
        Self::SynapseTopologicalPosition,
        Self::ErasurePolicy,
        Self::BrowserSession,
        Self::EmailToken,
        Self::UserEmail,
        Self::EmailOwner,
        Self::RecoveryCodes,
        Self::AdminTask,
        Self::FinalisedDelayById,
        Self::DelayEcho,
        Self::DeviceListOutbound,
        Self::DeviceListInbound,
        Self::HubAttestation,
        Self::HubEquivocation,
        Self::HubCheckpoint,
        Self::FederationDenyList,
        Self::ChainCheckpoint,
        Self::SearchPosting,
        Self::SearchVocab,
        Self::SearchMarker,
        Self::EventPosition,
        Self::PositionMarker,
        Self::RoomClassTransition,
        Self::RecoveredRoom,
    ];

    /// The keyspace a key tag byte names, or `None` for a tag no version of
    /// this server wrote.
    #[must_use]
    pub fn from_tag(tag: u8) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|keyspace| *keyspace as u8 == tag)
    }
}

// Adding a discriminant is additive: every key already written keeps its bytes
// and its meaning, so it needs no `KEY_SCHEMA_VERSION` bump. Reusing or
// reordering one would need both a bump and a migration, which is what
// `keyspace_discriminants_are_unchanged` in spindle-store is there to stop.
const _: () = assert!(
    Keyspace::Account as u8 > Keyspace::RoomMeta as u8,
    "new keyspaces take fresh discriminants; they never reuse an existing one"
);

/// The prefix of one word's postings in one room: every row under it is
/// one event's `li`, in order. The NUL ends the word, which never holds one.
#[must_use]
pub fn search_posting_prefix(room_id: &str, token: &str) -> Vec<u8> {
    let mut key = room_prefix(Keyspace::SearchPosting, room_id);
    key.extend_from_slice(token.as_bytes());
    key.push(0);
    key
}

/// One posting: `token` occurs in the body of the event at `li`.
#[must_use]
pub fn search_posting(room_id: &str, token: &str, li: LinearIndex) -> Vec<u8> {
    let mut key = search_posting_prefix(room_id, token);
    key.extend_from_slice(&order_preserving(li.get()));
    key
}

/// The prefix of a room's vocabulary rows.
#[must_use]
pub fn search_vocab_prefix(room_id: &str) -> Vec<u8> {
    room_prefix(Keyspace::SearchVocab, room_id)
}

/// The vocabulary row for one word of a room.
#[must_use]
pub fn search_vocab(room_id: &str, token: &str) -> Vec<u8> {
    let mut key = search_vocab_prefix(room_id);
    key.extend_from_slice(token.as_bytes());
    key
}

/// The row that says how far a room is indexed.
#[must_use]
pub fn search_marker(room_id: &str) -> Vec<u8> {
    room_prefix(Keyspace::SearchMarker, room_id)
}

/// The row that says a room's position index is filled.
#[must_use]
pub fn position_marker(room_id: &str) -> Vec<u8> {
    room_prefix(Keyspace::PositionMarker, room_id)
}

/// The global-profile row for one user.
#[must_use]
pub fn profile(user_id: &str) -> Vec<u8> {
    let mut key = vec![KEY_SCHEMA_VERSION, Keyspace::Profile as u8];
    key.extend_from_slice(user_id.as_bytes());
    key
}

/// The runtime deny list ([`Keyspace::FederationDenyList`]).
#[must_use]
pub fn federation_deny_list() -> Vec<u8> {
    vec![KEY_SCHEMA_VERSION, Keyspace::FederationDenyList as u8]
}

/// The push delivery cursor -- the one row of [`Keyspace::PushCursor`].
#[must_use]
pub fn push_cursor() -> Vec<u8> {
    vec![KEY_SCHEMA_VERSION, Keyspace::PushCursor as u8]
}

/// A durable floor for global sync positions across restarts.
#[must_use]
pub fn stream_checkpoint() -> Vec<u8> {
    vec![KEY_SCHEMA_VERSION, Keyspace::StreamCheckpoint as u8]
}

/// The allocation lease beside [`stream_checkpoint`]: the same floor,
/// written in the same commit, by a binary that never hands out a stream
/// position above it without first extending it durably.
///
/// The row's presence is the proof a start needs to resume the counter
/// from the floor alone. Without it, a checkpoint is only a floor for
/// tokens already issued, and positions allocated since -- pending
/// to-device rows, device-list watermarks, outbox sequences and the other
/// drawers that hold a position without a stream row -- can sit above it,
/// so a start has to scan every drawer for its highest. With it, every
/// position ever handed out is at or below the lease, and the drawers
/// need no scan. A checkpoint that disagrees with the lease is a store
/// some other binary wrote to since, and the proof is not trusted.
#[must_use]
pub fn stream_allocation_lease() -> Vec<u8> {
    vec![KEY_SCHEMA_VERSION, Keyspace::StreamCheckpoint as u8, 1]
}

/// The durable proof that a fresh offline import owns its notification boundary.
#[must_use]
pub fn import_notification_fence() -> Vec<u8> {
    vec![KEY_SCHEMA_VERSION, Keyspace::ImportNotificationFence as u8]
}

/// One `OpenID` token's row: its expiry, then the digest of the token.
///
/// The expiry leads for the same reason a delayed event's deadline does:
/// the question asked on every mint is "which tokens have expired", and
/// with the deadline in front that is a range read from the start of the
/// keyspace to now, stopping at the first live row. The digest rather than
/// the token, so a copy of the store is not a copy of every live
/// credential.
#[must_use]
pub fn openid_token(expires_at_ms: u64, digest: &[u8; 32]) -> Vec<u8> {
    let mut key = vec![KEY_SCHEMA_VERSION, Keyspace::OpenIdToken as u8];
    key.extend_from_slice(&expires_at_ms.to_be_bytes());
    key.extend_from_slice(digest);
    key
}

/// The prefix every `OpenID`-token row shares.
#[must_use]
pub fn openid_token_prefix() -> Vec<u8> {
    vec![KEY_SCHEMA_VERSION, Keyspace::OpenIdToken as u8]
}

/// The exclusive upper bound of "every `OpenID` token expired at `now_ms`".
///
/// A row expiring exactly at `now_ms` is expired -- a token is live
/// strictly before its expiry -- so the bound is one millisecond past it,
/// saturating as [`delayed_event_due_end`] does.
#[must_use]
pub fn openid_token_expired_end(now_ms: u64) -> Vec<u8> {
    let mut key = vec![KEY_SCHEMA_VERSION, Keyspace::OpenIdToken as u8];
    key.extend_from_slice(&now_ms.saturating_add(1).to_be_bytes());
    key
}

/// The transaction-push cursor for one appservice.
#[must_use]
pub fn appservice_cursor(appservice_id: &str) -> Vec<u8> {
    let mut key = vec![KEY_SCHEMA_VERSION, Keyspace::AppserviceCursor as u8];
    key.extend_from_slice(appservice_id.as_bytes());
    key
}

/// One audit record, keyed by an append sequence so a scan reads the
/// log in the order the actions happened.
#[must_use]
pub fn audit_entry(seq: u64) -> Vec<u8> {
    let mut key = vec![KEY_SCHEMA_VERSION, Keyspace::AuditLog as u8];
    key.extend_from_slice(&seq.to_be_bytes());
    key
}

/// One event report, by the sequence number that is its id.
#[must_use]
pub fn event_report(seq: u64) -> Vec<u8> {
    let mut key = vec![KEY_SCHEMA_VERSION, Keyspace::EventReport as u8];
    key.extend_from_slice(&seq.to_be_bytes());
    key
}

/// Every event report, oldest first.
#[must_use]
pub fn event_reports_prefix() -> Vec<u8> {
    vec![KEY_SCHEMA_VERSION, Keyspace::EventReport as u8]
}

/// One administrative background task.
#[must_use]
pub fn admin_task(task_id: &str) -> Vec<u8> {
    let mut key = vec![KEY_SCHEMA_VERSION, Keyspace::AdminTask as u8];
    key.extend_from_slice(task_id.as_bytes());
    key
}

/// Every administrative background task.
#[must_use]
pub fn admin_tasks_prefix() -> Vec<u8> {
    vec![KEY_SCHEMA_VERSION, Keyspace::AdminTask as u8]
}

/// One dynamically registered OAuth 2.0 client.
#[must_use]
pub fn oidc_client(client_id: &str) -> Vec<u8> {
    let mut key = vec![KEY_SCHEMA_VERSION, Keyspace::OidcClient as u8];
    key.extend_from_slice(client_id.as_bytes());
    key
}

/// A room's purge watermark row.
#[must_use]
pub fn purge_watermark(room_id: &str) -> Vec<u8> {
    room_prefix(Keyspace::PurgeWatermark, room_id)
}

/// A room's chain checkpoint row ([`Keyspace::ChainCheckpoint`]).
#[must_use]
pub fn chain_checkpoint(room_id: &str) -> Vec<u8> {
    room_prefix(Keyspace::ChainCheckpoint, room_id)
}

/// A room's periodic chain checkpoint row (#816), in the same keyspace
/// as the truncation row above.
///
/// The truncation row is the bare room prefix; this row is that prefix
/// plus one byte. The room frame is length-prefixed, so no room's bare
/// key can equal another's extended key, and each row is read on its own.
#[must_use]
pub fn periodic_chain_checkpoint(room_id: &str) -> Vec<u8> {
    let mut key = room_prefix(Keyspace::ChainCheckpoint, room_id);
    key.push(1);
    key
}

/// A room's administrative block row.
#[must_use]
pub fn room_block(room_id: &str) -> Vec<u8> {
    room_prefix(Keyspace::RoomBlock, room_id)
}

/// A room's entry in this server's published-room directory.
#[must_use]
pub fn published_room(room_id: &str) -> Vec<u8> {
    room_prefix(Keyspace::PublishedRoom, room_id)
}

/// Every published room, for a directory scan.
#[must_use]
pub fn published_rooms_prefix() -> Vec<u8> {
    vec![KEY_SCHEMA_VERSION, Keyspace::PublishedRoom as u8]
}

/// A room's recovery row ([`Keyspace::RecoveredRoom`]).
#[must_use]
pub fn recovered_room(room_id: &str) -> Vec<u8> {
    room_prefix(Keyspace::RecoveredRoom, room_id)
}

/// The first `u16::MAX` bytes of `value`, and how many that is.
///
/// Every variable-length component here sits behind a two-byte length, so
/// this is the most of a value a key can carry, and a longer one is cut
/// here rather than overflowing the prefix. Nothing on the wire gets close:
/// Matrix caps user IDs at 255 bytes and room IDs are not much longer. The
/// cut is what makes the encoding total, so it is written once and named,
/// and the one thing it costs -- two values that agree on their first
/// 65,535 bytes share a key -- is stated here rather than implied at ten
/// call sites.
fn framed(value: &[u8]) -> (u16, &[u8]) {
    let kept = value.get(..usize::from(u16::MAX)).unwrap_or(value);
    (u16::try_from(kept.len()).unwrap_or(u16::MAX), kept)
}

/// Recover the room ID from a key [`room_prefix`] built.
///
/// Here rather than at the call site because the layout -- a schema byte, a
/// keyspace byte, a big-endian length, then the ID -- is this module's to
/// know. A scan that peeled the header off by hand would be a second copy of
/// that knowledge, and the copy is what goes stale when the layout moves.
#[must_use]
pub fn room_from_prefixed(key: &[u8]) -> Option<&str> {
    let length = usize::from(u16::from_be_bytes([*key.get(2)?, *key.get(3)?]));
    std::str::from_utf8(key.get(4..4 + length)?).ok()
}

/// Map an `i64` onto `u64` so that big-endian byte order matches numeric order.
///
/// Flipping the sign bit shifts the signed range onto the unsigned one without
/// changing relative order.
#[must_use]
pub fn order_preserving(value: i64) -> [u8; 8] {
    #[expect(clippy::cast_sign_loss, reason = "reinterpreting bits, not converting")]
    let biased = (value as u64) ^ (1_u64 << 63);
    biased.to_be_bytes()
}

/// Inverse of [`order_preserving`].
#[must_use]
pub fn from_order_preserving(bytes: [u8; 8]) -> i64 {
    #[expect(
        clippy::cast_possible_wrap,
        reason = "reinterpreting bits, not converting"
    )]
    let value = (u64::from_be_bytes(bytes) ^ (1_u64 << 63)) as i64;
    value
}

/// The two bytes every key in one keyspace shares: schema, then keyspace.
///
/// A whole-keyspace scan uses this, not [`room_prefix`] with an empty room:
/// that bakes in a zero length no real room shares, and matches nothing.
/// Room keys append a framed room id after these bytes; content-addressed
/// and intern rows append their own suffixes directly.
#[must_use]
pub fn keyspace_prefix(keyspace: Keyspace) -> Vec<u8> {
    vec![KEY_SCHEMA_VERSION, keyspace as u8]
}

/// The prefix every key for one room in one keyspace shares.
///
/// The room ID is length-prefixed rather than delimited: without that, a room
/// named `!a` and one named `!ab` would produce interleaving key ranges, and a
/// scan of the first would walk into the second.
#[must_use]
pub fn room_prefix(keyspace: Keyspace, room_id: &str) -> Vec<u8> {
    let room = room_id.as_bytes();
    let (len, room) = framed(room);
    let mut key = Vec::with_capacity(4 + room.len());
    key.push(KEY_SCHEMA_VERSION);
    key.push(keyspace as u8);
    key.extend_from_slice(&len.to_be_bytes());
    key.extend_from_slice(room);
    key
}

/// The prefix of one room's rows in one hub keyspace for one epoch
/// ([`Keyspace::HubAttestation`], [`Keyspace::HubEquivocation`],
/// [`Keyspace::HubCheckpoint`]). Rows under it scan in `li` order.
#[must_use]
pub fn hub_epoch_prefix(keyspace: Keyspace, room_id: &str, epoch: u64) -> Vec<u8> {
    let mut key = room_prefix(keyspace, room_id);
    key.extend_from_slice(&epoch.to_be_bytes());
    key
}

/// One row of a hub keyspace: `(room_id, epoch, li)`.
#[must_use]
pub fn hub_row(keyspace: Keyspace, room_id: &str, epoch: u64, li: i64) -> Vec<u8> {
    let mut key = hub_epoch_prefix(keyspace, room_id, epoch);
    key.extend_from_slice(&order_preserving(li));
    key
}

/// One sidelined event's row ([`Keyspace::Sidelined`]).
#[must_use]
pub fn sidelined(room_id: &str, event_id: &str) -> Vec<u8> {
    let mut key = room_prefix(Keyspace::Sidelined, room_id);
    key.extend_from_slice(event_id.as_bytes());
    key
}

/// A preserved historical rejection, scoped to its room.
#[must_use]
pub fn historical_rejection(room_id: &str, event_id: &str) -> Vec<u8> {
    let mut key = room_prefix(Keyspace::HistoricalRejection, room_id);
    key.extend_from_slice(event_id.as_bytes());
    key
}

/// One federation gap marker ([`Keyspace::FederationGap`]).
#[must_use]
pub fn federation_gap(room_id: &str, event_id: &str) -> Vec<u8> {
    let mut key = room_prefix(Keyspace::FederationGap, room_id);
    key.extend_from_slice(event_id.as_bytes());
    key
}

/// One owed event ([`Keyspace::OwedEvent`]).
#[must_use]
pub fn owed_event(room_id: &str, event_id: &str) -> Vec<u8> {
    let mut key = room_prefix(Keyspace::OwedEvent, room_id);
    key.extend_from_slice(event_id.as_bytes());
    key
}

/// One backfilled gap event's row ([`Keyspace::FederationGapEvent`]),
/// ordered by position within the room.
#[must_use]
pub fn federation_gap_event(room_id: &str, position: i64) -> Vec<u8> {
    let mut key = room_prefix(Keyspace::FederationGapEvent, room_id);
    key.extend_from_slice(&order_preserving(position));
    key
}

/// A backfilled gap event's position ([`Keyspace::FederationGapPosition`]).
#[must_use]
pub fn federation_gap_position(room_id: &str, event_id: &str) -> Vec<u8> {
    let mut key = room_prefix(Keyspace::FederationGapPosition, room_id);
    key.extend_from_slice(event_id.as_bytes());
    key
}

/// The span of one filled gap ([`Keyspace::FederationGapSpan`]), keyed by
/// the linear index of the event accepted across it.
#[must_use]
pub fn federation_gap_span(room_id: &str, anchor: i64) -> Vec<u8> {
    let mut key = room_prefix(Keyspace::FederationGapSpan, room_id);
    key.extend_from_slice(&order_preserving(anchor));
    key
}

/// A redaction waiting for its target ([`Keyspace::PendingRedaction`]).
#[must_use]
pub fn pending_redaction(room_id: &str, target: &str) -> Vec<u8> {
    let mut key = room_prefix(Keyspace::PendingRedaction, room_id);
    key.extend_from_slice(target.as_bytes());
    key
}

/// A room's partial-state join record ([`Keyspace::PartialStateRoom`]).
#[must_use]
pub fn partial_state_room(room_id: &str) -> Vec<u8> {
    room_prefix(Keyspace::PartialStateRoom, room_id)
}

/// Where a room's partial-state resync completed
/// ([`Keyspace::PartialStateResynced`]).
#[must_use]
pub fn partial_state_resynced(room_id: &str) -> Vec<u8> {
    room_prefix(Keyspace::PartialStateResynced, room_id)
}

/// An imported auth PDU held outside the accepted timeline.
#[must_use]
pub fn imported_auth_only(room_id: &str, event_id: &str) -> Vec<u8> {
    let mut key = room_prefix(Keyspace::ImportedAuthOnly, room_id);
    key.extend_from_slice(event_id.as_bytes());
    key
}

/// `stream_id` key, ordered numerically.
///
/// Big-endian over a `u64` rather than [`order_preserving`]: stream ids start
/// at 1 and only ever increase, so there is no negative range to fold and the
/// plain encoding already sorts correctly.
#[must_use]
pub fn stream(stream_id: u64) -> Vec<u8> {
    let mut key = Vec::with_capacity(10);
    key.push(KEY_SCHEMA_VERSION);
    key.push(Keyspace::Stream as u8);
    key.extend_from_slice(&stream_id.to_be_bytes());
    key
}

/// The `stream_id` a [`stream`] key encodes.
#[must_use]
pub fn stream_from_key(key: &[u8]) -> Option<u64> {
    let bytes: [u8; 8] = key.get(2..10)?.try_into().ok()?;
    Some(u64::from_be_bytes(bytes))
}

/// The prefix every stream key shares, for scanning the whole stream.
#[must_use]
pub fn stream_prefix() -> Vec<u8> {
    vec![KEY_SCHEMA_VERSION, Keyspace::Stream as u8]
}

/// One room's row in the reverse stream index.
///
/// See [`Keyspace::RoomStream`] for why this exists. The stream id is
/// big-endian for the same reason [`stream`] gives: ids start at 1 and only
/// increase, so the plain encoding already sorts.
#[must_use]
pub fn room_stream(room_id: &str, stream_id: u64) -> Vec<u8> {
    let mut key = room_prefix(Keyspace::RoomStream, room_id);
    key.extend_from_slice(&stream_id.to_be_bytes());
    key
}

/// One delayed event's row, ordered by when it fires.
///
/// The timestamp is big-endian first so a range scan reads them in the order
/// they come due; the id follows so two delays landing on the same
/// millisecond are still two rows.
#[must_use]
pub fn delayed_event(fire_at_ms: u64, delay_id: &str) -> Vec<u8> {
    let mut key = vec![KEY_SCHEMA_VERSION, Keyspace::DelayedEvent as u8];
    key.extend_from_slice(&fire_at_ms.to_be_bytes());
    key.extend_from_slice(delay_id.as_bytes());
    key
}

/// The prefix every delayed-event row shares.
#[must_use]
pub fn delayed_event_prefix() -> Vec<u8> {
    vec![KEY_SCHEMA_VERSION, Keyspace::DelayedEvent as u8]
}

/// The exclusive upper bound of "every delayed event due at `now_ms`".
///
/// The deadline is the leading part of a [`delayed_event`] key, so every
/// row due at or before `now_ms` sorts below the key a delay one
/// millisecond later would take. That makes "what is due" a bounded range
/// rather than a scan of the whole queue, which is what #348 was: a tick
/// with nothing to do still read every pending row.
///
/// Saturating, so the far end of time asks for everything rather than
/// wrapping to nothing.
#[must_use]
pub fn delayed_event_due_end(now_ms: u64) -> Vec<u8> {
    let mut key = vec![KEY_SCHEMA_VERSION, Keyspace::DelayedEvent as u8];
    key.extend_from_slice(&now_ms.saturating_add(1).to_be_bytes());
    key
}

/// The time a [`delayed_event`] key fires at.
#[must_use]
pub fn delayed_event_fire_at(key: &[u8]) -> Option<u64> {
    key.strip_prefix(delayed_event_prefix().as_slice())?
        .first_chunk()
        .copied()
        .map(u64::from_be_bytes)
}

/// The `delay_id` a [`delayed_event`] key ends in.
#[must_use]
pub fn delayed_event_id_from_key(key: &[u8]) -> Option<String> {
    String::from_utf8(key.get(10..)?.to_vec()).ok()
}

/// The by-id index row for one delayed event.
#[must_use]
pub fn delayed_event_by_id(delay_id: &str) -> Vec<u8> {
    let mut key = vec![KEY_SCHEMA_VERSION, Keyspace::DelayedEventById as u8];
    key.extend_from_slice(delay_id.as_bytes());
    key
}

/// One room's row in the current-state delta index.
///
/// See [`Keyspace::RoomStateDelta`]. The stream id is big-endian after the
/// room, as in [`room_stream`], so a scan starts at a client's token.
#[must_use]
pub fn room_state_delta(room_id: &str, stream_id: u64) -> Vec<u8> {
    let mut key = room_prefix(Keyspace::RoomStateDelta, room_id);
    key.extend_from_slice(&stream_id.to_be_bytes());
    key
}

/// The prefix every current-state delta row for one room shares.
#[must_use]
pub fn room_state_delta_prefix(room_id: &str) -> Vec<u8> {
    room_prefix(Keyspace::RoomStateDelta, room_id)
}

/// The prefix every reverse-index row for one room shares.
#[must_use]
pub fn room_stream_prefix(room_id: &str) -> Vec<u8> {
    room_prefix(Keyspace::RoomStream, room_id)
}

/// The `stream_id` a [`room_stream`] key encodes.
#[must_use]
pub fn room_stream_from_key(key: &[u8]) -> Option<u64> {
    let bytes: [u8; 8] = key.get(key.len().checked_sub(8)?..)?.try_into().ok()?;
    Some(u64::from_be_bytes(bytes))
}

/// The prefix every relation of one event shares.
///
/// The target is length-prefixed for the reason [`room_prefix`] gives: without
/// it, `$ab` would scan into `$abc`.
#[must_use]
pub fn relation_prefix(room_id: &str, target: &str) -> Vec<u8> {
    let mut key = room_prefix(Keyspace::Relation, room_id);
    let target = target.as_bytes();
    key.extend_from_slice(
        &u16::try_from(target.len())
            .unwrap_or(u16::MAX)
            .to_be_bytes(),
    );
    key.extend_from_slice(target);
    key
}

/// One relation's key: its target, then where it sits in the log.
///
/// **`li` comes immediately after the target, and the relation type is not in
/// the key at all** — which is a deliberate departure from SPEC §7's
/// `(room_id, target_event_id, rel_type, li)`.
///
/// With `rel_type` in the key, a scan of everything related to an event is
/// ordered by relation type first and only then by `li`, so
/// `/relations/{eventId}` — the arity that takes no type — cannot return
/// timeline order, which is the order the spec requires of it. The type is
/// stored in the value and filtered on read instead: the narrowed arities cost
/// one extra comparison per row, and the unfiltered one is correct.
///
/// Worth stating because the ordering is otherwise invisible. A
/// length-prefixed `rel_type` sorts by *length* before bytes, so the original
/// key returned `m.thread`, `m.replace`, `m.annotation` in that order — not
/// alphabetical, not chronological, and stable enough to look deliberate.
#[must_use]
pub fn relation(room_id: &str, target: &str, li: LinearIndex) -> Vec<u8> {
    let mut key = relation_prefix(room_id, target);
    key.extend_from_slice(&order_preserving(li.get()));
    key
}

/// The target a [`relation`] key names. `None` for a key of another
/// keyspace.
#[must_use]
pub fn relation_target(key: &[u8]) -> Option<&str> {
    if *key.get(1)? != Keyspace::Relation as u8 {
        return None;
    }
    let (_, rest) = take_framed(key.get(2..)?)?;
    take_framed(rest).map(|(target, _)| target)
}

/// The prefix every key for one user in one keyspace shares.
///
/// Length-prefixed for the same reason as [`room_prefix`]: `@ab:x` must not
/// scan into `@abc:x`.
#[must_use]
pub fn user_prefix(keyspace: Keyspace, user_id: &str) -> Vec<u8> {
    let user = user_id.as_bytes();
    let (len, user) = framed(user);
    let mut key = Vec::with_capacity(4 + user.len());
    key.push(KEY_SCHEMA_VERSION);
    key.push(keyspace as u8);
    key.extend_from_slice(&len.to_be_bytes());
    key.extend_from_slice(user);
    key
}

/// `(user_id, room_id)` key, ordered by room within a user.
#[must_use]
pub fn user_room(keyspace: Keyspace, user_id: &str, room_id: &str) -> Vec<u8> {
    let mut key = user_prefix(keyspace, user_id);
    key.extend_from_slice(room_id.as_bytes());
    key
}

/// The room ID a [`user_room`] key ends with, for `user_id`.
///
/// `None` unless the key really is that user's. Slicing at the prefix's
/// *length* would be enough for keys that came from a scan of this user, and
/// wrong for anything else: two users whose IDs are the same length produce
/// prefixes of the same length, so a mismatched key would decode to a
/// plausible room ID rather than to nothing. A lookup that quietly answers for
/// the wrong user is worse than one that fails.
#[must_use]
pub fn room_from_user_room(user_id: &str, key: &[u8]) -> Option<String> {
    let prefix = user_prefix(Keyspace::Membership, user_id);
    let room = key.strip_prefix(prefix.as_slice())?;
    String::from_utf8(room.to_vec()).ok()
}

/// The room a [`user_room`] or [`member_history`] key names, whoever the user
/// is, for a scan of a whole keyspace. `None` for a key of neither shape.
#[must_use]
pub fn room_of_any_user(key: &[u8]) -> Option<&str> {
    let (_, rest) = take_framed(key.get(2..)?)?;
    if *key.get(1)? == Keyspace::MemberHistory as u8 {
        return take_framed(rest).map(|(room, _)| room);
    }
    std::str::from_utf8(rest).ok()
}

/// `(user_id, room_id, event_type)` key for [`Keyspace::AccountData`].
///
/// The room ID is length-prefixed even though it is followed by a type rather
/// than by another room: without it, room `!a` with type `bc` and room `!ab`
/// with type `c` would produce the same key. That is the same collision
/// [`room_prefix`] guards against, arriving from the other direction.
///
/// An empty `room_id` means the global kind. Its zero length sorts before
/// every room's, so the global entries form one contiguous run that
/// [`account_data_prefix`] can scan without touching a room's.
#[must_use]
pub fn account_data(user_id: &str, room_id: &str, event_type: &str) -> Vec<u8> {
    let mut key = account_data_prefix(user_id, room_id);
    key.extend_from_slice(event_type.as_bytes());
    key
}

/// The latest global stream position for one account-data entry.
#[must_use]
pub fn account_data_stream(user_id: &str, room_id: &str, event_type: &str) -> Vec<u8> {
    let mut key = account_data_stream_prefix(user_id, room_id);
    key.extend_from_slice(event_type.as_bytes());
    key
}

/// The prefix for one user's account-data stream marks in one room.
#[must_use]
pub fn account_data_stream_prefix(user_id: &str, room_id: &str) -> Vec<u8> {
    let room = room_id.as_bytes();
    let (len, room) = framed(room);
    let mut key = user_prefix(Keyspace::AccountDataStream, user_id);
    key.extend_from_slice(&len.to_be_bytes());
    key.extend_from_slice(room);
    key
}

/// The prefix every account-data stream mark of one user shares, global and
/// per-room together: one scan answers which rooms' data moved.
#[must_use]
pub fn account_data_stream_user_prefix(user_id: &str) -> Vec<u8> {
    user_prefix(Keyspace::AccountDataStream, user_id)
}

/// The room an [`account_data_stream`] key of `user_id` names, empty for
/// the global kind. `None` unless the key belongs to that user.
#[must_use]
pub fn account_data_stream_room<'a>(user_id: &str, key: &'a [u8]) -> Option<&'a str> {
    let prefix = account_data_stream_user_prefix(user_id);
    let rest = key.strip_prefix(prefix.as_slice())?;
    let (len, rest) = rest.split_first_chunk::<2>()?;
    let room = rest.get(..usize::from(u16::from_be_bytes(*len)))?;
    std::str::from_utf8(room).ok()
}

/// The prefix every account-data key for one user and one room shares.
///
/// Pass an empty `room_id` for the global kind.
#[must_use]
pub fn account_data_prefix(user_id: &str, room_id: &str) -> Vec<u8> {
    let room = room_id.as_bytes();
    let (len, room) = framed(room);
    let mut key = user_prefix(Keyspace::AccountData, user_id);
    key.extend_from_slice(&len.to_be_bytes());
    key.extend_from_slice(room);
    key
}

/// The `event_type` an [`account_data`] key ends with.
///
/// `None` unless the key really belongs to that user and room, for the reason
/// [`room_from_user_room`] gives: answering for the wrong one is worse than
/// not answering.
#[must_use]
pub fn account_data_type(user_id: &str, room_id: &str, key: &[u8]) -> Option<String> {
    let prefix = account_data_prefix(user_id, room_id);
    let event_type = key.strip_prefix(prefix.as_slice())?;
    String::from_utf8(event_type.to_vec()).ok()
}

/// One alias's key.
///
/// Length-prefixed like every other variable-length component, for the reason
/// [`room_prefix`] gives -- though here there is nothing after the alias, so
/// the prefix buys prefix-scan safety rather than unambiguous parsing. Aliases
/// are scanned by nothing today; the consistency is worth more than the two
/// bytes.
#[must_use]
pub fn alias(room_alias: &str) -> Vec<u8> {
    let alias = room_alias.as_bytes();
    let (len, alias) = framed(alias);
    let mut key = Vec::with_capacity(4 + alias.len());
    key.push(KEY_SCHEMA_VERSION);
    key.push(Keyspace::Alias as u8);
    key.extend_from_slice(&len.to_be_bytes());
    key.extend_from_slice(alias);
    key
}

/// The prefix every alias key shares, for scanning them all.
#[must_use]
pub fn alias_prefix() -> Vec<u8> {
    vec![KEY_SCHEMA_VERSION, Keyspace::Alias as u8]
}

/// The alias an [`alias`] key encodes.
#[must_use]
pub fn alias_from_key(key: &[u8]) -> Option<String> {
    let len = u16::from_be_bytes(key.get(2..4)?.try_into().ok()?) as usize;
    String::from_utf8(key.get(4..4 + len)?.to_vec()).ok()
}

/// One uploaded file's key.
///
/// Length-prefixed like every other variable-length component, for the reason
/// [`room_prefix`] gives.
#[must_use]
pub fn media(media_id: &str) -> Vec<u8> {
    let id = media_id.as_bytes();
    let (len, id) = framed(id);
    let mut key = Vec::with_capacity(4 + id.len());
    key.push(KEY_SCHEMA_VERSION);
    key.push(Keyspace::Media as u8);
    key.extend_from_slice(&len.to_be_bytes());
    key.extend_from_slice(id);
    key
}

/// The reservation row for a media ID minted before its bytes arrived.
#[must_use]
pub fn media_reservation(media_id: &str) -> Vec<u8> {
    let mut key = vec![KEY_SCHEMA_VERSION, Keyspace::MediaReservation as u8];
    key.extend_from_slice(media_id.as_bytes());
    key
}

/// One browser session's row, by the digest of its cookie
/// ([`Keyspace::BrowserSession`]).
#[must_use]
pub fn browser_session(digest: &[u8; 32]) -> Vec<u8> {
    let mut key = browser_session_prefix();
    key.extend_from_slice(digest);
    key
}

/// The prefix every browser-session row shares.
#[must_use]
pub fn browser_session_prefix() -> Vec<u8> {
    vec![KEY_SCHEMA_VERSION, Keyspace::BrowserSession as u8]
}

/// One emailed link's row, by the digest of its token
/// ([`Keyspace::EmailToken`]).
#[must_use]
pub fn email_token(digest: &[u8; 32]) -> Vec<u8> {
    let mut key = email_token_prefix();
    key.extend_from_slice(digest);
    key
}

/// The prefix every emailed-link row shares.
#[must_use]
pub fn email_token_prefix() -> Vec<u8> {
    vec![KEY_SCHEMA_VERSION, Keyspace::EmailToken as u8]
}

/// One confirmed address of one account ([`Keyspace::UserEmail`]).
#[must_use]
pub fn user_email(localpart: &str, address: &str) -> Vec<u8> {
    let mut key = user_email_prefix(localpart);
    key.extend_from_slice(address.as_bytes());
    key
}

/// Every confirmed address of one account.
#[must_use]
pub fn user_email_prefix(localpart: &str) -> Vec<u8> {
    room_prefix(Keyspace::UserEmail, localpart)
}

/// Who an address is confirmed on ([`Keyspace::EmailOwner`]).
#[must_use]
pub fn email_owner(address: &str) -> Vec<u8> {
    let mut key = vec![KEY_SCHEMA_VERSION, Keyspace::EmailOwner as u8];
    key.extend_from_slice(address.as_bytes());
    key
}

/// The account link of one upstream identity ([`Keyspace::UpstreamLink`]).
#[must_use]
pub fn upstream_link(provider: &str, subject: &str) -> Vec<u8> {
    let mut key = room_prefix(Keyspace::UpstreamLink, provider);
    key.extend_from_slice(subject.as_bytes());
    key
}

/// One account's recovery-code row ([`Keyspace::RecoveryCodes`]).
#[must_use]
pub fn recovery_codes(localpart: &str) -> Vec<u8> {
    room_prefix(Keyspace::RecoveryCodes, localpart)
}

/// The row for one single-use login token.
#[must_use]
pub fn login_token(token: &str) -> Vec<u8> {
    let mut key = vec![KEY_SCHEMA_VERSION, Keyspace::LoginToken as u8];
    key.extend_from_slice(token.as_bytes());
    key
}

/// One registration token's row.
#[must_use]
pub fn registration_token(token: &str) -> Vec<u8> {
    let mut key = vec![KEY_SCHEMA_VERSION, Keyspace::RegistrationToken as u8];
    key.extend_from_slice(token.as_bytes());
    key
}

/// Every registration token.
#[must_use]
pub fn registration_tokens_prefix() -> Vec<u8> {
    vec![KEY_SCHEMA_VERSION, Keyspace::RegistrationToken as u8]
}

/// The server-notices room of one user.
#[must_use]
pub fn server_notice_room(user_id: &str) -> Vec<u8> {
    let mut key = vec![KEY_SCHEMA_VERSION, Keyspace::ServerNoticeRoom as u8];
    key.extend_from_slice(user_id.as_bytes());
    key
}

/// Every [`Keyspace::Media`] key, for a scan over all uploaded files.
#[must_use]
pub fn media_all() -> Vec<u8> {
    vec![KEY_SCHEMA_VERSION, Keyspace::Media as u8]
}

/// The media ID a [`Keyspace::Media`] key names.
#[must_use]
pub fn media_id(key: &[u8]) -> Option<String> {
    let rest = key.strip_prefix(media_all().as_slice())?;
    let len = usize::from(u16::from_be_bytes(rest.get(..2)?.try_into().ok()?));
    String::from_utf8(rest.get(2..2 + len)?.to_vec()).ok()
}

/// The echo row for one event: which user's event, so the sender's own
/// reads can look it up by the ID alone.
#[must_use]
pub fn transaction_echo(user_id: &str, event_id: &str) -> Vec<u8> {
    let mut key = user_prefix(Keyspace::TransactionEcho, user_id);
    key.extend_from_slice(event_id.as_bytes());
    key
}

/// The value of a [`transaction_echo`] row: the device, length-prefixed,
/// then the transaction ID it chose.
#[must_use]
pub fn transaction_echo_value(device_id: &str, txn_id: &str) -> Vec<u8> {
    let (len, device) = framed(device_id.as_bytes());
    let mut value = Vec::with_capacity(2 + device.len() + txn_id.len());
    value.extend_from_slice(&len.to_be_bytes());
    value.extend_from_slice(device);
    value.extend_from_slice(txn_id.as_bytes());
    value
}

/// Read a [`transaction_echo_value`] back: `(device_id, txn_id)`.
#[must_use]
pub fn transaction_echo_parts(value: &[u8]) -> Option<(String, String)> {
    let len = usize::from(u16::from_be_bytes(value.get(..2)?.try_into().ok()?));
    let device = String::from_utf8(value.get(2..2 + len)?.to_vec()).ok()?;
    let txn = String::from_utf8(value.get(2 + len..)?.to_vec()).ok()?;
    Some((device, txn))
}

/// One transaction's key: who sent it, from which device, under what name.
///
/// All three components are length-prefixed. `txn_id` is client-chosen text,
/// so without the prefixes `(dev, "1x")` and `(de, "v1x")` would collide --
/// the same trap every other composite key here guards against.
#[must_use]
pub fn transaction(user_id: &str, device_id: &str, txn_id: &str) -> Vec<u8> {
    let mut key = user_prefix(Keyspace::Transaction, user_id);
    for part in [device_id, txn_id] {
        let bytes = part.as_bytes();
        let (len, bytes) = framed(bytes);
        key.extend_from_slice(&len.to_be_bytes());
        key.extend_from_slice(bytes);
    }
    key
}

/// `(user_id, device_id, suffix)` key for the device-scoped keyspaces.
///
/// The shared shape of [`Keyspace::DeviceKeys`] (empty suffix),
/// [`Keyspace::OneTimeKeys`] (key id) and [`Keyspace::ToDevice`] (big-endian
/// sequence). Every component is length-prefixed except the suffix, which is
/// last and therefore unambiguous.
#[must_use]
pub fn device_scoped(keyspace: Keyspace, user_id: &str, device_id: &str, suffix: &[u8]) -> Vec<u8> {
    let mut key = user_prefix(keyspace, user_id);
    let device = device_id.as_bytes();
    let (len, device) = framed(device);
    key.extend_from_slice(&len.to_be_bytes());
    key.extend_from_slice(device);
    key.extend_from_slice(suffix);
    key
}

/// The row of one sliding-sync connection in `keyspace`, which is
/// [`Keyspace::SlidingConnection`] or [`Keyspace::SlidingConnectionUsed`].
/// The `conn_id` is the suffix, so it needs no length.
#[must_use]
pub fn sliding_connection(
    keyspace: Keyspace,
    user_id: &str,
    device_id: &str,
    conn_id: &str,
) -> Vec<u8> {
    device_scoped(keyspace, user_id, device_id, conn_id.as_bytes())
}

/// `(user_id, device_id, conn_id)` from a key [`sliding_connection`] built.
#[must_use]
pub fn sliding_connection_from_key(key: &[u8]) -> Option<(String, String, String)> {
    let rest = key.get(2..)?;
    let (user_id, rest) = take_framed(rest)?;
    let (device_id, rest) = take_framed(rest)?;
    let conn_id = std::str::from_utf8(rest).ok()?;
    Some((user_id.to_owned(), device_id.to_owned(), conn_id.to_owned()))
}

/// One length-framed string from the front of `bytes`, and the rest.
fn take_framed(bytes: &[u8]) -> Option<(&str, &[u8])> {
    let length = usize::from(u16::from_be_bytes([*bytes.first()?, *bytes.get(1)?]));
    let value = std::str::from_utf8(bytes.get(2..2 + length)?).ok()?;
    Some((value, bytes.get(2 + length..)?))
}

/// `(user_id, version)` key for [`Keyspace::KeyBackup`].
#[must_use]
pub fn key_backup_version(user_id: &str, version: u64) -> Vec<u8> {
    let mut key = user_prefix(Keyspace::KeyBackup, user_id);
    key.extend_from_slice(&version.to_be_bytes());
    key
}

/// `(user_id, version, room_id, session_id)` key for [`Keyspace::KeyBackupData`].
///
/// Room and session are length-prefixed, as everywhere else: a raw join
/// would let `("ab", "c")` and `("a", "bc")` collide.
#[must_use]
pub fn key_backup_data(user_id: &str, version: u64, room_id: &str, session_id: &str) -> Vec<u8> {
    let mut key = user_prefix(Keyspace::KeyBackupData, user_id);
    key.extend_from_slice(&version.to_be_bytes());
    for part in [room_id, session_id] {
        let bytes = part.as_bytes();
        let (len, bytes) = framed(bytes);
        key.extend_from_slice(&len.to_be_bytes());
        key.extend_from_slice(bytes);
    }
    key
}

/// `(user_id, key_type)` key for [`Keyspace::CrossSigning`].
#[must_use]
pub fn cross_signing(user_id: &str, key_type: &str) -> Vec<u8> {
    let mut key = user_prefix(Keyspace::CrossSigning, user_id);
    key.extend_from_slice(key_type.as_bytes());
    key
}

/// `event_id` key for [`Keyspace::EventRoom`].
#[must_use]
pub fn event_room(event_id: &str) -> Vec<u8> {
    let mut key = vec![KEY_SCHEMA_VERSION, Keyspace::EventRoom as u8];
    key.extend_from_slice(event_id.as_bytes());
    key
}

/// The sticky-event row for `event_id` in `room_id`, expiring at
/// `expires_ms`. Sorted by expiry within the room, so what has lapsed is a
/// bounded prefix of the room's rows.
#[must_use]
pub fn sticky(room_id: &str, expires_ms: u64, event_id: &str) -> Vec<u8> {
    let mut key = room_prefix(Keyspace::Sticky, room_id);
    key.extend_from_slice(&expires_ms.to_be_bytes());
    key.extend_from_slice(event_id.as_bytes());
    key
}

/// `(room_id, stream_ordering)` key for [`Keyspace::SynapsePosition`].
///
/// [`order_preserving`] because Synapse gives backfilled events negative
/// stream orderings, and those sort below every live one.
#[must_use]
pub fn synapse_position(room_id: &str, stream_ordering: i64) -> Vec<u8> {
    let mut key = room_prefix(Keyspace::SynapsePosition, room_id);
    key.extend_from_slice(&order_preserving(stream_ordering));
    key
}

/// Imported Synapse `(room_id, depth, stream_ordering)` position.
#[must_use]
pub fn synapse_topological_position(room_id: &str, depth: i64, stream: i64) -> Vec<u8> {
    let mut key = room_prefix(Keyspace::SynapseTopologicalPosition, room_id);
    key.extend_from_slice(&order_preserving(depth));
    key.extend_from_slice(&order_preserving(stream));
    key
}

/// The prefix every sticky-event row of one room shares.
#[must_use]
pub fn sticky_prefix(room_id: &str) -> Vec<u8> {
    room_prefix(Keyspace::Sticky, room_id)
}

/// The `(expires_ms, event_id)` a [`sticky`] key under `room_id` encodes.
#[must_use]
pub fn sticky_parts(key: &[u8], room_id: &str) -> Option<(u64, String)> {
    let rest = key.get(sticky_prefix(room_id).len()..)?;
    let expires = u64::from_be_bytes(rest.get(..8)?.try_into().ok()?);
    let event_id = String::from_utf8(rest.get(8..)?.to_vec()).ok()?;
    Some((expires, event_id))
}

/// Where a room's event body is stored, by room and event ID.
#[must_use]
pub fn event_body(room_id: &str, event_id: &str) -> Vec<u8> {
    let mut key = room_prefix(Keyspace::EventIndex, room_id);
    key.extend_from_slice(event_id.as_bytes());
    key
}

/// The scan prefix of one room's event-to-position rows.
#[must_use]
pub fn event_position_prefix(room_id: &str) -> Vec<u8> {
    room_prefix(Keyspace::EventPosition, room_id)
}

/// Where a room's position for one event is stored, by room and event ID.
#[must_use]
pub fn event_position(room_id: &str, event_id: &str) -> Vec<u8> {
    let mut key = event_position_prefix(room_id);
    key.extend_from_slice(event_id.as_bytes());
    key
}

/// `(destination, seq)` key for [`Keyspace::FederationOutbox`].
#[must_use]
pub fn federation_outbox(destination: &str, seq: u64) -> Vec<u8> {
    let mut key = federation_outbox_prefix(destination);
    key.extend_from_slice(&seq.to_be_bytes());
    key
}

/// The scan prefix for one destination's pending rows.
#[must_use]
pub fn federation_outbox_prefix(destination: &str) -> Vec<u8> {
    let mut key = vec![KEY_SCHEMA_VERSION, Keyspace::FederationOutbox as u8];
    let bytes = destination.as_bytes();
    let (len, bytes) = framed(bytes);
    key.extend_from_slice(&len.to_be_bytes());
    key.extend_from_slice(bytes);
    key
}

/// The scan prefix covering every destination's pending rows.
#[must_use]
pub fn federation_outbox_all() -> Vec<u8> {
    vec![KEY_SCHEMA_VERSION, Keyspace::FederationOutbox as u8]
}

/// The destination a [`Keyspace::FederationOutbox`] key names.
#[must_use]
pub fn federation_outbox_destination(key: &[u8]) -> Option<String> {
    federation_outbox_destination_ref(key).map(str::to_owned)
}

/// [`federation_outbox_destination`], borrowed: a scan counting rows per
/// destination names the same few destinations for every row, and owning
/// each name again is an allocation per queued row.
#[must_use]
pub fn federation_outbox_destination_ref(key: &[u8]) -> Option<&str> {
    let rest = key.strip_prefix(federation_outbox_all().as_slice())?;
    let len = usize::from(u16::from_be_bytes(rest.get(..2)?.try_into().ok()?));
    std::str::from_utf8(rest.get(2..2 + len)?).ok()
}

/// `(destination, seq)` key for [`Keyspace::EduOutbox`]: framed like
/// [`federation_outbox`], so one destination's rows sort together and in
/// the order they were queued.
#[must_use]
pub fn edu_outbox(destination: &str, seq: u64) -> Vec<u8> {
    let mut key = edu_outbox_prefix(destination);
    key.extend_from_slice(&seq.to_be_bytes());
    key
}

/// The scan prefix for one destination's [`Keyspace::EduOutbox`] rows.
#[must_use]
pub fn edu_outbox_prefix(destination: &str) -> Vec<u8> {
    let mut key = edu_outbox_all();
    let (len, bytes) = framed(destination.as_bytes());
    key.extend_from_slice(&len.to_be_bytes());
    key.extend_from_slice(bytes);
    key
}

/// The scan prefix covering every destination's [`Keyspace::EduOutbox`] rows.
#[must_use]
pub fn edu_outbox_all() -> Vec<u8> {
    vec![KEY_SCHEMA_VERSION, Keyspace::EduOutbox as u8]
}

/// The row holding the next sequence [`edu_outbox`] issues for
/// `destination`: the bare destination prefix, so it sorts before that
/// destination's rows and is no row itself ([`edu_outbox_parts`] skips
/// it). It outlives the queue draining, because transaction IDs are built
/// from these sequences and one reused for different EDUs would be taken
/// for a replay and dropped by the peer.
#[must_use]
pub fn edu_outbox_next(destination: &str) -> Vec<u8> {
    edu_outbox_prefix(destination)
}

/// The destination and sequence an [`edu_outbox`] key names.
#[must_use]
pub fn edu_outbox_parts(key: &[u8]) -> Option<(String, u64)> {
    let rest = key.strip_prefix(edu_outbox_all().as_slice())?;
    let len = usize::from(u16::from_be_bytes(rest.get(..2)?.try_into().ok()?));
    let destination = String::from_utf8(rest.get(2..2 + len)?.to_vec()).ok()?;
    let seq = u64::from_be_bytes(rest.get(2 + len..)?.try_into().ok()?);
    Some((destination, seq))
}

/// `destination` key for [`Keyspace::DestinationRetry`]: the name is the
/// whole rest of the key, as nothing sorts under it.
#[must_use]
pub fn destination_retry(destination: &str) -> Vec<u8> {
    let mut key = destination_retry_all();
    key.extend_from_slice(destination.as_bytes());
    key
}

/// The scan prefix covering every [`Keyspace::DestinationRetry`] row.
#[must_use]
pub fn destination_retry_all() -> Vec<u8> {
    vec![KEY_SCHEMA_VERSION, Keyspace::DestinationRetry as u8]
}

/// The destination a [`destination_retry`] key names.
#[must_use]
pub fn destination_retry_name(key: &[u8]) -> Option<String> {
    let rest = key.strip_prefix(destination_retry_all().as_slice())?;
    String::from_utf8(rest.to_vec()).ok()
}

/// `seq` key for [`Keyspace::PushPending`].
#[must_use]
pub fn push_pending(seq: u64) -> Vec<u8> {
    let mut key = push_pending_all();
    key.extend_from_slice(&seq.to_be_bytes());
    key
}

/// The scan prefix covering every [`Keyspace::PushPending`] row.
#[must_use]
pub fn push_pending_all() -> Vec<u8> {
    vec![KEY_SCHEMA_VERSION, Keyspace::PushPending as u8]
}

/// The sequence a [`push_pending`] key names.
#[must_use]
pub fn push_pending_seq(key: &[u8]) -> Option<u64> {
    let rest = key.strip_prefix(push_pending_all().as_slice())?;
    Some(u64::from_be_bytes(rest.try_into().ok()?))
}

/// `(origin, txn_id)` key for [`Keyspace::FederationTxn`].
#[must_use]
pub fn federation_txn(origin: &str, txn_id: &str) -> Vec<u8> {
    let mut key = vec![KEY_SCHEMA_VERSION, Keyspace::FederationTxn as u8];
    for part in [origin, txn_id] {
        let bytes = part.as_bytes();
        let (len, bytes) = framed(bytes);
        key.extend_from_slice(&len.to_be_bytes());
        key.extend_from_slice(bytes);
    }
    key
}

/// The replay row for one to-device EDU a peer sent: the origin, a fixed
/// `edu` part, then the message ID the sender chose. It lives under
/// [`Keyspace::FederationTxn`] so the per-origin sweep that bounds the
/// transaction rows bounds these too; the third part keeps it from ever
/// colliding with a [`federation_txn`] row, whose key has two parts.
#[must_use]
pub fn federation_edu_replay(origin: &str, message_id: &str) -> Vec<u8> {
    let mut key = federation_txn_origin(origin);
    for part in ["edu", message_id] {
        let bytes = part.as_bytes();
        let (len, bytes) = framed(bytes);
        key.extend_from_slice(&len.to_be_bytes());
        key.extend_from_slice(bytes);
    }
    key
}

/// The scan prefix covering every [`Keyspace::FederationTxn`] row one origin
/// wrote, and no other origin's: the origin is length-framed, so a name that
/// is a prefix of another does not match it (#814).
#[must_use]
pub fn federation_txn_origin(origin: &str) -> Vec<u8> {
    let mut key = vec![KEY_SCHEMA_VERSION, Keyspace::FederationTxn as u8];
    let (len, bytes) = framed(origin.as_bytes());
    key.extend_from_slice(&len.to_be_bytes());
    key.extend_from_slice(bytes);
    key
}

/// The scan prefix covering every user's [`Keyspace::DeviceListChange`] row.
#[must_use]
pub fn device_list_change_prefix() -> Vec<u8> {
    vec![KEY_SCHEMA_VERSION, Keyspace::DeviceListChange as u8]
}

/// `user_id` key for [`Keyspace::DeviceListChange`].
#[must_use]
pub fn device_list_change(user_id: &str) -> Vec<u8> {
    user_prefix(Keyspace::DeviceListChange, user_id)
}

/// `user_id` key for [`Keyspace::DeviceListOutbound`].
#[must_use]
pub fn device_list_outbound(user_id: &str) -> Vec<u8> {
    user_prefix(Keyspace::DeviceListOutbound, user_id)
}

/// `user_id` key for [`Keyspace::DeviceListInbound`].
#[must_use]
pub fn device_list_inbound(user_id: &str) -> Vec<u8> {
    user_prefix(Keyspace::DeviceListInbound, user_id)
}

/// The user ID a [`Keyspace::DeviceListChange`] key names.
#[must_use]
pub fn device_list_change_user(key: &[u8]) -> Option<String> {
    let rest = key.strip_prefix(device_list_change_prefix().as_slice())?;
    let len = usize::from(u16::from_be_bytes(rest.get(..2)?.try_into().ok()?));
    String::from_utf8(rest.get(2..2 + len)?.to_vec()).ok()
}

/// `(user_id, filter_id)` key for [`Keyspace::Filter`].
#[must_use]
pub fn filter(user_id: &str, filter_id: &str) -> Vec<u8> {
    let mut key = filter_prefix(user_id);
    key.extend_from_slice(filter_id.as_bytes());
    key
}

/// `(user_id, app_id, pushkey)` key for [`Keyspace::Pusher`].
#[must_use]
pub fn pusher(user_id: &str, app_id: &str, pushkey: &str) -> Vec<u8> {
    let (len, app) = framed(app_id.as_bytes());
    let mut key = pusher_prefix(user_id);
    key.extend_from_slice(&len.to_be_bytes());
    key.extend_from_slice(app);
    key.extend_from_slice(pushkey.as_bytes());
    key
}

/// The prefix every pusher key for one user shares.
#[must_use]
pub fn pusher_prefix(user_id: &str) -> Vec<u8> {
    user_prefix(Keyspace::Pusher, user_id)
}

/// The user a [`pusher`] key names, for a scan of every pusher.
#[must_use]
pub fn pusher_user(key: &[u8]) -> Option<&str> {
    let rest = key.strip_prefix(keyspace_prefix(Keyspace::Pusher).as_slice())?;
    take_framed(rest).map(|(user, _)| user)
}

/// `(user_id, room_id, li)` key for [`Keyspace::MemberHistory`].
#[must_use]
pub fn member_history(user_id: &str, room_id: &str, li: i64) -> Vec<u8> {
    let mut key = member_history_prefix(user_id, room_id);
    key.extend_from_slice(&order_preserving(li));
    key
}

/// The prefix every membership-history row for one user in one room shares.
///
/// The room ID is length-prefixed for the reason [`account_data_prefix`]
/// gives: a position follows it, and two rooms must not be able to spell
/// one key between them.
#[must_use]
pub fn member_history_prefix(user_id: &str, room_id: &str) -> Vec<u8> {
    let (len, room) = framed(room_id.as_bytes());
    let mut key = user_prefix(Keyspace::MemberHistory, user_id);
    key.extend_from_slice(&len.to_be_bytes());
    key.extend_from_slice(room);
    key
}

/// The position a [`member_history`] key ends with, for that user and room.
///
/// `None` unless the key really is theirs, for the reason
/// [`room_from_user_room`] gives.
#[must_use]
pub fn member_history_li(user_id: &str, room_id: &str, key: &[u8]) -> Option<i64> {
    let prefix = member_history_prefix(user_id, room_id);
    let rest = key.strip_prefix(prefix.as_slice())?;
    let bytes: [u8; 8] = rest.get(..8)?.try_into().ok()?;
    Some(from_order_preserving(bytes))
}

/// The prefix every filter key for one user shares.
#[must_use]
pub fn filter_prefix(user_id: &str) -> Vec<u8> {
    user_prefix(Keyspace::Filter, user_id)
}

/// `(room_id, li)` key, ordered by `li` within a room.
#[must_use]
pub fn room_li(keyspace: Keyspace, room_id: &str, li: LinearIndex) -> Vec<u8> {
    let mut key = room_prefix(keyspace, room_id);
    key.extend_from_slice(&order_preserving(li.get()));
    key
}

/// Recover the `li` from a key produced by [`room_li`].
#[must_use]
pub fn li_from_key(key: &[u8]) -> Option<i64> {
    let bytes: [u8; 8] = key.get(key.len().checked_sub(8)?..)?.try_into().ok()?;
    Some(from_order_preserving(bytes))
}

/// A content-addressed key: the hash is already uniformly distributed, so it
/// needs no length prefix.
#[must_use]
pub fn content_addressed(keyspace: Keyspace, hash: &[u8; 32]) -> Vec<u8> {
    let mut key = Vec::with_capacity(34);
    key.push(KEY_SCHEMA_VERSION);
    key.push(keyspace as u8);
    key.extend_from_slice(hash);
    key
}

/// One interned state-key row ([`Keyspace::StateKeyIntern`]): the id in
/// big-endian, so rows scan in id order. Id zero is never assigned; the
/// next id to mint is one past the highest row the open scan finds, so no
/// counter row is stored.
#[must_use]
pub fn state_key_intern(id: u64) -> Vec<u8> {
    let mut key = Vec::with_capacity(10);
    key.push(KEY_SCHEMA_VERSION);
    key.push(Keyspace::StateKeyIntern as u8);
    key.extend_from_slice(&id.to_be_bytes());
    key
}

/// The prefix every [`state_key_intern`] row shares.
#[must_use]
pub fn state_key_intern_prefix() -> Vec<u8> {
    vec![KEY_SCHEMA_VERSION, Keyspace::StateKeyIntern as u8]
}

/// One finalised delayed event, ordered by when it finalised within a user.
///
/// The position is big-endian first so `/sync` reads the range after the
/// client's token and stops; the id follows so two delays finalising at the
/// same position are still two rows.
#[must_use]
pub fn finalised_delay(user_id: &str, position: u64, delay_id: &str) -> Vec<u8> {
    let mut key = user_prefix(Keyspace::FinalisedDelay, user_id);
    key.extend_from_slice(&position.to_be_bytes());
    key.extend_from_slice(delay_id.as_bytes());
    key
}

/// Every finalised delay one user has.
#[must_use]
pub fn finalised_delay_prefix(user_id: &str) -> Vec<u8> {
    user_prefix(Keyspace::FinalisedDelay, user_id)
}

/// Where one user's finalised delays after `position` start, and where those
/// up to and including it end: the exclusive bound of the one range and the
/// first key of the other.
///
/// Saturating, as [`delayed_event_due_end`] is.
#[must_use]
pub fn finalised_delay_after(user_id: &str, position: u64) -> Vec<u8> {
    finalised_delay(user_id, position.saturating_add(1), "")
}

/// The position a [`finalised_delay`] key encodes, given the user it belongs
/// to.
///
/// `None` unless the key really is that user's, for the reason
/// [`room_from_user_room`] gives. Slicing at the prefix's *length* would be
/// enough for keys that came from a scan of this user, and wrong for anything
/// else: the position would be read out of the middle of another user's key
/// and returned as a plausible number rather than as nothing.
#[must_use]
pub fn finalised_delay_position(user_id: &str, key: &[u8]) -> Option<u64> {
    let prefix = user_prefix(Keyspace::FinalisedDelay, user_id);
    let rest = key.strip_prefix(prefix.as_slice())?;
    let bytes: [u8; 8] = rest.get(..8)?.try_into().ok()?;
    Some(u64::from_be_bytes(bytes))
}

/// The by-id row for one finalised delay ([`Keyspace::FinalisedDelayById`]).
#[must_use]
pub fn finalised_delay_by_id(delay_id: &str) -> Vec<u8> {
    let mut key = vec![KEY_SCHEMA_VERSION, Keyspace::FinalisedDelayById as u8];
    key.extend_from_slice(delay_id.as_bytes());
    key
}

/// The value of a [`finalised_delay_by_id`] row: the user, length-prefixed,
/// then the position of their [`finalised_delay`] row.
#[must_use]
pub fn finalised_delay_by_id_value(user_id: &str, position: u64) -> Vec<u8> {
    let (len, user) = framed(user_id.as_bytes());
    let mut value = Vec::with_capacity(2 + user.len() + 8);
    value.extend_from_slice(&len.to_be_bytes());
    value.extend_from_slice(user);
    value.extend_from_slice(&position.to_be_bytes());
    value
}

/// Read a [`finalised_delay_by_id_value`] back: `(user_id, position)`.
#[must_use]
pub fn finalised_delay_by_id_parts(value: &[u8]) -> Option<(String, u64)> {
    let len = usize::from(u16::from_be_bytes(value.get(..2)?.try_into().ok()?));
    let user = String::from_utf8(value.get(2..2 + len)?.to_vec()).ok()?;
    let position: [u8; 8] = value.get(2 + len..2 + len + 8)?.try_into().ok()?;
    Some((user, u64::from_be_bytes(position)))
}

/// The echo row naming the delay one event was sent from
/// ([`Keyspace::DelayEcho`]).
#[must_use]
pub fn delay_echo(user_id: &str, event_id: &str) -> Vec<u8> {
    let mut key = user_prefix(Keyspace::DelayEcho, user_id);
    key.extend_from_slice(event_id.as_bytes());
    key
}

/// One user's presence row.
#[must_use]
pub fn presence(user_id: &str) -> Vec<u8> {
    user_prefix(Keyspace::Presence, user_id)
}

/// Every presence row, for the one scan that seeds the sweeper.
#[must_use]
pub fn presence_prefix() -> Vec<u8> {
    keyspace_prefix(Keyspace::Presence)
}

/// The user a [`presence`] key names.
#[must_use]
pub fn presence_user(key: &[u8]) -> Option<String> {
    presence_user_ref(key).map(str::to_owned)
}

/// [`presence_user`], borrowed, for the start-up scan that only keeps
/// the users who are not offline.
#[must_use]
pub fn presence_user_ref(key: &[u8]) -> Option<&str> {
    let rest = key.strip_prefix(presence_prefix().as_slice())?;
    let len = usize::from(u16::from_be_bytes(rest.get(..2)?.try_into().ok()?));
    std::str::from_utf8(rest.get(2..2 + len)?).ok()
}

/// One [`Keyspace::PresenceStream`] row: the position, then the user.
#[must_use]
pub fn presence_stream(position: u64, user_id: &str) -> Vec<u8> {
    let mut key = presence_stream_at(position);
    key.extend_from_slice(user_id.as_bytes());
    key
}

/// Every [`Keyspace::PresenceStream`] row.
#[must_use]
pub fn presence_stream_prefix() -> Vec<u8> {
    keyspace_prefix(Keyspace::PresenceStream)
}

/// Where the rows at `position` begin: a range bound for
/// [`presence_stream`] scans, inclusive as a start, exclusive as an end.
#[must_use]
pub fn presence_stream_at(position: u64) -> Vec<u8> {
    let mut key = presence_stream_prefix();
    key.extend_from_slice(&position.to_be_bytes());
    key
}

/// Read a [`presence_stream`] key back: `(position, user_id)`.
#[must_use]
pub fn presence_stream_parts(key: &[u8]) -> Option<(u64, String)> {
    let rest = key.strip_prefix(presence_stream_prefix().as_slice())?;
    let position: [u8; 8] = rest.get(..8)?.try_into().ok()?;
    let user = String::from_utf8(rest.get(8..)?.to_vec()).ok()?;
    Some((u64::from_be_bytes(position), user))
}

#[cfg(test)]
mod keyspace_all_tests {
    use super::{
        Keyspace, member_history, relation, relation_target, room_of_any_user, store_marker,
        user_room,
    };
    use crate::LinearIndex;

    #[test]
    fn a_relation_key_gives_back_its_target() {
        let key = relation("!r:example.org", "$root", LinearIndex::from_raw(-7));
        assert_eq!(relation_target(&key), Some("$root"));
        assert_eq!(
            relation_target(&user_room(Keyspace::Membership, "@a:b", "$root")),
            None
        );
    }

    /// `ALL` is a hand-kept list, so a variant added to the enum and left
    /// out of it would be counted under no name by `spindle stats`. The
    /// enum's own source is the reference.
    #[test]
    fn all_lists_every_declared_keyspace() {
        let source = include_str!("keys.rs");
        let body = source
            .split("pub enum Keyspace {")
            .nth(1)
            .and_then(|rest| rest.split("\n}\n").next())
            .expect("enum body");
        let declared: Vec<&str> = body
            .lines()
            .filter(|line| {
                line.starts_with("    ")
                    && !line.trim_start().starts_with("//")
                    && line.contains(" = 0x")
            })
            .filter_map(|line| line.split_whitespace().next())
            .collect();
        let listed: Vec<String> = Keyspace::ALL.iter().map(|k| format!("{k:?}")).collect();
        assert_eq!(declared, listed);
        for keyspace in Keyspace::ALL {
            assert_eq!(Keyspace::from_tag(keyspace as u8), Some(keyspace));
        }
    }

    #[test]
    fn the_room_is_read_from_the_key_of_any_user() {
        for (user, room) in [("@a:b", "!room:c"), ("@longer:b", "!r")] {
            assert_eq!(
                room_of_any_user(&user_room(Keyspace::Forgotten, user, room)),
                Some(room)
            );
            assert_eq!(
                room_of_any_user(&member_history(user, room, -7)),
                Some(room)
            );
        }
        assert_eq!(room_of_any_user(&store_marker()), None);
    }
}
