//! The server-to-server protocol as it arrives, and the membership
//! handshakes this server walks with a resident: what a peer's PDU has to
//! satisfy to be accepted, how a refusal is reported, how a `make_join` or
//! `make_leave` template is finished and signed, how a resident's
//! signatures are taken on, and which servers are asked to broker a join.
//!
//! It sat in the route table (#309), so every claim about it was proven
//! through a socket -- a real peer, a key pair, a served key document -- to
//! assert things one function call deep. The policy functions at the top
//! take no HTTP type; the handlers below them take the unwrapped request
//! (state, headers, path parts, the raw body) and `federation_routes.rs` keeps only the
//! axum extractor shells, so the route table stays the one list the
//! dashboard and `surface.rs` check against. The outbound client
//! (`federation.rs`) is the other half of the same protocol.

use axum::Json;
use axum::http::StatusCode;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::AppState;
use crate::accounts::Accounts;
use crate::errors::MatrixError;
use crate::ratelimit::{Budget, limit_write_on};
use crate::routes::{MAX_TXN_ID_LEN, record_invite, room_error};

mod backfill;
mod gap;
mod recovery;
mod resync;
mod seed;

pub(crate) use backfill::run as run_backfill;
pub use backfill::{GapBackfill, Settings as BackfillSettings, Sources as BackfillSources};
pub use recovery::RecoveryGate;
pub(crate) use recovery::verify_join_answer;
pub use resync::Sources as ResyncSources;
pub(crate) use resync::run as run_resync;
pub(crate) use seed::verify_seed;

/// How many inbound transactions do their room work at once (#614).
///
/// A server back from an outage meets every peer's backlog at once: one
/// transaction in flight from each of hundreds of servers, most of them
/// carrying events for the same few busy rooms. Each runs on a
/// blocking-pool thread, and each waits there for the room the one before
/// it holds. Admitted all at once they fill the pool -- after which a
/// worker that reaches a contended room lock cannot hand its queue on and
/// `/health` is never polled (`blocking` has the mechanics) -- and on the
/// two cores a pod is given they share the CPU hundreds of ways with the
/// workers that answer probes. Admitted this many at a time, the others
/// wait as async tasks, holding no thread and no core, and are taken in
/// arrival order.
///
/// Sixteen keeps the busy threads a small fraction of the pool's 512 and a
/// few per core, while leaving room to overlap one transaction's network
/// waits -- keys, missing events -- with another's room work. A room
/// takes one writer at a time whatever this says, so more slots would add
/// waiting threads, not throughput.
pub const INGEST_SLOTS: usize = 16;

/// Say that a peer's event was refused, and name what it was refused over.
///
/// Otherwise this is silent. The transaction still answers 200 -- one bad
/// event must not poison a batch of fifty -- and the rejection lives only
/// in the per-event result the sending server reads and usually discards.
/// So the moment two servers start disagreeing about a room is the one
/// moment neither one's logs mention, which is exactly backwards.
///
/// The two user IDs are here because they are the only ones a signature
/// check parses, so they are the only ones "could not parse user ID" can
/// be about -- and without them that sentence has no subject.
pub(crate) fn report_refused_pdu(origin: &str, event_id: &str, pdu: &Value, reason: &str) {
    tracing::warn!(
        origin = %origin,
        room_id = pdu["room_id"].as_str().unwrap_or("?"),
        event_id = %event_id,
        event_type = pdu["type"].as_str().unwrap_or("?"),
        sender = pdu["sender"].as_str().unwrap_or("?"),
        state_key = pdu["state_key"].as_str().unwrap_or("-"),
        authorised_via = pdu["content"]["join_authorised_via_users_server"]
            .as_str()
            .unwrap_or("-"),
        "refused a PDU from a peer: {reason}"
    );
}

/// The policy approval and the append of [`receive_brokered_pdu`].
async fn receive_brokered(
    state: &AppState,
    signer: &str,
    room_id: &str,
    event_id: &str,
    json: &Value,
) -> Result<(), crate::rooms::RoomError> {
    let mut json = json.clone();
    if let Err(error) = state.rooms.authorize_policy(room_id, &mut json).await
        && !matches!(
            error,
            crate::rooms::RoomError::Forbidden(_) | crate::rooms::RoomError::Policy(_)
        )
    {
        return Err(error);
    }
    state
        .rooms
        .receive_brokered(signer, room_id, event_id, &json)
}

///
/// `signer` is the server whose `keys` these are, and the sender has to live
/// there: the server that asks to join, knock or leave.
pub(crate) async fn receive_brokered_pdu(
    state: &AppState,
    signer: &str,
    keys: Option<&crate::federation::PeerKeys>,
    pdu: &Value,
) -> (String, Result<(), String>) {
    use ruma::CanonicalJsonValue;

    let Ok(CanonicalJsonValue::Object(canonical)) = CanonicalJsonValue::try_from(pdu.clone())
    else {
        return (
            "$malformed".to_owned(),
            Err("not canonicalizable".to_owned()),
        );
    };

    // The sender must live on the signer: a server asks to join, knock or
    // leave for its own users. The signature check below uses only the
    // signer's keys, so this check ties the event to the server that
    // signed it. (`/send` is different: see `recovery::receive`.)
    let sender_domain = pdu["sender"]
        .as_str()
        .and_then(|sender| sender.split_once(':'))
        .map(|(_, domain)| domain);
    if sender_domain != Some(signer) {
        return (
            "$foreign-sender".to_owned(),
            Err("the sender does not live on the origin".to_owned()),
        );
    }

    // The event is named and verified under the room's version: the create
    // event states it, every other event is in a room this server holds.
    // A room it does not hold is judged under the default, which is the
    // pre-existing behaviour and only reaches `receive`'s unknown-room
    // answer anyway.
    let version = room_version_of(state, pdu);
    let pdu_parsed = match spindle_core::Pdu::from_remote(version.clone(), canonical.clone()) {
        Ok(parsed) => parsed,
        Err(error) => return ("$malformed".to_owned(), Err(format!("{error:?}"))),
    };
    let event_id = pdu_parsed.event_id().as_str().to_owned();

    if let Some(keys) = keys {
        // Which of the peer's keys may answer for this event depends on
        // when the peer says it signed it: a key retired at `expired_ts`
        // verifies nothing claimed after that moment (#296).
        let enforce =
            spindle_core::rules_of(&version).is_some_and(|rules| rules.enforce_key_validity);
        let mut key_map = keys.map_for(pdu["origin_server_ts"].as_u64(), enforce);
        // A restricted join can already carry our countersignature, which
        // its own server's published keys cannot verify.
        key_map
            .entry(state.config.server.name.clone())
            .or_default()
            .insert(
                state.key.key_id(),
                ruma::serde::Base64::new(state.key.pair().public_key().to_vec()),
            );
        match spindle_core::version::verify(&key_map, &canonical, &version) {
            Ok(ruma::signatures::Verified::All) => {}
            // The signature holds but the content hash does not: someone
            // altered the body after signing. The spec's answer is redact,
            // not drop — the event's *position* is authentic (its ID is the
            // reference hash over the redacted form, which is what peers
            // agree on), only its content is not, so the room keeps the
            // event and loses the tampering.
            Ok(ruma::signatures::Verified::Signatures) => {
                let redacted = match spindle_core::version::redact(&canonical, &version) {
                    Ok(redacted) => redacted,
                    Err(error) => return (event_id, Err(format!("redaction: {error}"))),
                };
                let json = serde_json::to_value(&redacted).unwrap_or(Value::Null);
                return match receive_brokered(
                    state,
                    signer,
                    pdu["room_id"].as_str().unwrap_or_default(),
                    &event_id,
                    &json,
                )
                .await
                {
                    Ok(()) => (event_id, Ok(())),
                    Err(error) => (event_id, Err(error.to_string())),
                };
            }
            Err(error) => {
                let error = error.to_string();
                let reason = crate::federation::Federation::classify_signature_failure(
                    Some(keys),
                    Some(signer),
                    pdu,
                    &error,
                );
                state.metrics.record_signature_failure(reason);
                return (
                    event_id,
                    Err(format!("signature: {}: {error}", reason.label())),
                );
            }
        }
    }

    let Some(room_id) = pdu["room_id"].as_str() else {
        return (event_id, Err("no room_id".to_owned()));
    };
    match receive_brokered(state, signer, room_id, &event_id, pdu).await {
        Ok(()) => (event_id, Ok(())),
        Err(error) => (event_id, Err(error.to_string())),
    }
}

/// Take one PDU a room's hub handed back with "your head is stale"
/// (MSC3995 hub mode, #22) through the ordinary receive path.
///
/// The hub is the server that answered, but not the event's author: it is
/// returning other servers' events this one has not received yet. The
/// receive path takes them as relayed PDUs (#631): each verifies against
/// the keys of the servers its room version requires, its sender's server
/// among them, exactly as it will when that server's own delivery arrives
/// -- which then finds it already held.
#[cfg(feature = "hub-mode")]
pub(crate) async fn receive_from_hub(
    state: &AppState,
    hub: &str,
    pdu: &Value,
) -> (String, Result<(), String>) {
    let Some(signer) = pdu["sender"]
        .as_str()
        .and_then(|sender| sender.split_once(':'))
        .map(|(_, domain)| domain)
    else {
        return ("$malformed".to_owned(), Err("no sender".to_owned()));
    };
    if signer == state.config.server.name {
        // Our own event, which we already hold or never sent.
        let event_id = pdu["event_id"].as_str().unwrap_or("$ours").to_owned();
        return (event_id, Ok(()));
    }
    // As long as `/send` waits for a recovery: this answer is awaited too.
    let deadline = tokio::time::Instant::now() + recovery::SEND_BUDGET;
    recovery::receive(state, hub, None, pdu)
        .await
        .answer(state, deadline)
        .await
}

/// The version a received PDU is to be read under.
///
/// A create event carries it; any other event belongs to a room, and the
/// room's create event has it. A room this server does not hold has no
/// answer, and the default stands in -- the event is refused a few lines
/// later for the room being unknown, so the choice decides nothing.
fn room_version_of(state: &AppState, pdu: &Value) -> ruma::RoomVersionId {
    let fallback = || {
        ruma::RoomVersionId::try_from(crate::rooms::ROOM_VERSION)
            .expect("the supported room version parses")
    };
    if pdu["type"] == json!("m.room.create") {
        return crate::rooms::version_in(&pdu["content"]).unwrap_or_else(|_| fallback());
    }
    if let Some(version) = pdu["room_id"]
        .as_str()
        .and_then(|room_id| state.rooms.room_version(room_id).ok())
    {
        return version;
    }
    // A room this server does not hold: read the version off the event's
    // shape, so that the one thing such an event can still say -- an
    // invite of ours ended -- is not refused as malformed under the wrong
    // version's rules. State parents and no `auth_events` is MSC4242's
    // shape and nobody else's.
    if pdu.get("prev_state_events").is_some() && pdu.get("auth_events").is_none() {
        return ruma::RoomVersionId::try_from(spindle_core::STATE_DAG_V12)
            .unwrap_or_else(|_| fallback());
    }
    // `[id, hashes]` references are v1/v2's shape and nobody else's; the
    // two name events alike, so v1 reads either.
    if pdu["auth_events"]
        .as_array()
        .and_then(|edges| edges.first())
        .is_some_and(Value::is_array)
    {
        return ruma::RoomVersionId::V1;
    }
    fallback()
}

/// Judge and apply each PDU of one transaction, keyed by the event ID this
/// server computed for it.
///
/// A PDU whose sender is on another server is relayed: the origin sends it
/// for that server, as the spec permits. It verifies against the keys of
/// the sender's server, which `recovery::receive` gets when it needs them.
///
/// The PDUs are judged in the order they came, except that no PDU waits
/// for the dependency recovery of another room (#808). A PDU whose
/// recovery is in flight is put aside with the later PDUs of its room,
/// which can need the events that recovery places. When the others are
/// judged, each room put aside waits for its recovery until `deadline`
/// and then judges its later PDUs in order, the rooms side by side.
async fn receive_pdus(
    state: &AppState,
    origin: &str,
    key_map: Option<&crate::federation::PeerKeys>,
    pdus: &[Value],
    deadline: tokio::time::Instant,
) -> serde_json::Map<String, Value> {
    // A room put aside: its PDU whose recovery is in flight, and the later
    // PDUs of the room. At most fifty PDUs, so a scan finds a room.
    type Aside<'a> = (
        Option<&'a str>,
        (&'a Value, recovery::Received),
        Vec<&'a Value>,
    );
    let mut answers = Vec::with_capacity(pdus.len());
    let mut aside: Vec<Aside<'_>> = Vec::new();
    for pdu in pdus {
        let room = pdu["room_id"].as_str();
        if let Some((_, _, later)) = aside.iter_mut().find(|(id, ..)| *id == room) {
            later.push(pdu);
            continue;
        }
        match recovery::receive(state, origin, key_map, pdu).await {
            recovery::Received::Settled(event_id, outcome) => {
                answers.push((pdu, event_id, outcome));
            }
            recovering @ recovery::Received::Recovering { .. } => {
                aside.push((room, (pdu, recovering), Vec::new()));
            }
        }
    }
    let rooms = futures_util::future::join_all(aside.into_iter().map(
        |(_, (first, recovering), later)| async move {
            let mut answers = Vec::with_capacity(1 + later.len());
            let (event_id, outcome) = recovering.answer(state, deadline).await;
            answers.push((first, event_id, outcome));
            for pdu in later {
                let received = recovery::receive(state, origin, key_map, pdu).await;
                let (event_id, outcome) = received.answer(state, deadline).await;
                answers.push((pdu, event_id, outcome));
            }
            answers
        },
    ))
    .await;
    let mut results = serde_json::Map::new();
    for (pdu, event_id, outcome) in answers.into_iter().chain(rooms.into_iter().flatten()) {
        let result = match outcome {
            Ok(()) => json!({}),
            Err(reason) => {
                report_refused_pdu(origin, &event_id, pdu, &reason);
                json!({ "error": reason })
            }
        };
        results.insert(event_id, result);
    }
    results
}

/// The membership event this server asked a resident server to draft.
///
/// The resident writes the template and this server signs it. The signature
/// is what makes the event one of this server's users' own, in the eyes of
/// every other server. So the template must be the event that was asked
/// for: a template of another type, for another sender or for another room
/// would come back signed as an event the resident wrote in a local user's
/// name.
pub(crate) struct MembershipAsked<'a> {
    room_id: &'a str,
    user_id: &'a str,
    membership: &'a str,
}

impl<'a> MembershipAsked<'a> {
    /// `membership` is `join`, `knock` or `leave`.
    pub(crate) fn new(room_id: &'a str, user_id: &'a str, membership: &'a str) -> Self {
        Self {
            room_id,
            user_id,
            membership,
        }
    }

    /// Whether `template` is the event that was asked for.
    ///
    /// # Errors
    ///
    /// Names the first field that differs. The text goes to the log and to
    /// the client that asked, so it names the field and not its value.
    pub(crate) fn admits(&self, template: &Value) -> Result<(), String> {
        let fields = [
            ("type", &template["type"], "m.room.member"),
            ("room_id", &template["room_id"], self.room_id),
            ("sender", &template["sender"], self.user_id),
            ("state_key", &template["state_key"], self.user_id),
            (
                "content.membership",
                &template["content"]["membership"],
                self.membership,
            ),
        ];
        for (name, found, wanted) in fields {
            if found.as_str() != Some(wanted) {
                return Err(format!(
                    "the template's `{name}` is not the {} that was asked for",
                    self.membership
                ));
            }
        }
        Ok(())
    }
}

/// Finish a membership template: stamp a timestamp if the resident server
/// left it out, content-hash and sign it as ours, and name it by its
/// reference hash — exactly what the resident's `send_join`/`send_leave`
/// will verify.
///
/// `version` is the room's, as the resident named it in the `make_join` or
/// `make_leave` response — not this build's default. The two agree only
/// when the room happens to be the default version, and the hash the
/// resident checks is computed under the room's rules, so signing under
/// ours would produce an event nobody could name.
///
/// `asked` is what this server asked the resident for. A template that is
/// anything else is refused before the key touches it.
pub(crate) fn sign_membership_template(
    state: &AppState,
    template: &Value,
    version: &ruma::RoomVersionId,
    asked: &MembershipAsked<'_>,
) -> Result<(String, Value), String> {
    asked.admits(template)?;
    let Ok(ruma::CanonicalJsonValue::Object(mut canonical)) =
        ruma::CanonicalJsonValue::try_from(template.clone())
    else {
        return Err("the template does not canonicalize".to_owned());
    };
    if !canonical.contains_key("origin_server_ts") {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|elapsed| i64::try_from(elapsed.as_millis()).unwrap_or(i64::MAX))
            .unwrap_or(0);
        canonical.insert(
            "origin_server_ts".to_owned(),
            ruma::CanonicalJsonValue::Integer(ruma::Int::try_from(now).unwrap_or_default()),
        );
    }
    // v1/v2: the joining server names its own event, `$opaque:ourname`,
    // inside the bytes it signs; `Pdu::sign` mints it. A resident that put
    // its own `event_id` in the template (Synapse builds one) named the
    // event under *its* server, whose signature this event will never
    // carry, so that name is dropped. From v3 the name is the hash and
    // `Pdu::sign` computes it.
    canonical.remove("event_id");
    let pdu = spindle_core::Pdu::sign(
        version.clone(),
        canonical,
        &state.config.server.name,
        state.key.pair(),
    )
    .map_err(|error| format!("the template cannot be signed: {error:?}"))?;
    let event = serde_json::to_value(pdu.canonical())
        .map_err(|error| format!("the signed event cannot be serialized: {error}"))?;
    Ok((pdu.event_id().as_str().to_owned(), event))
}

/// Add this server's signature to an event another server built.
///
/// Used where this server has something to attest that the builder could
/// not: that an invited user's server was told (`federation_invite`), or
/// that the authorising user of a restricted join really is a member here
/// who could have invited the joiner (`send_join`). In both cases the
/// signature is the attestation -- peers verify it, they do not take the
/// field's presence as proof.
///
/// Signing does not disturb the event ID: the reference hash is taken over
/// the redacted form, from which `signatures` is stripped.
pub(crate) fn countersign(
    state: &AppState,
    event: &Value,
    version: &ruma::RoomVersionId,
) -> Result<Value, MatrixError> {
    let Ok(ruma::CanonicalJsonValue::Object(mut canonical)) =
        ruma::CanonicalJsonValue::try_from(event.clone())
    else {
        return Err(MatrixError::bad_json(
            "the event does not canonicalize".to_owned(),
        ));
    };
    spindle_core::version::hash_and_sign(
        &state.config.server.name,
        state.key.pair(),
        &mut canonical,
        version,
    )
    .map_err(|error| MatrixError::internal(&format!("the event cannot be co-signed: {error}")))?;
    serde_json::to_value(&canonical).map_err(|error| MatrixError::internal(&error.to_string()))
}

/// Take on the signatures a resident server added to our own join event.
///
/// MSC3083's `send_join` response returns the event the resident accepted,
/// and for a restricted join that copy carries *its* signature as well as
/// ours -- the attestation that the authorising user really is a member
/// there. Keeping only our singly-signed copy would leave this server
/// relaying an event the next peer rejects.
///
/// Signatures are merged rather than the event adopted wholesale, and the
/// merge happens only if the two bodies are identical once signatures are
/// set aside. A resident that returns a *different* event is not to be
/// believed about it: what we signed is what we signed, and the event ID
/// everyone else computes is the hash of that.
pub(crate) fn merge_returned_signatures(join: &mut Value, returned: &Value) {
    let without_signatures = |event: &Value| -> Value {
        let mut copy = event.clone();
        if let Some(object) = copy.as_object_mut() {
            object.remove("signatures");
        }
        copy
    };
    if !returned.is_object() || without_signatures(returned) != without_signatures(join) {
        return;
    }
    let Some(theirs) = returned["signatures"].as_object().cloned() else {
        return;
    };
    if !join["signatures"].is_object() {
        join["signatures"] = json!({});
    }
    let Some(ours) = join["signatures"].as_object_mut() else {
        return;
    };
    for (server, keys) in theirs {
        // Never overwrite: our own entry is the one we can vouch for, and a
        // resident replacing it would be substituting a signature we did
        // not make for one we did.
        let Some(keys) = keys.as_object() else {
            continue;
        };
        let signer = ours.entry(server).or_insert_with(|| json!({}));
        if let Some(signer) = signer.as_object_mut() {
            for (key, signature) in keys {
                signer
                    .entry(key.clone())
                    .or_insert_with(|| signature.clone());
            }
        }
    }
}

/// Every server worth asking to broker a join, most-specific first.
///
/// The client's own `server_name`/`via` hints lead; the domain in the room
/// ID follows; and a pending invite's origin closes the list — an invited
/// user accepting knows one server that certainly holds the room, the one
/// that sent the invite, and clients do not pass `via` when accepting.
/// This server itself is never a candidate: a room it held would not have
/// reached this path.
pub(crate) fn join_candidates(
    own_server: &str,
    room_id: &str,
    servers: &[String],
    invite_origin: Option<&str>,
) -> Vec<String> {
    let mut candidates: Vec<String> = servers.to_vec();
    let push = |domain: &str, candidates: &mut Vec<String>| {
        if !candidates.iter().any(|server| server == domain) && domain != own_server {
            candidates.push(domain.to_owned());
        }
    };
    if let Some((_, domain)) = room_id.split_once(':') {
        push(domain, &mut candidates);
    }
    if let Some(origin) = invite_origin {
        push(origin, &mut candidates);
    }
    candidates
}

/// `PUT /_matrix/federation/v1/send/{txnId}`
///
/// One transaction from one peer: up to fifty PDUs and some EDUs. Each PDU
/// is judged alone — hash and signature against the origin's published
/// keys, then the same authorization predicate local events pass — and a
/// refusal soft-fails into the per-PDU results without poisoning the
/// batch. Of the EDUs, `m.typing`, `m.receipt` and `m.presence` are
/// applied — for the origin's own users only, so no server can put words
/// in another's hands — keys, to-device messages and device lists go to
/// `e2ee_federation`, and the rest are accepted, counted and dropped.
#[allow(
    clippy::too_many_lines,
    reason = "one transaction's checks and work, read top to bottom"
)]
pub(crate) async fn send_transaction(
    state: AppState,
    headers: axum::http::HeaderMap,
    txn_id: String,
    request: axum::http::Request<axum::body::Body>,
) -> Result<Json<Value>, MatrixError> {
    // The budget runs from arrival, so time spent waiting for keys or for
    // a turn below comes out of the recovery's share, not the sender's.
    let deadline = tokio::time::Instant::now() + recovery::SEND_BUDGET;
    let uri = request
        .uri()
        .path_and_query()
        .map_or_else(|| request.uri().path().to_owned(), ToString::to_string);
    // The replay row is keyed by `(origin, txn_id)` behind a two-byte
    // length, so a peer choosing anything longer than the key can hold
    // would see its own transactions answer for one another. No real
    // implementation sends more than a few dozen bytes; the bound sits
    // far above that and far below the key's.
    if txn_id.len() > MAX_TXN_ID_LEN {
        return Err(MatrixError::bad_json(format!(
            "a transaction id is at most {MAX_TXN_ID_LEN} bytes"
        )));
    }
    let bytes = axum::body::to_bytes(request.into_body(), 1024 * 1024)
        .await
        .map_err(|error| MatrixError::bad_json(error.to_string()))?;
    let body: Value =
        serde_json::from_slice(&bytes).map_err(|error| MatrixError::bad_json(error.to_string()))?;

    let origin = federation_origin(&state, &headers, "PUT", &uri, Some(&body)).await?;

    // The replay table answers a retried transaction with its first answer:
    // the peer's retry loop is at-least-once, and this row is what makes
    // redelivery idempotent on our side.
    let txn_key = spindle_core::keys::federation_txn(&origin, &txn_id);
    if let Ok(Some(stored)) = spindle_store::ReadView::get(state.store.as_ref(), &txn_key)
        && let Ok(response) = serde_json::from_slice::<Value>(crate::txn_replay::decode(&stored).1)
    {
        return Ok(Json(response));
    }

    let pdus = body["pdus"].as_array().cloned().unwrap_or_default();
    if pdus.len() > 50 {
        return Err(MatrixError::bad_json(
            "a transaction carries at most 50 PDUs".to_owned(),
        ));
    }

    let key_map = if pdus.is_empty() {
        None
    } else {
        Some(state.federation.peer_keys(&origin).await.map_err(|error| {
            tracing::debug!("cannot fetch {origin} keys: {error}");
            MatrixError::new(
                StatusCode::UNAUTHORIZED,
                "M_UNAUTHORIZED",
                "the origin's keys cannot be verified".to_owned(),
            )
        })?)
    };

    recovery::gather_keys(&state, &origin, &pdus).await;

    // A turn before any room work, held until the EDUs are applied too:
    // receipts and presence touch rooms as PDUs do.
    let _turn = ingest_turn(&state).await?;

    // Off the async workers: ingesting a backlog into a large room is
    // seconds of synchronous work per PDU -- cold loads, state resolution
    // -- and #614's liveness failures were four of these at once holding
    // all four workers while `/health` waited to be polled.
    let results = {
        let state = state.clone();
        let origin = origin.clone();
        crate::blocking::offload_async(
            std::sync::Arc::clone(&state.metrics),
            crate::metrics::BlockingTask::FederationSend,
            // One disk sync for the transaction rather than one per PDU,
            // and before any answer can say that they are stored.
            move || async move {
                state
                    .rooms
                    .share_sync(receive_pdus(
                        &state,
                        &origin,
                        key_map.as_ref(),
                        &pdus,
                        deadline,
                    ))
                    .await
            },
        )
        .await?
        .map_err(|error| MatrixError::internal(&error.to_string()))?
    };

    // EDUs after PDUs, so a join and the typing that follows it land in
    // order within one transaction. `m.typing` only, and only about the
    // origin's own joined users: an EDU is unsigned content inside a
    // signed envelope, so the envelope's origin is the whole authority.
    for edu in body["edus"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default()
        .iter()
        .take(100)
    {
        // MSC3995 hub attestations (#22), in a build with the feature and
        // the switch on; anywhere else an unknown EDU type, dropped below.
        #[cfg(feature = "hub-mode")]
        if crate::hub::takes_edu(&state, &origin, edu).await {
            continue;
        }
        let edu_type = crate::metrics::EduType::of(edu["edu_type"].as_str());
        let result = match edu_type {
            crate::metrics::EduType::Typing => apply_typing(&state, &origin, &edu["content"]),
            crate::metrics::EduType::Receipt => {
                // A receipt for a cold room loads it: room work, so off
                // the async workers like the PDUs above.
                let state = state.clone();
                let origin = origin.clone();
                let content = edu["content"].clone();
                crate::blocking::offload(
                    std::sync::Arc::clone(&state.metrics),
                    crate::metrics::BlockingTask::FederationSend,
                    move || Ok(crate::receipts::apply_edu(&state, &origin, &content)),
                )
                .await
                .unwrap_or(crate::metrics::EduResult::Ignored)
            }
            crate::metrics::EduType::DirectToDevice
            | crate::metrics::EduType::DeviceListUpdate
            | crate::metrics::EduType::SigningKeyUpdate => {
                // Keys, to-device messages and device-list changes: the
                // origin is the authority for all three, and each checks it.
                crate::e2ee_federation::apply_edu(&state, &origin, edu).await;
                crate::metrics::EduResult::Accepted
            }
            crate::metrics::EduType::Presence => {
                apply_presence(&state, &origin, &edu["content"]).await
            }
            crate::metrics::EduType::Other => crate::metrics::EduResult::Unsupported,
        };
        state.metrics.record_edu_received(edu_type, result);
    }

    let response = json!({ "pdus": results });
    let received_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| {
            u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
        });
    spindle_store::Store::put(
        state.store.as_ref(),
        &txn_key,
        &crate::txn_replay::encode(received_ms, response.to_string().as_bytes()),
    )
    .map_err(|error| MatrixError::internal(&error.to_string()))?;
    // The table is bounded by this origin's own traffic (#814). A failed
    // sweep is a missed cleanup, not a failed transaction.
    if crate::txn_replay::sweep_due(&origin, received_ms)
        && let Err(error) =
            crate::txn_replay::sweep_origin(state.store.as_ref(), &origin, received_ms)
    {
        tracing::warn!(%origin, %error, "sweeping the transaction replay table failed");
    }
    // No wake here. Whatever the transaction held that a sync can tell its
    // user of has woken them as it was stored, and most of it only those
    // it is for: an event its room, a receipt or a typing notice likewise.
    // One more for everybody ran every waiting sync for every transaction
    // of every peer, the empty ones included.
    Ok(Json(response))
}

/// A turn at inbound room work ([`INGEST_SLOTS`] at once), from the gate
/// (`RecoveryGate::ingest_turn`).
async fn ingest_turn(state: &AppState) -> Result<tokio::sync::SemaphorePermit<'_>, MatrixError> {
    // Never closed, so this cannot fail; said rather than unwrapped.
    state
        .recovery
        .ingest_turn()
        .await
        .map_err(|_| MatrixError::internal("inbound admission closed"))
}

/// Apply one inbound `m.presence` EDU (`presence::Presence::apply_edu`).
///
/// Whether the user shares a room with anyone here can load a cold room:
/// off the async workers, like receipts.
async fn apply_presence(
    state: &AppState,
    origin: &str,
    content: &Value,
) -> crate::metrics::EduResult {
    let state = state.clone();
    let origin = origin.to_owned();
    let content = content.clone();
    crate::blocking::offload(
        std::sync::Arc::clone(&state.metrics),
        crate::metrics::BlockingTask::FederationSend,
        move || {
            Ok(state
                .presence
                .apply_edu(crate::presence::Peers::of(&state), &origin, &content))
        },
    )
    .await
    .unwrap_or(crate::metrics::EduResult::Ignored)
}

/// Apply one inbound `m.typing` EDU: only about the origin's own joined
/// users, so no server can put words in another's hands, and only from
/// an origin the room's `m.room.server_acl` admits (MSC4163).
fn apply_typing(state: &AppState, origin: &str, content: &Value) -> crate::metrics::EduResult {
    let (Some(room_id), Some(user_id), Some(typing)) = (
        content["room_id"].as_str(),
        content["user_id"].as_str(),
        content["typing"].as_bool(),
    ) else {
        return crate::metrics::EduResult::Malformed;
    };
    if user_id.split_once(':').map(|(_, domain)| domain) != Some(origin) {
        return crate::metrics::EduResult::Ignored;
    }
    if !state.rooms.is_joined(user_id, room_id).unwrap_or(false) {
        return crate::metrics::EduResult::Ignored;
    }
    if !state
        .rooms
        .server_acl_permits(room_id, origin)
        .unwrap_or(false)
    {
        return crate::metrics::EduResult::Ignored;
    }
    state
        .typing
        .set(room_id, user_id, typing, crate::typing::DEFAULT_TIMEOUT);
    crate::metrics::EduResult::Accepted
}

/// `GET /_matrix/federation/v1/state/{roomId}?event_id=`
pub(crate) async fn room_state(
    state: AppState,
    headers: axum::http::HeaderMap,
    room_id: String,
    query: FederationStateQuery,
    request: axum::http::Request<axum::body::Body>,
) -> Result<axum::response::Response, MatrixError> {
    let uri = request
        .uri()
        .path_and_query()
        .map_or_else(|| request.uri().path().to_owned(), ToString::to_string);
    let origin = federation_room_origin(&state, &headers, "GET", &uri, None, &room_id).await?;
    refuse_partial_state(&state, &room_id)?;
    let reads = state.reads.of(&origin);
    reads
        .answer(move || {
            // Settled again: the wait for a turn can be long.
            origin_may_read_room(&state, &room_id, &origin)?;
            let (pdus, auth_chain) = state
                .rooms
                .federation_state(&room_id, &query.event_id)
                .map_err(room_error)?;
            let bodies = |events: Vec<crate::rooms::IdentifiedEvent>| -> Vec<Value> {
                events.into_iter().map(|(_, event)| event).collect()
            };
            Ok(json!({
                "pdus": bodies(pdus),
                "auth_chain": bodies(auth_chain),
            }))
        })
        .await
}

/// `GET /_matrix/federation/v1/state_ids/{roomId}?event_id=`
///
/// The IDs-only form: same computation, smaller wire — a peer that
/// already holds most events asks for this one.
pub(crate) async fn room_state_ids(
    state: AppState,
    headers: axum::http::HeaderMap,
    room_id: String,
    query: FederationStateQuery,
    request: axum::http::Request<axum::body::Body>,
) -> Result<axum::response::Response, MatrixError> {
    let uri = request
        .uri()
        .path_and_query()
        .map_or_else(|| request.uri().path().to_owned(), ToString::to_string);
    let origin = federation_room_origin(&state, &headers, "GET", &uri, None, &room_id).await?;
    refuse_partial_state(&state, &room_id)?;
    let reads = state.reads.of(&origin);
    reads
        .answer(move || {
            // Settled again: the wait for a turn can be long.
            origin_may_read_room(&state, &room_id, &origin)?;
            let (pdus, auth_chain) = state
                .rooms
                .federation_state(&room_id, &query.event_id)
                .map_err(room_error)?;
            let ids = |events: Vec<crate::rooms::IdentifiedEvent>| -> Vec<String> {
                events.into_iter().map(|(id, _)| id).collect()
            };
            Ok(json!({
                "pdu_ids": ids(pdus),
                "auth_chain_ids": ids(auth_chain),
            }))
        })
        .await
}

/// `GET /_matrix/federation/v1/event/{eventId}`
pub(crate) async fn event(
    state: AppState,
    headers: axum::http::HeaderMap,
    event_id: String,
    request: axum::http::Request<axum::body::Body>,
) -> Result<Json<Value>, MatrixError> {
    let uri = request
        .uri()
        .path_and_query()
        .map_or_else(|| request.uri().path().to_owned(), ToString::to_string);
    // An event we do not hold and one in a room the asker may not read
    // get the same 404: a 403 for the second told any authenticated
    // server which event IDs exist here, and in which kind of room.
    let not_found = || {
        MatrixError::new(
            StatusCode::NOT_FOUND,
            "M_NOT_FOUND",
            "no such event".to_owned(),
        )
    };
    let origin = federation_origin(&state, &headers, "GET", &uri, None).await?;
    let Some(room_id) = state.rooms.room_of_event(&event_id).map_err(room_error)? else {
        return Err(not_found());
    };
    if origin_may_read_room(&state, &room_id, &origin).is_err() {
        return Err(not_found());
    }
    let event = state.rooms.pdu(&room_id, &event_id).map_err(room_error)?;
    let pdus = state
        .rooms
        .filter_pdus_for_server(&room_id, &origin, vec![(event_id, event)])
        .map_err(room_error)?;
    let pdus = state
        .rooms
        .prune_erased_pdus(&room_id, pdus)
        .map_err(room_error)?;
    Ok(Json(json!({
        "origin": state.config.server.name,
        "origin_server_ts": std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|elapsed| u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX))
            .unwrap_or(0),
        "pdus": pdus,
    })))
}

/// `GET /_matrix/federation/v1/backfill/{roomId}?v=&limit=`
///
/// History walking backwards from the named events. On a DAG server this
/// is a traversal; on the linear log it is a bounded range read, newest
/// first, starting events included.
pub(crate) async fn backfill(
    state: AppState,
    headers: axum::http::HeaderMap,
    room_id: String,
    request: axum::http::Request<axum::body::Body>,
) -> Result<Json<Value>, MatrixError> {
    let uri = request
        .uri()
        .path_and_query()
        .map_or_else(|| request.uri().path().to_owned(), ToString::to_string);
    let origin = federation_room_origin(&state, &headers, "GET", &uri, None, &room_id).await?;
    // `v` repeats; serde's map-shaped Query cannot carry that, so the pairs
    // are read directly.
    let mut from = Vec::new();
    let mut limit = 100_usize;
    for (key, value) in form_urlencoded::parse(request.uri().query().unwrap_or_default().as_bytes())
    {
        match key.as_ref() {
            "v" => from.push(value.into_owned()),
            "limit" => limit = value.parse().unwrap_or(limit),
            _ => {}
        }
    }
    // The cap is ours: a peer that asks for the whole room gets a page.
    let limit = limit.clamp(1, 100);
    let pdus = state
        .rooms
        .backfill(&room_id, &from, limit)
        .map_err(room_error)?;
    let pdus = state
        .rooms
        .filter_pdus_for_server(&room_id, &origin, pdus)
        .map_err(room_error)?;
    let pdus = state
        .rooms
        .prune_erased_pdus(&room_id, pdus)
        .map_err(room_error)?;
    Ok(Json(json!({
        "origin": state.config.server.name,
        "origin_server_ts": std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|elapsed| u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX))
            .unwrap_or(0),
        "pdus": pdus,
    })))
}

/// `POST /_matrix/federation/v1/get_missing_events/{roomId}`
///
/// The catch-up call a server makes when a received event cites parents it
/// does not hold: fill the gap between what they have and what they got.
pub(crate) async fn missing_events(
    state: AppState,
    headers: axum::http::HeaderMap,
    room_id: String,
    request: axum::http::Request<axum::body::Body>,
) -> Result<Json<Value>, MatrixError> {
    let uri = request
        .uri()
        .path_and_query()
        .map_or_else(|| request.uri().path().to_owned(), ToString::to_string);
    let bytes = axum::body::to_bytes(request.into_body(), 1024 * 1024)
        .await
        .map_err(|error| MatrixError::bad_json(error.to_string()))?;
    let body: Value =
        serde_json::from_slice(&bytes).map_err(|error| MatrixError::bad_json(error.to_string()))?;
    let origin =
        federation_room_origin(&state, &headers, "POST", &uri, Some(&body), &room_id).await?;
    let ids = |key: &str| -> Vec<String> {
        body[key]
            .as_array()
            .map(|values| {
                values
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default()
    };
    let limit = usize::try_from(body["limit"].as_u64().unwrap_or(10))
        .unwrap_or(10)
        .clamp(1, 100);
    let min_depth = body["min_depth"].as_u64().unwrap_or(0);
    // MSC4242: walk the state DAG instead of the room DAG. The stable
    // name and the unstable-prefixed one both count.
    let state_dag = body["state_dag"].as_bool().unwrap_or(false)
        || body["org.matrix.msc4242.state_dag"]
            .as_bool()
            .unwrap_or(false);
    let events = state
        .rooms
        .missing_events(
            &room_id,
            &ids("earliest_events"),
            &ids("latest_events"),
            limit,
            min_depth,
            state_dag,
        )
        .map_err(room_error)?;
    let events = state
        .rooms
        .filter_pdus_for_server(&room_id, &origin, events)
        .map_err(room_error)?;
    let events = state
        .rooms
        .prune_erased_pdus(&room_id, events)
        .map_err(room_error)?;
    Ok(Json(json!({ "events": events })))
}

/// `GET /_matrix/federation/v1/make_join/{roomId}/{userId}`
pub(crate) async fn make_join(
    state: AppState,
    headers: axum::http::HeaderMap,
    room_id: String,
    user_id: String,
    request: axum::http::Request<axum::body::Body>,
) -> Result<Json<Value>, MatrixError> {
    let uri = request
        .uri()
        .path_and_query()
        .map_or_else(|| request.uri().path().to_owned(), ToString::to_string);
    let origin = federation_origin(&state, &headers, "GET", &uri, None).await?;
    require_server_acl(&state, &room_id, &origin)?;
    refuse_partial_state(&state, &room_id)?;
    // A server makes joins for its own users only: a template for someone
    // else's user would be a forgery kit.
    if user_id.split_once(':').map(|(_, domain)| domain) != Some(origin.as_str()) {
        return Err(MatrixError::forbidden(
            "the user does not live on the requesting server",
        ));
    }
    // What version this room actually is, rather than what this build's
    // default happens to be. The old check compared the peer's list against
    // a literal `ver=11` and, on a mismatch, told them "this room is version
    // 11" — a sentence it had no basis for, since it had never looked at the
    // room. For a room of any other version that answer is simply false.
    let version = state.rooms.room_version(&room_id).map_err(room_error)?;
    let version = version.as_str();
    require_offered_version(request.uri().query(), version)?;
    let event = state
        .rooms
        .make_join_template(&room_id, &user_id)
        .map_err(room_error)?;
    Ok(Json(json!({
        "room_version": version,
        "event": event,
    })))
}

/// Refuse a `make_join`/`make_knock` whose `ver` list lacks the room's version.
///
/// The `ver` list is the peer telling us what *they* can speak. If this
/// room's version is not in it, no template we produce will parse on their
/// side, so the refusal is correct -- but it has to name the version they
/// would have needed, which is what `room_version` in the body is for.
fn require_offered_version(query: Option<&str>, version: &str) -> Result<(), MatrixError> {
    let offered = query.is_some_and(|query| {
        form_urlencoded::parse(query.as_bytes())
            .any(|(key, value)| key == "ver" && value == version)
    });
    if offered {
        return Ok(());
    }
    Err(MatrixError::incompatible_room_version(version))
}

/// `GET /_matrix/federation/v1/make_leave/{roomId}/{userId}`
///
/// The mirror of `make_join`, and how an invited user's server rejects an
/// invite to a room it holds no log for: it fetches this template, signs
/// it, and brings it back through `send_leave`.
pub(crate) async fn make_leave(
    state: AppState,
    headers: axum::http::HeaderMap,
    room_id: String,
    user_id: String,
    request: axum::http::Request<axum::body::Body>,
) -> Result<Json<Value>, MatrixError> {
    let uri = request
        .uri()
        .path_and_query()
        .map_or_else(|| request.uri().path().to_owned(), ToString::to_string);
    let origin = federation_origin(&state, &headers, "GET", &uri, None).await?;
    require_server_acl(&state, &room_id, &origin)?;
    refuse_partial_state(&state, &room_id)?;
    // A server makes leaves for its own users only, same as joins: a
    // template for someone else's user would be a forgery kit.
    if user_id.split_once(':').map(|(_, domain)| domain) != Some(origin.as_str()) {
        return Err(MatrixError::forbidden(
            "the user does not live on the requesting server",
        ));
    }
    let version = state.rooms.room_version(&room_id).map_err(room_error)?;
    let event = state
        .rooms
        .make_leave_template(&room_id, &user_id)
        .map_err(room_error)?;
    Ok(Json(json!({
        "room_version": version.as_str(),
        "event": event,
    })))
}

/// `GET /_matrix/federation/v1/make_knock/{roomId}/{userId}`
///
/// A knock template, for a room whose join rule invites them: the same
/// preview-then-verify shape as `make_join`, and the same auth rules judge
/// the signed event on the way back through `send_knock`.
pub(crate) async fn make_knock(
    state: AppState,
    headers: axum::http::HeaderMap,
    room_id: String,
    user_id: String,
    request: axum::http::Request<axum::body::Body>,
) -> Result<Json<Value>, MatrixError> {
    let uri = request
        .uri()
        .path_and_query()
        .map_or_else(|| request.uri().path().to_owned(), ToString::to_string);
    let origin = federation_origin(&state, &headers, "GET", &uri, None).await?;
    require_server_acl(&state, &room_id, &origin)?;
    refuse_partial_state(&state, &room_id)?;
    if user_id.split_once(':').map(|(_, domain)| domain) != Some(origin.as_str()) {
        return Err(MatrixError::forbidden(
            "the user does not live on the requesting server",
        ));
    }
    let version = state.rooms.room_version(&room_id).map_err(room_error)?;
    require_offered_version(request.uri().query(), version.as_str())?;
    let event = state
        .rooms
        .make_knock_template(&room_id, &user_id)
        .map_err(room_error)?;
    Ok(Json(json!({
        "room_version": version.as_str(),
        "event": event,
    })))
}

/// `PUT /_matrix/federation/v1/send_knock/{roomId}/{eventId}`
pub(crate) async fn send_knock(
    state: AppState,
    headers: axum::http::HeaderMap,
    room_id: String,
    event_id: String,
    request: axum::http::Request<axum::body::Body>,
) -> Result<Json<Value>, MatrixError> {
    let uri = request
        .uri()
        .path_and_query()
        .map_or_else(|| request.uri().path().to_owned(), ToString::to_string);
    let bytes = axum::body::to_bytes(request.into_body(), 1024 * 1024)
        .await
        .map_err(|error| MatrixError::bad_json(error.to_string()))?;
    let knock: Value =
        serde_json::from_slice(&bytes).map_err(|error| MatrixError::bad_json(error.to_string()))?;
    let origin = federation_origin(&state, &headers, "PUT", &uri, Some(&knock)).await?;
    require_server_acl(&state, &room_id, &origin)?;
    refuse_partial_state(&state, &room_id)?;

    // Same smuggling rule as send_join and send_leave: this door admits
    // exactly one kind of event.
    let is_knock = knock["type"] == json!("m.room.member")
        && knock["content"]["membership"] == json!("knock")
        && knock["state_key"] == knock["sender"]
        && knock["room_id"].as_str() == Some(room_id.as_str());
    if !is_knock {
        return Err(MatrixError::bad_json(
            "send_knock carries exactly a knock event for this room".to_owned(),
        ));
    }
    let Some(knocker) = knock["sender"].as_str().map(str::to_owned) else {
        return Err(MatrixError::bad_json("the knock has no sender".to_owned()));
    };

    let key_map = state.federation.peer_keys(&origin).await.map_err(|error| {
        tracing::debug!("cannot fetch {origin} keys: {error}");
        MatrixError::new(
            StatusCode::UNAUTHORIZED,
            "M_UNAUTHORIZED",
            "the origin's keys cannot be verified".to_owned(),
        )
    })?;
    let (computed_id, outcome) =
        receive_brokered_pdu(&state, &origin, Some(&key_map), &knock).await;
    if computed_id != event_id {
        return Err(MatrixError::bad_json(format!(
            "the event hashes to {computed_id}, not {event_id}"
        )));
    }
    if let Err(reason) = outcome {
        return Err(MatrixError::forbidden(&reason));
    }
    state.rooms.wake_sync_waiters();
    // The stripped state a knocker may see: what room they knocked on and
    // how it admits — the same subset an invitee gets.
    let events = state
        .rooms
        .stripped_state(&room_id, &knocker)
        .unwrap_or_default();
    Ok(Json(json!({ "knock_room_state": events })))
}

/// `PUT /_matrix/federation/v2/send_leave/{roomId}/{eventId}`
pub(crate) async fn send_leave(
    state: AppState,
    headers: axum::http::HeaderMap,
    room_id: String,
    event_id: String,
    request: axum::http::Request<axum::body::Body>,
) -> Result<Json<Value>, MatrixError> {
    send_leave_common(state, headers, room_id, event_id, request)
        .await
        .map(Json)
}

/// `PUT /_matrix/federation/v2/send_join/{roomId}/{eventId}`
pub(crate) async fn send_join(
    state: AppState,
    headers: axum::http::HeaderMap,
    room_id: String,
    event_id: String,
    request: axum::http::Request<axum::body::Body>,
) -> Result<Json<Value>, MatrixError> {
    send_join_common(state, headers, room_id, event_id, request)
        .await
        .map(Json)
}

/// `PUT /_matrix/federation/v2/invite/{roomId}/{eventId}`
///
/// A remote server invites one of this server's users. The event arrives
/// signed by the inviter; this server checks it names a local user, adds its
/// own signature — the co-signature is what the rest of the room will accept
/// as proof the invitee's server was told — and records the invite so the
/// user's next `/sync` shows it, room history or not.
pub(crate) async fn invite(
    state: AppState,
    headers: axum::http::HeaderMap,
    room_id: String,
    event_id: String,
    request: axum::http::Request<axum::body::Body>,
) -> Result<Json<Value>, MatrixError> {
    let uri = request
        .uri()
        .path_and_query()
        .map_or_else(|| request.uri().path().to_owned(), ToString::to_string);
    let bytes = axum::body::to_bytes(request.into_body(), 1024 * 1024)
        .await
        .map_err(|error| MatrixError::bad_json(error.to_string()))?;
    let body: Value =
        serde_json::from_slice(&bytes).map_err(|error| MatrixError::bad_json(error.to_string()))?;
    let origin = federation_origin(&state, &headers, "PUT", &uri, Some(&body)).await?;
    require_server_acl(&state, &room_id, &origin)?;

    // The version check comes first: an event from a room version this
    // server does not speak cannot be reasoned about, let alone signed.
    let offered = body["room_version"].as_str().unwrap_or_default();
    check_invite_version(&state, &room_id, offered)?;
    let event = body["event"].clone();
    let is_invite = event["type"] == json!("m.room.member")
        && event["content"]["membership"] == json!("invite")
        && event["room_id"].as_str() == Some(room_id.as_str());
    if !is_invite {
        return Err(MatrixError::bad_json(
            "invite carries exactly an invite event for this room".to_owned(),
        ));
    }
    check_invite_create_event(&body["invite_room_state"], &room_id, offered)?;
    // The signature this endpoint adds vouches for the *invitee*: their
    // server was told. It vouches for nothing about the sender — but the
    // sender must at least belong to the server that signed the request,
    // or any server could originate invites in another's name.
    let sender_domain = event["sender"].as_str().and_then(|u| u.split_once(':'));
    if sender_domain.map(|(_, domain)| domain) != Some(origin.as_str()) {
        return Err(MatrixError::forbidden(
            "the invite's sender does not belong to the requesting server",
        ));
    }
    let Some(target) = event["state_key"].as_str() else {
        return Err(MatrixError::bad_json("the invite names no one".to_owned()));
    };
    let target_domain = target.split_once(':').map(|(_, domain)| domain);
    if target_domain != Some(state.config.server.name.as_str()) {
        return Err(MatrixError::forbidden(
            "the invited user is not on this server",
        ));
    }
    // Right domain, no such account: co-signing would vouch that a user
    // was told about an invite when there is no user to tell.
    let localpart = target.strip_prefix('@').map_or(target, |rest| {
        rest.split_once(':')
            .map_or(rest, |(localpart, _)| localpart)
    });
    let known = Accounts::new(state.store.as_ref(), &state.config.server.name)
        .account(localpart)
        .map_err(|error| MatrixError::internal(&error.to_string()))?
        .is_some();
    if !known {
        return Err(MatrixError::forbidden("no such user on this server"));
    }
    let target = target.to_owned();
    // MSC4380: refused before this server co-signs or records anything.
    if state.account_data.invites_blocked(&target) {
        return Err(MatrixError::invite_blocked());
    }
    // The invitee's budget (#741) is one budget whoever invites, so a
    // stream of invites from another server spends it like local ones do:
    // refused before this server co-signs or records anything, as Synapse's
    // `rc_invites.per_user` refuses them.
    let sender = event["sender"].as_str().unwrap_or_default();
    limit_write_on(&state, Budget::Invited, sender, &target)?;

    let sent_at = event["origin_server_ts"].as_u64();
    let Ok(ruma::CanonicalJsonValue::Object(mut canonical)) =
        ruma::CanonicalJsonValue::try_from(event)
    else {
        return Err(MatrixError::bad_json(
            "the invite event does not canonicalize".to_owned(),
        ));
    };
    // Under the version the inviter named -- checked above to be one this
    // server speaks -- because the hash is version-dependent.
    let version = ruma::RoomVersionId::try_from(offered)
        .map_err(|error| MatrixError::bad_json(format!("room_version: {error}")))?;
    // The same shape and bounds every other inbound PDU is held to:
    // required fields, at most 20 parents and 10 auth events. An invite is
    // an event in someone's room, and this one can enter a log we hold.
    let pdu =
        spindle_core::Pdu::from_remote(version.clone(), canonical.clone()).map_err(|error| {
            MatrixError::bad_json(format!("the invite is not a valid event: {error:?}"))
        })?;
    // The path names the event the inviter computed; disagreement means the
    // two servers are not looking at the same event.
    let named = pdu.event_id().as_str();
    if named != event_id {
        return Err(MatrixError::bad_json(format!(
            "the event is {named}, not {event_id}"
        )));
    }
    verify_invite_signature(&state, &origin, &canonical, &version, sent_at).await?;
    if spindle_core::version::hash_and_sign(
        &state.config.server.name,
        state.key.pair(),
        &mut canonical,
        &version,
    )
    .is_err()
    {
        return Err(MatrixError::internal("the invite cannot be co-signed"));
    }
    let signed = serde_json::to_value(&canonical)
        .map_err(|error| MatrixError::internal(&error.to_string()))?;

    // An invite for a room this server already holds is not a notification
    // about somewhere else -- it is an event in a log we have, and it has to
    // go in. It arrives out of band precisely because the invitee's server
    // is usually *not* in the room, so the inviter cannot reach it through
    // an ordinary transaction; when we are in the room, that reasoning does
    // not apply and skipping the append leaves our copy saying the user is
    // still gone. Their own join is then refused by the rules reading our
    // state, while the inviting server believes it told us. Synapse and
    // Continuwuity both add the invite to a room they hold, for this reason.
    //
    // Idempotent against the copy that may also arrive in a transaction:
    // `ingest` returns early for an event already in the log.
    record_invite(
        &state, &origin, &room_id, &event_id, &target, &body, &signed,
    )?;

    Ok(Json(json!({ "event": signed })))
}

/// MSC4311: the invite's `invite_room_state` must carry the room's
/// `m.room.create` as a full PDU for this room.
///
/// Safety tooling used to read the creating server out of the room ID. In
/// v12 the ID is the create event's hash and has no domain, so the create
/// event is the only way left to tell which room, and whose, an invite is
/// for. For v12 and later a missing, malformed or foreign create event is
/// refused with `M_MISSING_PARAM`. Older rooms are only warned about, as
/// the MSC's migration section asks: many servers still send the
/// content-only form. Unstable MSC4242 state-DAG rooms (`org.matrix.msc4242.12`)
/// are warned about when `m.room.create` is missing or stripped (Neutrino
/// sends stripped state), while a full PDU that does not hash to the room
/// ID is still refused. The signatures on the event are not checked here, so
/// the event only proves which room the inviter means, not that the room
/// says so.
fn check_invite_create_event(
    invite_room_state: &Value,
    room_id: &str,
    offered: &str,
) -> Result<(), MatrixError> {
    let Ok(version) = ruma::RoomVersionId::try_from(offered) else {
        return Ok(());
    };
    let hashed = spindle_core::version::rules_of(&version)
        .is_some_and(|rules| rules.authorization.room_create_event_id_as_room_id);
    let state_dag = spindle_core::version::is_state_dag(&version);
    let create = invite_room_state.as_array().and_then(|events| {
        events
            .iter()
            .find(|event| event["type"] == "m.room.create" && event["state_key"] == "")
    });
    let create_is_full_pdu = create.is_some_and(|event| {
        event.get("hashes").is_some()
            || event.get("signatures").is_some()
            || event.get("origin_server_ts").is_some()
    });
    let strict = hashed && (!state_dag || create_is_full_pdu);
    let verdict = match create {
        None => Err("invite_room_state has no m.room.create event"),
        Some(create) if hashed => {
            // The ID the event hashes to, under the rules of the room.
            let object = match ruma::CanonicalJsonValue::try_from(create.clone()) {
                Ok(ruma::CanonicalJsonValue::Object(object)) => Some(object),
                _ => None,
            };
            match object.and_then(|o| spindle_core::version::reference_hash(&o, &version).ok()) {
                Some(hash) if room_id.strip_prefix('!') == Some(hash.as_str()) => Ok(()),
                _ => Err("the m.room.create event is not a PDU that hashes to this room ID"),
            }
        }
        Some(create) => match create["room_id"].as_str() {
            Some(named) if named != room_id => Err("the m.room.create event is for another room"),
            Some(_) => Ok(()),
            None => Err("the m.room.create event is not a full PDU"),
        },
    };
    match verdict {
        Ok(()) => Ok(()),
        Err(why) if strict => Err(MatrixError::missing_param(why)),
        Err(why) => {
            tracing::warn!(%room_id, %offered, "{why}; accepted for migration (MSC4311)");
            Ok(())
        }
    }
}

/// Whether an invite's stated room version is one this server can sign
/// under, and the right one for the room.
///
/// The question is *can we speak this*, not *is this our default*, and the
/// difference is not pedantry. An invite is usually for a remote room this
/// server has no state for, so there is nothing to look the version up
/// from -- the body's `room_version` is the only statement of it, and the
/// spec puts it there for exactly that reason. Comparing it against one
/// hardcoded version happened to behave identically only because the
/// supported list had one entry, and would start silently refusing invites
/// the moment it had two.
///
/// For a room this server does hold, the room's create event already said,
/// and an invite named under another version's rules would enter our log
/// under an ID that is not its hash in this room.
fn check_invite_version(state: &AppState, room_id: &str, offered: &str) -> Result<(), MatrixError> {
    if !crate::surface::supports_room_version(offered) {
        return Err(MatrixError::new(
            StatusCode::BAD_REQUEST,
            "M_INCOMPATIBLE_ROOM_VERSION",
            format!(
                "this server speaks room versions {}",
                crate::surface::ROOM_VERSIONS.join(", ")
            ),
        ));
    }
    if let Ok(held) = state.rooms.room_version(room_id)
        && held.as_str() != offered
    {
        return Err(MatrixError::new(
            StatusCode::BAD_REQUEST,
            "M_INCOMPATIBLE_ROOM_VERSION",
            format!("that room is version {held}, not {offered}"),
        ));
    }
    Ok(())
}

/// Check the inviting server's own signature on an invite before this
/// server adds its co-signature beside it.
///
/// The request being signed by the origin says nothing about the event it
/// carries, and other servers check the event on its own: a co-signed event
/// with no valid sender signature is one we vouched for and nobody made.
async fn verify_invite_signature(
    state: &AppState,
    origin: &str,
    canonical: &ruma::CanonicalJsonObject,
    version: &ruma::RoomVersionId,
    sent_at: Option<u64>,
) -> Result<(), MatrixError> {
    let keys = state.federation.peer_keys(origin).await.map_err(|error| {
        tracing::debug!("cannot fetch {origin} keys: {error}");
        MatrixError::new(
            StatusCode::UNAUTHORIZED,
            "M_UNAUTHORIZED",
            "the origin's keys cannot be verified".to_owned(),
        )
    })?;
    let enforce = spindle_core::rules_of(version).is_some_and(|rules| rules.enforce_key_validity);
    let key_map = keys.map_for(sent_at, enforce);
    if matches!(
        spindle_core::version::verify(&key_map, canonical, version),
        Ok(ruma::signatures::Verified::All)
    ) {
        Ok(())
    } else {
        Err(MatrixError::forbidden(
            "the invite does not carry a valid signature from its sender's server",
        ))
    }
}

/// Authenticate a federation request, or answer 401 with no gradient.
///
/// Every X-Matrix failure — missing header, bad signature, unfetchable
/// keys, wrong destination — collapses to the same `M_UNAUTHORIZED`, so a
/// probing peer learns nothing about which check refused it. The detail
/// lives in our logs, not in their response.
pub(crate) async fn federation_origin(
    state: &AppState,
    headers: &axum::http::HeaderMap,
    method: &str,
    uri: &str,
    content: Option<&Value>,
) -> Result<String, MatrixError> {
    let authorization = headers
        .get("authorization")
        .and_then(|value| value.to_str().ok());
    let refused = || {
        state
            .federation
            .metrics()
            .record_federation_listed(crate::metrics::ListedDirection::Inbound);
        MatrixError::forbidden("this server does not federate with your server")
    };
    // Before the signature check, which would fetch the refused server's
    // keys: that fetch is itself refused, and would answer 401.
    if state.federation.listed_out_origin(authorization).is_some() {
        return Err(refused());
    }
    let origin = state
        .federation
        .verify_request(authorization, method, uri, content)
        .await
        .map_err(|error| {
            tracing::debug!("federation auth refused: {error}");
            MatrixError::new(
                StatusCode::UNAUTHORIZED,
                "M_UNAUTHORIZED",
                "the request signature is not valid".to_owned(),
            )
        })?;
    // Every federation route authenticates here, so this covers them all.
    // Nothing of a refused request is read or stored.
    if !state.federation.server_permitted(&origin) {
        return Err(refused());
    }
    Ok(origin)
}

/// Authenticate a federation request AND require the origin in the room
/// AND admitted by the room's `m.room.server_acl`.
///
/// The checks always travel together on room-data reads: an
/// authenticated stranger is still a stranger, room state belongs to
/// the servers in the room, and a server the room has denied is no
/// longer one of them whatever its members' membership says.
pub(crate) async fn federation_room_origin(
    state: &AppState,
    headers: &axum::http::HeaderMap,
    method: &str,
    uri: &str,
    content: Option<&Value>,
    room_id: &str,
) -> Result<String, MatrixError> {
    let origin = federation_origin(state, headers, method, uri, content).await?;
    origin_may_read_room(state, room_id, &origin)?;
    Ok(origin)
}

/// The room half of [`federation_room_origin`], for an already
/// authenticated `origin`: a joined member, and admitted by the ACL.
fn origin_may_read_room(state: &AppState, room_id: &str, origin: &str) -> Result<(), MatrixError> {
    let joined = state.rooms.server_in_room(room_id, origin).unwrap_or(false);
    if !joined {
        return Err(MatrixError::forbidden(
            "your server has no joined member in that room",
        ));
    }
    require_server_acl(state, room_id, origin)
}

/// Refuse `origin` if the room's `m.room.server_acl` denies it. A room
/// this server does not hold (an invite to a remote room) has no ACL to
/// consult and passes; a store error fails closed.
fn require_server_acl(state: &AppState, room_id: &str, origin: &str) -> Result<(), MatrixError> {
    let admitted = match state.rooms.server_acl_permits(room_id, origin) {
        Ok(admitted) => admitted,
        Err(crate::rooms::RoomError::UnknownRoom(_)) => true,
        Err(error) => return Err(MatrixError::internal(&error.to_string())),
    };
    if admitted {
        Ok(())
    } else {
        Err(MatrixError::forbidden(
            "your server is denied by the room's server ACL",
        ))
    }
}

pub(crate) async fn send_leave_common(
    state: AppState,
    headers: axum::http::HeaderMap,
    room_id: String,
    event_id: String,
    request: axum::http::Request<axum::body::Body>,
) -> Result<Value, MatrixError> {
    let uri = request
        .uri()
        .path_and_query()
        .map_or_else(|| request.uri().path().to_owned(), ToString::to_string);
    let bytes = axum::body::to_bytes(request.into_body(), 1024 * 1024)
        .await
        .map_err(|error| MatrixError::bad_json(error.to_string()))?;
    let leave: Value =
        serde_json::from_slice(&bytes).map_err(|error| MatrixError::bad_json(error.to_string()))?;
    let origin = federation_origin(&state, &headers, "PUT", &uri, Some(&leave)).await?;
    require_server_acl(&state, &room_id, &origin)?;
    refuse_partial_state(&state, &room_id)?;

    // Shape first, same reasoning as send_join: this door admits exactly
    // one kind of event, and anything else through it is smuggling.
    let is_leave = leave["type"] == json!("m.room.member")
        && leave["content"]["membership"] == json!("leave")
        && leave["state_key"] == leave["sender"]
        && leave["room_id"].as_str() == Some(room_id.as_str());
    if !is_leave {
        return Err(MatrixError::bad_json(
            "send_leave carries exactly a leave event for this room".to_owned(),
        ));
    }

    let key_map = state.federation.peer_keys(&origin).await.map_err(|error| {
        tracing::debug!("cannot fetch {origin} keys: {error}");
        MatrixError::new(
            StatusCode::UNAUTHORIZED,
            "M_UNAUTHORIZED",
            "the origin's keys cannot be verified".to_owned(),
        )
    })?;
    let (computed_id, outcome) =
        receive_brokered_pdu(&state, &origin, Some(&key_map), &leave).await;
    if computed_id != event_id {
        return Err(MatrixError::bad_json(format!(
            "the event hashes to {computed_id}, not {event_id}"
        )));
    }
    if let Err(reason) = outcome {
        return Err(MatrixError::forbidden(&reason));
    }
    state.rooms.wake_sync_waiters();
    Ok(json!({}))
}

pub(crate) async fn send_join_common(
    state: AppState,
    headers: axum::http::HeaderMap,
    room_id: String,
    event_id: String,
    request: axum::http::Request<axum::body::Body>,
) -> Result<Value, MatrixError> {
    let uri = request
        .uri()
        .path_and_query()
        .map_or_else(|| request.uri().path().to_owned(), ToString::to_string);
    let omit_members = omit_members(request.uri().query());
    let bytes = axum::body::to_bytes(request.into_body(), 1024 * 1024)
        .await
        .map_err(|error| MatrixError::bad_json(error.to_string()))?;
    let join: Value =
        serde_json::from_slice(&bytes).map_err(|error| MatrixError::bad_json(error.to_string()))?;
    let origin = federation_origin(&state, &headers, "PUT", &uri, Some(&join)).await?;
    require_server_acl(&state, &room_id, &origin)?;
    refuse_partial_state(&state, &room_id)?;

    // The shape is checked before the machinery runs: send_join admits one
    // kind of event, and anything else through this door — however well
    // signed — is a peer using the join handshake to smuggle.
    let is_join = join["type"] == json!("m.room.member")
        && join["content"]["membership"] == json!("join")
        && join["state_key"] == join["sender"]
        && join["room_id"].as_str() == Some(room_id.as_str());
    if !is_join {
        return Err(MatrixError::bad_json(
            "send_join carries exactly a join event for this room".to_owned(),
        ));
    }

    let mut key_map = state.federation.peer_keys(&origin).await.map_err(|error| {
        tracing::debug!("cannot fetch {origin} keys: {error}");
        MatrixError::new(
            StatusCode::UNAUTHORIZED,
            "M_UNAUTHORIZED",
            "the origin's keys cannot be verified".to_owned(),
        )
    })?;

    // A restricted join is signed by two servers, and this is the second.
    // The joiner's server signs the event as its sender; the *authorising*
    // user's server signs it as the one making the claim, because the
    // nomination is a statement about a room only that server can see into
    // (MSC3083, and `required_server_signatures_to_verify_event` enforces
    // it from v8). We put the nomination in the template, so the signature
    // it needs is ours -- and without it the event we handed out fails
    // verification here, on our own doorstep, before any peer sees it.
    let join = match join["content"]["join_authorised_via_users_server"].as_str() {
        Some(nominee)
            if nominee.split_once(':').map(|(_, domain)| domain)
                == Some(state.config.server.name.as_str()) =>
        {
            // The rules check only that the nominee is joined and may
            // invite; whether the joiner is in a room the join rule allows
            // is ours to decide, so it is decided here, before anything is
            // signed. `make_join` asked the same question, but a joining
            // server need not have asked for a template at all.
            let joiner = join["state_key"].as_str().unwrap_or_default();
            if !state
                .rooms
                .may_vouch_for_restricted_join(&room_id, joiner)
                .map_err(room_error)?
            {
                return Err(MatrixError::forbidden(
                    "this server cannot vouch for that join: the user is in no room the join rule allows",
                ));
            }
            key_map.vouch(
                state.config.server.name.clone(),
                state.key.key_id(),
                ruma::serde::Base64::parse(state.key.public_key_base64())
                    .map_err(|error| MatrixError::internal(&error.to_string()))?,
            );
            let version = state.rooms.room_version(&room_id).map_err(room_error)?;
            countersign(&state, &join, &version)?
        }
        // Someone else's user, or nobody's: not ours to vouch for. The
        // signature check below will ask for that server's key and fail if
        // the joining server did not collect it, which is the right answer
        // -- a nomination this server did not make is not one it endorses.
        _ => join,
    };
    let (computed_id, outcome) = receive_brokered_pdu(&state, &origin, Some(&key_map), &join).await;
    // The path names the event the peer computed; disagreement means one
    // side hashed a different event than the other signed.
    if computed_id != event_id {
        return Err(MatrixError::bad_json(format!(
            "the event hashes to {computed_id}, not {event_id}"
        )));
    }
    if let Err(reason) = outcome {
        return Err(MatrixError::forbidden(&reason));
    }

    // Return the accepted body, including approval obtained by the broker.
    let join = state.rooms.pdu(&room_id, &event_id).map_err(room_error)?;
    state.rooms.wake_sync_waiters();
    // MSC4354: a server that has just joined is owed every unexpired
    // sticky event of the room. Pushed through the outbox as the MSC
    // says, for a peer that backfills what it does not know; and carried
    // in the join response too, for a Spindle, which seeds the join
    // response and backfills nothing.
    if let Err(error) = state.rooms.push_sticky_to(&room_id, &origin) {
        tracing::debug!(%error, "cannot push sticky events to {origin}");
    }
    let sticky = state.rooms.sticky_pdus(&room_id).map_err(room_error)?;
    // MSC4242: a state-DAG room answers with the state DAG and the tail
    // of the timeline, and never with `state`/`auth_chain`.
    let version = state.rooms.room_version(&room_id).map_err(room_error)?;
    if spindle_core::is_state_dag(&version) {
        let (state_dag, timeline) = state
            .rooms
            .state_dag_response(&room_id, &event_id)
            .map_err(room_error)?;
        return Ok(json!({
            "origin": state.config.server.name,
            "event": join,
            "state_dag": state_dag,
            "timeline": timeline,
            "msc4354_sticky": sticky,
        }));
    }

    join_answer(&state, &room_id, &event_id, &join, &sticky, omit_members)
}

/// The `send_join` answer of a stock room: the state *before* the join,
/// with its auth chain -- everything the new server needs to participate
/// from this event onward.
///
/// MSC3706 (spec v1.6): a joiner that asked `omit_members` can resync
/// later, so it is spared the roster now -- the member events it can do
/// without, and the auth chain entries the state already carries.
fn join_answer(
    state: &AppState,
    room_id: &str,
    event_id: &str,
    join: &Value,
    sticky: &[Value],
    omit_members: bool,
) -> Result<Value, MatrixError> {
    let bodies = |events: Vec<crate::rooms::IdentifiedEvent>| -> Vec<Value> {
        events.into_iter().map(|(_, event)| event).collect()
    };
    if omit_members {
        let joiner = join["state_key"].as_str().unwrap_or_default().to_owned();
        let partial = state
            .rooms
            .partial_join_state(room_id, event_id, &joiner)
            .map_err(room_error)?;
        return Ok(json!({
            "origin": state.config.server.name,
            "event": join,
            "state": bodies(partial.state),
            "auth_chain": bodies(partial.auth_chain),
            "members_omitted": true,
            "servers_in_room": partial.servers_in_room,
            "msc4354_sticky": sticky,
        }));
    }
    let (state_pairs, auth_pairs) = state
        .rooms
        .federation_state(room_id, event_id)
        .map_err(room_error)?;
    Ok(json!({
        "origin": state.config.server.name,
        "event": join,
        "state": bodies(state_pairs),
        "auth_chain": bodies(auth_pairs),
        "members_omitted": false,
        "msc4354_sticky": sticky,
    }))
}

/// Whether a `send_join` asked for `omit_members` (spec v1.6). Only the
/// stable name: Synapse, the one server that ever spoke the MSC's
/// `org.matrix.msc3706.partial_state`, asks and answers in stable terms
/// alone today, so the unstable spelling would be read by nobody.
fn omit_members(query: Option<&str>) -> bool {
    query.is_some_and(|query| {
        form_urlencoded::parse(query.as_bytes())
            .any(|(name, value)| name == "omit_members" && value == "true")
    })
}

/// Refuse a federation request this server cannot answer completely while
/// `room_id` is partial-state (MSC3706): it lacks member events, so the
/// room's state, the servers in it and a join, knock or leave brokered
/// through it would all be partial. A 404, as Synapse answers -- the same
/// answer as not being in the room, which sends the peer to another server.
pub(crate) fn refuse_partial_state(state: &AppState, room_id: &str) -> Result<(), MatrixError> {
    if state.rooms.is_partial_state(room_id) {
        return Err(MatrixError::new(
            StatusCode::NOT_FOUND,
            "M_NOT_FOUND",
            format!("this server is still resyncing the state of {room_id}"),
        ));
    }
    Ok(())
}

/// Judge and, if it holds up, apply one received PDU.
///
/// Returns the event ID this server *computed* (never one the peer
/// claimed) with the outcome. A PDU too malformed to even hash is keyed by
/// a placeholder, because the response shape needs a key and inventing a
/// plausible-looking ID for garbage would be worse.
#[derive(Debug, Deserialize)]
pub(crate) struct FederationStateQuery {
    pub(crate) event_id: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn owned(servers: &[&str]) -> Vec<String> {
        servers.iter().map(|server| (*server).to_owned()).collect()
    }

    #[test]
    fn hints_lead_the_room_domain_follows_and_the_invite_origin_closes() {
        let candidates = join_candidates(
            "us.example",
            "!room:home.example",
            &owned(&["via.example"]),
            Some("inviter.example"),
        );
        assert_eq!(
            candidates,
            owned(&["via.example", "home.example", "inviter.example"])
        );
    }

    #[test]
    fn a_server_is_named_once_and_this_server_never() {
        let candidates = join_candidates(
            "us.example",
            "!room:via.example",
            &owned(&["via.example", "us.example"]),
            Some("via.example"),
        );
        // The hint list is the client's and is kept as given; what follows
        // is added only if new, and never this server.
        assert_eq!(candidates, owned(&["via.example", "us.example"]));
        assert_eq!(
            join_candidates("us.example", "!room:us.example", &[], Some("us.example")),
            Vec::<String>::new()
        );
    }

    fn signed(body: &str, signatures: &Value) -> Value {
        json!({ "type": "m.room.member", "content": { "membership": "join", "body": body }, "signatures": signatures })
    }

    #[test]
    fn a_resident_signature_on_the_identical_event_is_taken_on() {
        let mut join = signed("same", &json!({ "us.example": { "ed25519:a": "ours" } }));
        let returned = signed(
            "same",
            &json!({ "us.example": { "ed25519:a": "theirs-for-us" }, "home.example": { "ed25519:b": "theirs" } }),
        );
        merge_returned_signatures(&mut join, &returned);
        assert_eq!(
            join["signatures"],
            json!({ "us.example": { "ed25519:a": "ours" }, "home.example": { "ed25519:b": "theirs" } }),
            "theirs is added, ours is never replaced"
        );
    }

    #[test]
    fn a_resident_that_returns_a_different_event_is_not_believed() {
        let mut join = signed(
            "what we signed",
            &json!({ "us.example": { "ed25519:a": "ours" } }),
        );
        let before = join.clone();
        let returned = signed(
            "something else",
            &json!({ "home.example": { "ed25519:b": "theirs" } }),
        );
        merge_returned_signatures(&mut join, &returned);
        assert_eq!(join, before);
        merge_returned_signatures(&mut join, &json!("not an event"));
        assert_eq!(join, before);
    }

    #[test]
    fn a_join_without_a_signatures_block_gains_one() {
        let mut join = json!({ "type": "m.room.member", "content": { "membership": "join" } });
        let returned = json!({ "type": "m.room.member", "content": { "membership": "join" }, "signatures": { "home.example": { "ed25519:b": "theirs" } } });
        merge_returned_signatures(&mut join, &returned);
        assert_eq!(
            join["signatures"],
            json!({ "home.example": { "ed25519:b": "theirs" } })
        );
    }
}
