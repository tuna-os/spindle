//! Who may read a room, and how much of it.
//!
//! The gate used to sit in `routes.rs` beside the handlers that called it,
//! which is why it could be forgotten: five handlers shipped that
//! authenticated a caller and then read a room without asking whether that
//! caller could see it (#258), and the semgrep rule in
//! `scripts/authorization-rule.py` exists because nothing in the type
//! system said they had to ask.
//!
//! So the gate lives here now, next to the reads it governs, and hands
//! back a [`RoomReader`] rather than a permission. A handler that wants
//! the room's state asks the reader for it; there is no unscoped spelling
//! of those reads left for it to reach (#311).

use serde_json::Value;
use spindle_core::{EventId, LogEntry, RoomLog, StateKey};

use super::{Context, RoomError, Rooms, TimelineEvent};

/// How much of a room a caller may read.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ReadScope {
    /// All of it: joined under `shared` visibility, or the room is
    /// world-readable.
    Whole,
    /// Up to and including this position: a former member of a `shared`
    /// room, reading what was said while they were there and before.
    UpTo(i64),
    /// Only these stretches, `(first, last)` inclusive: a former member of
    /// a `joined` or `invited` room, reading what was said while they were
    /// in it, one stint at a time (#268).
    Within(Vec<(i64, i64)>),
    /// These stretches and the room's current state: a current member of a
    /// `joined` or `invited` room. The state events that hold now are what
    /// `GET /state` answers them with wherever in the room they were sent,
    /// so the timeline does not hide them either.
    Member(Vec<(i64, i64)>),
}

impl ReadScope {
    /// Whether position `li` is inside what the caller may read.
    #[must_use]
    pub fn admits(&self, li: i64) -> bool {
        match self {
            Self::Whole => true,
            Self::UpTo(bound) => li <= *bound,
            Self::Within(stints) | Self::Member(stints) => stints
                .iter()
                .any(|(first, last)| (*first..=*last).contains(&li)),
        }
    }

    /// Whether a log entry is inside what the caller may read: by its
    /// position, or as one of the state events [`Self::admits_state`]
    /// shows whatever their position.
    pub(super) fn admits_entry(&self, log: &RoomLog, entry: &LogEntry) -> bool {
        self.admits(entry.li.get())
            || entry
                .state_key
                .as_ref()
                .is_some_and(|key| self.admits_state(log, key, entry.event_id.as_str()))
    }

    /// Whether the state event `event_id`, which set `key`, is shown
    /// wherever it sits in the room.
    ///
    /// The create event is, to anyone with a stretch of the room: it
    /// precedes every join, the creator's too, and a client paging back
    /// stops at it as the start of the room. It is found by its ID, not as
    /// the first entry of the log: a room joined over federation holds it
    /// wherever the seeded state put it. A current member is also shown the
    /// state in force now, as Synapse shows it.
    pub(super) fn admits_state(&self, log: &RoomLog, key: &StateKey, event_id: &str) -> bool {
        let shown = match self {
            Self::Whole => return true,
            Self::UpTo(_) => false,
            Self::Within(stints) => !stints.is_empty() && is_create(key),
            Self::Member(_) => true,
        };
        shown && super::current_state_id(log, key).as_deref() == Some(event_id)
    }

    /// The last position the caller may read, for the reads that answer
    /// with the room *as it stood* -- state and members -- rather than
    /// with a stretch of its timeline. `None` means the present.
    #[must_use]
    pub fn bound(&self) -> Option<i64> {
        match self {
            // A current member reads the present state.
            Self::Whole | Self::Member(_) => None,
            Self::UpTo(bound) => Some(*bound),
            Self::Within(stints) => stints
                .last()
                .and_then(|(_, last)| (*last != i64::MAX).then_some(*last)),
        }
    }
}

fn is_create(key: &StateKey) -> bool {
    key.event_type().as_str() == "m.room.create" && key.state_key().is_empty()
}

/// A room, and how much of it one caller may see.
///
/// Built only by [`Rooms::reader`], which runs the gate first, so holding
/// one is proof the gate ran. The reads on it answer for the scope it
/// carries rather than for the present: a former member asking for the
/// state gets the state as it stood when they were removed, and the
/// handler does not choose between the two spellings -- there is only
/// one, and it is this.
pub struct RoomReader<'a> {
    rooms: &'a Rooms,
    room_id: String,
    user_id: String,
    scope: ReadScope,
}

impl Rooms {
    /// The two ways in that never depend on when the caller asks: they are
    /// joined now, or the room is readable by anybody.
    ///
    /// # Errors
    ///
    /// Returns [`RoomError::Forbidden`] when neither holds, and a storage
    /// error if the membership index cannot be read. A room this server
    /// does not hold is refused the same way it is refused to a stranger:
    /// answering "no such room" to someone who may not see it is itself a
    /// disclosure.
    pub fn may_read(&self, user_id: &str, room_id: &str) -> Result<(), RoomError> {
        if self.is_joined(user_id, room_id)? {
            return Ok(());
        }
        if self
            .summary(room_id)
            .is_ok_and(|summary| summary.world_readable)
        {
            return Ok(());
        }
        Err(RoomError::Forbidden(format!(
            "{user_id} is not in {room_id}"
        )))
    }

    /// What `user_id` may read of `room_id`: everything, a bounded past,
    /// or nothing.
    ///
    /// [`Self::may_read`]'s two ways in, plus the third the spec has and
    /// #258 knowingly left out: **a former member reads up to their
    /// departure.** Under `shared` history visibility -- the default --
    /// someone who left, was kicked or was banned may still read what was
    /// said up to and including the event that removed them, and nothing
    /// after. The visibility that governs is the one in force *at* their
    /// departure, so a room that later tightened or relaxed it changes
    /// nothing for them.
    ///
    /// Under `joined` and `invited` the spec makes visibility a per-event
    /// question -- what the caller's membership was as of each event -- so
    /// a former member of such a room reads the stretches during which
    /// they were joined (or, under `invited`, invited or joined), one
    /// stint at a time, and nothing between or after them:
    /// [`ReadScope::Within`], from the membership-history index.
    ///
    /// # Errors
    ///
    /// Returns [`RoomError::Forbidden`] for a caller with no way in, and a
    /// storage error if the indexes cannot be read.
    pub fn read_scope(&self, user_id: &str, room_id: &str) -> Result<ReadScope, RoomError> {
        let refused = || RoomError::Forbidden(format!("{user_id} is not in {room_id}"));
        // Forgetting is the user asking for the room to stop being
        // retrievable, not merely for it to leave the sync list. This is
        // checked before the world-readable branch: a public room is still
        // forgotten for this account, and only an invite or a join (which
        // clears the marker) brings it back.
        if self.is_forgotten(user_id, room_id)? {
            return Err(refused());
        }
        if self.is_joined(user_id, room_id)? {
            return self.member_read_scope(user_id, room_id);
        }
        if self.may_read(user_id, room_id).is_ok() {
            return Ok(ReadScope::Whole);
        }
        // `departure` opens the room; a room this server does not hold is
        // the same refusal as one the caller may not see, for the reason
        // `may_read` gives.
        let Ok(Some(departure)) = self.departure(room_id, user_id) else {
            return Err(refused());
        };
        let visibility = self.history_visibility_at(room_id, departure)?;
        match visibility.as_str() {
            "shared" | "world_readable" => {
                // Leaving is not the same as having been in: a knock
                // withdrawn, an invite refused and a ban placed on someone
                // who never joined all leave a `leave` or `ban` as the
                // current membership, and none of them ever saw the room.
                if self
                    .membership_intervals(room_id, user_id, false)?
                    .is_empty()
                {
                    return Err(refused());
                }
                Ok(ReadScope::UpTo(departure))
            }
            "joined" | "invited" => {
                let stints =
                    self.membership_intervals(room_id, user_id, visibility == "invited")?;
                if stints.is_empty() {
                    return Err(refused());
                }
                Ok(ReadScope::Within(stints))
            }
            _ => Err(refused()),
        }
    }

    /// What a current member of `room_id` may read.
    ///
    /// The whole room, unless its history visibility is `joined` or
    /// `invited`: then their stints, the open one included, as a former
    /// member reads them, and the room's current state
    /// ([`ReadScope::Member`]).
    ///
    /// The visibility now in force governs the whole room, the same
    /// simplification the departure rule makes. Synapse judges each event
    /// by the visibility in force when it was sent, so a room that went
    /// from `shared` to `joined` shows a newcomer less here than there,
    /// and one that went from `joined` to `shared` shows them more.
    pub(super) fn member_read_scope(
        &self,
        user_id: &str,
        room_id: &str,
    ) -> Result<ReadScope, RoomError> {
        let visibility = match self.state_event(room_id, "m.room.history_visibility", "") {
            Ok(content) => content["history_visibility"]
                .as_str()
                .unwrap_or("shared")
                .to_owned(),
            Err(RoomError::UnknownState(_)) => "shared".to_owned(),
            Err(error) => return Err(error),
        };
        if !matches!(visibility.as_str(), "joined" | "invited") {
            return Ok(ReadScope::Whole);
        }
        let stints = self.membership_intervals(room_id, user_id, visibility == "invited")?;
        // A joined member has an open stint; an index that disagrees is
        // a store fault, and the room is not read past it.
        if stints.is_empty() {
            return Err(RoomError::Forbidden(format!(
                "{user_id} has no membership history in {room_id}"
            )));
        }
        Ok(ReadScope::Member(stints))
    }

    /// A handle on `room_id` for a scope already computed.
    ///
    /// For a caller reading many rooms at once -- search answers hits
    /// across every room they may see -- where running the gate once per
    /// room and carrying the answer is the whole point. The scope still
    /// has to have come from [`Self::read_scope`]; this only avoids
    /// asking twice.
    #[must_use]
    pub fn reader_with(&self, user_id: &str, room_id: &str, scope: ReadScope) -> RoomReader<'_> {
        RoomReader {
            rooms: self,
            room_id: room_id.to_owned(),
            user_id: user_id.to_owned(),
            scope,
        }
    }

    /// One state event's content, read with no caller in mind.
    ///
    /// For the server's own decisions rather than for answering "show me
    /// this room": naming a room in a sync entry the caller is already
    /// entitled to, and reading the power levels the push rules ask
    /// about. A read that *is* answering a caller belongs on
    /// [`RoomReader`], which knows who is asking.
    ///
    /// # Errors
    ///
    /// Returns [`RoomError`] if the room is unknown or the event is not in
    /// its state.
    pub(crate) fn state_event_unscoped(
        &self,
        room_id: &str,
        event_type: &str,
        state_key: &str,
    ) -> Result<Value, RoomError> {
        self.state_event(room_id, event_type, state_key)
    }

    /// The room's current state, pre-serialized, with no caller in mind.
    ///
    /// Same rule as [`Self::state_event_unscoped`]: this renders the state
    /// block of a sync response for a member who is being sent their own
    /// rooms, not a room somebody asked to see.
    ///
    /// # Errors
    ///
    /// Returns [`RoomError`] if the room is unknown or its state cannot be
    /// read.
    pub(crate) fn state_serialized_unscoped(
        &self,
        room_id: &str,
    ) -> Result<std::sync::Arc<String>, RoomError> {
        self.state_serialized(room_id)
    }

    /// The room's current state, with no caller in mind.
    ///
    /// Same rule as [`Self::state_event_unscoped`]: for a caller whose
    /// visibility into `room_id` was already decided by a gate other than
    /// this module's -- the space hierarchy walk decides visibility per
    /// room by its own rule (joined, world-readable, or public/knock) before
    /// it ever reads a room's children, so asking [`Rooms::reader`] again
    /// here would be a second, differently-shaped visibility answer for a
    /// question already settled.
    ///
    /// # Errors
    ///
    /// Returns [`RoomError`] if the room is unknown or an event body is
    /// missing.
    pub(crate) fn state_unscoped(&self, room_id: &str) -> Result<Vec<Value>, RoomError> {
        self.state(room_id)
    }

    /// A handle on the part of `room_id` that `user_id` may read.
    ///
    /// # Errors
    ///
    /// Returns whatever [`Self::read_scope`] refuses with: the caller gets
    /// a reader or a refusal, never an unscoped room.
    pub fn reader(&self, user_id: &str, room_id: &str) -> Result<RoomReader<'_>, RoomError> {
        Ok(RoomReader {
            rooms: self,
            room_id: room_id.to_owned(),
            user_id: user_id.to_owned(),
            scope: self.read_scope(user_id, room_id)?,
        })
    }
}

impl RoomReader<'_> {
    fn prune_page(
        &self,
        (mut events, next): (Vec<TimelineEvent>, Option<i64>),
    ) -> Result<(Vec<TimelineEvent>, Option<i64>), RoomError> {
        if let Some(erased) = self.rooms.erased_users()? {
            for event in &mut events {
                event.json = self.rooms.prune_erased_with(
                    &erased,
                    &self.user_id,
                    &self.room_id,
                    super::stamp(event.json.take(), &event.event_id),
                )?;
            }
        }
        self.rooms.mark_sticky(
            &self.room_id,
            events
                .iter_mut()
                .map(|event| (event.event_id.as_str(), &mut event.json)),
        )?;
        Ok((events, next))
    }

    /// How much of the room this reader admits.
    #[must_use]
    pub fn scope(&self) -> &ReadScope {
        &self.scope
    }

    /// The room's state, already serialized, as this caller may see it.
    ///
    /// For a caller with the whole room this is the pre-serialized render
    /// kept per state root, so a hot room costs no reads, parses or
    /// serializing. For a former member it is the state at the position
    /// they were removed at, rendered here -- the cache only ever holds
    /// the present.
    ///
    /// # Errors
    ///
    /// Returns [`RoomError`] if the room is unknown or its state cannot be
    /// read.
    pub fn state_serialized(&self) -> Result<String, RoomError> {
        match self.scope.bound() {
            None => Ok(self
                .rooms
                .state_serialized(&self.room_id)?
                .as_str()
                .to_owned()),
            Some(bound) => {
                let mut events = super::json::Array::new();
                self.rooms.each_state_as_of_where(
                    &self.room_id,
                    bound,
                    |_| true,
                    |event| events.push(&event),
                )?;
                events.finish()
            }
        }
    }

    /// Every current state event of the room, as this caller may see it.
    ///
    /// For a caller with the whole room this is [`Rooms::state`] itself.
    /// For a former member it is the state as of the position they were
    /// removed at, the same bound every other read on this type applies.
    ///
    /// # Errors
    ///
    /// Returns [`RoomError`] if the room is unknown or an event body is
    /// missing.
    pub fn state(&self) -> Result<Vec<Value>, RoomError> {
        match self.scope.bound() {
            None => self.rooms.state(&self.room_id),
            Some(bound) => self.rooms.state_as_of(&self.room_id, bound),
        }
    }

    /// One state event's content, as this caller may see it.
    ///
    /// # Errors
    ///
    /// Returns [`RoomError`] if the room is unknown or the event is not in
    /// the state this caller may read.
    pub fn state_event(&self, event_type: &str, state_key: &str) -> Result<Value, RoomError> {
        match self.scope.bound() {
            None => self.rooms.state_event(&self.room_id, event_type, state_key),
            Some(bound) => {
                self.rooms
                    .state_event_as_of(&self.room_id, bound, event_type, state_key)
            }
        }
    }

    /// The room's `m.room.member` events, as this caller may see them.
    ///
    /// A former member sees the roster as it stood when they were removed,
    /// which is the same rule the state read follows and for the same
    /// reason: the members list is the room *as it stands*, so "as it
    /// stands" has to mean the last moment this caller was entitled to.
    ///
    /// # Errors
    ///
    /// Returns [`RoomError`] if the room is unknown or its state cannot be
    /// read.
    pub fn members(&self) -> Result<Vec<Value>, RoomError> {
        let mut events = Vec::new();
        self.each_member(None, |event| {
            events.push(event);
            Ok(())
        })?;
        Ok(events)
    }

    /// The room's `m.room.member` events as they stood when sync token
    /// `position` was issued, as this caller may see them.
    ///
    /// The `at` of `GET /members`. A client sends the token it just
    /// synced to and expects a roster that agrees with that sync: nobody
    /// who joined after the token, everybody who was in before it. An
    /// E2EE client shares a room key with exactly this roster, so a
    /// roster newer than the token hands a key to a device the sync never
    /// mentioned, and the sync it did mention it in cannot be decrypted.
    /// A former member's own bound still applies on top: the token is not
    /// a way past what they were entitled to.
    ///
    /// # Errors
    ///
    /// Returns [`RoomError`] if the room is unknown or its state cannot be
    /// read.
    pub fn members_at(&self, position: u64) -> Result<Vec<Value>, RoomError> {
        let mut events = Vec::new();
        self.each_member(Some(position), |event| {
            events.push(event);
            Ok(())
        })?;
        Ok(events)
    }

    /// The answer to `GET /members`: a `chunk` of [`Self::members`], or of
    /// [`Self::members_at`] when `at` names a position, less the events
    /// `keep` turns away. One event is held at a time, not the whole roster.
    ///
    /// # Errors
    ///
    /// As [`Self::members`].
    pub fn members_json(
        &self,
        at: Option<u64>,
        keep: impl Fn(&Value) -> bool,
    ) -> Result<String, RoomError> {
        let mut members = super::json::Array::after(r#"{"chunk":"#);
        self.each_member(at, |event| {
            if keep(&event) {
                members.push(&event)?;
            }
            Ok(())
        })?;
        members.before("}")
    }

    fn each_member(
        &self,
        at: Option<u64>,
        visit: impl FnMut(Value) -> Result<(), RoomError>,
    ) -> Result<(), RoomError> {
        let member = |key: &StateKey| key.event_type().as_str() == "m.room.member";
        let bound = match at {
            None => self.scope.bound(),
            Some(position) => {
                let Some(at) = self.rooms.li_at_stream(&self.room_id, position)? else {
                    // Nothing of the room's had entered the stream by that
                    // token: it had no members the client could have been
                    // told about.
                    return Ok(());
                };
                Some(self.scope.bound().map_or(at, |bound| bound.min(at)))
            }
        };
        match bound {
            None => self.rooms.each_state_where(&self.room_id, member, visit),
            Some(bound) => self
                .rooms
                .each_state_as_of_where(&self.room_id, bound, member, visit),
        }
    }

    /// A page of the room's timeline, oldest position first, carrying only
    /// what this caller may see.
    ///
    /// The visibility predicate is the reader's own scope. That is the
    /// point of the type: a caller cannot be paged a window computed
    /// against somebody else's scope, or against none.
    ///
    /// # Errors
    ///
    /// Returns [`RoomError`] if the room is unknown or its log cannot be
    /// read.
    pub fn messages(
        &self,
        from: Option<i64>,
        limit: usize,
    ) -> Result<(Vec<TimelineEvent>, Option<i64>), RoomError> {
        self.prune_page(
            self.rooms
                .messages_visible(&self.room_id, from, limit, &self.scope)?,
        )
    }

    /// A page of the timeline in either direction (`/messages` with `dir`
    /// and `to`), as this caller may see it.
    ///
    /// # Errors
    ///
    /// As [`Self::messages`].
    pub fn page(
        &self,
        page: super::Page,
        limit: usize,
    ) -> Result<(Vec<TimelineEvent>, Option<i64>), RoomError> {
        self.prune_page(
            self.rooms
                .page_visible(&self.room_id, page, limit, &self.scope)?,
        )
    }

    /// The window around one event, as this caller may see it.
    ///
    /// # Errors
    ///
    /// Returns [`RoomError`] if the room or the event is unknown.
    pub fn context(
        &self,
        event_id: &str,
        before: usize,
        after: usize,
    ) -> Result<Context, RoomError> {
        self.context_with(event_id, before, after, false)
    }

    /// [`Self::context`], and with `lazy_members` only the membership events
    /// of the senders in the answer among its state.
    ///
    /// # Errors
    ///
    /// As [`Self::context`].
    pub fn context_with(
        &self,
        event_id: &str,
        before: usize,
        after: usize,
        lazy_members: bool,
    ) -> Result<Context, RoomError> {
        let mut context = self.rooms.context_visible(
            &self.room_id,
            event_id,
            before,
            after,
            &self.scope,
            lazy_members,
        )?;
        // The window's events only. Synapse filters `events_before`,
        // `event` and `events_after` and returns `state` as stored, which is
        // what keeps an erased user's room settings readable.
        if let Some(erased) = self.rooms.erased_users()? {
            let prune = |events: Vec<Value>| -> Result<Vec<Value>, RoomError> {
                events
                    .into_iter()
                    .map(|event| {
                        self.rooms
                            .prune_erased_with(&erased, &self.user_id, &self.room_id, event)
                    })
                    .collect()
            };
            context.event = self.rooms.prune_erased_with(
                &erased,
                &self.user_id,
                &self.room_id,
                context.event,
            )?;
            context.events_before = prune(context.events_before)?;
            context.events_after = prune(context.events_after)?;
        }
        for events in [
            std::slice::from_mut(&mut context.event),
            &mut context.events_before,
            &mut context.events_after,
        ] {
            self.rooms.mark_sticky_events(&self.room_id, events)?;
        }
        Ok(context)
    }

    /// The events in this room matching `matches`, as this caller may see
    /// them.
    ///
    /// # Errors
    ///
    /// Returns [`RoomError`] if the room is unknown or its log cannot be
    /// read.
    pub fn search(
        &self,
        from: Option<i64>,
        limit: usize,
        matches: &(dyn Fn(&Value) -> bool + Sync),
    ) -> Result<(Vec<TimelineEvent>, Option<i64>), RoomError> {
        self.search_planned(
            from,
            limit,
            &super::SearchPlan {
                needle: None,
                matches,
            },
        )
    }

    /// [`Self::search`] with a plan, whose `needle` lets the word index
    /// skip positions (#830).
    ///
    /// # Errors
    ///
    /// As [`Self::search`].
    pub fn search_planned(
        &self,
        from: Option<i64>,
        limit: usize,
        plan: &super::SearchPlan<'_>,
    ) -> Result<(Vec<TimelineEvent>, Option<i64>), RoomError> {
        let mut hits = Vec::new();
        let next = self.rooms.search(
            &self.user_id,
            &self.room_id,
            from,
            limit,
            &self.scope,
            plan,
            &mut |event| hits.push(event),
        )?;
        Ok((hits, next))
    }

    /// Every event that [`Self::search_planned`] would find below `from`,
    /// given to `hit` one at a time: for a caller that looks at all of them
    /// and keeps few.
    ///
    /// # Errors
    ///
    /// As [`Self::search`].
    pub fn search_each(
        &self,
        from: Option<i64>,
        plan: &super::SearchPlan<'_>,
        hit: &mut dyn FnMut(TimelineEvent),
    ) -> Result<(), RoomError> {
        self.rooms
            .search(
                &self.user_id,
                &self.room_id,
                from,
                usize::MAX,
                &self.scope,
                plan,
                hit,
            )
            .map(drop)
    }

    /// Whether event `event_id` is inside what this caller may see.
    ///
    /// # Errors
    ///
    /// Returns [`RoomError`] if the room is unknown or the log cannot be
    /// read.
    pub fn admits_event(&self, event_id: &str) -> Result<bool, RoomError> {
        if self.scope == ReadScope::Whole {
            return Ok(true);
        }
        let id = EventId::new(event_id);
        let placed = self.rooms.with_room_read(&self.room_id, |_, log| {
            Ok(log
                .get(&id)
                .map(|entry| self.scope.admits_entry(log, &entry)))
        })?;
        if let Some(admitted) = placed {
            return Ok(admitted);
        }
        // A backfilled gap event is judged at its gap, as the stitched
        // timeline judges it: both sides must be readable.
        if self
            .rooms
            .gap_anchor_of(&self.room_id, event_id)?
            .is_some_and(|anchor| {
                self.scope.admits(anchor.saturating_sub(1)) && self.scope.admits(anchor)
            })
        {
            return Ok(true);
        }
        // Outside the timeline, or in a gap the caller may not read: only
        // the state the scope shows wherever it sits.
        if matches!(self.scope, ReadScope::UpTo(_)) {
            return Ok(false);
        }
        let event = match self.rooms.read_event(&self.room_id, &id) {
            Ok(event) => event,
            Err(RoomError::MissingBody(_)) => return Ok(false),
            Err(error) => return Err(error),
        };
        let (Some(kind), Some(state_key)) = (event["type"].as_str(), event["state_key"].as_str())
        else {
            return Ok(false);
        };
        let key = StateKey::new(kind, state_key);
        self.rooms.with_room_read(&self.room_id, |_, log| {
            Ok(self.scope.admits_state(log, &key, event_id))
        })
    }

    /// Of `events`, the ones this caller may see, for the reads that
    /// gather events by something other than position: relations and
    /// thread roots. An event with no `event_id` is dropped.
    ///
    /// # Errors
    ///
    /// As [`Self::admits_event`].
    pub fn retain_visible(&self, events: Vec<Value>) -> Result<Vec<Value>, RoomError> {
        if self.scope == ReadScope::Whole {
            return Ok(events);
        }
        let mut out = Vec::with_capacity(events.len());
        for event in events {
            let admitted = match event["event_id"].as_str() {
                Some(id) => self.admits_event(id)?,
                None => false,
            };
            if admitted {
                out.push(event);
            }
        }
        Ok(out)
    }

    /// One event, or `None` when it is outside what this caller may see.
    ///
    /// Absent rather than forbidden on purpose: refusing would confirm
    /// that something is there, which is the disclosure the scope exists
    /// to prevent.
    ///
    /// # Errors
    ///
    /// Returns [`RoomError`] if the room is unknown or the log cannot be
    /// read.
    pub fn event(&self, event_id: &str) -> Result<Option<Value>, RoomError> {
        if !self.admits_event(event_id)? {
            return Ok(None);
        }
        let event = self.rooms.event(&self.room_id, event_id)?;
        let mut event = self
            .rooms
            .prune_erased_event(&self.user_id, &self.room_id, event)?;
        self.rooms
            .mark_sticky_events(&self.room_id, std::slice::from_mut(&mut event))?;
        Ok(Some(event))
    }
}
