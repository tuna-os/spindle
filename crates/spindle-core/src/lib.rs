//! Executable core invariants for the Spindle homeserver.
//!
//! The storage order is linear even when the federation projection temporarily
//! forks. Those are deliberately separate concepts: [`RoomLog`] assigns one
//! monotonic [`LinearIndex`] to every accepted event, while retaining the real
//! signed `prev_events` graph required by Matrix federation.

// The parse-path lints #266 asks for on "the storage and event-parsing
// crates specifically". A homeserver that panics on a malformed PDU or a
// corrupt row is a remote denial of service, and the parse path is exactly
// where an index is tempting. `not(test)` because a Cargo `[lints]` table
// applies per crate rather than per target, and a unit test that cannot
// `unwrap` is a test nobody writes; integration tests are their own crates
// and never inherit this. Declared here rather than in `[lints]` for the
// same reason -- a lint table cannot say "except in tests".
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic
    )
)]

pub mod keys;
mod log;
mod pdu;
mod state;
pub mod state_table;
pub mod version;

pub use log::{
    AppendError, ChainCheckpoint, ChainHash, DEFAULT_INDEX_WINDOW, DEFAULT_RESIDENT_WINDOW,
    EventId, EventInput, FilledEntry, FilledSidelined, FilledStates, ForkWindow, ForkWindowError,
    LinearIndex, LogEntries, LogEntry, LogReader, LogRestore, MAX_AUTHORED_PREV_EVENTS, NodeLoader,
    PeriodicChainCheckpoint, RestoreError, RestoredEntry, RestoredLog, RoomLog, RuntimeRestoredLog,
    Sideline, SidelinedEntry, StateResolver, Strict, Truncation,
};
pub use pdu::{Pdu, PduError};
pub use state::{
    CONTENT_DIGEST_VERSION, EventType, MigrationStateVerifier, RehydrateError, StateKey, StateRoot,
    StateSnapshot, VerifiedNodeCache, rehydrate_v2, rehydrate_v2_incremental,
    rehydrate_v2_with_addresses, stored_node_children, v2_node_addresses,
};
pub use state_table::{AllocRecord, MemStateKeyTable, StateKeyTable};
pub use version::{STATE_DAG_V12, VersionError, is_state_dag, rules_of};
