//! Durable storage for the Spindle linear log.
//!
//! Kept in its own crate so `spindle-core` stays free of a storage dependency,
//! per ADR 0002: the linear log and the state trie are the parts that are
//! actually ours, and they remain independently testable and benchmarkable.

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

pub mod backup;
pub mod cache_size;
pub mod codec;
pub mod disk_guard;
pub mod gc;
pub mod log_reader;
pub mod maintain;
pub mod migrate;
pub mod position_index;
pub mod snapshots;
pub mod stats;
pub mod verify;

pub mod error;
pub mod fjall_store;
mod group_commit;
pub mod interface;
mod journal_sync;
pub mod room;

pub use crate::disk_guard::DiskPressure;
pub use crate::error::StoreError;
pub use crate::fjall_store::{
    Fault, FjallCheckpoint, FjallStore, PeriodicSync, RunWait, SchemaMarker, encode_intern_rows,
};
pub use crate::interface::{BatchOp, Durability, ReadView, Record, RowVisitor, Store};
pub use crate::room::{RestoreProfile, RoomStore};
