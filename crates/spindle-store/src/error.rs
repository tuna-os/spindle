//! [`StoreError`].

use crate::codec::CodecError;
use crate::fjall_store::SchemaMarker;
use spindle_core::RestoreError;

/// A storage failure.
#[derive(Debug)]
pub enum StoreError {
    /// The backend failed.
    Backend(String),
    /// A record could not be read.
    Codec(CodecError),
    /// Records could not be replayed into a log.
    Restore(RestoreError),
    /// The store was written under a schema this binary does not speak.
    ///
    /// Refusing is the point: the alternative is scanning a prefix that holds
    /// nothing and reporting an empty store.
    UnsupportedSchema {
        found: SchemaMarker,
        supported: SchemaMarker,
    },
    /// The entry's materialized state is no longer held in memory.
    ///
    /// Only [`RoomStore::save`] can raise this, and only for a room long enough
    /// to have evicted state it is being asked to rewrite wholesale. Use
    /// [`RoomStore::commit_entry`] per append instead, which is the serving
    /// path and never needs more than the entry it is writing.
    StateNotResident { li: i64 },
    /// The log was built against a different intern table than this store.
    ///
    /// Persisting it would write nodes whose ids name the log's numbering
    /// into a keyspace numbered by the store's: same ids, different pairs,
    /// and whichever row lands last wins while the other state silently
    /// loses slots. Refusing is the whole fix -- build the log against
    /// [`ReadView::key_table`] of the store it will be saved to, or rebase
    /// it with [`StateSnapshot::with_table`] at the handoff.
    ForeignStateTable,
    /// The key is empty or longer than the engine can hold, so the write was
    /// refused before it reached the journal.
    ///
    /// A verdict on one key and not on the store: nothing latched, and the
    /// next write is unaffected.
    KeyLength { len: usize },
    /// The disk holding the store is under the free-space floor the
    /// disk-pressure guard was set with (#891), so the write was
    /// refused before it reached the journal.
    ///
    /// Deliberately not the engine's refusal: nothing failed and
    /// nothing latched, so this is not the state
    /// [`Store::accepts_writes`] reports. Freeing space is the whole
    /// remedy, and the next write after it succeeds in this process.
    DiskPressure {
        /// Free bytes the guard's measurement found.
        free_bytes: u64,
        /// The floor the measurement was under.
        floor_bytes: u64,
    },
}

impl From<fjall::Error> for StoreError {
    fn from(error: fjall::Error) -> Self {
        Self::Backend(error.to_string())
    }
}

impl From<CodecError> for StoreError {
    fn from(error: CodecError) -> Self {
        Self::Codec(error)
    }
}

impl From<RestoreError> for StoreError {
    fn from(error: RestoreError) -> Self {
        Self::Restore(error)
    }
}

impl std::fmt::Display for StoreError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Backend(message) => write!(formatter, "storage backend failed: {message}"),
            Self::Codec(error) => write!(formatter, "unreadable record: {error:?}"),
            Self::Restore(error) => write!(formatter, "could not replay log: {error:?}"),
            // All three versions, not two. A `content_digest`-only
            // mismatch printed through the old two-field message showed the
            // operator two identical-looking version pairs and no reason for
            // the refusal -- and that field is the one whose mismatch is
            // hardest to diagnose from anywhere else (#78).
            //
            // The remedy is named here rather than left to the reader: this
            // string is the entire interface between a store that will not
            // open and the person who has to decide what to do about it.
            Self::UnsupportedSchema { found, supported } => {
                write!(
                    formatter,
                    "store was written at key schema {}/record {}/digest {}, \
                     this binary speaks {}/{}/{}",
                    found.key_schema,
                    found.record,
                    found.content_digest,
                    supported.key_schema,
                    supported.record,
                    supported.content_digest,
                )?;
                // A digest change moves every content address, and nothing
                // rewrites those in place: the remedy is a different one and
                // saying `spindle migrate` would send the operator somewhere
                // that cannot help.
                if found.content_digest == supported.content_digest {
                    write!(
                        formatter,
                        "; run `spindle migrate <config>` to move the store \
                         forward, after taking a backup"
                    )
                } else {
                    write!(
                        formatter,
                        "; content addresses are derived differently under \
                         digest {}, and there is no in-place migration for \
                         that: keep this store for a binary of its own \
                         version, and start a new one",
                        supported.content_digest
                    )
                }
            }
            Self::StateNotResident { li } => write!(
                formatter,
                "state for li {li} has been evicted; use commit_entry per append"
            ),
            Self::ForeignStateTable => write!(
                formatter,
                "log was built against another store's intern table; save it to its own store"
            ),
            Self::KeyLength { len } => write!(
                formatter,
                "a key of {len} bytes cannot be stored: the engine holds 1 to 65535"
            ),
            Self::DiskPressure {
                free_bytes,
                floor_bytes,
            } => write!(
                formatter,
                "the disk holding the store has {free_bytes} bytes free, under the \
                 {floor_bytes}-byte floor of the disk-pressure guard: the write was \
                 refused before it reached the journal; free space on that disk (or \
                 lower [storage] disk_refuse_free_bytes) and writes resume; reads \
                 are unaffected"
            ),
        }
    }
}

impl std::error::Error for StoreError {}
