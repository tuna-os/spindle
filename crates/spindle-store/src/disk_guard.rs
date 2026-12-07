//! The disk-pressure guard (#891): refuse a write *before* it reaches
//! the journal when the disk holding the store is nearly full.
//!
//! The failure this prevents is the one in [`crate`]'s disk-full
//! drill: a write that meets `ENOSPC` part way through the journal
//! poisons the engine, and from then on every write is refused until
//! the process restarts. A store that watches its own free space can
//! stop earlier and softer: below a warning level it reports the
//! pressure and writes go on; below a refusal level a write is turned
//! away whole, with the space it found named in the error, and nothing
//! is latched -- free space is the whole remedy, and the next write
//! after it arrives succeeds in the same process.
//!
//! The guard covers the writes that add rows: `put`, `delete` (a
//! tombstone is a row) and the batch commits. It does not cover the
//! operations that give space back or move it around -- a memtable
//! rotation, a compaction -- because refusing those would bar the way
//! out. Reads are never refused: a full disk is a write outage, not a
//! read one.
//!
//! The measurement is the filesystem's own free space for an
//! unprivileged caller (`statvfs` `f_bavail`), taken on the store's
//! directory, once per guarded write. That is one syscall against the
//! journal write and the fsync the commit is already paying, and it
//! keeps the reading honest: a cache could sit stale across the exact
//! moment the disk fills, which is the moment the guard exists for.
//! A reading that cannot be taken -- a platform without `statvfs`, a
//! failed call -- is no reading, and no reading refuses nothing: the
//! guard declines to guess a store out of service.

use std::path::Path;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};

use crate::StoreError;

/// How much room the disk holding the store has, against the guard's
/// two levels.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DiskPressure {
    /// Free space is above the warning level. Also the answer when the
    /// guard is off, and when free space cannot be measured: neither
    /// state is pressure the guard can act on.
    Ok,
    /// Free space is below the warning level. Writes continue; the
    /// level exists so an operator hears about the disk before the
    /// refusal level makes it urgent.
    Low {
        /// Free bytes the measurement found.
        free_bytes: u64,
    },
    /// Free space is below the refusal level. Writes are refused until
    /// space is freed.
    Refusing {
        /// Free bytes the measurement found.
        free_bytes: u64,
    },
}

const LEVEL_OK: u8 = 0;
const LEVEL_LOW: u8 = 1;
const LEVEL_REFUSING: u8 = 2;

impl DiskPressure {
    fn to_bits(self) -> u8 {
        match self {
            Self::Ok => LEVEL_OK,
            Self::Low { .. } => LEVEL_LOW,
            Self::Refusing { .. } => LEVEL_REFUSING,
        }
    }

    fn from_bits(bits: u8, free_bytes: u64) -> Self {
        match bits {
            LEVEL_LOW => Self::Low { free_bytes },
            LEVEL_REFUSING => Self::Refusing { free_bytes },
            _ => Self::Ok,
        }
    }
}

/// The level a free-space reading falls into.
///
/// A level of zero turns that level off: a refusal level of zero never
/// refuses, a warning level of zero never warns. "Below" is strict --
/// free space exactly at a level has not crossed it. No reading is
/// [`DiskPressure::Ok`]: see the module docs.
#[must_use]
pub(crate) fn pressure_for(free: Option<u64>, warn_below: u64, refuse_below: u64) -> DiskPressure {
    let Some(free) = free else {
        return DiskPressure::Ok;
    };
    if refuse_below > 0 && free < refuse_below {
        return DiskPressure::Refusing { free_bytes: free };
    }
    if warn_below > 0 && free < warn_below {
        return DiskPressure::Low { free_bytes: free };
    }
    DiskPressure::Ok
}

/// Free bytes on the filesystem holding `path`, as an unprivileged
/// caller may use them: `f_bavail`, not `f_bfree`, because the blocks
/// a filesystem holds back for root are not space a write from this
/// process can spend. Through `rustix`'s safe wrapper: the raw call
/// needs an unsafe block, and this workspace forbids unsafe code.
#[cfg(unix)]
pub(crate) fn free_bytes(path: &Path) -> Option<u64> {
    let stat = rustix::fs::statvfs(path).ok()?;
    Some(stat.f_bavail.saturating_mul(stat.f_frsize))
}

/// No `statvfs`, no measurement. The guard treats it as no reading and
/// refuses nothing, rather than refusing everything on a platform it
/// cannot see.
#[cfg(not(unix))]
pub(crate) fn free_bytes(_path: &Path) -> Option<u64> {
    None
}

/// The guard's levels and its last reading, held by the store.
///
/// The levels are atomics set once after open, like the configured
/// durability, because a write reads them on the serving path and must
/// not wait on a lock for them. The last reading is kept so the level
/// can be reported without measuring again: a poll that measured would
/// answer for its own moment, not for the writes it is asking about.
#[derive(Debug, Default)]
pub(crate) struct DiskGuard {
    /// Free bytes below which pressure is [`DiskPressure::Low`].
    warn_below: AtomicU64,
    /// Free bytes below which a write is refused.
    refuse_below: AtomicU64,
    /// The level of the last measurement, as [`DiskPressure::to_bits`].
    level: AtomicU8,
    /// Free bytes at the last measurement. Meaningless while the level
    /// is [`LEVEL_OK`] beyond "enough", and unread in that state.
    free: AtomicU64,
}

impl DiskGuard {
    /// Set the two levels. Zero turns a level off. Called once after
    /// open by the server; a store nobody calls this on has both at
    /// zero and is unguarded.
    pub(crate) fn set_levels(&self, warn_below: u64, refuse_below: u64) {
        self.warn_below.store(warn_below, Ordering::Release);
        self.refuse_below.store(refuse_below, Ordering::Release);
    }

    /// The pressure of the last measurement, without measuring again.
    pub(crate) fn pressure(&self) -> DiskPressure {
        DiskPressure::from_bits(
            self.level.load(Ordering::Acquire),
            self.free.load(Ordering::Acquire),
        )
    }

    /// Measure the disk at `path`, record the reading, and return the
    /// pressure it puts the store under.
    pub(crate) fn measure(&self, path: &Path) -> DiskPressure {
        let pressure = pressure_for(
            free_bytes(path),
            self.warn_below.load(Ordering::Acquire),
            self.refuse_below.load(Ordering::Acquire),
        );
        if let DiskPressure::Low { free_bytes } | DiskPressure::Refusing { free_bytes } = pressure {
            self.free.store(free_bytes, Ordering::Release);
        }
        self.level.store(pressure.to_bits(), Ordering::Release);
        pressure
    }

    /// Measure, and refuse the write that asked when the reading is
    /// under the refusal level.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::DiskPressure`] when free space is below
    /// the refusal level. Nothing is journalled and nothing latches:
    /// the refusal is recomputed from the disk on the next write.
    pub(crate) fn check(&self, path: &Path) -> Result<(), StoreError> {
        // Both levels off is the unguarded store: skip the syscall the
        // levels exist to gate, so an offline command or a test pays
        // nothing for a guard nobody configured.
        if self.warn_below.load(Ordering::Acquire) == 0
            && self.refuse_below.load(Ordering::Acquire) == 0
        {
            return Ok(());
        }
        match self.measure(path) {
            DiskPressure::Refusing { free_bytes } => Err(StoreError::DiskPressure {
                free_bytes,
                floor_bytes: self.refuse_below.load(Ordering::Acquire),
            }),
            DiskPressure::Ok | DiskPressure::Low { .. } => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{DiskPressure, pressure_for};

    const GIB: u64 = 1024 * 1024 * 1024;

    #[test]
    fn room_is_ok() {
        assert_eq!(
            pressure_for(Some(100 * GIB), 5 * GIB, 2 * GIB),
            DiskPressure::Ok
        );
    }

    #[test]
    fn between_the_levels_is_low() {
        assert_eq!(
            pressure_for(Some(3 * GIB), 5 * GIB, 2 * GIB),
            DiskPressure::Low {
                free_bytes: 3 * GIB
            },
        );
    }

    #[test]
    fn under_the_floor_refuses() {
        assert_eq!(
            pressure_for(Some(GIB), 5 * GIB, 2 * GIB),
            DiskPressure::Refusing { free_bytes: GIB },
        );
    }

    #[test]
    fn exactly_at_a_level_has_not_crossed_it() {
        assert_eq!(
            pressure_for(Some(5 * GIB), 5 * GIB, 2 * GIB),
            DiskPressure::Ok
        );
        assert_eq!(
            pressure_for(Some(2 * GIB), 5 * GIB, 2 * GIB),
            DiskPressure::Low {
                free_bytes: 2 * GIB
            },
        );
    }

    #[test]
    fn a_zero_level_is_off() {
        // No refusal level: an empty disk warns and writes.
        assert_eq!(
            pressure_for(Some(0), 5 * GIB, 0),
            DiskPressure::Low { free_bytes: 0 },
        );
        // Neither level: an empty disk is not the guard's business.
        assert_eq!(pressure_for(Some(0), 0, 0), DiskPressure::Ok);
    }

    #[test]
    fn no_reading_refuses_nothing() {
        assert_eq!(pressure_for(None, 5 * GIB, 2 * GIB), DiskPressure::Ok);
    }

    #[test]
    fn the_real_filesystem_answers() {
        // The measurement itself, against the directory this test runs
        // in: some free space, short of every byte there is.
        let free = super::free_bytes(std::path::Path::new("."));
        assert!(
            matches!(free, Some(bytes) if bytes > 0),
            "a unix test host reports its free space, got {free:?}",
        );
    }
}
