//! Syncing the engine's journal without holding up its writers.

use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock, PoisonError};

/// Syncs the journal through a file handle of its own.
///
/// `Database::persist` holds the journal's writer lock for the whole
/// `fdatasync`, so every write in the server waits for the disk behind it.
/// That also defeats the group commit built on top: [`GroupCommit`] shares
/// one sync between the writers that arrive while another is running, and
/// under that lock nothing can arrive. A sync needs no such lock. It covers
/// the bytes already written to the file, whichever handle wrote them, and
/// a caller has written its own before it asks.
///
/// fjall offers no such call and keeps its handle private, so this reads
/// the one thing it must know from the directory: the journal is `N.jnl`,
/// and the highest `N` is the one being written. A lower one was synced by
/// the engine before it created the next. `the_synced_file_holds_the_last_write`
/// fails if an upgrade of fjall changes that, and a directory with no
/// journal in it falls back to the engine's own sync.
///
/// [`GroupCommit`]: crate::group_commit::GroupCommit
pub(crate) struct JournalSync {
    dir: PathBuf,
    /// The journal synced last. Kept open because the kernel reports a
    /// failed write-back once to each open handle: a handle opened after
    /// the failure was reported elsewhere would not hear of it.
    current: Mutex<Option<(u64, File)>>,
    /// Called before each sync, for tests that need a slow disk.
    pub(crate) before: OnceLock<Box<dyn Fn() + Send + Sync>>,
}

impl JournalSync {
    pub(crate) fn new(dir: PathBuf) -> Self {
        Self {
            dir,
            current: Mutex::new(None),
            before: OnceLock::new(),
        }
    }

    /// Sync what has been written to the journal so far. `false` if this
    /// found no journal, and so synced nothing.
    ///
    /// The directory is read every time. Asking only whether the next
    /// number exists would miss two rotations between two syncs, because
    /// the engine deletes a journal it no longer needs.
    pub(crate) fn sync(&self) -> std::io::Result<bool> {
        if let Some(before) = self.before.get() {
            before();
        }
        let mut current = self.current.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(newest) = newest_journal(&self.dir)? else {
            return Ok(false);
        };
        if current.as_ref().is_none_or(|(id, _)| *id != newest) {
            // `write`, not `read`: some systems refuse to sync a handle
            // that could not have written.
            let file = File::options()
                .write(true)
                .open(self.dir.join(format!("{newest}.jnl")))?;
            if let Some((_, previous)) = current.replace((newest, file)) {
                // Synced by the engine when it moved on. Again here, once,
                // so that a rotation that failed between creating the new
                // file and using it does not leave a write uncovered.
                previous.sync_data()?;
            }
        }
        if let Some((_, file)) = current.as_ref() {
            file.sync_data()?;
        }
        Ok(true)
    }
}

/// The number of the journal being written: the highest `N` of the `N.jnl`
/// in `dir`.
fn newest_journal(dir: &Path) -> std::io::Result<Option<u64>> {
    let mut newest = None;
    for entry in std::fs::read_dir(dir)? {
        let id = entry?
            .file_name()
            .to_str()
            .and_then(|name| name.strip_suffix(".jnl"))
            .and_then(|id| id.parse::<u64>().ok());
        newest = newest.max(id);
    }
    Ok(newest)
}

#[cfg(test)]
mod tests {
    use super::{JournalSync, newest_journal};
    use crate::{Durability, FjallStore, Store};

    fn holds(file: &std::path::Path, needle: &[u8]) -> bool {
        std::fs::read(file)
            .unwrap()
            .windows(needle.len())
            .any(|window| window == needle)
    }

    /// What this module takes on trust from fjall: a finished write is in
    /// the highest-numbered journal, before and after a reopen.
    #[test]
    fn the_synced_file_holds_the_last_write() {
        let dir = tempfile::tempdir().unwrap();
        for marker in [b"marker-first-open", b"marker-after-open"] {
            let store = FjallStore::open(dir.path()).unwrap();
            store
                .commit_deferred(&[(b"key".to_vec(), marker.to_vec())])
                .unwrap();
            let newest = newest_journal(dir.path()).unwrap().expect("a journal");
            assert!(
                holds(&dir.path().join(format!("{newest}.jnl")), marker),
                "the write must be in {newest}.jnl, the file a sync covers"
            );
            store.sync(Durability::Group).unwrap();
        }
    }

    /// Numbers, not names: `10.jnl` is newer than `9.jnl`. And a rotation,
    /// or several at once with the old files gone, moves the handle on.
    #[test]
    fn a_sync_follows_the_journal_over_rotations() {
        let dir = tempfile::tempdir().unwrap();
        let journal = JournalSync::new(dir.path().to_path_buf());
        assert!(!journal.sync().unwrap(), "no journal, nothing synced");

        let held = |id: u64| {
            assert!(journal.sync().unwrap());
            assert_eq!(
                journal.current.lock().unwrap().as_ref().map(|held| held.0),
                Some(id)
            );
        };
        std::fs::write(dir.path().join("9.jnl"), b"").unwrap();
        std::fs::write(dir.path().join("lock"), b"").unwrap();
        held(9);
        std::fs::write(dir.path().join("10.jnl"), b"").unwrap();
        held(10);
        std::fs::write(dir.path().join("12.jnl"), b"").unwrap();
        std::fs::remove_file(dir.path().join("9.jnl")).unwrap();
        std::fs::remove_file(dir.path().join("10.jnl")).unwrap();
        held(12);
    }
}
