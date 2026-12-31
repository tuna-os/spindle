//! Syncing the engine's journal without holding up its writers.

use std::fs::File;
use std::io::Read;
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
/// what it must know from the directory: the journal is `N.jnl`, and the
/// highest `N` is the newest. That alone does not say the engine writes to
/// it, because a rotation creates the file first and moves to it after, and
/// one that fails in between never does. So this syncs a journal only once
/// it has content. Only the engine writes there, it syncs the old journal
/// before it creates the new one, and it never goes back, so content in the
/// newest journal means every earlier write is either in it or on disk.
/// Until then, and whenever this cannot find or open a journal, it says it
/// synced nothing and the caller uses the engine's own sync.
/// `the_synced_file_holds_the_last_write` fails if an upgrade of fjall
/// changes the names.
///
/// [`GroupCommit`]: crate::group_commit::GroupCommit
pub(crate) struct JournalSync {
    dir: PathBuf,
    current: Mutex<Current>,
    /// Called where each sync would reach the disk, for tests that need a
    /// slow one. Never set in a server.
    pub(crate) before: OnceLock<Box<dyn Fn() + Send + Sync>>,
}

#[derive(Default)]
struct Current {
    /// The journal synced last. Kept open because the kernel reports a
    /// failed write-back once to each open handle: a handle opened after
    /// the failure was reported elsewhere would not hear of it.
    held: Option<(u64, File)>,
    /// Whether a sync has failed. It stays so: after a failed sync the
    /// kernel may drop the pages and report success next time, for bytes
    /// that never reached the disk.
    failed: bool,
    /// Makes the next sync fail, for tests.
    #[cfg(test)]
    fail_next: bool,
}

impl JournalSync {
    pub(crate) fn new(dir: PathBuf) -> Self {
        Self {
            dir,
            current: Mutex::new(Current::default()),
            before: OnceLock::new(),
        }
    }

    /// Sync what has been written to the journal so far. `false` if this
    /// synced nothing, and the engine must.
    ///
    /// An error is final: this never reports success again, because no
    /// later sync can vouch for the bytes the failed one was for.
    ///
    /// The directory is read every time. Asking only whether the next
    /// number exists would miss two rotations between two syncs, because
    /// the engine deletes a journal it no longer needs.
    pub(crate) fn sync(&self) -> std::io::Result<bool> {
        if let Some(before) = self.before.get() {
            before();
        }
        let mut current = self.current.lock().unwrap_or_else(PoisonError::into_inner);
        if current.failed {
            return Err(std::io::Error::other("an earlier journal sync failed"));
        }
        let Ok(Some(newest)) = newest_journal(&self.dir) else {
            return Ok(false);
        };
        if current.held.as_ref().is_none_or(|(id, _)| *id != newest) {
            let Some(file) = open_written(&self.dir.join(format!("{newest}.jnl"))) else {
                return Ok(false);
            };
            current.held = Some((newest, file));
        }
        let Some((_, file)) = current.held.as_ref() else {
            return Ok(false);
        };
        let synced = file.sync_data();
        #[cfg(test)]
        let synced = if std::mem::take(&mut current.fail_next) {
            Err(std::io::Error::other("injected"))
        } else {
            synced
        };
        current.failed = synced.is_err();
        synced.map(|()| true)
    }

    /// Make the next sync through this module's own handle fail.
    #[cfg(test)]
    pub(crate) fn fail_next(&self) {
        self.current.lock().unwrap().fail_next = true;
    }
}

/// Open the journal at `path` if the engine has written to it. It is created
/// full of zeros, and every batch starts with a tag that is not zero.
fn open_written(path: &Path) -> Option<File> {
    // `write` too: some systems refuse to sync a handle that could not
    // have written.
    let mut file = File::options().read(true).write(true).open(path).ok()?;
    let mut first = [0];
    file.read_exact(&mut first).ok()?;
    (first != [0]).then_some(file)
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
                journal.current.lock().unwrap().held.as_ref().map(|h| h.0),
                Some(id)
            );
        };
        std::fs::write(dir.path().join("9.jnl"), b"\x01").unwrap();
        std::fs::write(dir.path().join("lock"), b"").unwrap();
        held(9);
        std::fs::write(dir.path().join("10.jnl"), b"\x01").unwrap();
        held(10);
        std::fs::write(dir.path().join("12.jnl"), b"\x01").unwrap();
        std::fs::remove_file(dir.path().join("9.jnl")).unwrap();
        std::fs::remove_file(dir.path().join("10.jnl")).unwrap();
        held(12);
    }

    /// A rotation creates the new journal, full of zeros, before it moves to
    /// it, and may fail in between. Writes then still go to the old one, so
    /// syncing the new one would vouch for bytes it does not hold.
    #[test]
    fn a_journal_nothing_was_written_to_is_left_to_the_engine() {
        let dir = tempfile::tempdir().unwrap();
        let journal = JournalSync::new(dir.path().to_path_buf());
        let new = dir.path().join("2.jnl");
        std::fs::write(dir.path().join("1.jnl"), b"\x01").unwrap();
        assert!(journal.sync().unwrap());
        for unused in [&[][..], &[0; 64]] {
            std::fs::write(&new, unused).unwrap();
            assert!(!journal.sync().unwrap(), "2.jnl is not in use yet");
        }
        std::fs::write(&new, b"\x01").unwrap();
        assert!(journal.sync().unwrap());
    }

    /// The same against the engine, which goes on writing to its own journal
    /// when a newer one it never used is lying there.
    #[test]
    fn a_failed_rotation_does_not_stop_a_write_from_being_synced() {
        let dir = tempfile::tempdir().unwrap();
        let store = FjallStore::open(dir.path()).unwrap();
        store.put(b"key", b"before").unwrap();
        let newest = newest_journal(dir.path()).unwrap().unwrap();
        std::fs::write(dir.path().join(format!("{}.jnl", newest + 1)), [0; 64]).unwrap();
        store
            .commit_deferred(&[(b"key".to_vec(), b"after-the-failure".to_vec())])
            .unwrap();
        assert!(holds(
            &dir.path().join(format!("{newest}.jnl")),
            b"after-the-failure"
        ));
        assert!(!store.own_journal_sync().unwrap(), "the engine must sync");
        store.sync(Durability::Group).unwrap();
    }

    /// After a failed sync the kernel can report success for bytes it
    /// dropped. So nothing is acknowledged after one: not the write that led
    /// it, not one that waited beside it, not a later one, and not because
    /// the engine's own sync would say yes.
    #[test]
    fn nothing_is_acknowledged_after_a_failed_sync() {
        let dir = tempfile::tempdir().unwrap();
        let store = FjallStore::open(dir.path()).unwrap();
        store.put(b"key", b"before").unwrap();
        store.sync(Durability::Group).unwrap();
        store.fail_next_own_sync();
        std::thread::scope(|scope| {
            let writers: Vec<_> = (0..8)
                .map(|_| {
                    scope.spawn(|| {
                        store.commit_deferred(&[(b"key".to_vec(), b"lost".to_vec())])?;
                        store.sync(Durability::Group)
                    })
                })
                .collect();
            for writer in writers {
                assert!(writer.join().unwrap().is_err(), "acknowledged a lost write");
            }
        });
        assert!(!store.accepts_writes());
        assert!(store.sync(Durability::Group).is_err());
    }
}
