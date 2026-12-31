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
    /// Told, once each sync has succeeded, which journal it was for and what
    /// that held when the sync began: all that a power cut then must spare.
    /// `None` when the sync was left to the engine.
    #[cfg(test)]
    spared: OnceLock<Told>,
}

/// Hears what a sync spared: [`JournalSync::spared`].
#[cfg(test)]
type Told = Box<dyn Fn(Option<(u64, Vec<u8>)>) + Send + Sync>;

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
            #[cfg(test)]
            spared: OnceLock::new(),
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
        let synced = self.sync_newest();
        #[cfg(test)]
        if let (Ok(false), Some(spared)) = (&synced, self.spared.get()) {
            spared(None);
        }
        synced
    }

    fn sync_newest(&self) -> std::io::Result<bool> {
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
        #[cfg(test)]
        let written = self.spared.get().map(|_| read_whole(file));
        let synced = file.sync_data();
        #[cfg(test)]
        let synced = if std::mem::take(&mut current.fail_next) {
            Err(std::io::Error::other("injected"))
        } else {
            synced
        };
        current.failed = synced.is_err();
        #[cfg(test)]
        if let (Ok(()), Some(spared), Some((id, _))) =
            (&synced, self.spared.get(), current.held.as_ref())
        {
            spared(written.map(|written| (*id, written)));
        }
        synced.map(|()| true)
    }

    #[cfg(test)]
    pub(crate) fn spared(&self, told: impl Fn(Option<(u64, Vec<u8>)>) + Send + Sync + 'static) {
        let _ = self.spared.set(Box::new(told));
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

/// What `file` holds, through this very handle: the one a sync is asked of.
#[cfg(test)]
fn read_whole(mut file: &File) -> Vec<u8> {
    use std::io::{Seek, SeekFrom};
    let mut bytes = Vec::new();
    file.seek(SeekFrom::Start(0)).unwrap();
    file.read_to_end(&mut bytes).unwrap();
    bytes
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};

    use super::{JournalSync, newest_journal};
    use crate::{Durability, FjallStore, ReadView, Store};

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

    /// Every journal in `dir`, whole.
    fn journals(dir: &std::path::Path) -> BTreeMap<u64, Vec<u8>> {
        std::fs::read_dir(dir)
            .unwrap()
            .filter_map(|entry| {
                let path = entry.unwrap().path();
                let name = path.file_name()?.to_str()?;
                let id = name.strip_suffix(".jnl")?.parse().ok()?;
                // Gone if the engine was done with it meanwhile.
                Some((id, std::fs::read(&path).ok()?))
            })
            .collect()
    }

    fn copy_all(from: &std::path::Path, to: &std::path::Path) {
        std::fs::create_dir_all(to).unwrap();
        for entry in std::fs::read_dir(from).unwrap() {
            let entry = entry.unwrap();
            let target = to.join(entry.file_name());
            if entry.file_type().unwrap().is_dir() {
                copy_all(&entry.path(), &target);
            } else {
                std::fs::copy(entry.path(), target).unwrap();
            }
        }
    }

    /// The power goes while eight threads write and the journal rotates.
    /// Whatever a caller was told is durable is there after a restart.
    ///
    /// The disk after the cut is built from the least it can hold: of the
    /// newest journal, only what was in the file each sync was asked of when
    /// that sync began. Older journals are kept whole, which is the engine's
    /// own promise: it syncs one before it starts the next.
    #[test]
    fn what_was_acknowledged_survives_a_power_cut() {
        const WRITERS: u64 = 8;
        const EACH: u64 = 40;
        let live = tempfile::tempdir().unwrap();
        let store = FjallStore::open(live.path()).unwrap();
        let first = newest_journal(live.path()).unwrap().unwrap();
        // The engine leaves a journal behind at the first flush after 64 MB,
        // so it is given that much before the writers start.
        let mut noise = 1_u64;
        for n in 0..63_u64 {
            let filler: Vec<u8> = std::iter::repeat_with(|| {
                noise ^= noise << 13;
                noise ^= noise >> 7;
                noise ^= noise << 17;
                noise.to_le_bytes()
            })
            .take(1 << 17)
            .flatten()
            .collect();
            store
                .commit_deferred(&[(n.to_be_bytes().to_vec(), filler)])
                .unwrap();
        }
        let spared: Arc<Mutex<BTreeMap<u64, Vec<u8>>>> = Arc::default();
        store.spared_by_each_sync({
            let spared = Arc::clone(&spared);
            let dir = live.path().to_path_buf();
            move |synced| {
                let mut spared = spared.lock().unwrap();
                match synced {
                    Some((id, written)) => {
                        spared.insert(id, written);
                    }
                    // The engine syncs the journal that it writes to.
                    None => spared.extend(journals(&dir)),
                }
            }
        });
        let acknowledged: Mutex<BTreeSet<[u8; 16]>> = Mutex::default();
        let written = AtomicU64::new(0);
        let key = |writer: u64, n: u64| {
            let mut key = [0; 16];
            key[..8].copy_from_slice(&writer.to_be_bytes());
            key[8..].copy_from_slice(&n.to_be_bytes());
            key
        };
        std::thread::scope(|scope| {
            for writer in 0..WRITERS {
                let (store, acknowledged, written) = (&store, &acknowledged, &written);
                scope.spawn(move || {
                    for n in 0..EACH {
                        let key = key(writer, n);
                        store
                            .commit_deferred(&[(key.to_vec(), vec![7; 1 << 14])])
                            .unwrap();
                        written.fetch_add(1, Ordering::Relaxed);
                        store.sync(Durability::Group).unwrap();
                        acknowledged.lock().unwrap().insert(key);
                    }
                });
            }
            // Once, and early: this also writes every row so far to a
            // segment, which a cut does not touch.
            while written.load(Ordering::Relaxed) < WRITERS * EACH / 4 {
                std::thread::yield_now();
            }
            store.rotate_journal();
        });
        // Written and never synced, so nobody was told of it.
        for writer in 0..WRITERS {
            let key = key(writer, 1_000);
            store
                .commit_deferred(&[(key.to_vec(), vec![7; 1 << 14])])
                .unwrap();
        }

        let after = tempfile::tempdir().unwrap();
        copy_all(live.path(), after.path());
        let newest = newest_journal(live.path()).unwrap().unwrap();
        assert!(newest > first, "the journal never rotated");
        let spared = spared.lock().unwrap();
        let kept = spared.get(&newest).cloned().unwrap_or_default();
        let path = after.path().join(format!("{newest}.jnl"));
        let mut bytes = vec![0; std::fs::metadata(&path).unwrap().len().try_into().unwrap()];
        bytes[..kept.len()].copy_from_slice(&kept);
        std::fs::write(&path, bytes).unwrap();

        let restarted = FjallStore::open(after.path()).unwrap();
        for key in acknowledged.lock().unwrap().iter() {
            assert!(
                restarted.get(key).unwrap().is_some(),
                "an acknowledged write is gone: {key:?}"
            );
        }
        let lost = (0..WRITERS)
            .filter(|writer| restarted.get(&key(*writer, 1_000)).unwrap().is_none())
            .count();
        assert!(lost > 0, "the cut took nothing, so it was no cut");
    }
}
