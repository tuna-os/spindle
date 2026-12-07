//! Retention for the pre-upgrade copies of the store (#891).
//!
//! An operator who upgrades copies the store to `<store>.pre-<version>`
//! first, so a bad upgrade can be undone. Nothing removed those copies, and
//! on the production host two of them took two thirds of the footprint.
//! This module finds the copies beside a store and removes all but the
//! newest few.
//!
//! It only looks at siblings of the store directory whose name is the
//! store's name plus `.pre-`, and only at real directories. A symlink with
//! such a name is left alone: deleting through it could reach any path.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

/// One pre-upgrade copy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshot {
    pub path: PathBuf,
    /// Size of all files in the copy, in bytes.
    pub bytes: u64,
    modified: SystemTime,
}

/// What a prune kept and what it removed (or would remove).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct PruneReport {
    pub kept: Vec<Snapshot>,
    pub removed: Vec<Snapshot>,
}

impl PruneReport {
    /// Bytes that the removed copies held.
    #[must_use]
    pub fn freed_bytes(&self) -> u64 {
        self.removed.iter().map(|snapshot| snapshot.bytes).sum()
    }
}

fn dir_bytes(path: &Path) -> io::Result<u64> {
    let mut total = 0;
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        let meta = fs::symlink_metadata(entry.path())?;
        if meta.is_dir() {
            total += dir_bytes(&entry.path())?;
        } else if meta.is_file() {
            total += meta.len();
        }
    }
    Ok(total)
}

/// The pre-upgrade copies beside `store_path`, newest first.
///
/// # Errors
/// Returns an error when the parent directory or a copy cannot be read.
pub fn list(store_path: &Path) -> io::Result<Vec<Snapshot>> {
    let Some(name) = store_path.file_name().and_then(|name| name.to_str()) else {
        return Ok(Vec::new());
    };
    let parent = match store_path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    let prefix = format!("{name}.pre-");
    let mut found = Vec::new();
    for entry in fs::read_dir(parent)? {
        let entry = entry?;
        let file_name = entry.file_name();
        let Some(file_name) = file_name.to_str() else {
            continue;
        };
        if !file_name.starts_with(&prefix) {
            continue;
        }
        let meta = fs::symlink_metadata(entry.path())?;
        if !meta.is_dir() {
            continue;
        }
        found.push(Snapshot {
            bytes: dir_bytes(&entry.path())?,
            modified: meta.modified()?,
            path: entry.path(),
        });
    }
    // Newest first. Equal times (a copy made in one second) fall back to the
    // name, so the order is the same on every run.
    found.sort_by(|a, b| {
        b.modified
            .cmp(&a.modified)
            .then_with(|| b.path.cmp(&a.path))
    });
    Ok(found)
}

/// Keep the newest `keep` copies beside `store_path` and remove the rest.
/// With `dry_run` nothing is removed, and the report names what would be.
///
/// # Errors
/// Returns an error when a copy cannot be listed or removed.
pub fn prune(store_path: &Path, keep: usize, dry_run: bool) -> io::Result<PruneReport> {
    let mut kept = list(store_path)?;
    let removed = kept.split_off(keep.min(kept.len()));
    if !dry_run {
        for snapshot in &removed {
            fs::remove_dir_all(&snapshot.path)?;
        }
    }
    Ok(PruneReport { kept, removed })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::File;
    use std::time::Duration;

    fn make_copy(parent: &Path, name: &str, bytes: usize, age_secs: u64) {
        let dir = parent.join(name);
        fs::create_dir_all(dir.join("sub")).unwrap();
        fs::write(dir.join("sub/data"), vec![0u8; bytes]).unwrap();
        let time = SystemTime::now() - Duration::from_secs(age_secs);
        File::open(&dir).unwrap().set_modified(time).unwrap();
    }

    #[test]
    fn keeps_the_newest_and_removes_older_copies() {
        let tmp = tempfile::tempdir().unwrap();
        let store = tmp.path().join("store");
        fs::create_dir(&store).unwrap();
        make_copy(tmp.path(), "store.pre-v0.1.1", 300, 2000);
        make_copy(tmp.path(), "store.pre-v0.1.2", 200, 1000);
        make_copy(tmp.path(), "store.pre-v0.1.3", 100, 10);

        let dry = prune(&store, 1, true).unwrap();
        assert_eq!(dry.freed_bytes(), 500);
        assert!(tmp.path().join("store.pre-v0.1.1").exists());

        let report = prune(&store, 1, false).unwrap();
        assert_eq!(report.kept.len(), 1);
        assert!(report.kept[0].path.ends_with("store.pre-v0.1.3"));
        assert!(!tmp.path().join("store.pre-v0.1.1").exists());
        assert!(!tmp.path().join("store.pre-v0.1.2").exists());
        assert!(tmp.path().join("store.pre-v0.1.3").exists());
        assert!(store.exists());
    }

    #[test]
    fn leaves_the_store_other_names_and_symlinks_alone() {
        let tmp = tempfile::tempdir().unwrap();
        let store = tmp.path().join("store");
        fs::create_dir(&store).unwrap();
        fs::create_dir(tmp.path().join("store-backup")).unwrap();
        fs::create_dir(tmp.path().join("bin")).unwrap();
        let outside = tempfile::tempdir().unwrap();
        fs::write(outside.path().join("keep"), b"x").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(outside.path(), tmp.path().join("store.pre-link")).unwrap();
        make_copy(tmp.path(), "store.pre-a", 1, 5);

        let report = prune(&store, 0, false).unwrap();
        assert_eq!(report.removed.len(), 1);
        assert!(tmp.path().join("store-backup").exists());
        assert!(tmp.path().join("bin").exists());
        assert!(outside.path().join("keep").exists());
    }

    #[test]
    fn keep_larger_than_the_count_removes_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let store = tmp.path().join("store");
        make_copy(tmp.path(), "store.pre-a", 1, 5);
        let report = prune(&store, 5, false).unwrap();
        assert!(report.removed.is_empty());
        assert_eq!(report.kept.len(), 1);
    }
}
