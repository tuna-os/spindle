//! #891 ask 5: the disk-pressure guard. Below a warning level of free
//! space the store says so and writes go on; below a refusal level a
//! write is refused before it reaches the journal, with the reason in
//! the error, and reads are untouched.
//!
//! The free-space reading is the real one, from the filesystem the
//! store sits on. What the tests set is the thresholds: a level of
//! `u64::MAX` is above the free space of any disk a test will ever run
//! on, and a level of a few hundred bytes is below it, so each test
//! puts the guard in its state on any machine without faking the
//! measurement the guard exists to make.

use spindle_store::{BatchOp, DiskPressure, Durability, FjallStore, ReadView, Store, StoreError};

fn open() -> (tempfile::TempDir, FjallStore) {
    let dir = tempfile::tempdir().unwrap();
    let store = FjallStore::open(dir.path()).unwrap();
    (dir, store)
}

#[test]
fn a_store_with_room_writes_and_reads_as_before() {
    let (_dir, store) = open();
    // Levels far below the free space of a real disk: the guard is on
    // and has nothing to say.
    store.set_disk_guard(1024, 512);
    store.put(b"k", b"v").unwrap();
    store
        .commit(&[(b"a".to_vec(), b"b".to_vec())], Durability::Group)
        .unwrap();
    assert_eq!(store.get(b"k").unwrap(), Some(b"v".to_vec()));
    assert_eq!(store.disk_pressure(), DiskPressure::Ok);
}

#[test]
fn below_the_warning_level_writes_still_land() {
    let (_dir, store) = open();
    // A warning level above any real free space, and no refusal level:
    // every write is under pressure and none is refused.
    store.set_disk_guard(u64::MAX, 0);
    store.put(b"k", b"v").unwrap();
    store
        .commit(&[(b"a".to_vec(), b"b".to_vec())], Durability::Strict)
        .unwrap();
    assert_eq!(store.get(b"k").unwrap(), Some(b"v".to_vec()));
    assert!(
        matches!(store.disk_pressure(), DiskPressure::Low { .. }),
        "the store reports the pressure it measured: {:?}",
        store.disk_pressure(),
    );
    assert!(matches!(
        store.measure_disk_pressure(),
        DiskPressure::Low { .. }
    ));
}

#[test]
fn below_the_refusal_floor_writes_are_refused_and_reads_go_on() {
    let (_dir, store) = open();
    store.put(b"before", b"kept").unwrap();
    // A refusal level above any real free space: no write fits.
    store.set_disk_guard(u64::MAX, u64::MAX);

    let refused = store.put(b"after", b"lost");
    assert!(
        matches!(refused, Err(StoreError::DiskPressure { .. })),
        "a put under the floor is refused as disk pressure, got {refused:?}",
    );
    assert!(matches!(
        store.commit(&[(b"a".to_vec(), b"b".to_vec())], Durability::Strict),
        Err(StoreError::DiskPressure { .. })
    ));
    assert!(matches!(
        store.commit_ops(
            &[BatchOp::Put(b"a".to_vec(), b"b".to_vec())],
            Durability::Group
        ),
        Err(StoreError::DiskPressure { .. })
    ));
    assert!(matches!(
        store.delete(b"before"),
        Err(StoreError::DiskPressure { .. })
    ));

    // Reads are not writes: what was acknowledged is still served, and
    // none of the refused writes landed.
    assert_eq!(store.get(b"before").unwrap(), Some(b"kept".to_vec()));
    assert_eq!(store.get(b"after").unwrap(), None);
    assert_eq!(store.get(b"a").unwrap(), None);
    assert!(matches!(
        store.disk_pressure(),
        DiskPressure::Refusing { .. }
    ));
    // The refusal is the guard's, not the engine's latch: freeing space
    // is the whole remedy, so the store still reports that it accepts
    // writes and no restart is owed.
    assert!(store.accepts_writes());
}

#[test]
fn writes_resume_once_there_is_room_again() {
    let (_dir, store) = open();
    store.set_disk_guard(u64::MAX, u64::MAX);
    assert!(store.put(b"k", b"v").is_err());
    // The operator frees space. In the test the same fact arrives as
    // thresholds the disk's real free space clears; the guard reads the
    // levels fresh on every write either way, which is the property
    // under test: nothing latched, so nothing needs a reopen.
    store.set_disk_guard(1024, 512);
    store.put(b"k", b"v").unwrap();
    assert_eq!(store.get(b"k").unwrap(), Some(b"v".to_vec()));
    assert_eq!(store.disk_pressure(), DiskPressure::Ok);
}

#[test]
fn a_store_nobody_configured_has_no_guard() {
    let (_dir, store) = open();
    store.put(b"k", b"v").unwrap();
    store
        .commit(&[(b"a".to_vec(), b"b".to_vec())], Durability::Group)
        .unwrap();
    assert_eq!(store.disk_pressure(), DiskPressure::Ok);
}
