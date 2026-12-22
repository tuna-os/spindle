//! A key the engine cannot hold is refused, and refusing it costs nothing.
//!
//! fjall journals a write before its memtable checks the key, and that check
//! is an assertion made with the journal lock held. A key over 65,535 bytes
//! that reached it would leave a record of the wrong shape in the journal
//! and a poisoned lock, so that every later write failed.

use spindle_store::{BatchOp, Durability, FjallStore, ReadView, Store, StoreError};

#[test]
fn an_unstorable_key_is_refused_and_later_writes_work() {
    let dir = tempfile::tempdir().unwrap();
    let longest = vec![b'k'; 65_535];
    {
        let store = FjallStore::open(dir.path()).unwrap();
        for bad in [Vec::new(), vec![b'k'; 65_536], vec![b'k'; 70_000]] {
            let refusals = [
                store.put(&bad, b"v"),
                store.delete(&bad),
                store.delete_batch(std::slice::from_ref(&bad)),
                store.commit(&[(bad.clone(), b"v".to_vec())], Durability::Relaxed),
                store.commit_ops_deferred(&[BatchOp::Put(bad.clone(), b"v".to_vec())]),
                store.commit_ops_deferred(&[BatchOp::Delete(bad.clone())]),
            ];
            for refusal in refusals {
                assert!(
                    matches!(refusal, Err(StoreError::KeyLength { len }) if len == bad.len()),
                    "{refusal:?}"
                );
            }
        }
        assert_eq!(store.get(&vec![b'k'; 70_000]).unwrap(), None);
        assert!(store.accepts_writes(), "a refused key latched the store");
        store.put(&longest, b"v").unwrap();
        store.put(b"after", b"v").unwrap();
    }
    let store = FjallStore::open(dir.path()).unwrap();
    assert_eq!(store.get(b"after").unwrap().as_deref(), Some(&b"v"[..]));
    assert_eq!(store.get(&longest).unwrap().as_deref(), Some(&b"v"[..]));
}
