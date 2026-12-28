//! The block cache is as large as the caller says, and what that is worth
//! on a store of several gigabytes.
//!
//! The profile is `#[ignore]`d: it writes about 2 GB and is a measurement,
//! not a gate.
//!
//! ```text
//! cargo test -p spindle-store --release --test block_cache -- \
//!     --ignored --nocapture
//! ```
//!
//! Both read `/proc/self/io`, which counts the whole process. So the gate
//! is the only test here that runs without being asked for.
#![cfg(target_os = "linux")]

use spindle_core::keys::{event_body, event_position};
use spindle_store::{Durability, FjallStore, ReadView, Store};
use std::time::Instant;

const MIB: u64 = 1024 * 1024;

/// Bytes this process has asked the kernel to read, cached by it or not.
fn bytes_read() -> u64 {
    std::fs::read_to_string("/proc/self/io")
        .unwrap()
        .lines()
        .find_map(|line| line.strip_prefix("rchar: "))
        .unwrap()
        .parse()
        .unwrap()
}

fn noise(seed: u64, len: usize) -> Vec<u8> {
    let mut out = vec![0; len];
    blake3::Hasher::new()
        .update(&seed.to_be_bytes())
        .finalize_xof()
        .fill(&mut out);
    out
}

fn text(seed: u64, len: usize) -> String {
    noise(seed, len)
        .iter()
        .map(|byte| char::from(b'A' + (byte & 15)))
        .collect()
}

#[test]
fn rows_that_fit_the_cache_are_read_from_disk_once() {
    const ROWS: u64 = 1_536;
    const ROW_BYTES: usize = 32 * 1024;
    let key = |row: u64| event_body("!cache:example.org", &format!("$event{row:06}"));

    let dir = tempfile::tempdir().unwrap();
    {
        let store = FjallStore::open(dir.path()).unwrap();
        for row in 0..ROWS {
            store.put(&key(row), &noise(row, ROW_BYTES)).unwrap();
        }
        store.flush_to_segments().unwrap();
    }

    // The bytes read by going over every row again.
    let reread = |cache_bytes: u64| {
        let store = FjallStore::open_with_cache(dir.path(), cache_bytes).unwrap();
        assert_eq!(store.cache_capacity(), cache_bytes);
        let pass = || {
            for row in 0..ROWS {
                assert_eq!(store.get(&key(row)).unwrap().unwrap().len(), ROW_BYTES);
            }
        };
        pass();
        let before = bytes_read();
        pass();
        bytes_read() - before
    };

    // 48 MiB of rows: more than the engine's own default holds, so the
    // second pass goes back to disk, and less than the larger cache does.
    let small = reread(32 * MIB);
    assert!(small > 8 * MIB, "expected re-reads, saw {small} bytes");
    let large = reread(512 * MIB);
    assert!(large < MIB, "the cache was not used: read {large} bytes");
}

#[test]
#[ignore = "writes about 2 GB; run explicitly with --ignored --release"]
fn profile_reads_of_a_large_store_by_cache_size() {
    const ROOMS: u64 = 60;
    const EVENTS: u64 = 40_000;
    const READS: u64 = 3_000;
    let room = |room: u64| format!("!{}:example.org", text(room, 18));
    let event = |room: u64, n: u64| format!("${}", text((room << 32) | n, 43));

    let dir = tempfile::tempdir().unwrap();
    {
        let store = FjallStore::open(dir.path()).unwrap();
        for step in 0..EVENTS / 20 {
            for r in 0..ROOMS {
                let name = room(r);
                let mut batch = Vec::new();
                for n in step * 20..(step + 1) * 20 {
                    let id = event(r, n);
                    batch.push((event_position(&name, &id), n.to_be_bytes().to_vec()));
                    batch.push((event_body(&name, &id), text(n ^ r, 900).into_bytes()));
                }
                store.commit(&batch, Durability::Relaxed).unwrap();
            }
        }
        store.flush_to_segments().unwrap();
        // The compactions those writes owe, so that every run below reads
        // the same tree.
        let mut size = 0;
        while size != store.disk_space().unwrap() {
            size = store.disk_space().unwrap();
            std::thread::sleep(std::time::Duration::from_secs(8));
        }
        println!("store of {} MiB", size / MIB);
    }

    for cache_mib in [32, 64, 128, 256, 512] {
        let store = FjallStore::open_with_cache(dir.path(), cache_mib * MIB).unwrap();
        let mut seed = 0;
        let mut pass = || {
            let (before, started) = (bytes_read(), Instant::now());
            for _ in 0..READS {
                seed += 1;
                let pick = u64::from_be_bytes(noise(seed, 8).try_into().unwrap());
                let (r, n) = (pick % ROOMS, (pick >> 16) % EVENTS);
                assert!(
                    store
                        .get(&event_body(&room(r), &event(r, n)))
                        .unwrap()
                        .is_some()
                );
            }
            (bytes_read() - before, started.elapsed())
        };
        pass();
        let (bytes, elapsed) = pass();
        println!(
            "cache {cache_mib:>4} MiB: {:>8} bytes and {:>5} us read per event body",
            bytes / READS,
            elapsed.as_micros() / u128::from(READS)
        );
    }
}
