//! Memory a room restore costs.
//!
//! `restore_memory build <dir> <events> <members>` writes one room;
//! `restore_memory load <dir>` restores it as the server does and prints
//! resident memory, so each load is measured in a fresh process.

use std::sync::Arc;

use spindle_core::{DEFAULT_INDEX_WINDOW, RoomLog, StateKey};
use spindle_store::{Durability, FjallStore, ReadView, RoomStore, Store};

const ROOM: &str = "!room:example.org";

fn mib(field: &str) -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|status| {
            status
                .lines()
                .find_map(|line| line.strip_prefix(field))
                .and_then(|rest| rest.split_whitespace().next())
                .and_then(|kib| kib.parse::<u64>().ok())
        })
        .map_or(0, |kib| kib / 1024)
}

fn id(number: usize) -> String {
    format!("$AbCdEfGhIjKlMnOpQrStUvWxYz0123456{number:010}")
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let store = Arc::new(FjallStore::open(&args[2]).expect("open"));
    let rooms = RoomStore::new(store.as_ref(), ROOM);
    if args[1] == "build" {
        let events: usize = args[3].parse().expect("events");
        let members: usize = args[4].parse().expect("members");
        let mut room = RoomLog::new(store.key_table());
        let mut joined = 0;
        for number in 0..events {
            let key = if number == 0 {
                Some(StateKey::new("m.room.create", ""))
            } else if joined < members && number % (events / members).max(1) == 0 {
                joined += 1;
                Some(StateKey::new(
                    "m.room.member",
                    format!("@user{joined}:example.org"),
                ))
            } else {
                None
            };
            let entry = room.append_local(id(number), key).expect("append").clone();
            rooms.journal_entry_with(&entry, &room, &[]).expect("write");
            if number == DEFAULT_INDEX_WINDOW {
                store.sync(Durability::Strict).expect("sync");
                room.attach_reader(store.log_reader(ROOM), DEFAULT_INDEX_WINDOW);
            }
        }
        store
            .commit(
                &[spindle_store::position_index::marker_row(
                    ROOM,
                    i64::try_from(events).expect("count"),
                )],
                Durability::Strict,
            )
            .expect("marker");
        return;
    }
    let before = mib("VmRSS:");
    let started = std::time::Instant::now();
    let (log, profile) = load(&rooms, &store);
    println!(
        "rows={} held={} resident_index={} ms={} before={before}MiB peak={}MiB retained={}MiB",
        profile,
        log.len(),
        log.resident_index_len(),
        started.elapsed().as_millis(),
        mib("VmHWM:"),
        mib("VmRSS:"),
    );
}

fn load(rooms: &RoomStore<'_, FjallStore>, store: &Arc<FjallStore>) -> (RoomLog, usize) {
    let restored = if std::env::var_os("WHOLE").is_some() {
        rooms.load_runtime_profiled()
    } else {
        rooms.load_runtime_windowed(store.log_reader(ROOM), DEFAULT_INDEX_WINDOW)
    };
    let (restored, profile) = restored.expect("load").expect("room");
    let mut log = restored.log;
    log.attach_reader(store.log_reader(ROOM), DEFAULT_INDEX_WINDOW);
    (log, profile.rows)
}
