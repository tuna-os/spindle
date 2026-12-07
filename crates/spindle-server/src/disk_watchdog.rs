//! Log the store's disk pressure as it changes (#891).
//!
//! The guard in the store refuses a write under its floor and lets it
//! through above it, but a refusal is only visible to the write that
//! met it. An operator watching a log needs the transitions: the
//! moment the disk crossed the warning level, the moment it crossed
//! the floor, and the moment it recovered. This task polls the
//! store's own measurement and reports each change of level once.
//!
//! It never acts on what it sees. A disk under pressure is not fixed
//! by an exit -- the guard latches nothing, and freed space is the
//! whole remedy -- so unlike the write watchdog there is nothing here
//! to resolve. Reporting is the whole job.

use std::sync::Weak;
use std::time::Duration;

use spindle_store::{DiskPressure, FjallStore};

/// Whether two readings are the same level, whatever the free bytes
/// each carries: a disk draining through the warning level is one
/// fact, not one per poll.
fn same_level(a: DiskPressure, b: DiskPressure) -> bool {
    matches!(
        (a, b),
        (DiskPressure::Ok, DiskPressure::Ok)
            | (DiskPressure::Low { .. }, DiskPressure::Low { .. })
            | (DiskPressure::Refusing { .. }, DiskPressure::Refusing { .. })
    )
}

/// Poll `store`'s disk pressure every `poll` and call `report` with
/// the level each time it changes, starting at once with the level
/// the first measurement finds if it is not [`DiskPressure::Ok`].
///
/// The store is held weakly, like the store's own periodic sync: the
/// watcher never keeps a store open, and it ends when the last strong
/// reference goes, which is the server's shutdown. `poll` only bounds
/// how late a report comes. Spawn it.
pub async fn watch_disk_pressure(
    store: Weak<FjallStore>,
    poll: Duration,
    mut report: impl FnMut(DiskPressure) + Send,
) {
    let Some(strong) = store.upgrade() else {
        return;
    };
    let mut last = strong.measure_disk_pressure();
    drop(strong);
    if last != DiskPressure::Ok {
        report(last);
    }
    loop {
        tokio::time::sleep(poll).await;
        let Some(strong) = store.upgrade() else {
            return;
        };
        let now = strong.measure_disk_pressure();
        drop(strong);
        if !same_level(now, last) {
            last = now;
            report(now);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use spindle_store::Store;

    use super::*;

    fn store() -> (tempfile::TempDir, Arc<FjallStore>) {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(FjallStore::open(dir.path()).unwrap());
        (dir, store)
    }

    /// Run the watcher until `timeout` of virtual time has passed. It
    /// never resolves, so the timeout always wins; what it did on the
    /// way is in the reports.
    async fn run_for(
        watch: &mut std::pin::Pin<&mut impl std::future::Future<Output = ()>>,
        timeout: Duration,
    ) {
        assert!(
            tokio::time::timeout(timeout, watch).await.is_err(),
            "the watcher runs until the process ends"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn reports_each_change_of_level_once() {
        let (_dir, store) = store();
        // A warning level above any real free space, and no refusal
        // level: the disk starts low. The store tests hold the guard
        // itself to account; here the thresholds are how the levels
        // are driven.
        store.set_disk_guard(u64::MAX, 0);
        let (send, mut recv) = tokio::sync::mpsc::unbounded_channel();
        let watch =
            watch_disk_pressure(Arc::downgrade(&store), Duration::from_secs(30), move |p| {
                let _ = send.send(p);
            });
        tokio::pin!(watch);

        // The first measurement is reported at once, not a poll later.
        run_for(&mut watch, Duration::from_secs(1)).await;
        assert!(
            matches!(recv.try_recv(), Ok(DiskPressure::Low { .. })),
            "starting low is reported immediately"
        );

        // A poll at the same level, with the free bytes still draining,
        // is not a new report.
        run_for(&mut watch, Duration::from_secs(30)).await;
        assert!(recv.try_recv().is_err(), "one report per change of level");

        // Crossing the floor is a change of level.
        store.set_disk_guard(u64::MAX, u64::MAX);
        run_for(&mut watch, Duration::from_secs(30)).await;
        assert!(matches!(recv.try_recv(), Ok(DiskPressure::Refusing { .. })));

        // And so is the recovery, which is the report that says the
        // remedy worked.
        store.set_disk_guard(1024, 512);
        run_for(&mut watch, Duration::from_secs(30)).await;
        assert!(matches!(recv.try_recv(), Ok(DiskPressure::Ok)));

        // The store itself took writes throughout the low period.
        assert!(Store::put(store.as_ref(), b"k", b"v").is_ok());
    }

    #[tokio::test(start_paused = true)]
    async fn a_disk_with_room_reports_nothing() {
        let (_dir, store) = store();
        store.set_disk_guard(1024, 512);
        let (send, mut recv) = tokio::sync::mpsc::unbounded_channel::<DiskPressure>();
        let watch =
            watch_disk_pressure(Arc::downgrade(&store), Duration::from_secs(30), move |p| {
                let _ = send.send(p);
            });
        tokio::pin!(watch);
        run_for(&mut watch, Duration::from_secs(300)).await;
        assert!(recv.try_recv().is_err(), "no pressure, no reports");
    }
}
