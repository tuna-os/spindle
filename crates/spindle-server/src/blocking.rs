//! Keeping blocking work off the async worker threads (#614).
//!
//! The room layer is synchronous: a room's log sits behind a
//! `std::sync::RwLock`, a cold room is restored from the store by a
//! function that runs for as long as the room is big, and state resolution
//! is CPU work. Called from a handler, all of that runs on a Tokio worker,
//! and the runtime has only a handful of workers -- eight, or one for each
//! core where there are more; four when #614 was found. #614 is what
//! happens when as many requests at once as there are workers touch a
//! room that is cold, or locked by an ingest working through a backlog:
//! every worker is parked, nothing else is polled, and the liveness probe
//! -- which does no work at all -- times out until the kubelet kills a
//! server that was only busy.
//!
//! Two tools, for two shapes of call:
//!
//! - [`offload`] runs a whole request's room work on the blocking pool
//!   (`spawn_blocking`). Used where a handler is a long synchronous stretch
//!   with an `.await` only at its edges: the sync endpoints.
//! - [`section`] marks a stretch *inside* synchronous code that may block
//!   for long -- a cold load, a wait on a contended room lock -- as
//!   blocking (`block_in_place`), so the runtime hands this worker's other
//!   tasks to a fresh thread while it waits. It is the tool for code that
//!   cannot be restructured into a closure the blocking pool can own,
//!   which is most of the room layer's callers.
//!
//! [`ReadTurns`] is [`offload`] for the client and federation reads that
//! can take long -- a search, a roster, the state of a room -- with a bound
//! on how many run at once.
//!
//! Either way the work still happens and still takes as long; what changes
//! is that it no longer takes the rest of the server with it.
//!
//! Both draw on one finite pool, and [`section`] needs a free thread
//! before it can let go of its worker: the hand-off is itself a pool task.
//! With every pool thread waiting on a busy room, a worker that reaches a
//! contended lock waits for a thread that does not come, and keeps its
//! queue while it waits; two such workers and nothing is polled at all.
//! So work that arrives faster than it can finish -- a federation backlog
//! -- is admitted a bounded number at a time (`inbound::INGEST_SLOTS`),
//! and the rest waits as tasks, not as threads.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError, Weak};

use axum::http::{StatusCode, header};
use axum::response::{IntoResponse as _, Response};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::errors::MatrixError;
use crate::metrics::{BlockingTask, Metrics};

/// Run `work` here, telling the runtime first that it may block.
///
/// On a worker of the multi-threaded runtime this is `block_in_place`:
/// the worker's queue moves to another thread for the duration. Anywhere
/// else -- a blocking-pool thread, a plain thread, the current-thread
/// runtime the unit tests use, where `block_in_place` would panic -- it is
/// a plain call, which is what blocking already meant there.
pub fn section<T>(metrics: &Metrics, task: BlockingTask, work: impl FnOnce() -> T) -> T {
    if !on_worker() {
        return work();
    }
    let _in_flight = metrics.blocking_started(task);
    tokio::task::block_in_place(work)
}

/// [`section`] for code that has no [`Metrics`] to count itself in: the
/// password hasher, which is reached through `Accounts` from every login,
/// registration and password change, none of which carries the handle.
pub(crate) fn unmetered_section<T>(work: impl FnOnce() -> T) -> T {
    if !on_worker() {
        return work();
    }
    tokio::task::block_in_place(work)
}

/// [`section`] in the shape the store asks for: every disk sync it does
/// runs in here ([`FjallStore::run_waits_in`]).
///
/// [`FjallStore::run_waits_in`]: spindle_store::FjallStore::run_waits_in
pub fn disk_wait(work: &mut dyn FnMut()) {
    unmetered_section(work);
}

fn on_worker() -> bool {
    tokio::runtime::Handle::try_current()
        .is_ok_and(|handle| handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread)
}

/// Run `work` on the blocking pool and wait for it without holding a
/// worker.
///
/// On the current-thread runtime (the tests' default) it runs in place, as
/// it always did: there is no pool of workers to protect, and handing the
/// work to another thread would let the runtime's other tasks run in the
/// middle of a request -- which is how a background delivery loop's store
/// reads ended up counted against a sync in `sync_cost.rs`.
///
/// # Errors
///
/// Whatever `work` returns, or `M_UNKNOWN` 500 if it panicked -- the panic
/// stays in its thread rather than unwinding through the handler, which is
/// the answer the caller would have got had it run inline.
pub async fn offload<T: Send + 'static>(
    metrics: Arc<Metrics>,
    task: BlockingTask,
    work: impl FnOnce() -> Result<T, MatrixError> + Send + 'static,
) -> Result<T, MatrixError> {
    if tokio::runtime::Handle::current().runtime_flavor()
        != tokio::runtime::RuntimeFlavor::MultiThread
    {
        return work();
    }
    tokio::task::spawn_blocking(move || {
        let _in_flight = metrics.blocking_started(task);
        work()
    })
    .await
    .map_err(|error| {
        tracing::error!("blocking {task:?} work failed: {error}");
        MatrixError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "M_UNKNOWN",
            "internal error".to_owned(),
        )
    })?
}

/// How many long reads run at once ([`ReadTurns`]); the rest wait as tasks.
///
/// Far below the blocking pool's 512 threads, which syncs, ingest, media and
/// every hand-off by [`section`] draw on too, and above the number of cores,
/// so that a short read is seldom behind the long ones only. Each running
/// read holds its answer in memory, some megabytes to tens of them, which is
/// what a larger number costs.
pub const READ_TURNS: usize = 16;

/// How many of the [`READ_TURNS`] one caller has at once: an account, or a
/// peer server. A caller's own cheap read still passes three long ones, and
/// it takes four busy callers, not one, to make everybody else wait.
pub const READ_TURNS_EACH: usize = 4;

/// How many reads one caller may have here, running and waiting together;
/// one more is refused with 429 `M_LIMIT_EXCEEDED`.
///
/// A waiting read holds its parsed request, so the line cannot be endless.
/// The number is above the 200 requests that one HTTP/2 connection carries
/// at a time, so a client that opens every room at once does not meet it.
pub const READS_HELD_EACH: usize = 256;

/// The `retry_after_ms` of that refusal: time for the line to have moved.
const READS_RETRY_AFTER_MS: u64 = 1_000;

/// Turns at the reads that can take long, [`READ_TURNS`] at once and
/// [`READ_TURNS_EACH`] for one caller.
///
/// A read is short in a small room and long in a large one, and the handler
/// cannot tell which it has before it has done the work, so the routes that
/// can be long always go through here.
#[derive(Clone)]
pub struct ReadTurns {
    turns: Arc<Semaphore>,
    /// Weak, so a caller with no read here holds nothing; dead entries are
    /// swept when a read arrives.
    callers: Arc<Mutex<HashMap<String, Weak<Caller>>>>,
    metrics: Arc<Metrics>,
}

/// What one caller may have: [`READS_HELD_EACH`] places, and
/// [`READ_TURNS_EACH`] turns for the reads that have a place.
struct Caller {
    places: Arc<Semaphore>,
    turns: Arc<Semaphore>,
}

/// [`ReadTurns`] as one caller has them.
pub struct CallerTurns {
    reads: ReadTurns,
    caller: Arc<Caller>,
}

impl ReadTurns {
    #[must_use]
    pub fn new(metrics: Arc<Metrics>) -> Self {
        Self {
            turns: Arc::new(Semaphore::new(READ_TURNS)),
            callers: Arc::default(),
            metrics,
        }
    }

    /// The turns of `caller`: a user ID, the name of a peer server, or ""
    /// for everyone who did not say who they are.
    #[must_use]
    pub fn of(&self, caller: &str) -> CallerTurns {
        let mut callers = self.callers.lock().unwrap_or_else(PoisonError::into_inner);
        callers.retain(|_, caller| caller.strong_count() > 0);
        let known = callers.get(caller).and_then(Weak::upgrade);
        let caller = known.unwrap_or_else(|| {
            let new = Arc::new(Caller {
                places: Arc::new(Semaphore::new(READS_HELD_EACH)),
                turns: Arc::new(Semaphore::new(READ_TURNS_EACH)),
            });
            callers.insert(caller.to_owned(), Arc::downgrade(&new));
            new
        });
        CallerTurns {
            reads: self.clone(),
            caller,
        }
    }

    /// Turns nobody holds, for tests.
    #[must_use]
    pub fn free(&self) -> usize {
        self.turns.available_permits()
    }

    /// Hold every turn until the guard drops, for tests: what a handler does
    /// meanwhile, it does outside its turn.
    ///
    /// # Panics
    ///
    /// When a turn is taken already.
    #[must_use]
    pub fn hold_all(&self) -> impl Send + use<> {
        let all = u32::try_from(READ_TURNS).unwrap_or(u32::MAX);
        Arc::clone(&self.turns)
            .try_acquire_many_owned(all)
            .expect("no read is running")
    }
}

impl CallerTurns {
    /// Wait for a turn and run `work` in it with [`offload`].
    ///
    /// The turn belongs to the work and not to the request. A client that
    /// goes away before its turn leaves the queue and costs nothing; one
    /// that goes away later leaves work that runs to its end, and that work
    /// keeps its turn, so clients that give up and ask again cannot have
    /// more than [`READ_TURNS_EACH`] running.
    ///
    /// The caller's own turn comes first. So a caller has at most
    /// [`READ_TURNS_EACH`] reads in the line that all callers share, and
    /// that line is as long as there are callers, not as their requests.
    ///
    /// # Errors
    ///
    /// As [`offload`], and `M_LIMIT_EXCEEDED` 429 at once when the caller
    /// has [`READS_HELD_EACH`] reads here already.
    pub async fn run<T: Send + 'static>(
        &self,
        work: impl FnOnce() -> Result<T, MatrixError> + Send + 'static,
    ) -> Result<T, MatrixError> {
        let Self { reads, caller } = self;
        let place = Arc::clone(&caller.places)
            .try_acquire_owned()
            .map_err(|_| MatrixError::limit_exceeded(READS_RETRY_AFTER_MS))?;
        let own = turn(&caller.turns).await?;
        let shared = turn(&reads.turns).await?;
        let (metrics, caller) = (Arc::clone(&reads.metrics), Arc::clone(caller));
        offload(metrics, BlockingTask::Read, move || {
            // `caller` too: while it lives, the next read finds these counts
            // and not new ones.
            let _held = (shared, own, place, caller);
            work()
        })
        .await
    }

    /// [`Self::run`] for a whole answer: `work` gives the body, and it is
    /// written out as JSON in the same turn. For a large answer that is a
    /// good part of the work, and `Json` would do it on the worker.
    ///
    /// # Errors
    ///
    /// As [`Self::run`], and `M_UNKNOWN` 500 if the body is not JSON.
    pub async fn answer<T: serde::Serialize>(
        &self,
        work: impl FnOnce() -> Result<T, MatrixError> + Send + 'static,
    ) -> Result<Response, MatrixError> {
        let body = self
            .run(move || {
                serde_json::to_vec(&work()?)
                    .map_err(|error| MatrixError::internal(&error.to_string()))
            })
            .await?;
        Ok(json_answer(body))
    }
}

/// Wait in `line` for a turn.
async fn turn(line: &Arc<Semaphore>) -> Result<OwnedSemaphorePermit, MatrixError> {
    // Never closed, so this cannot fail; said rather than unwrapped.
    Arc::clone(line)
        .acquire_owned()
        .await
        .map_err(|_| MatrixError::internal("read admission closed"))
}

/// A response whose body is JSON already.
pub fn json_answer(body: impl Into<axum::body::Body>) -> Response {
    let json = header::HeaderValue::from_static("application/json");
    ([(header::CONTENT_TYPE, json)], body.into()).into_response()
}

/// Drive an async piece of work to completion on the blocking pool.
///
/// For work that is mostly synchronous room work with an `.await` here and
/// there -- an inbound federation transaction, which fetches keys and
/// missing events over the network between ingests that can hold a room
/// for seconds. The awaits still run on the runtime's drivers; the
/// synchronous stretches between them run on a blocking-pool thread rather
/// than a worker, so a backlog of transactions no longer occupies every
/// worker the server has (#614).
///
/// On the current-thread runtime there is no worker to protect and no
/// second thread to drive the I/O a blocking-pool `block_on` would need,
/// so the work is awaited in place.
///
/// # Errors
///
/// `M_UNKNOWN` 500 if the work panicked.
pub async fn offload_async<T, F>(
    metrics: Arc<Metrics>,
    task: BlockingTask,
    make: impl FnOnce() -> F + Send + 'static,
) -> Result<T, MatrixError>
where
    T: Send + 'static,
    F: std::future::Future<Output = T> + Send,
{
    let handle = tokio::runtime::Handle::current();
    if handle.runtime_flavor() != tokio::runtime::RuntimeFlavor::MultiThread {
        return Ok(make().await);
    }
    tokio::task::spawn_blocking(move || {
        let _in_flight = metrics.blocking_started(task);
        handle.block_on(make())
    })
    .await
    .map_err(|error| {
        tracing::error!("blocking {task:?} work failed: {error}");
        MatrixError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "M_UNKNOWN",
            "internal error".to_owned(),
        )
    })
}

/// [`offload_async`], as a task of its own that outlives its caller.
///
/// For work that must finish once begun even if whoever started it stops
/// waiting: a dependency recovery, which a peer that gives up on its
/// transaction must not cancel halfway. A blocking-pool task runs to the
/// end whether or not its handle is awaited, as a spawned task does, but
/// its synchronous stretches -- the ingest of what it fetched, state
/// resolution over it -- hold a pool thread rather than an async worker.
///
/// On the current-thread runtime it is a plain [`tokio::spawn`], for the
/// reason [`offload_async`] runs in place there.
pub fn spawn_detached<F>(
    metrics: Arc<Metrics>,
    task: BlockingTask,
    work: F,
) -> tokio::task::JoinHandle<F::Output>
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    let handle = tokio::runtime::Handle::current();
    if handle.runtime_flavor() != tokio::runtime::RuntimeFlavor::MultiThread {
        return tokio::spawn(work);
    }
    tokio::task::spawn_blocking(move || {
        let _in_flight = metrics.blocking_started(task);
        handle.block_on(work)
    })
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;

    use super::*;

    /// Reads that work until told to stop, on a runtime whose pool has one
    /// thread more than there are turns.
    struct Busy {
        runtime: tokio::runtime::Runtime,
        reads: ReadTurns,
        metrics: Arc<Metrics>,
        stop: Vec<mpsc::Sender<()>>,
        asked: Vec<tokio::task::JoinHandle<Result<(), MatrixError>>>,
    }

    impl Busy {
        fn with(reads: usize) -> Self {
            let metrics = Arc::new(Metrics::new());
            let mut busy = Self {
                runtime: tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(1)
                    .max_blocking_threads(READ_TURNS + 1)
                    .build()
                    .unwrap(),
                reads: ReadTurns::new(Arc::clone(&metrics)),
                metrics,
                stop: Vec::new(),
                asked: Vec::new(),
            };
            for index in 0..reads {
                busy.ask(&format!("@user{}:x", index / READ_TURNS_EACH));
            }
            busy
        }

        /// One read more, for `caller`.
        fn ask(&mut self, caller: &str) {
            let (stop, stopped) = mpsc::channel::<()>();
            let reads = self.reads.of(caller);
            self.stop.push(stop);
            self.asked.push(self.runtime.spawn(async move {
                let work = move || {
                    // Ends when the sender goes.
                    let _ = stopped.recv();
                    Ok(())
                };
                reads.run(work).await
            }));
        }

        fn callers(&self) -> usize {
            let _ = self.reads.of("sweep");
            self.reads.callers.lock().unwrap().len() - 1
        }

        fn running(&self) -> u64 {
            self.metrics.blocking_in_flight(BlockingTask::Read)
        }

        fn until(what: &str, done: impl Fn() -> bool) {
            for _ in 0..10_000 {
                if done() {
                    return;
                }
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            panic!("never: {what}");
        }
    }

    #[test]
    fn a_flood_of_reads_leaves_the_pool_and_the_workers_to_others() {
        let mut busy = Busy::with(4 * READ_TURNS);
        let turns = READ_TURNS as u64;
        Busy::until("every turn is taken", || busy.running() == turns);
        // The worker is free to run this, and the pool has a thread for it.
        busy.runtime.block_on(async {
            tokio::spawn(tokio::task::spawn_blocking(|| ()))
                .await
                .unwrap()
                .unwrap();
        });
        assert_eq!(busy.running(), turns, "the rest wait as tasks");

        busy.stop.clear();
        for asked in busy.asked.drain(..) {
            busy.runtime.block_on(asked).unwrap().unwrap();
        }
        assert_eq!(busy.reads.free(), READ_TURNS);
    }

    #[test]
    fn a_read_whose_client_has_gone_keeps_its_turn_until_it_is_done() {
        let mut busy = Busy::with(READ_TURNS + 1);
        let turns = READ_TURNS as u64;
        Busy::until("every turn is taken", || busy.running() == turns);
        for asked in busy.asked.drain(..) {
            asked.abort();
            assert!(busy.runtime.block_on(asked).unwrap_err().is_cancelled());
        }
        assert_eq!(busy.running(), turns);
        assert_eq!(busy.reads.free(), 0, "work without a client still counts");

        busy.stop.clear();
        Busy::until("the turns come back", || busy.reads.free() == READ_TURNS);
        Busy::until("none is counted as running", || busy.running() == 0);
    }

    #[test]
    fn a_caller_that_goes_and_asks_again_has_no_more_than_its_turns() {
        let mut busy = Busy::with(0);
        let each = READ_TURNS_EACH as u64;
        for _ in 0..3 {
            for _ in 0..READ_TURNS {
                busy.ask("@eager:x");
            }
            Busy::until("its turns are taken", || busy.running() == each);
            for asked in busy.asked.drain(..) {
                asked.abort();
                let _ = busy.runtime.block_on(asked);
            }
        }
        assert_eq!(busy.running(), each, "its work without a client counts");

        busy.ask("@other:x");
        Busy::until("another caller reads", || busy.running() == each + 1);
        assert_eq!(busy.callers(), 2);

        busy.stop.clear();
        Busy::until("the turns come back", || busy.reads.free() == READ_TURNS);
        // A read lets go of its turn just before it lets go of its caller.
        Busy::until("nobody is remembered", || busy.callers() == 0);
    }

    #[test]
    fn a_read_that_panics_gives_its_turn_back() {
        let busy = Busy::with(0);
        let reads = busy.reads.of("@user:x");
        let read = reads.run::<()>(|| panic!("on purpose"));
        let error = busy.runtime.block_on(read).unwrap_err();
        assert_eq!(error.status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(busy.reads.free(), READ_TURNS);
    }
}
