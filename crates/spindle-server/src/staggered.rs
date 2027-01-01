//! Ask several servers the same question without letting a silent one hold
//! up the rest.
//!
//! A join names a few servers that may hold the room. Asked strictly one
//! after another, each one that is down cost its whole timeout -- up to
//! 40 s, discovery included -- before the next was tried, and a room's old
//! servers are exactly the ones a link keeps naming.
//!
//! Here a server that has said nothing for [`PATIENCE`] no longer blocks the
//! next: that one is asked too, and the first answer is used. The slow one
//! is not given up on. It keeps its full timeout, and if it answers first
//! after all, its answer counts like any other. A server that answers
//! within [`PATIENCE`] sees no change, and the others never hear of it.
//!
//! Only for a question that changes nothing on the server asked
//! (`make_join`, `make_knock`, `make_leave`): an answer that comes second is
//! dropped. The `send_*` half still goes to one server at a time.

use std::collections::VecDeque;
use std::future::Future;
use std::time::Duration;

use futures_util::future::BoxFuture;
use tokio::task::JoinSet;
use tracing::Instrument;

/// How long a server may be silent before the next is asked as well. A
/// healthy server answers well within it, so the usual join still asks one.
const PATIENCE: Duration = Duration::from_secs(2);

/// The most servers asked at once. The list is the client's to write, and
/// may be long; this keeps one request from becoming a burst at all of them.
const MAX_AT_ONCE: usize = 5;

/// Servers being asked one question: see the module's documentation.
/// Dropping it, as when the client goes away, ends every request it began.
pub(crate) struct Staggered<T> {
    ask: Box<dyn Fn(String) -> BoxFuture<'static, T> + Send + Sync>,
    waiting: VecDeque<String>,
    asking: JoinSet<(String, T)>,
}

impl<T: Send + 'static> Staggered<T> {
    /// Ask `servers`, in this order, with `ask`.
    pub(crate) fn new<Answer>(
        servers: Vec<String>,
        ask: impl Fn(String) -> Answer + Send + Sync + 'static,
    ) -> Self
    where
        Answer: Future<Output = T> + Send + 'static,
    {
        Self {
            ask: Box::new(move |server| Box::pin(ask(server))),
            waiting: servers.into(),
            asking: JoinSet::new(),
        }
    }

    /// The next server to answer, or fail, and what came of it. `None` once
    /// every server has.
    ///
    /// A caller that calls again could not use the last answer, so the next
    /// server is asked at once.
    pub(crate) async fn next(&mut self) -> Option<(String, T)> {
        self.ask_one_more();
        loop {
            let more = !self.waiting.is_empty() && self.asking.len() < MAX_AT_ONCE;
            tokio::select! {
                Some(done) = self.asking.join_next() => match done {
                    Ok(answer) => return Some(answer),
                    Err(error) => {
                        tracing::warn!("asking a server failed: {error}");
                        self.ask_one_more();
                    }
                },
                () = tokio::time::sleep(PATIENCE), if more => self.ask_one_more(),
                else => return None,
            }
        }
    }

    fn ask_one_more(&mut self) {
        if self.asking.len() < MAX_AT_ONCE
            && let Some(server) = self.waiting.pop_front()
        {
            let answer = (self.ask)(server.clone());
            self.asking
                .spawn(async move { (server, answer.await) }.in_current_span());
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;

    /// Servers that answer after a set time, on a paused clock, and the
    /// order in which they were asked.
    fn servers(delays: &[(&str, u64)]) -> (Arc<Mutex<Vec<String>>>, Staggered<u64>) {
        let asked: Arc<Mutex<Vec<String>>> = Arc::default();
        let record = Arc::clone(&asked);
        let delays: Vec<(String, u64)> = delays
            .iter()
            .map(|(name, delay)| ((*name).to_owned(), *delay))
            .collect();
        let names = delays.iter().map(|(name, _)| name.clone()).collect();
        let staggered = Staggered::new(names, move |server| {
            let delay = delays.iter().find(|(name, _)| *name == server).unwrap().1;
            record.lock().unwrap().push(server);
            async move {
                tokio::time::sleep(Duration::from_secs(delay)).await;
                delay
            }
        });
        (asked, staggered)
    }

    fn asked(list: &Arc<Mutex<Vec<String>>>) -> Vec<String> {
        list.lock().unwrap().clone()
    }

    #[tokio::test(start_paused = true)]
    async fn a_server_that_answers_in_time_is_the_only_one_asked() {
        let (log, mut staggered) = servers(&[("quick", 1), ("next", 1)]);
        assert_eq!(staggered.next().await, Some(("quick".to_owned(), 1)));
        assert_eq!(asked(&log), ["quick"]);
    }

    #[tokio::test(start_paused = true)]
    async fn silent_servers_cost_their_patience_and_not_their_timeout() {
        let (log, mut staggered) =
            servers(&[("dead1", 40), ("dead2", 40), ("dead3", 40), ("live", 1)]);
        let started = tokio::time::Instant::now();
        assert_eq!(staggered.next().await, Some(("live".to_owned(), 1)));
        // On the paused clock this is exact: three waits and the answer.
        assert_eq!(started.elapsed().as_secs(), 7);
        assert_eq!(asked(&log).len(), 4);
    }

    #[tokio::test(start_paused = true)]
    async fn a_slow_server_is_asked_once_and_keeps_its_turn() {
        // Far slower than anyone's patience, and still the first to answer.
        let (log, mut staggered) = servers(&[("slow", 25), ("dead", 40)]);
        assert_eq!(staggered.next().await, Some(("slow".to_owned(), 25)));
        assert_eq!(asked(&log), ["slow", "dead"]);
        assert_eq!(staggered.next().await, Some(("dead".to_owned(), 40)));
        assert_eq!(staggered.next().await, None);
        assert_eq!(asked(&log).len(), 2, "nobody is asked twice");
    }

    #[tokio::test(start_paused = true)]
    async fn an_answer_that_cannot_be_used_moves_on_at_once() {
        let (_, mut staggered) = servers(&[("refuses", 0), ("live", 0)]);
        let started = tokio::time::Instant::now();
        assert_eq!(staggered.next().await.unwrap().0, "refuses");
        assert_eq!(staggered.next().await.unwrap().0, "live");
        assert_eq!(started.elapsed(), Duration::ZERO);
    }

    #[tokio::test(start_paused = true)]
    async fn a_long_list_is_not_asked_all_at_once() {
        let names: Vec<String> = (0..20).map(|index| format!("dead{index}")).collect();
        let list: Vec<(&str, u64)> = names.iter().map(|name| (name.as_str(), 40)).collect();
        let (log, mut staggered) = servers(&list);
        staggered.next().await;
        assert_eq!(asked(&log).len(), MAX_AT_ONCE);
        let mut answers = 1;
        while staggered.next().await.is_some() {
            answers += 1;
        }
        assert_eq!(answers, 20, "every server gets its turn");
    }

    #[tokio::test(start_paused = true)]
    async fn a_request_that_panics_leaves_the_others_their_turn() {
        let servers = vec!["broken".to_owned(), "live".to_owned()];
        let mut staggered = Staggered::new(servers, |server| async move {
            assert_ne!(server, "broken");
        });
        assert_eq!(staggered.next().await, Some(("live".to_owned(), ())));
        assert_eq!(staggered.next().await, None);
    }
}
