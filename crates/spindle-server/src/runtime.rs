//! The async runtime the binary runs on.

use tokio::runtime::{Builder, Runtime};

/// The fewest async workers the server runs with.
///
/// A worker that is busy with one long read is a worker nothing else can
/// use, and a runtime with one worker for each core has only two of them on
/// a two-core machine: two such reads at once and every other request waits
/// for them, however small. With more workers than cores the kernel divides
/// the time instead, and a small answer goes out between slices of a large
/// one. An idle worker is a parked thread, which costs no CPU.
const MIN_WORKERS: usize = 8;

/// The variable tokio reads the number of workers from, for an operator who
/// wants another number. Whatever it says is used, also a smaller one.
const WORKERS_ENV: &str = "TOKIO_WORKER_THREADS";

/// The runtime for this process.
///
/// # Errors
///
/// Returns the error of the operating system if it gives no thread or no
/// event queue.
pub fn build() -> std::io::Result<Runtime> {
    let cores = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
    build_for(cores, std::env::var_os(WORKERS_ENV).is_some())
}

fn build_for(cores: usize, chosen_by_operator: bool) -> std::io::Result<Runtime> {
    let mut builder = Builder::new_multi_thread();
    // A number set here wins over the variable, so none is set when the
    // operator chose one.
    if !chosen_by_operator {
        builder.worker_threads(cores.max(MIN_WORKERS));
    }
    builder.enable_all().build()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn workers(cores: usize, chosen_by_operator: bool) -> usize {
        build_for(cores, chosen_by_operator)
            .unwrap()
            .metrics()
            .num_workers()
    }

    #[test]
    fn a_small_machine_gets_the_floor_and_a_large_one_a_worker_for_each_core() {
        assert_eq!(workers(1, false), MIN_WORKERS);
        assert_eq!(workers(2, false), MIN_WORKERS);
        assert_eq!(workers(12, false), 12);
    }

    /// The number is then tokio's to find: from the variable, or, where a
    /// test run does not set it, from the machine.
    #[test]
    fn a_number_the_operator_chose_is_left_alone() {
        let tokios_own = Builder::new_multi_thread().build().unwrap();
        assert_eq!(workers(2, true), tokios_own.metrics().num_workers());
    }
}
