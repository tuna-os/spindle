//! Offline commands that rewrite or inspect the store in place: `migrate`,
//! `gc`, `maintain`, `stats`, `verify`, `prune-snapshots`, `reindex-search`.

use std::process::ExitCode;

use spindle_server::Config;

use super::shared::{open_store, open_store_with_config};
use crate::migrate_command::migrate;

/// The commands that rewrite the store in place, offline: `migrate`,
/// `gc` and `maintain`. `None` when the command is none of them.
pub(super) fn command() -> Option<ExitCode> {
    let command = std::env::args().nth(1)?;
    match command.as_str() {
        // `spindle migrate <config> [--dry-run] [--progress text|json]` and
        // `spindle migrate --list [<config>]` -- move a store forward to
        // the schema this binary speaks (#20), or say which steps that
        // takes.
        //
        // Its own command rather than something the server does on start.
        // An upgrade that rewrites the store the moment a new binary boots
        // is the change an operator cannot back out of: by the time they
        // know it happened, the old bytes are gone. So `open` refuses and
        // names this, and the rewrite waits for somebody to ask -- having
        // had the chance to take a backup first.
        "migrate" => Some(migrate(&std::env::args().skip(2).collect::<Vec<_>>())),
        // `spindle gc <config> [--dry-run]` -- delete the state-trie nodes
        // no stored root reaches (#742). Offline for the reason the
        // collector's module docs give: a sweep racing an append can delete
        // a node the append has just made live again. Opening the store
        // takes the engine's directory lock, so a running server refuses it.
        "gc" => {
            let args: Vec<String> = std::env::args().skip(2).collect();
            Some(gc_command(&args))
        }
        // `spindle maintain <config> [--dry-run] [--max-marks N]` -- the
        // collection and a compaction in one run, so the bytes a sweep
        // frees return in the same window instead of whenever the engine
        // next merges a segment (#891). This is the run a schedule
        // invokes: `deploy/systemd/spindle-maintain.timer` is the shipped
        // one. Offline like `gc`, for the same reason.
        "maintain" => {
            let args: Vec<String> = std::env::args().skip(2).collect();
            Some(maintain_command(&args))
        }
        // `spindle verify <config>` -- check every room exhaustively and
        // exit non-zero when anything is wrong (#818). Offline like `gc`:
        // opening the store takes the directory lock.
        "verify" => {
            let Some(config_path) = std::env::args().nth(2) else {
                eprintln!("usage: spindle verify <config>");
                return Some(ExitCode::FAILURE);
            };
            Some(verify(&config_path))
        }
        // `spindle stats <config>` -- rows and bytes of each keyspace, so an
        // operator can see what fills the store (#891). Offline like
        // `verify`: opening the store takes the directory lock.
        "stats" => {
            let Some(config_path) = std::env::args().nth(2) else {
                eprintln!("usage: spindle stats <config>");
                return Some(ExitCode::FAILURE);
            };
            Some(stats(&config_path))
        }
        // `spindle prune-snapshots <config> [--keep N] [--dry-run]` -- remove
        // old `<store>.pre-*` upgrade copies (#891). It never opens the
        // store, so it needs no lock.
        "prune-snapshots" => {
            let args: Vec<String> = std::env::args().skip(2).collect();
            Some(prune_snapshots(&args))
        }
        // `spindle reindex-search <config>` -- rebuild the `/search` word
        // index from the log (#830). Offline like `verify`.
        "reindex-search" => {
            let Some(config_path) = std::env::args().nth(2) else {
                eprintln!("usage: spindle reindex-search <config>");
                return Some(ExitCode::FAILURE);
            };
            Some(reindex_search(&config_path))
        }
        _ => None,
    }
}

const PRUNE_USAGE: &str = "usage: spindle prune-snapshots <config> [--keep N] [--dry-run]";

/// Remove all but the newest N pre-upgrade copies of the store.
fn prune_snapshots(args: &[String]) -> ExitCode {
    let mut config_path = None;
    let mut keep = 1usize;
    let mut dry_run = false;
    let mut iter = args.iter();
    while let Some(argument) = iter.next() {
        match argument.as_str() {
            "--dry-run" => dry_run = true,
            "--keep" => {
                if let Some(value) = iter.next().and_then(|value| value.parse::<usize>().ok()) {
                    keep = value;
                } else {
                    eprintln!("{PRUNE_USAGE}");
                    return ExitCode::FAILURE;
                }
            }
            other if !other.starts_with('-') && config_path.is_none() => {
                config_path = Some(other.to_owned());
            }
            _ => {
                eprintln!("{PRUNE_USAGE}");
                return ExitCode::FAILURE;
            }
        }
    }
    let Some(config_path) = config_path else {
        eprintln!("{PRUNE_USAGE}");
        return ExitCode::FAILURE;
    };
    let config = match Config::load(&config_path) {
        Ok(config) => config,
        Err(error) => {
            eprintln!("spindle: {error}");
            return ExitCode::FAILURE;
        }
    };
    match spindle_store::snapshots::prune(&config.storage.path, keep, dry_run) {
        Ok(report) => {
            for snapshot in &report.kept {
                println!(
                    "keep    {} ({} bytes)",
                    snapshot.path.display(),
                    snapshot.bytes
                );
            }
            let verb = if dry_run { "would remove" } else { "removed" };
            for snapshot in &report.removed {
                println!(
                    "{verb} {} ({} bytes)",
                    snapshot.path.display(),
                    snapshot.bytes
                );
            }
            println!(
                "prune-snapshots: {verb} {} copies, {} bytes",
                report.removed.len(),
                report.freed_bytes()
            );
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("prune-snapshots: {error}");
            ExitCode::FAILURE
        }
    }
}

/// Print the rows and bytes of each keyspace, largest first.
fn stats(config_path: &str) -> ExitCode {
    let Some(store) = open_store(config_path) else {
        return ExitCode::FAILURE;
    };
    match spindle_store::stats::store_stats(&store) {
        Ok(report) => {
            println!("{:<28} {:>14} {:>16}", "keyspace", "rows", "bytes");
            for (keyspace, one) in report.by_size() {
                println!(
                    "{:<28} {:>14} {:>16}",
                    format!("{keyspace:?}"),
                    one.rows,
                    one.bytes
                );
            }
            if report.unknown.rows > 0 {
                println!(
                    "{:<28} {:>14} {:>16}",
                    "(unknown)", report.unknown.rows, report.unknown.bytes
                );
            }
            let total = report.total();
            println!("{:<28} {:>14} {:>16}", "total", total.rows, total.bytes);
            println!(
                "stats: bytes are keys and values before compression; the disk holds more until a compaction"
            );
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("stats: {error}");
            ExitCode::FAILURE
        }
    }
}

/// Rebuild every room's search index from its log.
fn reindex_search(config_path: &str) -> ExitCode {
    let Some(store) = open_store(config_path) else {
        return ExitCode::FAILURE;
    };
    match spindle_server::search_index::reindex(&store) {
        Ok(report) => {
            println!(
                "reindex-search: {} rooms, {} log entries, {} index rows written",
                report.rooms, report.entries, report.rows
            );
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("reindex-search: {error}");
            ExitCode::FAILURE
        }
    }
}

/// Check every room's records, chain and state roots.
fn verify(config_path: &str) -> ExitCode {
    let Some(store) = open_store(config_path) else {
        return ExitCode::FAILURE;
    };
    match spindle_store::verify::verify_store(&store) {
        Ok(report) => {
            println!(
                "verify: {} rooms, {} log entries checked",
                report.rooms, report.entries
            );
            if report.unverified_rooms > 0 {
                println!(
                    "verify: {} rooms hold backfilled state that is not re-derivable here (expected)",
                    report.unverified_rooms
                );
            }
            for (room, error) in &report.problems {
                eprintln!("verify: {room}: {error}");
            }
            if report.is_intact() {
                println!("verify: the store is intact");
                ExitCode::SUCCESS
            } else {
                eprintln!("verify: {} rooms have problems", report.problems.len());
                ExitCode::FAILURE
            }
        }
        Err(error) => {
            eprintln!("verify: {error}");
            ExitCode::FAILURE
        }
    }
}

// `concat!` of whole lines, not a `\` continuation: a continuation drops the
// next line's leading spaces, which flattened the option list.
const GC_USAGE: &str = concat!(
    "usage: spindle gc <config> [--dry-run] [--max-marks N]\n",
    "  Deletes state-trie nodes that no stored record reaches. The server must be stopped.\n",
    "  --dry-run      report what would be deleted and delete nothing\n",
    "  --max-marks N  hold at most N reachable-node addresses in memory (default 4194304,\n",
    "                 about 200 MB); the rest go to a scratch database next to the store,\n",
    "                 removed when the run ends. The result does not depend on N.",
);

const MAINTAIN_USAGE: &str = concat!(
    "usage: spindle maintain <config> [--dry-run] [--max-marks N]\n",
    "  Deletes state-trie nodes that no stored record reaches, then compacts the store\n",
    "  so the freed bytes return in the same run. The server must be stopped.\n",
    "  --dry-run      report what would be deleted and delete and compact nothing\n",
    "  --max-marks N  hold at most N reachable-node addresses in memory (default 4194304,\n",
    "                 about 200 MB); the rest go to a scratch database next to the store,\n",
    "                 removed when the run ends. The result does not depend on N.",
);

/// Parse `gc`'s arguments and run it.
fn gc_command(args: &[String]) -> ExitCode {
    let mut config_path = None;
    let mut dry_run = false;
    let mut max_marks = spindle_store::gc::DEFAULT_MAX_MARKS;
    let mut iter = args.iter();
    while let Some(argument) = iter.next() {
        match argument.as_str() {
            "--dry-run" => dry_run = true,
            "--max-marks" => match iter.next().and_then(|value| value.parse::<usize>().ok()) {
                Some(value) if value > 0 => max_marks = value,
                _ => {
                    eprintln!("{GC_USAGE}");
                    return ExitCode::FAILURE;
                }
            },
            "--help" | "-h" => {
                println!("{GC_USAGE}");
                return ExitCode::SUCCESS;
            }
            other if !other.starts_with('-') && config_path.is_none() => {
                config_path = Some(other.to_owned());
            }
            _ => {
                eprintln!("{GC_USAGE}");
                return ExitCode::FAILURE;
            }
        }
    }
    let Some(config_path) = config_path else {
        eprintln!("{GC_USAGE}");
        return ExitCode::FAILURE;
    };
    gc(&config_path, dry_run, max_marks)
}

/// Collect the store's unreachable state-trie nodes, or with `dry_run`
/// count them.
fn gc(config_path: &str, dry_run: bool, max_marks: usize) -> ExitCode {
    let Some((store, config)) = open_store_with_config(config_path) else {
        return ExitCode::FAILURE;
    };
    // Beside the store, not in the system temp directory: the spill can
    // reach gigabytes and the store's disk is the one sized for that.
    let mut scratch = config.storage.path.clone().into_os_string();
    scratch.push(".gc-scratch");
    let options = spindle_store::gc::GcOptions {
        max_marks,
        scratch: Some(scratch.into()),
    };
    match spindle_store::gc::collect_state_nodes_with(&store, dry_run, &options) {
        Ok(report) => {
            print_gc_report(&report, dry_run);
            if dry_run {
                println!("gc: dry run, nothing deleted");
            }
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("gc: {error}");
            ExitCode::FAILURE
        }
    }
}

/// The collection's report, in the words every command that runs one
/// prints. `maintain` runs the same collection as `gc`, and an operator
/// comparing the two runs should not have to translate.
fn print_gc_report(report: &spindle_store::gc::GcReport, dry_run: bool) {
    println!(
        "gc: {} root-holding rows; {} reachable state nodes ({} bytes, {} node reads)",
        report.holders, report.marked, report.marked_bytes, report.node_reads
    );
    println!(
        "gc: at most {} marked addresses in memory, {} spilled to disk",
        report.peak_marked, report.spilled
    );
    let verb = if dry_run { "would sweep" } else { "swept" };
    println!(
        "gc: {verb} {} unreachable state nodes ({} bytes)",
        report.swept, report.swept_bytes
    );
    if report.dropped_cache_rows > 0 {
        println!(
            "gc: {} unreadable current-state cache rows {}",
            report.dropped_cache_rows,
            if dry_run {
                "would be dropped"
            } else {
                "dropped"
            }
        );
    }
}

fn maintain_command(args: &[String]) -> ExitCode {
    let mut config_path = None;
    let mut dry_run = false;
    let mut max_marks = spindle_store::gc::DEFAULT_MAX_MARKS;
    let mut iter = args.iter();
    while let Some(argument) = iter.next() {
        match argument.as_str() {
            "--dry-run" => dry_run = true,
            "--max-marks" => match iter.next().and_then(|value| value.parse::<usize>().ok()) {
                Some(value) if value > 0 => max_marks = value,
                _ => {
                    eprintln!("{MAINTAIN_USAGE}");
                    return ExitCode::FAILURE;
                }
            },
            "--help" | "-h" => {
                println!("{MAINTAIN_USAGE}");
                return ExitCode::SUCCESS;
            }
            other if !other.starts_with('-') && config_path.is_none() => {
                config_path = Some(other.to_owned());
            }
            _ => {
                eprintln!("{MAINTAIN_USAGE}");
                return ExitCode::FAILURE;
            }
        }
    }
    let Some(config_path) = config_path else {
        eprintln!("{MAINTAIN_USAGE}");
        return ExitCode::FAILURE;
    };
    maintain(&config_path, dry_run, max_marks)
}

/// Collect the store's unreachable state nodes and compact the store,
/// or with `dry_run` count the nodes and stop.
fn maintain(config_path: &str, dry_run: bool, max_marks: usize) -> ExitCode {
    let Some((store, config)) = open_store_with_config(config_path) else {
        return ExitCode::FAILURE;
    };
    // The collection's scratch, beside the store as in `gc`.
    let mut scratch = config.storage.path.clone().into_os_string();
    scratch.push(".gc-scratch");
    let options = spindle_store::gc::GcOptions {
        max_marks,
        scratch: Some(scratch.into()),
    };
    match spindle_store::maintain::maintain(&store, dry_run, &options) {
        Ok(report) => {
            print_gc_report(&report.gc, dry_run);
            if dry_run {
                println!("maintain: dry run, nothing deleted or compacted");
            } else {
                println!(
                    "maintain: store files {} bytes before, {} after ({} returned)",
                    report.disk_before,
                    report.disk_after,
                    report.returned()
                );
            }
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("maintain: {error}");
            ExitCode::FAILURE
        }
    }
}
