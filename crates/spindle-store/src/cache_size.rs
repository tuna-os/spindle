//! How large the block cache is when the operator does not say.
//!
//! The engine reads the store in blocks, and keeps the ones it has read in
//! one cache of a fixed size. Two kinds of block matter far more than their
//! number suggests: a segment's index, which says where a key's data block
//! is, and its filter, which says whether the key can be there at all. In
//! the upper levels of the tree each is one block for the whole segment, a
//! megabyte or more. When the cache cannot hold them, reading one row of a
//! kilobyte first reads and checksums megabytes of index.
//!
//! The engine's default is 32 MiB, whatever the store and the machine. The
//! cache is also split into shards, four per core rounded up to a power of
//! two, and never keeps a block larger than most of a shard. On four cores
//! that is a limit of 1.6 MiB a block, under the index of a full segment,
//! which is then read again for every row however few segments are in use.
//! So the cache is sized from the memory this process may use.

use std::path::Path;

const MIB: u64 = 1024 * 1024;

/// The engine's own default, and the least this module ever chooses.
pub const MIN_CACHE_BYTES: u64 = 32 * MIB;

/// The most this module chooses for a machine of up to 16 cores.
const MAX_CACHE_BYTES: u64 = 512 * MIB;

/// The most it chooses per core past that.
///
/// A fixed ceiling would stop working on a machine with many cores, whose
/// cache has many shards. This keeps every shard at 4 MiB or more, room for
/// the index of a full segment.
const MAX_CACHE_BYTES_PER_CORE: u64 = 32 * MIB;

/// One part in this many of the memory available goes to the cache.
///
/// The engine's documentation suggests a fifth to a quarter. An eighth is
/// more careful, because the rooms held open in memory are not in the cache
/// and grow beside it.
const MEMORY_SHARE: u64 = 8;

/// The block cache for this process, in bytes: an eighth of the memory it
/// may use, between 32 MiB and 512 MiB (more past 16 cores).
///
/// The memory it may use is the machine's, or a control group's limit when
/// one is lower: a container or a systemd unit with `MemoryMax`. Where
/// neither can be read, which is every system but Linux, it is 32 MiB.
///
/// This is a ceiling and not a reservation. The cache starts empty and
/// grows only with the blocks that are read.
#[must_use]
pub fn automatic() -> u64 {
    let cores = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
    available_memory(Path::new("/")).map_or(MIN_CACHE_BYTES, |memory| {
        for_memory(memory, u64::try_from(cores).unwrap_or(1))
    })
}

fn for_memory(memory: u64, cores: u64) -> u64 {
    let ceiling = MAX_CACHE_BYTES.max(cores.saturating_mul(MAX_CACHE_BYTES_PER_CORE));
    (memory / MEMORY_SHARE).clamp(MIN_CACHE_BYTES, ceiling)
}

/// The memory this process may use, with `/proc` and `/sys` under `root`.
fn available_memory(root: &Path) -> Option<u64> {
    let machine = std::fs::read_to_string(root.join("proc/meminfo"))
        .ok()
        .and_then(|text| parse_mem_total(&text));
    machine.into_iter().chain(cgroup_limit(root)).min()
}

fn parse_mem_total(meminfo: &str) -> Option<u64> {
    let kib: u64 = meminfo
        .lines()
        .find_map(|line| line.strip_prefix("MemTotal:"))?
        .split_whitespace()
        .next()?
        .parse()
        .ok()?;
    kib.checked_mul(1024)
}

/// The lowest memory limit of the control groups this process is in.
///
/// Every ancestor's limit applies as well as the group's own, so all of
/// them are read. Inside a container the group's path can name a directory
/// only the host has; the walk up then still ends at the mount's root,
/// where the container's own limit is.
fn cgroup_limit(root: &Path) -> Option<u64> {
    let groups = std::fs::read_to_string(root.join("proc/self/cgroup")).ok()?;
    groups
        .lines()
        .filter_map(|line| {
            // `hierarchy:controllers:path`, with no controllers in version 2.
            let mut fields = line.splitn(3, ':').skip(1);
            let controllers = fields.next()?;
            let path = fields.next()?.trim_start_matches('/');
            let (mount, file) = if controllers.is_empty() {
                ("sys/fs/cgroup", "memory.max")
            } else if controllers.split(',').any(|name| name == "memory") {
                ("sys/fs/cgroup/memory", "memory.limit_in_bytes")
            } else {
                return None;
            };
            Path::new(path)
                .ancestors()
                .filter_map(|group| {
                    // Version 2 says `max` for no limit, which does not parse.
                    std::fs::read_to_string(root.join(mount).join(group).join(file))
                        .ok()?
                        .trim()
                        .parse::<u64>()
                        .ok()
                })
                .min()
        })
        .min()
}

#[cfg(test)]
mod tests {
    use super::*;

    const GIB: u64 = 1024 * MIB;

    fn system(files: &[(&str, &str)]) -> tempfile::TempDir {
        let root = tempfile::tempdir().unwrap();
        for (path, text) in files {
            let path = root.path().join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        }
        root
    }

    const TWELVE_GIB: (&str, &str) = (
        "proc/meminfo",
        "MemTotal:       12582912 kB\nMemFree:  1 kB\n",
    );

    #[test]
    fn the_size_follows_memory_between_the_two_bounds() {
        assert_eq!(for_memory(128 * MIB, 1), 32 * MIB);
        assert_eq!(for_memory(GIB, 2), 128 * MIB);
        assert_eq!(for_memory(2 * GIB, 2), 256 * MIB);
        assert_eq!(for_memory(12 * GIB, 2), 512 * MIB);
        assert_eq!(for_memory(12 * GIB, 16), 512 * MIB);
        // Many cores means many shards, and each must still hold an index.
        assert_eq!(for_memory(256 * GIB, 64), 2 * GIB);
    }

    #[test]
    fn without_a_limit_the_machine_decides() {
        let root = system(&[
            TWELVE_GIB,
            ("proc/self/cgroup", "0::/system.slice/spindle.service\n"),
            (
                "sys/fs/cgroup/system.slice/spindle.service/memory.max",
                "max\n",
            ),
        ]);
        assert_eq!(available_memory(root.path()), Some(12 * GIB));
    }

    #[test]
    fn a_limit_on_the_group_or_on_a_parent_is_honoured() {
        let root = system(&[
            TWELVE_GIB,
            ("proc/self/cgroup", "0::/system.slice/spindle.service\n"),
            ("sys/fs/cgroup/system.slice/memory.max", "1073741824\n"),
            (
                "sys/fs/cgroup/system.slice/spindle.service/memory.max",
                "2147483648\n",
            ),
        ]);
        assert_eq!(available_memory(root.path()), Some(GIB));
    }

    #[test]
    fn a_container_whose_group_path_is_the_hosts_reads_its_own_root() {
        let v2 = system(&[
            TWELVE_GIB,
            ("proc/self/cgroup", "0::/kubepods/pod1/abc\n"),
            ("sys/fs/cgroup/memory.max", "536870912\n"),
        ]);
        assert_eq!(available_memory(v2.path()), Some(512 * MIB));

        let v1 = system(&[
            TWELVE_GIB,
            (
                "proc/self/cgroup",
                "5:cpu,cpuacct:/docker/abc\n4:memory:/docker/abc\n",
            ),
            ("sys/fs/cgroup/memory/memory.limit_in_bytes", "536870912\n"),
        ]);
        assert_eq!(available_memory(v1.path()), Some(512 * MIB));
    }

    #[test]
    fn a_version_1_group_without_a_limit_does_not_raise_the_machines() {
        let root = system(&[
            TWELVE_GIB,
            ("proc/self/cgroup", "4:memory:/\n"),
            (
                "sys/fs/cgroup/memory/memory.limit_in_bytes",
                "9223372036854771712\n",
            ),
        ]);
        assert_eq!(available_memory(root.path()), Some(12 * GIB));
    }

    #[test]
    fn a_system_that_says_nothing_gets_no_answer() {
        assert_eq!(available_memory(system(&[]).path()), None);
        let garbled = system(&[("proc/meminfo", "MemTotal: lots\n")]);
        assert_eq!(available_memory(garbled.path()), None);
    }
}
