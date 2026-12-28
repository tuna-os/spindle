# Benchmarks

Measurements, methodology, and the results that do not favour us. A suite that
only reports its wins is not evidence (#34).

## Where the current numbers are

**Published automatically every week from `main` (and on demand):**
<https://tuna-os.github.io/spindle/> — with
[`latest.json`](https://tuna-os.github.io/spindle/latest.json) as the raw data
and a per-commit copy kept beside it, so a regression can be traced to the run
that caught it.

**The tables in this document are dated snapshots, not the live figures.** They
are here because the analysis around them needs something concrete to point at,
and they are what the numbers looked like when that analysis was written. The
published results are authoritative; where the two disagree, this document is
the stale one.

That split is deliberate. A figure typed into prose has nothing holding it to
the code, so it drifts the first time somebody changes one and not the other —
which is the same failure the rest of this repository spends effort avoiding
(see `crates/spindle-server/src/surface.rs`, or the frozen format fixtures).
What belongs in a document is the reasoning: what a comparison establishes, what
it does not, and which caveats travel with the number. Reasoning does not go
stale on a runner change. Wall times do.

## What is measured, and what is not

| Comparison | Status |
|---|---|
| Bounded fork search vs the exhaustive walk it replaced | Done (#33) |
| Persistent state trie vs `im` and vs cloning per event | Done, below |
| Structural sharing: nodes created per update | Done, asserted as a test |
| What content addressing buys: bytes per state change, state at a past point (#80) | Done, below, both sides of the trade |
| Storage append and reopen at a million events | Done (#47) |
| Durability cost: strict vs relaxed | Done (#47) |
| Our fast path vs `ruma-state-res`, **correctness** | Done (#55), below |
| Our fast path vs `ruma-state-res`, performance | Done, below — and the result is narrower than the spec implies |
| `/messages`, `/sync`, join latency vs **Synapse** | Done at M1, below (#42) |
| The same vs **Continuwuity** (conduwuit lineage) | Done, below (#42) |
| The same vs **Tuwunel** | Done from M2 close-out on, below |
| All four at three rounds a side, under the separation rule (#171) | Done, below — the first sitting the page judges by its own repeatability |
| The same vs **Dendrite** (Element's Go server), five in the field | Done from the second M7 sitting on, below |
| Hub mode (MSC3995) off, on and mixed: forks saved, requests and bytes added (#1278) | Done, below, in counts |
| The three parity lines of #42, pass or fail per sitting | Done, below; line 3 has its federated and concurrent cells since #647, and fails against Tuwunel |

Everything here is **algorithmic**, measured inside the library. None of it is a
server throughput figure and none of it should be quoted as one. Server-to-
server comparison starts at M1 and is defined in #42.

### Interned state keys: before and after (#79, 2026-10-10)

**Verdict: a trade, with a measured first-sight regression.** At 50,000 keys,
replacement of existing slots has an after/before normalized median of 0.46×.
Allocation of new slots has a median of 1.83×. This does not establish a general
speedup. First-sight updates at 1,000 and 50,000 keys regress in every observed
normalized range. The ranges overlap for every other comparison, including the
large-room replacement result, so three noisy rounds do not establish a stable
win there. Lookup remains several times slower than the HashMap control.

The baseline is `496a77a`; the interned implementation is `10d269b`. Each runs
with a control in the same process: `imbl` for updates, `HashMap` for lookup.
The numbers below are medians of three **HAMT/control mean-time ratios**, with
the observed minimum and maximum in parentheses. Lower is faster. The last
column divides those medians; it is not a ratio of unpaired wall times. The
ranges are observations, not confidence intervals.

| Workload | Keys | Before / control (range) | After / control (range) | After / before medians |
|---|---:|---:|---:|---:|
| First-sight updates | 100 | 1.68× (1.30–1.72) | 1.23× (1.16–1.98) | 0.73× |
| First-sight updates | 1,000 | 0.80× (0.65–1.36) | 1.56× (1.46–1.99) | 1.96× |
| First-sight updates | 10,000 | 1.34× (1.08–2.25) | 1.17× (0.95–1.82) | 0.87× |
| First-sight updates | 50,000 | 0.64× (0.51–0.95) | 1.18× (1.18–1.72) | 1.83× |
| Existing-key replacements | 100 | 1.95× (1.24–2.75) | 2.24× (1.38–2.90) | 1.15× |
| Existing-key replacements | 1,000 | 0.88× (0.47–1.17) | 1.53× (0.87–1.65) | 1.74× |
| Existing-key replacements | 10,000 | 1.89× (0.81–2.92) | 1.06× (0.82–1.26) | 0.56× |
| Existing-key replacements | 50,000 | 2.01× (1.04–2.15) | 0.92× (0.71–1.05) | 0.46× |
| One warm lookup | 1,000 | 7.75× (4.17–8.04) | 5.76× (5.46–9.94) | 0.74× |
| One warm lookup | 50,000 | 5.86× (3.75–9.00) | 7.55× (3.89–7.78) | 1.29× |

First-sight updates begin with an empty trie and a fresh table, so the timed
loop includes allocation of intern ids. Replacement updates seed the trie and
table before timing, replace every existing slot once, and retain all snapshots.
Both update groups time the release of that history too. The lookup benchmark repeats a warm key near the middle; it does not measure a distribution of room requests.

Each leaf uses a u64 for its state key. It still stores
string event ids and must resolve keys through the shared table. New keys pay
for table allocation and its mutex; existing keys still pay for table lookup.
This evidence does not attribute the timing changes to any one of those costs,
and does not measure memory use, write bytes, or server throughput.

Three rounds alternate baseline/branch, branch/baseline, baseline/branch. Each
uses Criterion with 10 samples, 0.5 seconds of warm-up and a target of 1 second
for measurement. Expensive groups extend the measurement to get 10 samples.

The host has two logical CPUs: `Xeon Platinum 8259CL`.
It runs Rust 1.90.0, concurrent builds and has swap pressure. Initial load averages were 12–24. Controls run
sequentially within each process: normalization cannot remove changes in host
contention during a run. Use a quiet host before you claim a stable win.

[Collected estimates and normalized ratios](evidence/intern-state-keys-20261010.json)
include all six runs and binary hashes. The
[baseline benchmark patch](evidence/intern-state-keys-baseline.patch) adds the
same 50,000-key and replacement workloads to `496a77a`. Apply it to that
revision, build each arm with `cargo bench -p spindle-core --bench
state_snapshot --no-run`, and run each binary in the recorded order with a
separate `CRITERION_HOME`. The evidence records the exact filter and options.

### The other side of the trie's losses (#80)

The micro-benchmark page has always shown the trie losing to `im` on retained
updates (1.4–2.1×) and to a `HashMap` on a single lookup (about 12×). Both
rows are fair and both stay. What they left out is what the trie does that
neither alternative can: its nodes have content addresses, so persisting a
state change writes the copied path and stops at the first node the previous
snapshot already held. `benches/state_snapshot.rs` now measures that beside
the losses, and `tests/state_sharing.rs` asserts the bytes.

| Entries | Bytes per change, ours | Bytes per change, `im` serialised whole | Time, ours | Time, `im` |
|---|---|---|---|---|
| 100 | 1,368 | 5,310 | 5.1 µs | **3.5 µs** |
| 1,000 | 1,880 | 54,810 | 6.1 µs | 22.7 µs |
| 10,000 | 2,590 | 567,810 | 8.5 µs | 244.7 µs |

The `im` side is charged nothing for format: length-framed key/value pairs,
the floor of any serialisation. At a hundred entries it still wins on time,
because hashing a path costs more than copying five kilobytes. From a
thousand on, the bytes are the story: the delta stays under three kilobytes
while the whole-state write grows with the room, and the test holds the
10,000-entry ratio at fifty or better.

State at a past point is the same trade seen from the read side. Three ways
to answer "what was the state after `li`", all measured at 100, 1,000 and
10,000 entries:

| Way | 100 | 1,000 | 10,000 |
|---|---|---|---|
| Resident snapshot (inside the window the log keeps in memory) | 29 ns | 36 ns | 36 ns |
| Rehydrate from the node store (outside the window) | 35 µs | 392 µs | **5.5 ms** |
| A hundred-hop delta replay on an `im` map (Synapse's `_MAX_STATE_DELTA_HOPS`) | 19 µs | 84 µs | 178 µs |

Inside the resident window the linear log answers in constant time, three
orders of magnitude under the delta walk. Outside it, rehydration reads the
whole state by address and verifies every node, and at ten thousand entries
that is thirty times slower than the replay. That row is a loss and it is
published as one: the window is what makes the trade pay, so where it ends
(`DEFAULT_RESIDENT_WINDOW`, 512 snapshots) is a tuning question with a
measured cost on either side, not a constant.

## Method

Published runs execute on a GitHub Actions `ubuntu-24.04` runner, which is both
slower and noisier than a workstation by an amount that varies run to run. The
snapshots below were taken on the development host. Neither is comparable to the
other in absolute terms, which is why **ratios measured inside a single run are
the result** and wall times are context.

Rust 1.89, release mode, Criterion. Absolute times
are not portable between machines; the **shape across sizes** is the result, and
that is what the commentary below reads.

```bash
cargo bench -p spindle-core --bench state_snapshot
cargo bench -p spindle-core --bench fork_window
cargo test -p spindle-store --release --test scale -- --ignored --nocapture
```

### A sitting is several rounds

Every server-to-server table below was collected by `scripts/api-benchmark.py`,
which takes 25 samples per cell and reports their median. That damps the
within-round tail and says nothing about the between-round one: fresh store,
page cache, CPU frequency, the registration history the driver builds up.
Six rounds of an *identical* binary on the same idle host moved the median
cell by 1.38× and the worst by 2.80× (#171, and "M5: the axis the sweep never
varied" below), so a single round cannot tell a 1.1× from noise, and the
page used to colour it anyway.

So a sitting is now several rounds, and the tooling enforces the shape:

- **`scripts/bench-rounds.sh`** runs every server N times against servers the
  caller already brought up, **five rounds by default** and three at minimum,
  reversing the order each round so a drift in the machine becomes spread
  the page can see rather than bias baked into whichever server ran last. It
  refuses to start above load 0.6. `scripts/bench-servers.sh` is the launch
  recipe for the four servers; `scripts/compare-against.sh` owns Spindle and
  Synapse itself and runs the same rounds for a two-way check.
- **Every round is kept.** One file per server per round,
  `docs/benchmarks/data/<group>.<server>.r<N>.json`, exactly as the driver
  wrote it. The spread is in the committed data, not in whoever ran it.
- **A published cell is the median across rounds, with the range beside
  it.** The comparisons page prints the ratio of medians and, under it, the
  band the rounds allow — their fastest round against our slowest, to their
  slowest against our fastest — and the tooltip carries both servers'
  medians and min–max in milliseconds. The charts draw the same range as a
  band behind each line.
- **A cell is called only when the rounds separate** (#176): a win when our
  slowest round beat their fastest, a loss when our fastest lost to their
  slowest, and grey otherwise however far apart the medians sit. Three
  rounds is the minimum because two identical servers separate by luck
  `2/C(2n, n)` of the time: one in three at two rounds, one in ten at three,
  one in 126 at five. The page states that expected chance-call count for
  each table and marks a call no neighbouring size agrees with (#183).
- **Sittings collected before #171 are one round each** and still render.
  They have no spread to read, so they are coloured by the measured 1.38×
  floor instead of the retired ±10% band, labelled unresolved, and never
  given the count or the marker that only the separation rule can justify.

`scripts/compare-benchmarks.py` prints a fresh sitting from the terminal
with the same arithmetic — each side a glob over its round files — so a
sitting reads the same on the console as it will on the page.

### One command, here and in CI

A sitting used to be an evening of remembering how each competitor is
fetched, configured and launched. It is now three recipes in the
`justfile`, and the same three steps in a workflow:

```bash
just bench-field                 # fetch or build every competitor at its pin, once
just bench-build                 # Spindle, release
just bench-sitting m7-progress-2 # up, three rounds, down, and the sidecar
just bench-render                # the site from the committed results
just bench-gate m7-progress-2    # the three parity lines of #42, on that sitting
just bench-targeted targeted-20261105             # line 3's federated cells (#647)
just bench-gate "ci-20261010 targeted-20261105"  # a sitting and a targeted run, judged together
```

- **`scripts/bench-field.sh`** holds the pins: Continuwuity 26.8.1 as its
  static release binary, Tuwunel 1.9.0 built from source at its tag (its
  release assets are gated; it needs `liburing-dev` for RocksDB), Dendrite
  0.15.2 built from source, Synapse 1.160.0 in a virtualenv with psycopg2
  beside it. Bumping a pin
  is a reviewed change, because it changes what every later cell is
  compared against. A competitor whose binary is absent is left out of the
  sitting and named, never carried forward.
- **`scripts/bench-servers.sh`** brings every server up cold on loopback
  with every rate limit it exposes lifted, each configured the way its own
  documentation suggests for a single node. Synapse runs on Postgres when
  `BENCH_PG_URL` names one -- the shared-runner sittings start a container
  for it, and `just bench-pg` does locally -- and on SQLite otherwise; the
  sidecar records which, since its own docs call SQLite a development
  database and a comparison against it is a floor, not a measurement. The
  milestone sittings up to m7 ran it on SQLite. Dendrite runs with SQLite per
  component (its global database block is Postgres-only), the NATS bus
  in-process, federation off, and open registration — which it refuses
  without a flag whose name says what it thinks of the idea; fair, this is
  a loopback benchmark and not a deployment.
- **`scripts/bench-sitting.sh`** is the order they go in, and writes
  `docs/benchmarks/data/<group>.sitting.json` beside the round files: the
  host's CPU, cores and kernel, the versions measured, the Spindle commit,
  and which servers were absent. The page renders it as the sitting's
  provenance.
- **The `bench-sitting` workflow** runs the same thing weekly on a
  GitHub-hosted runner and files the result as a pull request under a
  `ci-<date>` group. A shared runner is a slower, noisier host than the
  developer machine the milestone sittings come from, so the page keeps the
  two apart — its own section, the same charts and rules — and a person
  reads the sidecar before the numbers join the record. That is what keeps
  the page current between milestones without letting a runner's noise
  overwrite a milestone's number.
- **`scripts/federated-benchmark.py`** measures the three line 3 cells
  that the client-server driver cannot make (#647). The
  `targeted-sitting` workflow runs it on demand, and on each pull
  request that changes it. "Line 3 against Synapse and Tuwunel" below
  gives the method and the results.

On the page itself, every rival is a toggle. Synapse's column is often ten
times the Rust servers' and flattens their lines to the axis, so a reader
can take it out of the frame — or click *Rust servers only*, or switch to a
log scale — and the charts rescale and the tables drop the column. Hiding
a server changes the drawing, never the data: the committed files, the
tallies and every ratio are computed before the page knows what was
chosen.

### The parity gate

#42 sets three lines for the comparison:

1. Spindle is never slower than Synapse.
2. Spindle stays within 1.2× of Tuwunel on general workloads.
3. Spindle is much faster on the workloads that the design targets.

`scripts/parity-gate.py` reads the results of one group and gives each line a status.
It uses the separation rule from `sitting.py` at each room size. A cell that
the rounds do not separate is noise, not a loss. For line 3, "much faster"
means a separated win of 1.38× or more against each rival. 1.38× is the
repeatability that this host showed for one round.

Line 3 does not pass while a target workload has no measurement. The
weekly comparison does not hold three of the five target workloads: the
10,000-member federated join, the catch-up after a partition, and
concurrent send. `scripts/federated-benchmark.py` measures them in a
`targeted-<date>` group. Give the gate the two group names, and it reads
the two groups together.

The gate compares each cell only in the group that measured it, and it
stops if two groups hold the same cell. It lists each target workload
that no group holds, or that has no Synapse side or no Tuwunel side. A
failed line gives a non-zero exit. The weekly workflow puts the report in
the body of its pull request.

## Client-server API vs Synapse, at M1

Run with `scripts/compare-against.sh`, which owns both servers: it installs
Synapse into a virtualenv, generates its config, builds Spindle, and runs
the same driver against both — same host, same sitting, same
`api-benchmark.py`. A number from one machine set against a number from
another is not evidence, so the script does not offer the option. (At M1
the script ran each server once; since #171 it keeps both up and runs them
in alternating rounds, so the tables in this section are single-round and
should be read under the caveat in "A sitting is several rounds".)

Synapse runs from a virtualenv rather than Docker deliberately. A Docker
daemon is not available in the sandbox where most of this work happens, and a
comparison that can be skipped for want of a daemon is a comparison that will
be skipped.

Spindle at M1 (`a883e0e` plus the leave section) against Synapse 1.159.0,
mean of 25 samples after 5 warmups, milliseconds:

| operation | spindle @1600 | synapse @1600 | ratio |
|---|---|---|---|
| join | 1.371 | 41.577 | **30.3× faster** |
| send | 1.485 | 24.628 | **16.6× faster** |
| messages_page | 1.088 | 5.411 | **5.0× faster** |
| state | 0.803 | 2.692 | **3.4× faster** |
| sync_initial | 1.722 | 3.302 | **1.9× faster** |
| context_deep (at 3200) | 1.076 | 5.501 | **5.1× faster** |

### What this establishes

On a single-node local workload, Spindle is faster than Synapse on every
operation the driver measures, at every room size measured. That is a real
result, and it is worth roughly what it looks like to a user: joins and sends
are the operations a client waits on most, and they are 17–30× quicker.

It is very likely a **constant-factor** win rather than an asymptotic one.
Synapse is Python with an ORM and Spindle is Rust reading a materialized
snapshot; a 20× gap on `send` is the sort of number that difference produces on
its own, with no help from the log being linear.

### What it does not establish — and why this method never will

SPEC §18.1's claims are about how cost *changes*: with room size, and with fork
depth. This driver cannot test them, and after extending it to try, the reason
turns out to be structural rather than a matter of turning the sizes up.

`context_deep` was added specifically to probe it. It asks `/context` for the
*oldest* event in the room, which is the sharpest question reachable over the
client-server API: what was the state back there? A server that stores state as
a DAG should have to resolve or walk to answer; a server keeping a
content-addressed snapshot per event reads one.

The result at 200 → 3200 events:

| | growth | |
|---|---|---|
| `context_deep`, Spindle | 0.97× | flat |
| `context_deep`, Synapse | 0.97× | **also flat** |

Synapse is flat because **there is nothing for it to resolve.** State
resolution runs when a room's history forks, and a single server linearizes
everything it accepts — forks arrive over *federation*. Synapse's state groups
make state-at-a-point a direct lookup in an unforked room, so on this workload
it is doing the same asymptotic work we are, more slowly.

That is a finding about the methodology, and it retires an assumption: **no
amount of client-server benchmarking against a single peer can demonstrate the
design's central claim**, because the workload that triggers the cost cannot be
constructed through that API. Bigger rooms will not fix it. More samples will
not fix it.

The rig that can is the federated one — #16's class-D fork handling against a
real Synapse, where forks exist because two servers accepted events
concurrently. Until that exists, this table should be read as "faster in
practice today", not as evidence for the architecture.

Tuwunel is not in this table. It needs a build the sandbox does not have; the
script is server-agnostic and takes a base URL, so adding it is a matter of
getting a binary rather than of writing code.

## Client-server API vs Continuwuity, at M1

The user's framing is the right one: Synapse is the API reference, but the
conduwuit-lineage Rust servers are the performance bar. Continuwuity 26.8.1,
**their `maxperf` release build**, same host, same driver, same sitting
(`--registration-token`, because continuwuity refuses open registration —
the driver adapting at the front door is what keeps the workload identical
behind it).

Milliseconds, mean of 15 samples, at 3 200 events:

| operation | spindle | continuwuity | ratio |
|---|---|---|---|
| join | 1.233 | 6.218 | **5.0× faster** |
| send | 1.350 | 4.530 | **3.4× faster** |
| context_deep | 1.189 | 3.543 | **3.0× faster** |
| messages_page | 0.929 | 2.769 | **3.0× faster** |
| state | 0.694 | 1.054 | **1.5× faster** |
| sync_initial | 2.077 | 2.518 | **1.2× faster** |

Two readings matter more than the ratios.

**Continuwuity's `send` grows 2.56× from 200 to 3 200 events while ours holds
1.07×.** This is the first competitor curve that bends on this workload —
Synapse's stayed flat everywhere — and `send` is the hot path the linear log
exists for. Against the sibling whose architecture is closest to ours, the
flat-cost claim finally has a comparative data point, not just an absolute
one.

**`sync_initial` is the closest race** (1.0× at 800 events — a tie inside
noise). If any operation deserves the next look, it is that one; #12's
sliding sync will reshape it anyway.

Same caveat as the Synapse table: no forks, so no state resolution on either
side. The curves compare storage and read-path shape, not the exception path.

## M2 progress: sliding sync on the curve, both competitors re-measured

Run at the sliding-sync slice (#105), with `sliding_window` added to the
driver: the MSC4186 request Element X makes where classic clients call
`/sync` — an 11-room window with names and a 3-event timeline. All three
servers implement the MSC, so for the first time the column is a
three-way comparison of the same feature.

Milliseconds, mean of 15 samples, at 3 200 events:

| operation | spindle | continuwuity 26.8.1 | synapse 1.159.0 |
|---|---|---|---|
| sliding_window | **1.079** | 1.361 (1.3×) | 8.902 (8.2×) |
| join | **1.412** | 6.073 (4.3×) | 43.873 (31×) |
| send | **1.481** | 4.858 (3.3×) | 23.937 (16×) |
| context_deep | **1.114** | 3.989 (3.6×) | 5.031 (4.5×) |
| messages_page | **1.225** | 2.787 (2.3×) | 6.771 (5.5×) |
| state | **0.548** | 0.813 (1.5×) | 2.798 (5.1×) |
| sync_initial | **1.712** | 2.775 (1.6×) | 3.302 (1.9×) |

Three findings:

**The send-growth result replicates.** Continuwuity's `send` grew 2.56× in
the M1 run and 2.67× here, against our 1.10× — two independent runs, same
shape. What looked like one run's curve is now a repeatable property of the
comparison.

**The new endpoint starts ahead.** `sliding_window` was implemented against
this storage the day it was measured, and already edges the conduwuit
lineage's own implementation of the same MSC (1.1–1.3×) and clears Synapse's
by 8×. The room-list question — "the visible slice, sorted by activity" — is
one point read per room here, and that shows.

**`sync_initial` stopped being the closest race.** The 1.0×-at-800 tie from
the M1 run reads as 1.6× here; run-to-run variance on this host is real, so
the honest statement is "between 1.0× and 1.6×", and sliding sync is the
endpoint that matters for new clients anyway.

Nothing is slower than either competitor at any size measured.

## M2 close-out: all three siblings, one sitting — and the loss that earned its keep

The milestone-closing run, 2026-08-27, on the M2-complete server (through
#113). Four servers, one host, one sitting, cold databases, the machine
otherwise idle, every serving binary verified by `pgrep` before its leg:
Spindle, Synapse 1.159.0, Continuwuity 26.8.1, and — for the first time —
**Tuwunel 1.9.0, built from source** (the release-asset 403 recorded in #42
stopped blocking once the source tree built here: `liburing-dev`, Rust
1.95.0, and `RUSTFLAGS="--cfg ruma_unstable_exhaustive_types"`, which
upstream injects outside the repo). Raw results:
`docs/benchmarks/data/m2-final.*`, rendered on the comparisons page.

**60 of 63 cells favour Spindle.** Medians, milliseconds, ratio = theirs/ours:

| op/size | spindle | synapse | continuwuity | tuwunel |
|---|---|---|---|---|
| send/3200 | 1.18 | 23.3 (19.8×) | 4.02 (3.4×) | 2.74 (2.3×) |
| join/3200 | 1.41 | 37.7 (26.7×) | 5.95 (4.2×) | 4.31 (3.1×) |
| messages_page/3200 | 1.00 | 6.99 (7.0×) | 4.08 (4.1×) | 1.86 (1.9×) |
| context_deep/3200 | 1.18 | 5.03 (4.3×) | 4.57 (3.9×) | 1.79 (1.5×) |
| state/3200 | 0.53 | 2.58 (4.9×) | 1.16 (2.2×) | 0.86 (1.6×) |
| sync_initial/3200 | 1.92 | 3.24 (1.7×) | 2.87 (1.5×) | 2.10 (1.1×) |
| sliding_window/3200 | 1.25 | 8.44 (6.8×) | 1.17 (0.94×) | 1.51 (1.2×) |

(Full 63-cell matrix on the comparisons page; the 200 and 800 columns tell
the same story.)

### The loss that was real, and what it bought

The first pass of this run reported `sliding_window` at **0.87×** against
Continuwuity — and it was the only operation whose curve grew with room
size. Investigated per the roadmap rule that a slower column is a defect
until explained: bisecting a live server pinned it to the unread count,
which read **every event body after the receipt floor** to learn its
sender. A user with no read receipt — every bot, every receipt-less
client, our own driver — paid O(room) store reads per room per sync,
classic and sliding alike: 11.79 ms for one sliding sync against a
3200-event room, 0.49 ms with a receipt at the head. #113 replaced the
walk with a per-room sender index (two binary searches); the same
pathological probe now reads 1.00 ms, and the curve above is flat.

### The three cells that remain, and why they stand

`sliding_window/200` (0.99×) and `/3200` (0.94×) vs Continuwuity, and
`state/200` (0.85×) vs Tuwunel. All three are sub-1.5 ms cells where the
two servers' bands overlap this host's run-to-run variance — measured, not
assumed: the same Spindle code produced 1.088, 1.198 and 0.829 ms for
`sliding_window/800` across three sittings today. None correlates with
room size (`state` is *flatter* for us: 0.68/0.68/0.53 against Tuwunel's
0.58/0.77/0.86 — the crossover by 800 is their constant factor being
smaller at trivial scale, not a curve). Disposition: within noise,
published, watched at the next milestone close rather than chased into the
noise floor now.

### What invalidated a run along the way

One intermediate Spindle leg was measured while a RocksDB build saturated
the cores, and read ~25% slow across the board. Same host and same sitting
are not enough — **same load** is part of the method, and that run was
discarded rather than averaged. The final sitting above ran on an idle
machine.

## M3 progress: the four-way re-run mid-milestone, and the sort key that hid in a body read

Measured 2026-08-27 on the M3-in-progress tree (main through #123: the
whole inbound/outbound federation surface, TLS on 8448, backfill,
`get_missing_events`; remote joins were on a branch and not in the
measured binary). Same method as the M2 close-out: Synapse 1.159.0,
Continuwuity 26.8.1 and Tuwunel 1.9.0 built from source, one idle sitting,
cold databases per leg, serving binaries pgrep-verified, sizes 200/800/3,200.
Raw results: `docs/benchmarks/data/m3-progress.*.json`; the rendered
matrix and charts are on the site's comparisons page.

The sweep, 63 cells:

- **vs Synapse: 21 of 21 faster**, 2.0×–34.8× (join 27–35×, send ~21×,
  pagination 7–8×).
- **vs Tuwunel: 21 of 21 faster or within noise** — up to 3.1×, with
  send/sync_initial at 200 events and state at 200 sitting on the 1.0×
  line inside the noise band.
- **vs Continuwuity: 19 of 21**, with `sliding_window` at 800 and 3,200
  events reading 0.90× and 0.88× — just under the noise floor.

### The investigation the two red cells earned

The same cell sat at 0.83× in the M2 close-out and was published then as
within-variance-adjacent, to be watched. Two sittings agreeing on the
direction ends that: repeatable, so a defect until explained.

A component probe on the live bench server split the endpoint into its
pieces, and the piece that scaled with the observer's room count was the
room list's recency sort: `last_activity` answered by reading each room's
**head event body from the store and parsing its JSON — per room, on
every request — to extract one i64**. The fix (#126) makes the sort key a
per-room in-memory value, filled lazily on first read and refreshed by
the append that changes it, on the shared persist spine so local,
federated and seeded-join appends all keep it honest. A cache that could
go stale earned its own mutation test: filled-on-read-never-refreshed
passes every pre-existing test (the only reorder test bumped a room
before anything was warm) and dies on the new sync-then-bump test.

Re-measured with the fixed binary, same sitting conditions, fresh cold
database: the two cells recover to **0.96× and 1.00×** — parity — and
Spindle's own `sliding_window` growth flattens from 1.28× to 1.13×
across a 16× room-size increase. No other operation moved outside
run-to-run variance. The published `m3-progress` files keep the loss
exactly as measured; the fix's numbers become the baseline the M3
close-out sitting has to confirm.

### What the driver had to learn first

The first attempt at this sitting failed against Spindle itself: #120
made registration refuse an auth dict that names no session, and the
driver had been skipping the UIA dance. It now registers the way a real
client does — unauthenticated first, then citing the session from the
401 challenge — which also left it working unchanged against the other
three servers. A conformance fix breaking our own tooling is the system
working, and it is recorded here because the method promises the same
workload through every front door.

## M3 close-out: the four-way at milestone's end — 55 of 63, and a first sitting honest enough to discard

Main at the close of M3 — federation joins, invites, leaves, knocks,
backfill, profiles, media and typing all interoperating behind a 169-test
Complement ratchet — measured against Synapse 1.159.0, Continuwuity 26.8.1
and Tuwunel 1.9.0. Same ritual as every sitting: one host, cold databases
per leg, pgrep-verified binaries, sizes 200/800/3,200, means over 25
samples, raw files committed as `m3-final.*.json`.

**The first attempt was discarded, and that is part of the record.** The
host restarted minutes before the sitting and the release build left the
1-minute load at 2.28 when the first leg started — the method says
idleness is checked, not assumed, and a sitting whose legs run under
*decaying* load hands the early legs a handicap the late legs don't pay.
The rerun waited for load 0.29 and is the sitting published here.

**The scoreboard: 55 of 63 cells faster, 6 within noise, 2 below the
floor — both investigated, one to a null result worth reading.**

- **vs Synapse: 21/21 faster**, joins 36–48×, sends 25–27×, pagination
  and deep context 5–10×.
- **vs Tuwunel: 20/21 faster or in noise.** The `state` column — the M3
  investigation that started in their tree — is confirmed flipped:
  **1.09×, 1.85×, 1.10×** in Spindle's favour, against 0.85× before the
  render cache. `sync_initial/200` read 0.89× in this sitting and 1.21×
  in the same day's discarded run; a cell that flips sign between
  sittings hours apart is variance, and it is published as measured.
- **vs Continuwuity: 19/21**, with `sliding_window/3200` at 0.77× — and
  this one got the full second look the roadmap demands.

**The sliding_window investigation, null result and all.** Two runs the
same day put the cell below the floor (0.85× loaded, 0.77× idle), which
is the repeatability rule firing. So both servers were probed live,
minutes after the sitting, same client, same instant, two shapes: a
creator sliding a fresh 3,200-event room of their own, and the driver's
exact observer shape — a second user invited, joined, then sliding.
Like-for-like, the gap does not exist: **creator shape 0.844 ms vs
0.854 ms (parity); observer shape 0.785 ms vs 0.874 ms (Spindle 1.11×
faster)**. The sitting's own Spindle value (1.009 ms) is higher than
anything the same server produces under direct measurement, and the
sitting's Continuwuity value (0.78 ms) is lower than its own probes
(0.85–0.87 ms) — the two legs caught opposite sides of the machine's
same-day swing. Decomposition shows no growth pathology either: the
request's marginal is ~0.10 ms of timeline and ~0.11 ms of
required_state over a 0.61 ms base. No fix ships because no defect was
found; the cell keeps its measured value, and this note is what it
links to.

## M3: reading Tuwunel's code for the one cell it kept winning

`state` at 200 events was the only cell Tuwunel held across two sittings —
0.85× at the M2 close-out, 0.93× at M3 progress. Two sittings, same
direction, one below the noise floor: by the roadmap's rule, a defect until
explained. So this investigation started in *their* tree, not ours.

**What their code does.** Tuwunel's `/state` handler
(`state_accessor.room_state_full_pdus`) resolves the room's compressed
state (short IDs), then fetches each PDU through RocksDB reads whose hot
path is a block-cache hit — no disk, but still a deserialization per event
per request. Ours resolved the current state from the materialized
snapshot, then paid a room-lock acquisition, a stored-body read and a JSON
parse **per state event**, plus a re-serialization of the whole response —
per request.

**What the probes actually said.** A component probe against both servers,
same host, same minute, split every request into fixed cost (an
authenticated no-op) and marginal cost (the state machinery):

|                       | spindle before | spindle after | tuwunel |
| --------------------- | -------------- | ------------- | ------- |
| fixed (whoami)        | 0.48 ms        | 0.52 ms       | 0.30 ms |
| `/state` minus fixed  | 0.22 ms        | **0.01 ms**   | 0.60 ms |

Two findings, one expected and one not. The unexpected one: Tuwunel's
*state machinery* was never faster than ours — their per-request pipeline
is simply leaner (raw-socket probes bound the true server-side gap at
~30 µs on fresh connections; the rest of the fixed-cost spread is
benchmark-client overhead, paid identically by every server the driver
measures). Their block cache was hiding a marginal cost six times ours
behind a cheaper front door.

**The fix reads like the design.** The state snapshot is content-addressed:
its BLAKE3 root *is* the identity of the full-state answer. So the rendered
`/state` body is cached per room, keyed by the root it was rendered from —
a hit is provably current, a root mismatch is the only invalidation, and
there is no TTL or write-hook to get wrong. The same read now skips the
per-event room-lock round-trip the old path paid (`event()` re-proved the
room's existence once per state event).

Re-measured with the sitting's own driver, two rounds, same host:
`state/200` went from **0.85×/0.93× against to 1.91×/1.33× for** —
0.45–0.54 ms against Tuwunel's 0.72–0.87 ms. The staleness mutant — a
cache that serves a warmed render without comparing roots — dies on a
dedicated test (warm the render, change the state, the very next read
must show it).

The honest caveat, kept as measured: the published m2-final and
m3-progress tables retain the losses. This section is what those cells
link to, and the M3 close-out sitting is where the fix gets its four-way
number.

## M5: the axis the sweep never varied, and what it was hiding

Three findings, the first of which made the other two worth looking for.
All came out of asking a simple question about the comparisons page:
*can we fix the cells where we are slower?*

### The sweep held membership at two

`scripts/api-benchmark.py` measures every operation at 200, 800 and 3,200
**events** per room. It never varied the *members*. Every room it timed
`sliding_window` and `sync_initial` against had two people in it, at every
size, in every sitting since M2.

That is not a small omission. Every endpoint in that pair is answered out
of room **state**, and the member list is the part of state that grows
without bound in exactly the rooms people complain about. Holding it at
two measures the one case where the member list costs nothing.

Varying it instead — same driver, same request shapes, `--dimension
members` — the sliding-window read was not flat at all:

| joined members | before | after | Continuwuity |
|---|---|---|---|
| 50 | 1.28 ms | 0.67 ms | 1.22 ms |
| 200 | 2.74 ms | 1.00 ms | 1.14 ms |
| 800 | 9.69 ms | 1.07 ms | 1.12 ms |

Linear in the member count, against a competitor that was flat. At 800
members it was **8.7× slower than Continuwuity** — on the endpoint Element X
calls where classic clients call `/sync`, and the page reported the same
operation as a 0.81× loss at worst, because 0.81× is what it costs when the
room has two members in it.

Three causes, all the same mistake — answering a narrow question with a
whole-room read:

1. `required_state` naming concrete keys materialized and JSON-parsed
   **every state event in the room**, then filtered down to the two or
   three asked for. Now it reads the events it was asked for. A wildcard
   still scans, because a wildcard has to.
2. `joined_count` called `joined_members().len()` — a stored-body read and
   a JSON parse per member, per room in the window, per request, to produce
   one integer. Now cached against the state root, the same way the state
   render is, so a hit is provably current.
3. `state_event` and `state_event_full` found one key by walking the
   materialized state. The state trie is a map and has always had a point
   lookup; they now use it. This one is not sliding-sync-specific — every
   auth check and every power-level read went through that walk, so all of
   them scaled with the member list.

Fixing (1) and (2) took 800 members from 9.69 ms to ~1.6 ms; (3) took the
rest of the curve out, to 1.07 ms. The shape is now flat, which is the
result — the absolute numbers are one host on one day.

The dimension is now a first-class part of the driver (`--dimension
members`), written to its own results document, because 800 members and 800
events are different questions and a chart that silently mixes them is
wrong rather than mislabelled. The renderer reads the dimension from the
results and labels the axis from it; a group that mixes the two is refused.

### The same mistake again, one layer over: lazy member loading

Once the membership axis existed, it was worth asking what else it could
see. `sync_initial` at 800 members costs ~16.9 ms, which is a tie with
Continuwuity and is *correct* — with no filter the client asked for the
whole roster and is entitled to it.

The interesting case is the one the sweep still could not see: a client
that asks for **less**. Lazy member loading (`lazy_load_members`) exists
so a client is not sent a roster it will not render — in a large room the
roster *is* the initial sync. Spindle implemented it, and implemented it
in the wrong place. `Rooms::sync` materialized and JSON-parsed every state
event including every member; `sync_join` then discarded the members the
client had asked not to receive. The narrowing happened after the
expensive part, so a lazy-loading client — which is what Element is —
paid the full roster read and got only the serialization saving for
asking.

The fix is the same shape as the sliding-window one: decide on the state
*key*, which is already in hand from the trie, so an unwanted member
event is never fetched and never parsed. Two rounds, opposite order, one
idle host:

| joined members | before | after | speedup |
|---|---|---|---|
| 50 | 1.56 ms | 1.38 ms | 1.13× |
| 200 | 2.65 ms | 1.73 ms | 1.54× |
| 800 | 7.04 ms | 2.14 ms | 3.29× |

The 1.13× at 50 is inside the noise floor below and is not counted.

What makes the 3.29× believable is not the ratio but the **controls**.
The sweep measures three operations this change must not touch, and a
host that drifted between legs would have moved them too:
`sync_initial` (no filter) 16.91 → 16.91 ms, `state` 3.77 → 3.91 ms,
`sliding_window` 1.15 → 1.00 ms. Only the column that should have moved
moved.

Caveat that travels with the number: the probe's rooms carry no chat, so
their timeline is join events and the lazy set is the ~20 most recent
joiners rather than a handful of speakers. A real room narrows further,
which makes 3.29× a floor on the benefit rather than a ceiling.

Three findings, one root: **a narrow question answered with a whole-room
read**, in three different places, none of which the benchmark could see
because it never varied the thing that makes those reads expensive.

### The comparisons page's noise band is narrower than the harness

The second finding fell out of trying to measure the first honestly. The
page colours a cell a win above 1.10× and a loss below 0.90×, calling
everything between them noise. So: how repeatable is a cell, actually?

Six rounds, same binary, same workload, same idle host, one sitting —
`max/min` per cell across the six:

| | value |
|---|---|
| median cell | 1.38× |
| p75 cell | 1.55× |
| worst cell (`state/3200`) | 2.80× |
| cells whose own spread exceeds the ±10% band | **21 of 21** |

Every cell on the page varies more between runs of *identical code* than
the band that decides whether it is printed green or red. The driver's
25-samples-and-take-the-median already damps the within-round tail; this is
between-round variance, which a single round cannot see and therefore
cannot report.

This does not retract the published results — the large ratios (3–7× on
`context_deep`, 2–4× on `messages_page`) clear that floor comfortably, and
the milestone conclusions rest on those. It does mean the **±0.1 cells were
never evidence**, in either direction, including two of the three losses
that prompted this work.

The comparisons page kept colouring them anyway. For a year it printed a
cell green at 1.19× and red at 0.90× directly above a caption saying to
treat anything inside roughly ±0.4× as unmeasured — the page contradicting
its own evidence, in the same paragraph. Single-round sittings are now
coloured by the 1.38× measured here instead of the assumed ±10%, which
moves 45 of the page's cells to grey and leaves **no loss anywhere on it**:
every red cell ever published was inside this host's own repeatability, and
the two that were investigated had already concluded exactly that from
their own probes. The large ratios are untouched. What changed is which of
them the page claims, not any number behind them. Fixing it is a change to how a sitting is
collected rather than to any one number: a sitting becomes N rounds, a cell
becomes the median across them, and the band gets derived from the observed
spread instead of assumed. That is filed separately (#171) because it
re-collects every figure on the page, and it should not ride along with a
code fix.

The rule this project runs on is that a loss gets investigated rather than
explained away. This is the same rule turned on the instrument: the
benchmark was wrong about two cells because it could not see the axis that
mattered, and imprecise about all of them because it never asked itself the
question.

### The separation rule bounds one cell, and a table is many

The fix for the band above (#176) was a separation rule: a cell is called
only when the two servers' rounds do not overlap — our slowest beat their
fastest, or the reverse. Three rounds a side is the minimum, because if the
servers were identical the chance that one side's rounds all land below the
other's is `2/C(2n, n)` — one in three at n=2, **one in ten at n=3**, one in
thirty-five at n=4.

That is a per-cell rate, and it took a sitting to notice the consequence.
The #181 sitting ran 18 cells at three rounds. Expected calls from luck
alone: `18 × 0.1 ≈ 1.8`. Observed: one. `joined_members/200` separated
cleanly in the wrong direction — all three after-rounds above all three
before-rounds — and by the letter of the rule that was a regression against
our own change.

It was not one. `room_joined_members` calls `Rooms::joined_members`; the
diff touched `Rooms::sync`, `Rooms::initial_state` and the `/sync` handler.
There is no code path from the change to that endpoint. The corroborating
detail was that the same endpoint showed nothing at 50 or 800, and a real
per-member cost does not skip the largest size.

The right answer, reached the wrong way. The mechanism check settled it;
the statistics did not, and could not — the arithmetic says roughly how
many calls in a table are chance, never **which**. Had that false call
landed on a cell the diff plausibly touched, there would have been no
principled way to tell it from a real regression.

So three things now hold, and only the first two are automated:

1. **The page states the count.** Each resolved table reports how many
   comparable cells it has and how many of them should separate by chance
   at that many rounds, beside how many actually did. A table calling one
   cell in eighteen has said almost nothing about that cell.
2. **A call nothing else supports is marked.** Where an operation is
   measured at more than one size, a call that no other size agrees with
   carries a †: the size axis is where a real per-item cost shows itself,
   so an isolated call is the shape a chance separation takes. It is a
   marker, never a recolouring — overriding a verdict the arithmetic cannot
   identify would invent a certainty the numbers do not carry. An operation
   swept at a single size is never marked, because there the question was
   never asked. A loss with an investigation behind it is not marked
   either: a cause found in the other server's code outranks a neighbouring
   cell.
3. **A regression call against our own diff needs a code path.** Before a
   wrong-direction cell is reported as a regression, there has to be a
   route from the change to the endpoint. This is what actually worked on
   #181, and writing it down makes it a rule rather than a habit.

None of this changes a published cell. Every sitting on the page predates
#171 and is single-round, so it is coloured by the old band, where
`2/C(2n, n)` says nothing at all — the count and the marker are both
withheld there rather than applied to numbers they do not describe. They
take effect on the first multi-round sitting the page carries.

## The second axis the sweep never varied: concurrency

The M5 section above records holding room membership at two for every
sitting since M2, and what that hid. The same question asked of a
different axis has a sharper answer.

`scripts/api-benchmark.py` measures with `[timed(operation) for _ in
range(samples)]`. Every sample is sequential. **One request has been in
flight at a time, in every sitting on this page.**

So every figure published here is a *latency* at concurrency 1. That is a
real and useful number — it is what a user waits — but it is not the
number an operator sizing a server asks for, and no throughput figure
against any competitor exists.

Measured with `crates/spindle-server/tests/probe.rs`, eight tokio workers
sending to eight independent rooms, debug build, in process:

| concurrency | sends/sec | fsyncs | rode | coalescing |
|---|---|---|---|---|
| 1 | 615 | 200 | 0 | 1.00× |
| 2 | 669 | 200 | 0 | 1.00× |
| 4 | 649 | 200 | 0 | 1.00× |
| 8 | 656 | 200 | 0 | 1.00× |

**Flat.** Eight clients writing to eight different rooms get the
throughput of one. Absolute values are a debug build and would be higher
in release; the flatness is the result, and a shape does not move with a
build profile.

### Why, and what it retires

`Rooms::with_room` takes a single process-wide
`Mutex<HashMap<String, RoomLog>>` and holds it across the closure — which
contains the commit *and its fsync*. Two writers are therefore never
inside `commit()` together, which the `rode` column shows directly: with
group commit present and eight clients pushing, not one commit ever rode
another's fsync.

That retires a question worth stating plainly, because it is the obvious
first guess: **a faster WAL, or a different storage engine, cannot help
here.** Postgres, RocksDB, LMDB — none of them is the constraint, because
the server never asks the store to do two things at once. The 34×
strict-vs-relaxed ratio measured below is the cost of `fsync`, and
nothing makes `fsync` faster; systems make it *rarer*. Group commit does
exactly that, and will coalesce nothing at all until the fsync moves out
of that critical section.

The ceiling is arithmetic: one lock held for roughly the CPU of an append
plus one fsync, so server-wide write throughput is about
`1 / send_latency` however many cores or rooms there are.

### Moving the barrier out, and what it left behind

The fsync now runs after `with_room` releases the room lock rather than
inside it. Ordering is unchanged — the bytes still reach the journal in
lock order — so only the barrier moved. Re-measured, same probe, same
host:

| concurrency | fsync inside the lock | fsync outside it |
|---|---|---|
| 1 | 615 | 635 |
| 2 | 669 | **898** |
| 4 | 649 | **801** |
| 8 | 656 | **861** |

About 30% at any concurrency above one, which is roughly what one fsync
is worth against the rest of an append.

**And still flat from 2 to 8, with `rode` still at zero.** Commits never
overlapped, so group commit still coalesced nothing. That was the useful
result rather than a disappointing one: it said the barrier was never the
whole ceiling, and named what was — the single
`Mutex<HashMap<String, RoomLog>>`, held across all of an append's CPU
work.

### Replacing that registry with a lock per room

The map now holds an `Arc<RwLock<RoomLog>>` per room and the registry
itself is taken only long enough to clone one. Appends to different rooms
no longer meet:

| concurrency | sends/sec | fsyncs | rode | coalescing |
|---|---|---|---|---|
| 1 | 612 | 200 | 0 | 1.00× |
| 2 | 1 220 | 200 | 0 | 1.00× |
| 4 | 1 912 | 194 | 60 | 1.31× |
| 8 | 1 661 | 115 | **195** | **2.70×** |

**Read the `rode` column first.** It was zero at every concurrency in
every table above: however many clients were sending, two commits never
once overlapped. It is now 195 of 310 commits at eight clients — 310
sends costing 115 fsyncs.

That is a *direct observation* that two writers are inside `commit()` at
the same time, and it owes nothing to how many cores the box has, which
is what makes it worth more here than the rate column. It also means the
group commit added earlier is finally doing something: it was correct and
idle until there was concurrency for it to coalesce.

The rate column changed shape too — flat before, scaling now — while the
one-client figure did not move, which is what a contention fix should look
like.

### And end to end, on this box, it does not show at all

The table above is the *in-process* probe: no HTTP, no separate client,
the tokio workers are the only load. Driven over HTTP by
`api-benchmark.py` instead, two rounds each side:

| clients | before r1 | before r2 | after r1 | after r2 |
|---|---|---|---|---|
| 1 | 964 | 940 | 955 | 888 |
| 2 | 1 565 | 1 542 | 1 664 | 1 569 |
| 4 | 1 687 | 1 705 | 1 500 | 1 645 |
| 8 | 1 364 | 1 542 | 1 569 | 1 500 |

The separation rule calls two of the four cells — **one in each
direction**, two clients faster and four clients slower. At two rounds a
side a spurious separation runs at one cell in three (#183), so across
four cells roughly 1.3 are expected from chance alone and two were
observed. Neither call means anything.

So the honest statement has two halves and both are needed:

- **The mechanism works.** `rode` moving from zero to 195 is not a
  measurement that noise produces; two writers are in `commit()` together
  where they never were before.
- **The end-to-end benefit is below what this rig can resolve.** Over
  HTTP, on four cores shared with a Python driver, the request's cost is
  dominated by things this change does not touch. The 1 912 sends/sec in
  the in-process table is *not* an operator-facing throughput claim, and
  reading it as one would be the same mistake as the scaling curve
  retracted above.

What would settle it is the driver on a different machine from the
server, which this environment does not have. Recorded rather than
resolved.

Three changes were needed for any of it to pay, and each was inert alone:
group commit, moving the fsync out of the critical section, and the lock
split. A fourth made it *safe* rather than fast — SPEC §10.2's watermark,
without which concurrent writers hand clients sync tokens past events that
have not landed.

This is a methodology defect of the same class as the membership one, and
it is recorded the same way: as a limit on what every table above
establishes, not as a footnote to them.

## The third axis: whose traffic a client pays for

The membership axis was a variable the sweep held constant. This one is a
variable the sweep **cannot** vary, because it is not a property of the
request at all: it is how busy the rest of the server is.

An incremental `/sync` asks "what happened since my token". The token is a
position in the server-wide stream, so the answer was assembled by reading
every stream row in the range and keeping the ones that belonged to the
caller's rooms. Counted (`crates/spindle-server/tests/sync_cost.rs`), with
Alice in one room where nothing had happened and Bob talking in a room she
is not in:

| events elsewhere | 0 | 50 | 200 | 800 |
|---|---|---|---|---|
| point reads, before | 1 | 51 | 201 | 801 |
| point reads, after | 1 | 1 | 1 | 1 |

Exactly `elsewhere + 1`. Alice's sync got more expensive because strangers
were talking, and on a server with a thousand users she would have been
paying for the other nine hundred and ninety-nine on every poll. Every
benchmark on this page runs one tenant on an idle server, so every one of
them measured that factor at zero.

The fix is the reverse index — the same rows keyed `(room_id, stream_id)`
instead of `stream_id` — so the question is a range scan that starts at the
client's token and covers one room. `ReadView::scan_from` is the primitive
that makes "start at the token" possible; a filter over a prefix scan would
have returned the same rows at the cost of the room's whole history, which
is the same defect at a smaller radius and has its own assertion.

**No wall clock is quoted here, deliberately.** The reads are counted, and
the count is the result: it is the same on any machine, where a timing on
this four-core box could not resolve it against a 10–14% run-to-run spread.
What the count does not tell you is what it is worth on a real deployment,
and this environment cannot produce that number — it would take a server
with genuine multi-tenant traffic, which is exactly the condition the
factor is proportional to. So the claim is the shape, not a speedup.

## The first throughput numbers this project has ever had

`--dimension concurrency` measures the axis the other two hold at one. It
reports **operations per second** rather than a per-sample latency,
because the two are not interchangeable and a server can win one while
losing the other: latency is one request's path through the code,
throughput is what the *contended* parts of it allow. A server that
serializes every write behind one lock has the latency of one request and
the throughput of one client, however many cores it has.

Release build, over HTTP, one Spindle, each client writing to its own
room — sharing a room would measure contention on that room's ordering,
which every homeserver has by definition. Two rounds, because one round
cannot separate a difference from this host's variance (#171):

| clients | round 1 | round 2 | mean latency | p95 latency |
|---|---|---|---|---|
| 1 | 964/s | 940/s | 1.0 ms | 1.3 ms |
| 2 | 1 565/s | 1 542/s | 1.3 ms | 2.0 ms |
| 4 | **1 687/s** | **1 705/s** | 2.0 ms | 4.1 ms |
| 8 | 1 364/s | 1 542/s | 4.7 ms | 10.1 ms |

Peak write throughput on this host is around **1 700 sends per second**.

**The host has four cores, and the driver runs its clients as threads on
those same four cores.** So at eight clients the harness is competing
with the server it is measuring, and the fall from four to eight is *not*
a clean statement about the server — it is what any server would do when
the load generator takes half the machine. The rows at 1, 2 and 4 are the
ones this host can speak to, and even they are measured against a client
that is not free.

The first version of this section read "scales about 1.8× and then
stops", which asserted a property of Spindle that this rig cannot
establish. Recorded here rather than quietly edited, because the
correction is the same kind of finding as the two above: an axis whose
confound was not checked before the number was written down.

**What survives the confound**, because it does not depend on the shape
of the curve:

- The **ratios** against another server measured in the same sitting on
  the same box. That is this document's stated method — "ratios measured
  inside a single run are the result" — and it is why the Synapse
  comparison below stands while the scaling claim did not.
- `rode = 0`, from `tests/probe.rs`. Group commit never once coalesced
  two commits across 200 sends with eight workers. That is a *direct
  observation* that two writers were never inside `commit()` together,
  not an inference from a throughput curve, and no amount of core
  starvation produces it.

A clean scaling curve needs the driver off the box, or a box with more
cores than clients. Neither is available here, so the claim is not made.

### How to read this against the rest of the page

Every other table here is a latency at concurrency 1, and Spindle wins
almost all of them by large margins. Both things are true at once, and
neither replaces the other:

- What a **user** waits for one message is excellent.
- What an **operator** gets for a given box tops out at ~1 700 writes/s.

### Against Synapse, on the same axis

Synapse 1.159.0, same host, same driver, same sitting, single process,
measured on **both** back ends because for a throughput comparison the
database is not a detail — SQLite has a single-writer lock, which is
exactly the property under test:

| clients | Spindle | Synapse (SQLite) | Synapse (Postgres) |
|---|---|---|---|
| 1 | 964/s | 39/s | 24/s |
| 2 | 1 565/s | 43/s | 34/s |
| 4 | **1 705/s** | 46/s | 33/s |
| 8 | 1 364/s | 48/s | 33/s |

Latency under that load, mean / p95, at eight clients: Spindle
4.7 / 10.1 ms, Synapse 164 / 184 ms on SQLite and 238 / 283 ms on
Postgres.

**Spindle's per-process write throughput is 25–50× Synapse's**, and
unlike the latency figures elsewhere on this page, this one holds *under
concurrency* — which is the thing a 20× latency win does not on its own
imply. No separation arithmetic is offered for it because none is needed:
the repeatability rule (#171) exists to keep a 1.2× cell honest, and a
25× gap is not a cell that variance decides.

Synapse is flat too: 39 → 48 and 24 → 34 across an eightfold increase in
clients. Both were measured under the same four-core constraint as
Spindle, which is exactly why the comparison survives it — the handicap
is shared, so the ratio is the result and the curve is not.

**Postgres is slower than SQLite here, and that is not a surprise or a
misconfiguration.** At one process and this volume, Postgres pays
per-query and network overhead that a local file does not, and its
advantages — concurrency, larger working sets, replication — are the ones
this shape does not exercise. The Postgres instance is stock, and tuning
it would move the number.

### The caveat this comparison has to carry

Both Synapse configurations run as **one process**. That is the fair
like-for-like against Spindle today, and it is not the whole production
story: Synapse's actual answer to throughput is horizontal — worker
processes splitting the load across cores and hosts — and Spindle has no
scale-out at all (#24, deferred to M6).

So the honest statement is per-process, and it is still a large one: on
one process, Spindle does 25–50× the writes. What it does not establish
is a win against a *sharded* Synapse deployment, and it will not until
#24 exists.

The ceiling's cause is not a mystery, and it is not the storage engine:
the single `Mutex<HashMap<String, RoomLog>>` in `Rooms::with_room` is
held across an append's work, so appends to different rooms cannot
proceed at the same time. The fsync used to be inside it too, and moving
it out (see above) bought about 30%; what remains is the lock.

## M7 progress: the first sitting collected the way #171 said a sitting must be

Every four-way table above is one round. #171 measured what one round is
worth — six rounds of an *identical* binary moved the median cell by
1.38× — and the apparatus to do better (`bench-rounds.sh`, the separation
rule, the chance-call count, the isolated-call marker) landed across
#176, #183 and #184. Then it sat unused, because a four-way at three
rounds is an hour of a verified-idle machine. This is that hour.

**The ritual, as run.** Main as of #295 (`816568c`, the tree that became
`f705718`) in release mode, against Synapse 1.159.0, Continuwuity 26.8.1
(the `conduwuit-linux-amd64` release binary, `ab3c05d`) and Tuwunel 1.9.0.
One host — four cores, 15 GiB — all four servers up at once on loopback,
cold databases, every rate limit the competitors expose lifted. Three
rounds, order reversed on the even round, load 0.37 at the first leg and
0.45 after the last. Sizes 200/800/3,200, means over 25 samples per cell
per round, twelve raw files committed as `m7-progress.<server>.r<N>.json`.
`scripts/bench-servers.sh` is the launch recipe, committed this time so
the next sitting starts from it rather than from memory.

**The scoreboard: 81 comparable cells, 75 separated in Spindle's favour,
none against, six overlapping.** A cell is *separated* when one server's
slowest round beat the other's fastest — the #176 rule, with no band and
no threshold. The ratio quoted is median-over-rounds against
median-over-rounds.

- **vs Synapse: 27 of 27.** Joins 36–40×, sends 22–24×, sliding window
  12–15×, incremental sync 10–11×, pagination 8–9×, deep context 5–6×,
  `/state` 4.3–5.0×, the no-op sync poll 3.7–4.6×, initial sync 2.2–2.6×.
- **vs Continuwuity: 24 of 27, three overlap.** Deep context 4.3–8.9×,
  pagination 4.5–6.3×, joins 4.6–5.7×, sends 1.25–3.6× (growing with room
  size), the sync poll 2.7–3.0×, initial sync 1.5–1.7×, `/state` 1.3–2.2×,
  sliding window 1.2–1.5×. The three cells that do not separate are
  incremental sync at all three sizes: medians of 1.05×, 1.10× and 1.12×,
  each inside both servers' own round-to-round spread.
- **vs Tuwunel: 24 of 27, three overlap.** Joins 4.2–4.7×, pagination
  2.0–2.8×, sends 1.3–2.5×, deep context 2.0–2.4×, sliding window
  1.85–2.1×, initial sync 1.4–1.5×, `/state` 1.4–1.7×, incremental sync
  1.1–1.3×. The overlaps are `state/200` (1.39×), `sync_poll/200` (1.20×)
  and `sync_poll/3200` (1.11×).

**What the rule adds that the old band could not.** All six unresolved
cells have medians between 1.05× and 1.39× — precisely the region #171
said was never evidence, and every one of them would have printed green
under the retired ±10% band. One of the six is `state/200` against
Tuwunel, the cell earlier sittings called each way (0.85×, 0.93×, then
1.09× after the render cache); at three rounds the page says what those
sittings could not, which is that the two servers are within this host's
variance there. The other cell that used to flip, `sync_initial/200`
against Tuwunel (0.89× and 1.21× on the same day at M3), now separates
cleanly at 1.39×. The isolated-call marker fires
once: `sync_poll/800` vs Tuwunel separates at 1.27× while 200 and 3,200
overlap, so it carries the † and should be read as unconfirmed.

**The arithmetic the page now prints.** At three rounds two identical
servers separate by luck one time in ten, so of 81 cells about 8 should
be called by chance alone — against 75 actually called. That count is
what makes 75 mean something; a table calling 8 of 81 would have said
nothing.

**The instrument, measured again.** Spindle's own max/min across the
three rounds has a median of 1.14× and a worst of 1.49× (`state/200`);
Synapse's worst is 1.49×, Tuwunel's 1.47×, and Continuwuity's `context_deep`
column moved 3.13× and 2.49× between rounds at 3,200 and 800 events. That
last figure is the case #171 was filed for: a single-round sitting that
caught Continuwuity's fast round there would have printed a 4.3× that
another round puts at 9×. Three rounds do not make that spread go away —
they make it visible, which is the whole point.

**What went wrong on the way, so the next person does not repeat it.**
`bench-rounds.sh` exited before its first leg whenever a sitting mixed
token-gated servers with open ones — a `set -e` interaction in
`token_for` that no two-way sitting had exercised — and is fixed here.
Everything else was launch recipe, now in `bench-servers.sh`: Synapse's
generated config ends without a newline, so an appended override was
glued onto its last comment and registration stayed off; its
`rc_joins_per_room` and `rc_invites` limits are separate from `rc_joins`
and fire on the driver's setup phase; and the Continuwuity release build
refuses its configured registration token until a first account has been
created with the one-time token it prints at startup. None of that is a
finding about any server's performance. All of it is the kind of thing
that decides whether a sitting happens at all.

## Fork window: bounded search vs exhaustive walk

| Room history | Bounded | Exhaustive | Ratio |
|---|---|---|---|
| 100 | 509 ns | 26.6 µs | 52× |
| 1,000 | 566 ns | 381 µs | 673× |
| 10,000 | 587 ns | 5.01 ms | 8,540× |

The ratio is not the point; the shape is. Bounded stays flat across a 100×
growth in history while exhaustive scales linearly with it. This is SPEC §9's
claim — that handling a fork costs what the fork costs, not what the room costs.

## State: retaining a snapshot per event

The log keeps every intermediate snapshot, so each run retains all of them.
Measuring only the final state would flatter the naive version by letting each
clone drop immediately, which is not how the log uses it.

| Updates | HAMT (ours) | `im` | Clone per event |
|---|---|---|---|
| 100 | 296 µs | **231 µs** | 549 µs |
| 1,000 | 4.19 ms | **3.16 ms** | 75.5 ms |
| 10,000 | **78.1 ms** | 83.4 ms | *did not finish* |

Cloning the whole map per event is quadratic and was omitted at 10,000 because
it does not complete — roughly 50M entry copies per iteration. **That omission
is the result, not a gap in the data.** At 1,000 it is already 18× the cost of
either persistent structure.

### The result that does not favour us

**`im` beats our hand-rolled HAMT at 100 and 1,000 updates**, by 20–30%. We are
ahead at 10,000, but by ~6%, which is close enough to noise that it should not
be claimed as a win.

So hand-rolling is **not** justified by raw speed. What it is justified by is
the thing `im` does not provide: **content-addressed nodes**. Every node's
identity is the hash of its contents, which is what makes

- persisting the trie to an ordered key-value store possible at all (#48),
- `delta_nodes` able to find exactly the nodes an update created by comparing
  addresses (#48), and
- a corrupted node detectable on read rather than silently served.

If those requirements ever go away, `im` is the better choice and this should be
revisited. They are not going away.

## State: lookups

| State size | HAMT | `HashMap` |
|---|---|---|
| 1,000 | 223 ns | **26 ns** |
| 50,000 | 231 ns | **29 ns** |

A plain hash map is **~8× faster**, as expected for a persistent trie. Ours is
flat across a 50× growth in state, which is the property that matters, and the
absolute cost is small enough not to matter for the workload: SPEC §7.1's
authorization path does at most six lookups per event, so ~1.3 µs against
~0.17 µs. Neither is close to being the bottleneck.

## Structural sharing

Timing cannot show this cleanly — allocation cost is buried in wall clock and
varies by allocator. Node count is exact, so it is asserted as a test
(`tests/state_sharing.rs`) rather than benchmarked: updating one slot creates a
bounded number of nodes regardless of state size, and that count must not grow
with the state. If it ever tracks state size, path copying has been lost and
every state event is rewriting the room.

## Storage

| | |
|---|---|
| 1,000,000 events appended | first 100k 0.694s, last 100k 1.224s |
| Reopen 1,000,000 events | 2.681s |
| Strict vs relaxed durability | **34× cost** |

The last decile costs 1.76× the first across ten times the data — sub-linear,
consistent with LSM compaction rather than per-append cost growing.

The durability ratio is the honest price of an fsync per commit, and it is the
concrete argument for the group-commit coalescing SPEC §8.3 describes and #46
documents as not yet implemented. It is printed rather than asserted: it is
dominated by host fsync latency and varies by orders of magnitude between an
NVMe workstation and a shared runner.

## `ruma-state-res`: correctness compared, performance not

The comparison that tests the project's headline claim is against
`ruma-state-res` — the state resolution v2 implementation Conduit, Continuwuity
and Tuwunel actually run. It has two halves, and only one is done.

**Correctness: done (#55).** `crates/spindle-core/tests/state_res_equivalence.rs`
resolves the same fork twice, once through our window-bounded path and once
through `resolve()`, and asserts the two agree. This is SPEC §19.2's oracle, and
it is the first thing in this repository that compares Spindle against another
implementation's code.

Getting there meant building what ruma does not export. `resolve()` needs a
caller-supplied `Event` implementation plus valid state maps and auth chains for
a real room; the crate's own helpers are gated behind a private `__criterion`
feature unreachable from outside. So `tests/oracle/` constructs a spec-valid v11
room by hand, wiring auth events per the v11 selection rules — which matters,
because `resolve()` walks auth chains to build its conflicted subgraph, and a
room naming the wrong auth events resolves wrongly in ways that look like a bug
in whatever it is being compared against.

The scope of the claim is narrower than "we match state resolution", and saying
so is the point of this document. Spindle only claims to skip state resolution
for SPEC §9.2's cases 1 and 2 — a fork whose sides touched disjoint state slots.
A same-slot conflict is case 3, which we hand to `ruma-state-res`, so agreement
there is trivial and proves nothing. The tested claim is: *for every fork the
fast path claims to handle without state resolution, the reference resolver
agrees.*

The oracle was checked against a deliberate regression rather than trusted
because it passed. Replacing our merge with a plausible wrong implementation —
"take the first parent's state" — makes it fail with our side missing a
membership event the reference keeps.

**Performance: measured, and it is a constant factor rather than an asymptotic
win.** `benches/state_res_comparison.rs` resolves the same disjoint fork both
ways, across fork sizes. Each side writes its own state slot, so the fork stays
in the case Spindle claims to handle without state resolution.

| Divergent events per side | `ruma-state-res` | Spindle window merge | Ratio |
|---|---|---|---|
| 1 | 26.7 µs | **11.9 µs** | 2.25× |
| 4 | 91.1 µs | **29.4 µs** | 3.10× |
| 16 | 347 µs | **121 µs** | 2.87× |
| 64 | 1.43 ms | **604 µs** | 2.37× |
| 256 (a full 512-event fork window) | 6.34 ms | **2.67 ms** | 2.37× |

We are consistently faster, by between two and three times. **Both sides scale
linearly in the size of the fork, and per-event cost is flat for both** — about
11 µs per event for `resolve()`, about 5 µs for ours. That is the result, and it
is not the one SPEC §18.1's complexity table leads a reader to expect.

#34 asks specifically for the deep case, on the grounds that it is where the
advantage should shrink. It does not: 256 events a side fills SPEC §9.1's
512-event fork window entirely (ADR 0005 later retired that cap), and the ratio there is the same 2.4× as at
64. Whatever the advantage is, it is not something that erodes as the fork
grows — but it is also not something that grows.

Three things this does not show, each of which matters more than the ratio:

1. **This is the exception path, not the common one.** Spindle's actual claim is
   that a fork-free append runs *no* state resolution at all. A DAG homeserver
   on that same path does not call `resolve()` either — it calls `auth_check`,
   as `docs/divergence.md` §3 notes both siblings do. So this table compares two
   fork handlers, not the hot path, and quoting it as "Spindle is 3× faster than
   Conduit" would be wrong.

2. **The auth chains here do not grow with the fork.** The synthetic room's auth
   chains stay about four events deep however large the fork gets, which is why
   `resolve()` comes out linear. State resolution v2 is `O(conflicted state ×
   auth chain)`, and the case it is supposed to blow up on is a long partition:
   a large conflicted set over deep auth chains. **That case is untested here**,
   and it is the one SPEC §18.1's asymptotic claim is actually about. Until it
   is measured, the honest statement is a 2–3× constant factor.

3. **The two sides start from different places, by design.** Ours starts from
   two materialized state snapshots, because Spindle paid for materialization at
   append time; theirs starts from state maps and auth chains, because that is
   what a DAG homeserver holds. That asymmetry is the design difference rather
   than a thumb on the scale, and the append-side cost it moves is measured
   separately above. The benchmark hoists auth-chain construction out of the
   timed loop for the same reason — a homeserver stores auth chains rather than
   rebuilding them per resolution. Leaving that walk inside inflated
   `resolve()`'s time by 4–7%.

Still true, and worth keeping stated plainly: **no measurement in this document
is a server-to-server comparison.** Everything is algorithmic, measured inside
the library. Synapse and Tuwunel under protocol workload is #42, at M1–M3.

## M7: what a delayed event costs, and the tick that was reading everything

#36 attaches a benchmark to delayed events because their design makes a
performance claim: `restart` is the hot path — MatrixRTC refreshes the
pending departure of every participant in every live call, continuously —
and it was built to bump an in-memory deadline rather than rewrite a row.
Three measurements, run on one machine in one sitting, comparable only
against each other.

`cargo bench -p spindle-server --bench delayed_events` and
`--bench delayed_firing`.

### The hot path holds

One participant's heartbeat, with N of them live in the room:

| live delays | one `restart` |
|---|---|
| 10 | 1.17 µs |
| 100 | 1.24 µs |
| 1,000 | 1.49 µs |

A hundredfold more participants for 1.3× the cost, and no rows written —
the claim the in-memory deadline exists to make. What little climb there
is comes from the map it lives in, not from touching the other
participants.

### Firing jitter is set by the tick, not by the size

How late a delay is against the deadline it was given, at a 100 ms tick:

| live delays | p50 late | p99 late | max late |
|---|---|---|---|
| 10 | 50 ms | 97 ms | 97 ms |
| 100 | 49 ms | 98 ms | 99 ms |
| 1,000 | 51 ms | 100 ms | 102 ms |

p50 at half a tick and p99 at one tick is exactly the shape a polling loop
should produce, and it is flat from ten participants to a thousand: a
larger call does not make anybody's departure land later.

Two methodology corrections were needed before these numbers meant
anything, and both were found by disbelieving the first run. Deadlines are
fixed when a delay is scheduled, so writing a thousand rows left the early
ones overdue before the loop even started, and the first run reported that
setup as jitter (p99 413 ms at 1,000). The harness now asserts that every
deadline is still ahead of it before it starts timing. Then, with the
overrun gone, ten deadlines spread across a second landed exactly 100 ms
apart — the tick — so every one of them fell at the same phase and the row
reported 8 ms where the truth was 98. Deadlines now carry a sub-tick
offset so every size samples tick phase evenly.

### The idle tick did not hold, and that is the finding

What the fire loop paid on a tick when *nothing* was due, before the fix:

| pending delays | one idle tick |
|---|---|
| 100 | 23.4 µs |
| 1,000 | 284 µs |
| 10,000 | 3.12 ms |

Linear in what is pending. `Delayed::due` walks the queue in deadline order
and breaks at the first row that is not due, but the scan underneath it
returned a `Vec`, so every pending row was read and collected before the
first deadline was examined. The break saves the JSON parse, not the read.
A server holding 10,000 pending delays therefore spent about 3% of a core
discovering it had nothing to do, every 100 ms, for as long as the calls
lasted.

Filed as #348, fixed in #350: the deadline is the leading part of the key,
so "everything due" is exactly a key range ending at now. `ReadView` grew
an upper-bounded `scan_until`, and `due` asks for that range instead of for
the whole prefix.

### And with the bound, flat

Re-measured on the same machine, in a later sitting — so read the shape
across the column rather than comparing the absolute figures against the
tables above, which were collected in the first sitting:

| pending delays | before | after |
|---|---|---|
| 100 | 23.4 µs | 759 ns |
| 1,000 | 284 µs | 796 ns |
| 10,000 | 3.12 ms | 854 ns |

Flat where it was linear: the tick now costs what it costs to look at the
first key, not what it costs to read everything behind it. The `firing_tick`
row is unchanged, as intended — work proportional to what fires is the cost
the design accepts, and the fix was never about that.

What guards it is a row count rather than a clock, following the
`read_budget.rs` convention: `an_idle_tick_does_not_read_the_pending_queue`
schedules 200 delays, none due for an hour, ticks once, and fails if the
store's scanned-row counter moved by 200 or more — which is the count the
unbounded scan produced. A timing assertion would measure the runner's mood
and would not say what went wrong; the count says exactly which property
broke. `a_due_tick_still_sees_everything_at_or_before_it` sits beside it so
the first test cannot be satisfied by a `due` that reads nothing at all.

This is the case for attaching benchmarks to performance claims rather
than asserting them. Two of the three came out as designed; the third had
been wrong since it was written, in a loop that runs forever, and no test
would have noticed because nothing about it was incorrect — only slow.

## M7: how long after a ring each phone is told

#39 attaches a benchmark to push delivery for the same reason #36 did:
the design makes a claim — a `MatrixRTC` ring (MSC4075) is an ordinary
event on the way in and, on the way out, one notification per mentioned
member through the gateway each of their devices registered — and a
call cares about the gap between the two. Two figures per room size, each
a distribution over twenty rings, measured from the sender's `PUT`
returning to the gateway receiving the notification: **first**, the
earliest phone, and **last**, the latest. One gateway URL serves every
device, which is how a real deployment looks (one Sygnal, many phones),
and it answers in microseconds, so the *last* column is the server's cost
alone; a real gateway's round-trip adds to it per member.

`cargo bench -p spindle-server --bench ring_latency`. Wall-clock, not
criterion, not a CI gate; the shape across sizes is the result.

| pushered members | first p50 | first p99 | last p50 | last p99 |
|---|---|---|---|---|
| 10 | 97 ms | 101 ms | 99 ms | 102 ms |
| 100 | 108 ms | 111 ms | 222 ms | 225 ms |
| 1,000 | 248 ms | 258 ms | 1,892 ms | 1,914 ms |

### The first phone is set by the tick

The push loop polls the stream every 100 ms — the fire loop's tick, so a
call's ring and a participant's departure land with the same delay — and
an event appended just after a pass waits for the next one. p50 at one
tick and p99 a few milliseconds over it, at ten and at a hundred members,
is that floor and nothing else. At a thousand it is a tick plus 150 ms,
which is what judging a thousand rulesets costs: a profile read, an
unread count and the rule evaluation for each reader, in the pass, before
anything is sent.

### The last phone is set by the batch

Every member's notification goes to the same URL, and a gateway is sent
at most 64 per pass, one round-trip each, so the last phone in a
thousand-member room rings sixteen ticks after the first. Linear in the
room and no worse, which is the shape to check; the constant is the batch
size, chosen so a gateway that has stopped answering cannot hold a pass —
and every other gateway's turn — for more than its share. Sending to one
gateway concurrently would take the *last* column down to a handful of
round-trips whatever the size, and is the next step if a deployment's
rooms are large; the benchmark is what would show it.

### And the two things the first run found

Neither table above was the first run. At a thousand members the
benchmark could not finish its own setup: the thousand invites that put
the members in the room were delivered at about one per second, and the
ring, once it went out, lost a phone.

The rate was the ruleset. Every glob condition — and the default ruleset
carries half a dozen, `contains_user_name` and `suppress_notices` among
them — compiled its regex on every evaluation, and the loop evaluates a
ruleset for every pushered reader of every event, so a thousand-member
room paid about 100 µs a reader an event, three thousand membership
events deep. Compiled globs are now kept, bounded by distinct pattern
(users write their own), and the same setup takes twelve seconds.

The lost phone was the queue. Notifications wait per gateway, and a
gateway's queue was capped at a thousand: one ring in a thousand-member
room to one URL filled it exactly, and the cap dropped the oldest — the
first phone — before the loop reached it. The cap is sized for a room
now, not a device.

Both are the case #36 made, made again: a benchmark attached to a claim
finds what a test cannot, because nothing about either was incorrect —
only slow, and only at a size no test builds.

## M7: delayed events against Synapse with MSC4140 on (#36)

#36 asked for its numbers to be set against a Synapse deployment with
MSC4140 enabled once #42 gave the project a rig to do it on. The rig is
`scripts/bench-servers.sh` (now with `max_event_delay_duration: 24h`, the
switch Synapse keeps the feature behind) and the driver is
`scripts/delayed-events-benchmark.py`, which speaks the unstable MSC4140
paths both servers serve and nothing else. One host, one sitting, run
back to back: a 3-core builder pod, Spindle's release build, Synapse 1.160.0
(the field pin) on PostgreSQL 16.4 as its own documentation runs it, cold
databases, every rate limit lifted on both. Shape, not absolute speed, is
the result -- the host is small and shared.

**restart** -- one participant's heartbeat over HTTP, with N delays live in
one room (300 samples):

| live delays | Spindle p50 | p99 | Synapse p50 | p99 |
|---|---|---|---|---|
| 10 | 0.25 ms | 0.38 ms | 2.88 ms | 4.32 ms |
| 100 | 0.30 ms | 0.50 ms | 2.80 ms | 3.34 ms |
| 1,000 | 0.28 ms | 0.42 ms | 5.61 ms | 8.42 ms |

Flat from ten to a thousand, an order of magnitude under Synapse, and
Synapse doubles at a thousand. That is the hot path #36 designed for: a
restart moves an in-memory deadline and writes nothing.

**firing** -- how late the event of a delay gets to a `/sync` long-poll,
against its deadline. The N deadlines are spread over five seconds. Thus
the bench samples each phase of the timer of each server. The delays are call leaves:
state events in an N-member room.

| delays (members) | Spindle p50 | p99 | Synapse p50 | p99 |
|---|---|---|---|---|
| 10 | 29 ms | 90 ms | 62 ms | 66 ms |
| 100 | 61 ms | 112 ms | 61 ms | 89 ms |
| 1,000 | 195 ms | 315 ms | did not finish: 382 of 1,000 had arrived two minutes after the last deadline | |

### The first run lost, and why

The table above is the second run. In the first run, Spindle fired at
**504 ms p50, 1,085 ms p99 at a hundred**. At a thousand it was
1,105 / 1,780 ms. Synapse was at 59 / 82 ms. #35
said: "firing jitter under load should be materially better than a DAG
server's". That claim was false by
an order of magnitude.

The cause was not the design but a number. The fire loop shipped with a
**one-second** tick. The `delayed_firing` table on this page and the ring
benchmark both give it as 100 ms. Those benches set their own tick. Thus
they measured the loop that they got, not the deployed loop. With a
one-second tick, p50 is half a second by construction.

The tick was a second because
an idle tick read each row in the queue. #350 made the idle tick read one row,
so the long tick was no longer necessary, but nobody changed it. It is
now 100 ms, the same as the tick of the push loop.

The second run shows the true picture. At ten and a hundred, the
per-delay timers of Synapse are more accurate than a loop that polls. Its
p99 is a few milliseconds over its p50. The p99 of Spindle is one tick
over: a delay that arrives after a tick waits for the next one.

At a
thousand, the result is different. Spindle still fires them within a third
of a second, and Synapse cannot keep up at all. In two minutes, the path that
persists its events cannot drain a thousand state events of membership that arrive
in a thousand-member room inside five seconds.

The linear model is for that row. The first two rows are a loss on p99. A
wake-up at the deadline (sleep until the earliest row, with no poll)
would get it back. That is the next step if a deployment needs a better
tail for the departures from a ten-person call.

The third of #36's measurements, the reload with 10k delays in the
queue, has no equivalent over the wire. It is a start-up cost inside each server. The
section above gives the figure for Spindle. Synapse reloads its queued
delays with one query at start-up; this page does not measure it.

The same steps also ran on a GitHub runner (run 37853447544). That run
used the commit before the tick change, so its Spindle firing is from the
one-second loop. It agrees on the parts that did not move.

The restart of
Spindle was 0.38 ms p50 at each size, against 2.64 / 2.68 / 5.37 ms for
Synapse. Synapse again did not deliver the thousand-member case (620 of
1,000 missing at two minutes). Its Synapse firing figures were higher
than on the pod (88 / 220 ms p50 at 10 / 100). The runner is a different
host. Thus the tables above come from one run on one host, and this
paragraph only confirms their shape.

To do this again, run
`scripts/delayed-events-benchmark.py --base <url> --label <name>` against
`scripts/bench-servers.sh up`. The temporary `delayed-events-vs-synapse`
job ran the same steps on a GitHub runner, from the branch that completed
M7.

## M7: what a call costs at 5, 20 and 100 participants (#40)

#40 said that a hundred-party call is the place where a single-writer
room could be a bottleneck. It asked for state churn and to-device
throughput at 5, 20 and 100 participants.

The bench is
`cargo bench -p spindle-server --bench call_churn`. It runs against a real
listener over TCP, with one `/sync` long-poll for each participant. It
uses the compatibility mode of Element Call (membership as room state)
and its timings: an 18-second delayed leave, restarted each four seconds.
It ran on the same 3-core pod. The figures are wall-clock: a record, not
a gate.

**Join burst and key burst** -- all participants at once schedule their
leave and write their membership. Then all participants at once send
their media key to each other device in one `sendToDevice`: N(N-1)
messages. A timeline message goes into the middle of that burst:

| participants | membership write p50 | p99 | every membership seen | every key delivered | message, idle room | message, during key burst |
|---|---|---|---|---|---|---|
| 5 | 5.2 ms | 7.2 ms | 8.6 ms | 3.3 ms | 4.1 ms | 3.3 ms |
| 20 | 17.6 ms | 33.5 ms | 56.2 ms | 10.6 ms | 5.1 ms | 8.1 ms |
| 100 | 43.9 ms | 79.4 ms | 180 ms | 282 ms | 16.2 ms | 193 ms |

**Churn under heartbeat** -- participants leave (membership cleared, delay
cancelled) and rejoin (new delay, new membership) one after another while
every participant heartbeats:

| participants | membership write p50 | p99 | seen by a participant p50 | p99 | heartbeat p50 | p99 |
|---|---|---|---|---|---|---|
| 5 | 2.4 ms | 6.0 ms | 0.2 ms | 0.6 ms | 0.3 ms | 0.3 ms |
| 20 | 2.4 ms | 4.5 ms | 0.0 ms | 0.1 ms | 0.3 ms | 0.6 ms |
| 100 | 4.7 ms | 50.2 ms | 1.7 ms | 13.9 ms | 2.4 ms | 43.3 ms |

### What it says

A hundred people join at the same instant. Within 180 ms, each of them
is in the call of each other person. Within 282 ms, each of the 9,900 key
messages is on its device. The executor is not a bottleneck at a hundred.

Churn at a hundred stays at 4.7 ms a write at the median. The p99 of
50 ms, and the heartbeat p99 of 43 ms beside it, come from the fan-out.
Each membership write wakes a hundred long-polls, and each makes a sync
response, on three cores.

**The result to note** is the last column. SPEC §16.1 gives to-device
its own stream, so that a burst does not stop the events of the room. It
does not stop them: the message arrives before the burst ends. But the
message is late: 193 ms against 16 ms in the idle room at a hundred, which
is twelve times. The two streams have separate tokens, but the same sync
responses carry them. The message waits behind a response full of a
hundred keys.

This delay is less than a call shows: a user sees a join in under a fifth
of a second in both cases. It also does not increase faster than the
burst. If a fix becomes necessary, start with a limit on the to-device
messages in each response. Then a timeline event never waits behind more
than one response.

The first run of this bench also found a bug in the bench, not in the
server. The sync loops of the last size still made long-polls when the
process stopped. The server was half shut down, and it answered them with
500s. The bench now waits for each loop to stop before it continues.

## v1 close-out: five servers, Synapse on Postgres, and the sync_delta losses

Main at `0f2c143` holds the federated-timing bench from #644. A
shared GitHub runner with 4 Xeon cores ran this comparison. The page
shows a shared-runner result apart from the milestone runs. Three
rounds ran, with reversed order on the even round. #645 commits the
files as `ci-20261010.*`.

This run measures Synapse 1.161.0 on Postgres for the first time.
All milestone runs through m7 used SQLite.

Versions: Continuwuity 26.9.0, Tuwunel 1.9.2, Dendrite 0.15.2. No
server was absent.

**Scoreboard, by the separation rule, median against median:**

- **Synapse: Spindle takes 27 of 27 cells.** Joins run 60–64×
  faster. Sends run 50–58× faster. `sliding_window` runs ~15×
  faster. Incremental sync runs ~15× faster. Pagination runs 9–10×
  faster. Deep context runs 8–8.5× faster. `state` runs ~6× faster.
  The no-op poll runs 6.4–6.8× faster. Initial sync runs 2.3–2.4×
  faster. Postgres closed no gap. The closest band is initial sync
  at 2.21–2.56×.
- **Tuwunel: Spindle takes 24 cells and drops 1.** Joins run
  3.4–3.8× faster. Sends run 1.6–3.3× faster, with more lead in
  big rooms. Pagination runs ~2× faster. Deep context runs
  1.7–1.9× faster. `sliding_window` runs 1.3–1.5× faster. `state`
  runs 1.3–1.4× faster. Incremental sync runs 1.1–1.7× faster. The
  loss is `sync_delta` at 800 events: 0.90×, band 0.86–0.92×. The
  rounds separate there, against us. The loss still fits the 1.2×
  that parity line 2 allows, so the line holds. `sync_delta` at
  200 and 3,200 events stays unresolved.
- **Continuwuity: Spindle takes 24 cells and drops 1.** Joins run
  5.2–5.8× faster. Sends run 2.1–6.5× faster. Deep context runs
  4.4–4.8× faster. The sync poll runs 4.3–4.5× faster. Pagination
  runs ~3.6× faster. `state` runs 1.6–1.8× faster. Initial sync
  runs 1.5–1.7× faster. `sliding_window` runs 1.1–1.2× faster. The
  loss is `sync_delta` at 3,200 events: 0.90×, band 0.85–1.00×.
  The script calls it, but the band touches parity. Read it as the
  weakest call in the run. `sync_delta` at 200 and 800 events
  stays unresolved.
- **Dendrite: Spindle takes 24 of 24 cells.** Dendrite skips the
  `sync_delta` workload at all sizes. Its table thus holds three
  fewer cells. No old run fills those cells.

**The losses share a workload, not a rival.** `sync_delta` means one
client posts and all clients then poll for the delta. It is the
newest workload in the driver. It is also the sole workload where a
rival in Rust beats us, each at one size.

All aimed workloads but that one separate for us at all sizes.
Pagination, deep context, and join do so against each rival. #79
interns state keys. Small deltas over shared state form its target.
Watch this workload when that work lands.

**Parity verdict from `scripts/parity-gate.py`, also in the body of
#645.** Line 1 holds on 27 cells. Line 2 holds on 21. Line 3 stays
open. Three cells keep line 3 open. No client-server driver can
build them.

The 10,000-member federated join and the partition catch-up have a
Spindle-side driver since #644. They still need a rival side.
Concurrent send has a result against Synapse sole. The record keeps
that gap open. #42 shuts on lines 1 and 2, with both losses above on
file. A lone follow-up tracks the federated rival harness, where it
can fail stark.

## Line 3 against Synapse and Tuwunel (#647): a fail, on Tuwunel

The v1 close-out could not judge line 3, because three of its cells had
no rival. #647 measures them with a rival in the seat. The
`targeted-sitting` workflow did two runs of
`scripts/federated-benchmark.py` on a shared GitHub runner with 4 cores.
Each run has five rounds, and the even rounds reverse the order. The
versions are Synapse 1.161.0 on Postgres and Tuwunel 1.9.2, the pins of
the weekly comparison.

- Run 42012452964, files `targeted-20261105-8769d09.*`: main with #760,
  which adds partial-state joins (MSC3706) to Spindle. The gate judges
  line 3 on this run.
- Run 41972144517, files `targeted-20261105.*`: main before #760.

The two runs had different runner CPUs, so compare a ratio between two
runs, not a time.

**The method.** One Spindle, the resident, holds the far side of each
federation link. It is the same build and configuration for each
subject. The subject is Spindle, Synapse or Tuwunel. Thus a ratio gives
the difference between two joiners, or between two servers that catch
up, and not between two pairs. The driver measures Spindle as a subject
in the same rounds as its rivals. The Rust bench from #644 is a
different instrument, and the gate does not compare against it.

- **Federated join** (`federated_join/<members>`): the time from
  `POST /join` to the joiner that serves the full membership through
  `/joined_members`. The resident seeds the room through an
  appservice, so no password hash per member slows the seed.
- **Catch-up after a partition** (`partition_catchup/200`): a front
  refuses traffic in the two directions while the resident sends 200
  events. Then the front opens and the resident sends a marker. The
  cell starts when the retry of the resident first gets to the subject.
  The cell stops when the subject serves the 200 events and the marker
  through `/messages`. The time from the heal to that first connection
  is the backoff of the resident. That time is the same for each
  subject. It was most of the 0.9–3.2 s spread in the Rust bench.
  The files record it as `resident_retry_ns`, beside the cell.
- **Concurrent send** (`send_throughput/<clients>`): the workload of
  `api-benchmark.py --dimension concurrency`, with 2, 4 and 8 clients.
  Each client sends into its own room. The cell is the wall time per
  send, so a ratio is the throughput ratio. One client is the `send`
  cell that lines 1 and 2 judge already.

Each federation link uses TLS through a front of the driver, with a
certificate from a CA that the run makes. Each subject verifies that
certificate. Synapse and Tuwunel both document a reverse proxy as their
production shape, and a Tuwunel release build has no TLS listener.

Each subject runs its default configuration. As in the weekly
comparison, its rate limits are off, and it can federate to loopback.
The resident has one rig setting, `retry_base_ms = 50`, as in the Rust
bench. CI tests the front: when it closes, it stops each live connection
and refuses new ones. Thus a keep-alive connection cannot go across the
partition.

**The run on main with #760:**

| cell | Spindle | Synapse | Tuwunel | vs Synapse | vs Tuwunel |
|---|---|---|---|---|---|
| join, 1,000 members | 273 ms | 2,818 ms | 348 ms | 10.3× win | 1.27× win |
| join, 10,000 members | 2,535 ms | 26,151 ms | 2,014 ms | 10.3× win | 1.26× slower, loss |
| catch-up, 200 events | 337 ms | 10,042 ms | 607 ms | 29.8× win | 1.80× win |
| send, 2 clients | 1,710/s | 37/s | 1,443/s | 45.8× win | 1.19×, noise |
| send, 4 clients | 1,941/s | 41/s | 1,695/s | 47.0× win | 1.15× win |
| send, 8 clients | 1,813/s | 42/s | 1,578/s | 43.4× win | 1.15× win |

Each value is the median of five rounds. Each call uses the separation
rule.

**Against Synapse, Spindle takes all six cells by 10× or more.** With
#760, the resident offers partial state. Thus Synapse and Spindle both
do a partial-state join. Tuwunel does a full join. The cell waits for
the full membership, because before the resync a server cannot serve
`/joined_members` for the room. The time to the `/join` answer is in
the files as `join_returned_ns`:

| `/join` answer | Spindle | Synapse | Tuwunel |
|---|---|---|---|
| 1,000 members | 50 ms | 223 ms | 278 ms |
| 10,000 members | 67 ms | 246 ms | 1,916 ms |

**Against Tuwunel, line 3 fails on five of six cells.** The
10,000-member join is a loss. Spindle answers the `/join` 29× sooner,
but its resync to the full membership takes longer than the full join of
Tuwunel. The band is 0.66–0.84×, so the rounds separate against us. The
1,000-member join is a win of 1.27×, which is not material. The
catch-up is a material win of 1.80×.

Concurrent send is a win of 1.15× at 4 and 8 clients and a tie at 2
clients. None of these wins is material.

Thus Spindle stays near Tuwunel where the design targets a lead, and it
loses the full 10,000-member join. The resync of #760 is the place to
look.

**The run before #760** also failed line 3, on four cells. In that run,
each joiner did a full join. Against Tuwunel the joins were wins of
1.60× and 1.39×, and the catch-up was a tie at 0.97×. Concurrent send
was 1.13–1.18×. Against Synapse each cell was a win of 15× or more.

Thus #760 moved the 10,000-member join from a small win to a loss
against Tuwunel, as a ratio. The two runs had different CPUs, so this
result is not a time comparison.

**Parity verdict from `scripts/parity-gate.py docs/benchmarks/data
ci-20261010 targeted-20261105-8769d09`.** Line 1 passes on 33 cells.
Line 2 passes on 21. Line 3 fails on 36 cells. All the target workloads
have a measurement now, so the gate gives line 3 a verdict. The failed
cells are `federated_join/1000`, `federated_join/10000` and
`send_throughput` at 2, 4 and 8 clients, each against Tuwunel.

### After #766: the 10,000-member loss is gone

#766 made the resync of #760 cheaper. The resync now asks for one
`/state` and not for `/state_ids` too. It hashes each event one time,
and it checks the signatures on all the cores. It reads the shared
auth events of the roster one time for the batch. The targeted sitting
ran again on that commit (run 42062085399, five rounds,
`targeted-20261105-62fd4b4`):

| cell | Spindle | Synapse | Tuwunel | vs Synapse | vs Tuwunel |
|---|---|---|---|---|---|
| join, 1,000 members | 178 ms | 2,330 ms | 215 ms | 13.1× win | 1.21× win |
| join, 10,000 members | 1,563 ms | 21,370 ms | 1,509 ms | 13.7× win | 0.97×, noise |
| catch-up, 200 events | 347 ms | 9,433 ms | 580 ms | 27.2× win | 1.67× win |

This runner was faster than the runner of the earlier run. Tuwunel did
the 10,000-member join in 1,509 ms here and in 2,014 ms there. Thus
compare the ratios, not the times. Against Tuwunel, the 10,000-member
join went from a separated loss of 1.26× to noise at 0.97×. Line 3
still fails. The joins and concurrent send are not material wins.

**Parity verdict from `scripts/parity-gate.py docs/benchmarks/data
ci-20261010 targeted-20261105-62fd4b4`.** Line 1 passes on 33 cells.
Line 2 passes on 21. Line 3 fails on 36 cells. The failed cells are
`federated_join/1000` (1.21×), `federated_join/10000` (0.97×) and
`send_throughput` at 2, 4 and 8 clients (1.05–1.14×), each against
Tuwunel.

### The run that we did not keep

The first full run (41969314661, three rounds) kept all the servers of a
round up at the same time. The rounds showed an order effect. The
server that came after Synapse lost about one third of its send
throughput. Tuwunel did 1,548 and 1,592 sends/s after Synapse and 2,350
before it. Spindle did 2,561 before Synapse and 1,770 after it.

The cause was the background work of Synapse after its 10,000-member
join. Now each subject runs alone beside its own cold resident, and the
run has five rounds. The artifact of that run keeps its files. The
record does not use them.

## Hub mode: what it saves and what it costs (#1278, 2026-12-23)

Hub mode (MSC3995, SPEC section 12.6) puts a request to the hub in front
of each event of a participant. In return the room does not fork. ADR 0011
asks if that trade is good. These are counts, not times.

**Verdict: the pass condition holds, and the price is not small.** With
all servers in hub mode and connected, there are no case-3 forks, no
uncached state resolutions and no fallbacks at two, four and eight
servers. With hub mode off, competing state changes cause all of the
case-3 forks and resolutions below. For messages only, hub mode saves no
state resolution, because there is none to save, and the price is almost
the same.

**Workload.** Two, four or eight servers are in one room. In each of three
rounds, every server sends one event before it receives the events of the
others. The test rig holds the `/send` transactions to make this sure, and
lets hub requests through. The servers send one after the other, and the
hub sends first. One run sends messages. The other run sets the room topic
each time, so all the events compete for one state key. All arms use one
binary and the same events. In the third arm, one server has hub mode off.

**Messages only:**

| Servers | Hub mode | Case 2 | Case 3 | Uncached resolutions | Events with more than one parent | Fallbacks | Events placed by the hub | Submissions | `/send` | Other requests | All requests | Request bytes | Answer bytes |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 2 | off | 0 | 0 | 0 | 4 | 0 | 0 | 0 | 6 | 0 | 6 | 6,528 | 2,304 |
| 2 | on | 0 | 0 | 0 | 0 | 0 | 3 | 6 | 9 | 3 | 18 | 18,774 | 10,618 |
| 2 | one server without | 0 | 0 | 0 | 4 | 0 | 0 | 0 | 6 | 1 | 7 | 6,854 | 2,695 |
| 4 | off | 0 | 0 | 0 | 8 | 0 | 0 | 0 | 36 | 0 | 36 | 41,451 | 13,824 |
| 4 | on | 0 | 0 | 0 | 0 | 0 | 9 | 18 | 45 | 9 | 72 | 88,047 | 44,382 |
| 4 | one server without | 0 | 0 | 0 | 4 | 0 | 6 | 12 | 42 | 7 | 61 | 70,987 | 32,908 |
| 8 | off | 0 | 0 | 0 | 16 | 0 | 0 | 0 | 168 | 0 | 168 | 214,683 | 64,512 |
| 8 | on | 0 | 0 | 0 | 0 | 0 | 21 | 42 | 189 | 32 | 263 | 357,611 | 173,153 |
| 8 | one server without | 0 | 0 | 0 | 4 | 0 | 18 | 36 | 186 | 33 | 255 | 331,682 | 157,752 |

**Competing changes to one state key:**

| Servers | Hub mode | Case 2 | Case 3 | Uncached resolutions | Events with more than one parent | Fallbacks | Events placed by the hub | Submissions | `/send` | Other requests | All requests | Request bytes | Answer bytes |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 2 | off | 4 | 8 | 6 | 4 | 0 | 0 | 0 | 6 | 0 | 6 | 7,138 | 2,304 |
| 2 | on | 12 | 0 | 0 | 0 | 0 | 3 | 6 | 9 | 3 | 18 | 19,505 | 10,923 |
| 2 | one server without | 4 | 8 | 6 | 4 | 0 | 0 | 0 | 6 | 1 | 7 | 7,464 | 2,695 |
| 4 | off | 16 | 32 | 36 | 8 | 0 | 0 | 0 | 36 | 0 | 36 | 45,111 | 13,824 |
| 4 | on | 48 | 0 | 0 | 0 | 0 | 9 | 18 | 45 | 9 | 72 | 93,027 | 45,252 |
| 4 | one server without | 32 | 16 | 18 | 4 | 0 | 6 | 12 | 42 | 7 | 61 | 75,545 | 33,505 |
| 8 | off | 64 | 128 | 168 | 16 | 0 | 0 | 0 | 168 | 0 | 168 | 231,763 | 64,512 |
| 8 | on | 192 | 0 | 0 | 0 | 0 | 21 | 42 | 189 | 29 | 260 | 380,687 | 170,277 |
| 8 | one server without | 160 | 32 | 53 | 4 | 0 | 18 | 36 | 186 | 28 | 250 | 353,143 | 160,307 |

**Hub mode on against off:**

| Servers | Workload | Extra requests | Extra request bytes | Extra answer bytes | Case-3 forks saved | Uncached resolutions saved |
|---|---|---|---|---|---|---|
| 2 | messages | +12 (3.0×) | +12,246 (2.9×) | +8,314 (4.6×) | 0 | 0 |
| 4 | messages | +36 (2.0×) | +46,596 (2.1×) | +30,558 (3.2×) | 0 | 0 |
| 8 | messages | +95 (1.6×) | +142,928 (1.7×) | +108,641 (2.7×) | 0 | 0 |
| 2 | competing state | +12 (3.0×) | +12,367 (2.7×) | +8,619 (4.7×) | 8 | 6 |
| 4 | competing state | +36 (2.0×) | +47,916 (2.1×) | +31,428 (3.3×) | 32 | 36 |
| 8 | competing state | +92 (1.5×) | +148,924 (1.6×) | +105,765 (2.6×) | 128 | 168 |

How to read the columns:

- The counts start after the set-up of the room, and are sums over the
  servers of the arm. An event that four servers append counts four times
  in case 2 or case 3. The events with more than one parent count one time
  each, out of three for each server.
- Case 2 is each state event whose parents hold one state. It is not a
  fork by itself. It goes up with hub mode on because the same events are
  not case 3 there.
- Each participant's event makes two submissions. The hub answers the
  first with "stale head" and the events that the participant does not
  have. The hub places the second.
- Bytes are HTTP heads and bodies, as the servers wrote them, without TCP
  or TLS. The answers have their own column because a stale answer carries
  events.
- `/send` goes up by one for each participant in each round: the
  transaction that carries the hub's attestations.
- With all servers in hub mode, three of the other requests for each
  participant occur one time only, in the first round. The participant and
  the hub each ask if the other speaks hub mode, and the participant gets
  a checkpoint. The rest is recovery of an event that arrived before its
  parent. That part changes by a few from run to run, and the byte counts
  change with it.
- Thus, after the first round, hub mode adds three requests for each event
  of a participant, and recovery when it occurs. The ratio to hub mode off
  falls as servers are added, because each event already goes to every
  other server.
- The test asserts the fork, resolution, fallback and submission counts,
  and that hub mode sends more requests and more request bytes. The tables
  are one run of it.

What the counts do not establish:

- **How frequently a real room forks.** The rig makes a fork in each
  round. In a quiet room, servers do not send at the same time. Hub mode
  then saves nothing and still adds its requests.
- **The cost of a race to the hub.** The submissions here come one after
  the other. If they come at the same time, an event can be stale more than
  one time, and each time adds a request.
- **Time.** A submission also makes the sender wait for the hub. Nothing
  here measures that.

One server without hub mode is sufficient to bring back forks. It makes
fewer of them than a room with hub mode off, at four and eight servers. In
a room of two, the other server is the hub, so the hub never places an
event for a participant and the room is the same as with hub mode off.

To make the tables again:

```sh
cargo test -p spindle-server --features hub-mode --test hub_cost -- --nocapture
```
