# Agent guide

This page is for agents and people who change Spindle. The rules for a
change are in the [contributor guide](CONTRIBUTING.md). Read it too.

## What Spindle is

Spindle is a Matrix homeserver in Rust. Each room is an append-only log
with materialized state. The server keeps its data in an embedded store,
so a test needs no database. [README.md](README.md) gives the status,
[ROADMAP.md](ROADMAP.md) gives the next work and [SPEC.md](SPEC.md) gives
the design.

## Where the code is

| Crate | Contents |
|---|---|
| `crates/spindle-core` | The log, the persistent state and the store keys (`keys.rs`). |
| `crates/spindle-store` | The ordered-key store on fjall. |
| `crates/spindle-server` | The HTTP surface, federation and the binary (`main.rs` serves; `commands/` holds the offline commands). |
| `crates/spindle-operator` | The operator service. |

In `spindle-server/src`, `lib.rs` builds the app, `routes.rs` is the
router and `config.rs` has every setting. `rooms/` holds room state and
the sync stream. `sync_routes.rs` serves `/sync` and MSC4186 sync, and
`metrics.rs` has the Prometheus series. Integration tests are in
`crates/spindle-server/tests/`, one file for each area.

## Build and test

`rust-toolchain.toml` sets the compiler. The full gate is:

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
```

`just lint` and `just test` run the same commands. A full workspace test
build is large. For one change, build the test files that change touches:

```sh
cargo test -p spindle-server --test sliding_sync
cargo test -p spindle-server --lib sliding
```

Clippy uses the pedantic lints, and a warning is an error.

## Gates beside the Rust build

The `Rust quality gate` job in `.github/workflows/ci.yml` runs these
scripts. Run the ones that your change can affect:

```sh
python3 scripts/coverage-dashboard.py --check   # docs/dashboard.md and the router
python3 scripts/spec-drift.py --check           # docs/spec-gaps.md
python3 scripts/msc-ledger.py --check           # contrib/msc/ledger.toml and docs/mscs.md
python3 scripts/limits-ledger.py --check        # contrib/limits/ledger.toml, the router and the limiter
python3 scripts/config-drift.py                 # spindle.example.toml and config.rs
python3 scripts/readme-numbers.py --check       # the numbers in the README
python3 scripts/check-observability-pack.py     # metric names in deploy/ and docs/metrics.md
```

`just regen` writes the generated pages again. A new route or MSC needs
the steps in [docs/maintenance.md](docs/maintenance.md).

Pull requests also run the Complement subset (`complement-suite`) and
the debug rigs (`debug-rigs`). Branch protection needs those two and the
quality gate. Complement needs Docker.

A pilot can also run these checks on Pipelines-as-Code on the tuna-os
cluster, beside the GitHub jobs, to measure what they cost there. The
pipelines are in `.tekton/`. Each reports as `Pipelines as Code CI /
<name>`, and none is required. They run only on demand: comment
`/pilot-<name>` (for example `/pilot-rust`) or `/pilot-all` on a pull
request. From 2026-12-20 to 2026-12-21 they ran on every pull request;
measured then, the cluster took 26-40 min for `spindle-rust` and 24-31 min
for `spindle-debug-rigs`, against 20-23 min for all of `ci.yml` and 8-9 min
for `compliance.yml` on GitHub, so the duplicate runs only took cluster
capacity from other repositories:

| Check | Pipeline | Mirrors |
|---|---|---|
| `spindle-rust` | `.tekton/rust.yaml` | `Rust quality gate` (`ci.yml`) |
| `spindle-debug-rigs` | `.tekton/debug-rigs.yaml` | `debug-rigs` (`compliance.yml`) |
| `spindle-complement` | `.tekton/complement.yaml` | `complement-suite`, its shards and the image contracts (`compliance.yml`) |
| `spindle-ratchet` | `.tekton/ratchet.yaml` | `Ratchet` (`ratchet.yml`) |

A pull request runs the pipelines from main's `.tekton/`. When you change
a step in one of those jobs, change the pipeline too. Do not put
`on-event: [pull_request]` back on a pilot while the GitHub job is the
required check.

## What a change must have

- A test that fails before the fix. Show the failure on the old code.
- For a performance claim, an assertion that counts (bytes, reads or
  allocations). Do not use a time measurement, because it is not stable.
- No stubs. A route that the router has must work.
- Comments that tell why, not what.
- A commit message in plain prose. It tells what changed and why, and
  it ends with `Closes #N`.

## Pitfalls with parallel work

Some agents work in parallel in a set of git worktrees from one clone.
These problems occurred:

- **All worktrees of a clone use one `git stash` list.** An agent can
  take a stash entry that is not its own. Do not use `git stash`. To run
  the old code, save `git diff` to a file and check out the old files.
  Then use `git apply` to put the change back.
- **Relative paths go to the wrong checkout.** A tool can resolve a
  relative path against a different directory. Use absolute paths in
  your worktree for all reads and edits.
- **One target directory for each worktree.** Set `CARGO_TARGET_DIR` to
  a `target` directory in your worktree. If two worktrees use one target
  directory, they wait for its lock and overwrite the builds of the other.
- **Disk space.** One debug build of the workspace tests uses many
  gigabytes. Set `CARGO_PROFILE_DEV_DEBUG=0` and
  `CARGO_PROFILE_TEST_DEBUG=0`, and remove `target` at the end.
- **Shared hosts.** The time of a test changes with the load on the
  host. Use counts, not times, when you compare two runs.
- **The default storage path is `./data`.** A test that sets no
  `[storage] path` writes its media into the source tree. Set the
  path to the `TempDir` of the test.

## Working alongside Hive

This repository is worked by Hive, an automated agent fleet that claims
issues labelled `stage/010-actionable` + `approved-direction`. If you are
an agent that is not Hive, feed and unblock that pipeline rather than
running a parallel one. Canonical guidance:
<https://github.com/tuna-os/.github/blob/main/AGENTS.md#working-alongside-hive>

- Don't implement or open a PR covering a `stage/010-actionable` +
  `approved-direction` issue unless James explicitly directs you to;
  skip anything with a live `hive:claim`, `stage/020-claimed`, or
  `stage/030-pr-in-progress`.
- Shape Hive-ready issues (problem, evidence, scope, acceptance
  checklist) instead of writing parallel PRs, and never add
  `approved-direction` to your own filings — that is a human signal.
- An open PR covering an issue locks Hive out of it
  (`stage/040-covered-by-pr`), even if red or abandoned: land promptly
  or close it and release the issue. Resolve review threads promptly.
- Be CI-light: never re-run a full suite to check greenness (cancelled
  ≠ failed), don't push no-op branch updates, batch related changes.
- Label honestly (`epic` is never-claim; `stage/045-needs-decision`
  parks for a maintainer ruling) and don't strip Hive's `stage/*`,
  `agent/*`, or `hive/*` labels.
- Security-sensitive work (auth, crypto, canonicalisation,
  account-recovery, sec-check findings) stays human-gated: shape the
  issue, flag the risk, and stop.
