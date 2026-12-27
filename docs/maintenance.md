# Maintenance

This page says how the repository stays current. It tracks the Matrix
specification, the proposals that Spindle serves ahead of the spec, and the
clients and suites that test it. It also says what a maintainer does when one
of them moves.

The principle throughout: **a gate holds every claim to the code, and a job
watches every upstream**. Nothing here is a checklist that a person must
remember. Each item is a script. It runs in CI or on a schedule, prints what it found,
and fails or files an issue. A person still makes the judgement calls. These are whether to bump a pin,
whether a new endpoint is in scope, and what to do when a proposal dies.

## 1. The gates, per pull request

`ci.yml` runs these on every push. Each one answers "does a generated
artefact still tell the truth about the code":

| Gate | Holds | Regenerate with |
|---|---|---|
| `coverage-dashboard.py --check` | `docs/dashboard.md`: the endpoints the router serves, per milestone | `just regen` |
| `spec-drift.py --check` | `docs/spec-gaps.md`: what the pinned spec defines that the router does not serve | `just regen` |
| `msc-ledger.py --check` | `docs/mscs.md`, and that `/versions`' flags and the `unstable/` routes are all owned by a served entry in `contrib/msc/ledger.toml` with a test naming the MSC | `just regen` after editing the ledger |
| `limits-ledger.py --check` | `contrib/limits/ledger.toml`: each route the router serves has a row that names the rate limits its handler spends, or `none` and a reason | add or correct the row |
| `upstream-pins.py --check` | that every hand-pinned upstream can still be read from its file | fix the regex or the file |
| `ruma-drift.py --check` | `vendor/ruma-state-res` is its crates.io base plus exactly the hunks `SPINDLE-PATCH.md` lists | §8; `ruma-drift.py --hunks` prints the rows |
| `openapi-check.py` | every response the scripted client gets validates against the pinned spec's schema | `scripts/openapi-allowlist.txt` for an explained divergence |
| `readme-numbers.py --check` | the README's headline counts are the gated ones | `just regen` |
| `config-drift.py` | the example config names every setting | edit `spindle.example.toml` |
| `untested-routes.py` | (report) routes nothing names in a test, rig or evidence page | write the test |
| `tests/surface.rs` | `/versions` advertises nothing unbuilt | build it, then advertise it |

Run `just lint`, `just test` and `just regen` before you push. Together they
reproduce all of it.

## 2. The ratchets, nightly

Three external suites run against a fresh build every night from
`compliance.yml`. Element Call's suite runs twice: against two Spindles,
and against one Spindle and upstream's Synapse (`SPINDLE_PEER=synapse`).
Each run has an allowlist that may only grow:

| Suite | Pin | Allowlist | Check |
|---|---|---|---|
| Complement | `scripts/complement.sh` | `complement/allowlist.txt` | `scripts/complement-check.py` |
| matrix-rust-sdk integration tests | `contrib/rust-sdk/run.sh` | `contrib/rust-sdk/allowlist.txt` | `scripts/rust-sdk-check.py` |
| Element Call Playwright | `contrib/element-call/run.sh` | `contrib/element-call/allowlist.txt` | `scripts/element-call-check.py` |
| Element Call Playwright, Synapse peer | `contrib/element-call/run.sh` | `contrib/element-call/allowlist-synapse-peer.txt` | `scripts/element-call-check.py` |

The job prints a test that passes but is not on the list as a **candidate**.
A reviewed commit promotes it, and the commit names the run it passed in.
Promotion is never automatic, so people do not learn to ignore the gate
because of one flaky run. A listed test that fails is a **regression** and fails the
job. The procedure:

1. Read the job's tail: the `candidate` and `REGRESSED` lines.
2. For a regression, fix the code first. Do not edit the allowlist to make
   the test pass. (A test that upstream changed under the same name is the
   one exception, and the commit says so.)
3. For candidates, add them under a header naming the run id and the
   Spindle commit, one pull request per run.

The maintainers triage the remaining failures in each suite on one issue per
suite (#112 for the SDK suite). Each is a real gap or a real defect; the
`sdk_findings` tests in `crates/spindle-server/tests/` are the unit-sized
reproductions of what the suite found.

## 3. The weekly upkeep report

`upkeep.yml` runs on Mondays and edits one issue with the label `upkeep`.
Locally, `just upkeep` prints the same five reports:

**Pins behind upstream** (`upstream-pins.py --upstream`). Every upstream
this repository pins by hand, read from the file that uses it, against the
newest tag or the branch head. Dependabot covers Cargo, the actions, the
Docker bases and the Go module; this covers the rest.

**MSCs against the proposals** (`msc-ledger.py --upstream`). Each ledger
entry's pull request on `matrix-spec-proposals`: open, merged or closed,
with its labels. The report checks the Matrix spec release notes before
it suggests a `stable` version. A merge alone does not set a version.
A *planned* MSC that closed unmerged is one to stop planning for.

**Newly merged MSCs** (`msc-ledger.py --discover`). This lists the
proposals that merged since the last run and that the ledger does not know
yet. Each one has a verdict: `homeserver`, `not-homeserver`, or
`needs-triage`. The verdict reads the spec changelog first, then the
proposal text. A MSC cited under a server part of the spec must also ask
the server for something in its own words.

For each `homeserver` verdict, the workflow opens one issue with the label
`msc`. It skips a MSC that already has an issue. The rest stay in the
report for a person to read (see §6).

The first run after this lands is a backfill. Dispatch the workflow by
hand with a `since` date. Without it, the weekly window files nothing and
the backlog waits.

**What a spec pin bump would bring** (`spec-drift.py` against matrix-spec
`main`). The operations that differ between the pinned spec and today's
main, so the size of the next release's work is known before the bump.

**The vendored state resolver against upstream** (`ruma-drift.py
--upstream`). `vendor/ruma-state-res` is a patched copy of a release. The
patch has no upstream path (ADR 0006). Dependabot cannot see this copy, so
no other job tells us about a ruma fix to state resolution.

The report compares the `src/` of the newest crates.io release with the
vendored base, hunk by hunk. It marks the files that Spindle's patch also changes.
A released change is *drift*: the report says so and the script exits 1.
Rebase per §8. The report also compares ruma's `main`, as a warning only:
`main` moves daily, and an unreleased change can change again before
release.

The report does not start an action. A person decides; §4 tells how to
bump a pin.

## 4. Bumping a pin

Every pin bump is its own pull request, and the pull request's job is to
show what the bump changed. What to expect from each:

| Pin | What moves with it | What to read before merging |
|---|---|---|
| `SPEC_PIN` in `scripts/openapi-check.py` | `docs/spec-gaps.md` is rewritten; `openapi-check` validates against new schemas | The diff of `spec-gaps.md` *is* the release's new work. File an issue per group that is in scope. A schema failure is a real divergence: fix it or allowlist it with a reason. |
| `RUST_SDK_REV` | The nightly suite runs the new tests | Run `compliance.yml` by dispatch on the branch and read the tail: new candidates are promoted with the bump, regressions block it. |
| `COMPLEMENT_REV` | Same, for Complement | Same; the protected subset runs on the pull request, the whole suite on main. |
| `ELEMENT_TAG`, `ELEMENT_CALL_REV` | The browser and call suites | The E2E jobs on the pull request. A new spec Element Call requires appears as a failing spec, and the fix goes in before or with the bump. |
| `SYNAPSE_VERSION` and the other benchmark versions | The next sitting's field | Nothing gates it; the sitting's sidecar records the versions, and the page keeps groups apart, so an older sitting is never compared against a newer field. |

Two pins are deliberately not automated: `rust-toolchain.toml` (the MSRV
moves on its own decision, #193) and `ruma` (ADR-0002: the room-version,
redaction and authorization rules are taken from ruma and a bump is read as
a protocol change, not a dependency update). The weekly report covers the
vendored `ruma-state-res`, and a person rebases it by hand, §8.

## 5. Absorbing a spec release

A Matrix spec release (v1.N) reaches this repository as a `SPEC_PIN` bump,
and the bump's `spec-gaps.md` diff lists what it added under `### Not
served, added in v1.N`. For each group:

1. **Decide scope.** A homeserver serves what it serves; the page's job is
   to be honest about it. Third-party identity lookups and MSISDN tokens,
   for instance, are listed and not planned. File an issue for what is in
   scope, and say why the rest is not in the issue that tracks the release.
2. **Serve it.** A route arrives with the test that would have failed
   without it (CONTRIBUTING). `just regen` moves it from `spec-gaps.md` to
   `dashboard.md`; the OpenAPI check validates its responses on the next
   run. The route also needs a row in `contrib/limits/ledger.toml`. The
   row names the rate limits that the handler spends, or it says `none`
   and gives a reason. `python3 scripts/limits-ledger.py --check` tells
   you which row is missing and which limits the handler reaches. A new
   keyspace, or a new collection behind a lock, needs a row in the
   `state` table of the same file. The row names its cap and the test.
3. **Claim it.** `crates/spindle-server/src/surface.rs` lists the spec
   versions `/versions` advertises, each with the routes that make the claim
   honest; `tests/surface.rs` fails if one is missing. Advertising v1.N is
   the last step, after everything the version requires is served — a
   client plans against `/versions`, and a longer list buys nothing but
   failures further from the cause.
4. **Retire the unstable spelling** of anything the release stabilised
   (§6).

## 6. Adding, stabilising and retiring an MSC

Spindle serves proposals ahead of the spec when a client it targets needs
them: Element X's sliding sync, MatrixRTC's delayed and sticky events. Each
one goes through the same life:

New proposals reach the tracker on their own. Each Monday the upkeep run
lists the MSCs that merged since the last run and are not in the ledger.
It opens one issue for each MSC that is a homeserver change. If the run
cannot judge a MSC, the MSC stays in the report for a person to read.

The issue is an implementation task. Its body has the acceptance list, and
its only label is `msc`. A person adds `stage/010-actionable` and
`approved-direction` to release it for hive pickup. The ledger entry
arrives with the implementation: `served`, or `partial` with notes. If the
answer is no, close the issue with the reason and add a `declined` entry.
The run then stops asking: the closed issue and the ledger both
count as known.

1. **Add.** Serve it under the `unstable/org.matrix.mscNNNN` prefix the
   proposal names, advertise the flag in `surface::UNSTABLE_FEATURES` only
   if the endpoint answers, and add the entry to `contrib/msc/ledger.toml`
   with `status = "served"` and the test that proves it. `msc-ledger.py
   --check` refuses a flag or a route the ledger does not own, and a served
   entry with no test naming the MSC.
2. **Stabilise.** When a spec release cites the proposal, check for a new
   stable spelling. If there is one, serve both the stable and unstable
   paths with the same handler, as `auth_metadata` does. Keep the flag
   until the clients that check it have moved. Record the release in
   `stable`. If the proposal has merged but no release cites it, record
   `merged = true` instead. The report checks for a release each week,
   even when the ledger already records the merge.
3. **Retire.** The unstable route and flag go once no pinned client sends
   them; the entry stays, with its `stable` version, so the page still says
   what was served and when.

A proposal that dies upstream is marked `declined` or `superseded` with a
note saying what replaced it, never deleted: the ledger is a record, not a
list of the present.

## 7. What is deliberately not automated

- **Bumps.** Every one above is a reviewed pull request. The suites are how
  a newer client tells this server what it now expects, and that is a thing
  to read, not to merge.
- **Promotion.** A passing test enters an allowlist by a commit naming the
  run, so the ratchet cannot learn to ignore a flake.
- **Claims.** `/versions`, the dashboard, the MSC page and the spec-gaps
  page are generated from or checked against the router; none is typed.
- **Scope.** The spec-gaps page lists everything unserved and gates on
  nothing but its own accuracy. Which of it to build is the roadmap's
  decision, made in an issue where the reasons are written down.

## 8. Rebase vendor/ruma-state-res

`vendor/ruma-state-res` is a release of ruma-state-res plus the hunks its
`SPINDLE-PATCH.md` lists, each with the reason it exists (ADR 0006 says why
the patch cannot go upstream). `ruma-drift.py --check` holds the tree to
that list on every pull request, so the patch cannot grow without a
reviewed edit to the table. When the upkeep report says a release changed
`src/`, the rebase is its own pull request:

1. **Read the drift.** The report's hunks are upstream's change to state
   resolution. Read each file that the report marks "Spindle patches this
   file" first. Upstream's change can make a hunk unnecessary. Drop that
   hunk; do not carry it.
2. **Rebase in git, not by eye.** Commit the old base. Commit the vendored
   tree on top of it, and the new release beside it. Then let
   `git rebase` do the three-way merge. From the repository root:

   ```sh
   repo=$PWD old=0.18.0 new=0.19.0   # the base, and the release the report names
   work=$(mktemp -d)
   for v in $old $new; do
     curl -sSfL -A spindle -o "$work/$v.crate" \
       "https://static.crates.io/crates/ruma-state-res/ruma-state-res-$v.crate"
   done
   sha256sum "$work"/*.crate   # $old: SPINDLE-PATCH.md's; $new: crates.io's `checksum` for it
   git init -q -b base "$work/tree" && cd "$work/tree"
   tar xzf "../$old.crate" --strip-components=1 && git add -A && git commit -qm "ruma-state-res $old"
   git switch -qc spindle
   git rm -rq . && cp -a "$repo/vendor/ruma-state-res/." . && git add -A && git commit -qm "Spindle patch"
   git switch -q base
   git rm -rq . && tar xzf "../$new.crate" --strip-components=1 && git add -A && git commit -qm "ruma-state-res $new"
   git switch -q spindle && git rebase base   # a conflict is a hunk upstream touched
   ```

   Resolve each conflict by the intent of its table row, not by line.
   For a `Cargo.lock` conflict, take upstream's file. The test build in
   step 5 makes it again. Then copy the result back:
   `rm -rf "$repo/vendor/ruma-state-res" && mkdir "$repo/vendor/ruma-state-res"
   && git archive HEAD | tar x -C "$repo/vendor/ruma-state-res"`.
3. **Record the new base.** In `SPINDLE-PATCH.md`: the version, the crate
   checksum, and the upstream commit from the new crate's
   `.cargo_vcs_info.json`. The vendored `Cargo.toml` carries the version,
   which is where the script reads it from.
4. **Rewrite the table.** `ruma-drift.py --hunks` prints the rows for the
   new tree. It keeps the reason of each row that did not change. A row
   with an empty reason moved or is new: write its reason. Then
   `ruma-drift.py --check` passes and `--upstream` reports no drift.
5. **Test.** Run upstream's tests with the patch
   (`cargo test --manifest-path vendor/ruma-state-res/Cargo.toml`). Then
   run Spindle's tests for state resolution, imported rejections and room
   recovery, the gates ADR 0006 names. Then run
   `cargo update -p ruma-state-res` to update the workspace lock.
   Put the drift section of the report in the pull request description.
   The reviewer then reads the upstream change next to the rebased patch.

## 9. Measure a CI lane (#1194)

`ci-lane-times.yml` is dispatch-only. It runs `scripts/ci-lane-times.py`,
which sorts completed runs of one workflow into before and after a cutoff
commit (by whether the cutoff is an ancestor of the run's commit), keeps
runs whose required job succeeded, and compares median wall time and median
runner-minutes. Dispatch it once per lane:

| lane | workflow | job | cutoff | before cutoff |
|---|---|---|---|---|
| Rust quality gate | `ci.yml` | `Rust quality gate` | `4337f1a70d9b6280f6430d97429bc89c5ccc383a` | none |
| Complement | `compliance.yml` | `complement-suite` | `2fe5039146bcea4ebedca0910531f46ab6fd305e` (set `event` to `pull_request`) | `e7877d661331e9f0f86bebe4e328c109c40876a8` |

`--before-cutoff <sha>` (input `before_cutoff`) ends the before side at an
earlier commit than `--cutoff`; runs between the two are left out, which
keeps a slower intermediate split out of both sides. Setting `workflow` to
`both` measures `ci.yml` (before `4337f1a7`, after `01ed6087`, push) and
`compliance.yml` (before `e7877d66`, after `2fe50391`, pull_request) in one
dispatch, as two jobs. So the Complement after side holds only runs that
share one image build. With `both`, the input `after_cutoff` starts the
after side of the two lanes at that commit in place of `01ed6087` and
`2fe50391`. Use it to count only runs that include a later change. The
before sides stay the same.

Setting `mode` to `concurrency` (#1215) runs `--concurrency-report` instead,
for `ci.yml` and `compliance.yml` in two jobs. It reads every completed run
on main, of every event and conclusion, in `days` (default 7) either side of
`822e66d1c8b6cf9d12d46ca1d20d593db953b7e9` (#1227), and prints runs, job-min
per day, jobs per run, peak concurrent jobs, push wall time and failure rate
per side. Its last line counts the schedule and dispatch runs cancelled after
the cutoff, which must be 0; the job fails otherwise.

`LANES` in the script lists the jobs of each lane. When you add a job that
the required job waits for, add its name there. If you do not,
`scripts/ci-lane-times-test.py` fails, and each measurement runs that test
first.

The report also shows the costliest steps of the after side in
runner-minutes, with the before side beside them. Matrix shards are summed.
If a split moved a step to a different job, the before column names the job
that had it.

Only the lane's own jobs are timed (wall time is the first lane job's
start to the last one's end), only one event type is used so both sides run the same work, and
only the newest 10 runs per side count (`--window`, to bound API calls and
skip old runs of a smaller suite). Use `push` (to `main`) for `ci.yml`. Use
`pull_request` for `compliance.yml`: it shards three ways and filters the
suite only on pull requests, while a push to `main` runs one unsharded
shard. For pull requests the side is the run's creation time against the
cutoff commit's date, not the compare API. A run whose split legs were skipped (a
prose-only change) is left out. The last log line is the verdict: `PASS` needs median wall down 40% or more
and median runner-minutes up 25% or less, with at least `min_runs` (3) runs
on each side. `FAIL` and `INSUFFICIENT_DATA` fail the job. The table also
goes to the job summary. Locally: `GITHUB_TOKEN=... scripts/ci-lane-times.py
--repo tuna-os/spindle --workflow ci.yml --job 'Rust quality gate' --cutoff <sha>`.
