# ADR 0010: Cut duplicate and superseded CI runs

**Status:** Accepted. In code: `concurrency` in `ci.yml` and `compliance.yml`, the `ready_for_review` trigger and the draft check in `scripts/compliance-plan.sh` (self-check: `scripts/compliance-plan-test.sh`).

## Evidence

Issue #1198 measured the cost of one merge. A push to main runs CI
(about 41 job-minutes) and Matrix compliance (about 44) after the pull
request ran both, so a merge costs about 85 job-minutes, and about 13
merges a day cost about 1,100 job-minutes of duplicated work. A newer
push did not cancel the run of an older one on main. The compliance push
run failed 12 of 21 times, the pull request run 0 of 38, because the
heavy rigs first run after the merge. 10 of the 40 recent pull requests
were drafts, and a draft started every rig. The scheduled run costs 143
job-minutes a day on top and failed 10 of 25 times.

## Decision

- A newer push to main cancels the older run of the same workflow. Pull
  requests still cancel their own older runs. Scheduled and dispatched
  runs have a group of their own (the run id), so nothing cancels them.
  The nightly full compliance run covers what a cancelled push run
  skipped.
- Matrix compliance starts no rig for a draft pull request. The
  `ready_for_review` event starts a run on the same head, and that run
  starts everything. A skipped job satisfies the required checks, and a
  draft cannot merge. If the draft lookup fails, the run treats the
  pull request as not a draft.
- `ci.yml` does not skip drafts: the Rust quality gate is the feedback
  that a draft iterates on.

## What stays

No job, required check name or scheduled run is removed. A push to main
still runs the full Rust gate and a rotating slice of the heavy
compliance rigs.

## Deferred: merge queue

A merge queue with the existing required checks would remove the
pull-request and push duplication and keep main green. It needs
branch-protection settings and `merge_group` triggers that a person must
change. It is the next step if main stays red after merges.

## Measurement

The 7-day before and after measurement (job-minutes a day, jobs a run,
peak slots, critical path, failure rate) comes after the merge, from
`ci-lane-times.yml`.
