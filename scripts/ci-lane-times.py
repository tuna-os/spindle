#!/usr/bin/env python3
"""Measure a CI lane before and after a cutoff commit (#1194).

The issue's acceptance is a number: the lane's median wall time down 40% or
more, its median runner-minutes up 25% or less, over at least 3 runs on
each side. Nothing else in the repository reads run timings, so this does.
It is report-only: it changes nothing and gates nothing; the verdict line
is the last line it prints so it reaches the tail of a failed job's log.

    GITHUB_TOKEN=... scripts/ci-lane-times.py --repo tuna-os/spindle \
        --workflow ci.yml --job 'Rust quality gate' --cutoff <sha>

Which side a run is on: the compare API, `cutoff...head_sha`. "ahead" or
"identical" means the cutoff is an ancestor of the run's commit (after);
"behind" means the run's commit is an ancestor of the cutoff (before).
"diverged" (a branch that forked off before the cutoff and never merged
it) is on neither side and is left out. Comparing created_at against the
cutoff's date would put such a branch on the wrong side.

Scope: the lane's own jobs (LANES), on push events to main only, so both
sides run the same work. Standard library only.
"""

from __future__ import annotations

import argparse
import json
import os
import statistics
import sys
import urllib.error
import urllib.request
from datetime import datetime

API = "https://api.github.com"
WALL_GAIN = 0.40  # wall time must fall by at least this much
RUNNER_MIN_COST = 0.25  # runner-minutes may rise by at most this much


def _ts(s: str) -> datetime:
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


# Jobs that make up each lane, by name prefix. The required job is the
# aggregate check that branch protection reads; after the split the work
# runs in the other jobs. Before the split only the aggregate existed, and
# it was the work, so a prefix that matches nothing is fine.
LANES = {
    "ci.yml": ["Rust quality gate", "Rust lint", "Rust tests", "Repository checks"],
    "compliance.yml": [
        "complement-suite",
        "Complement image contracts",
        "Complement shard",
    ],
}


def run_numbers(run: dict, jobs: list[dict], required_job: str, lane: list[str] | None = None):
    """(wall_minutes, runner_minutes) for one run's lane, or None to exclude it.

    Only the lane's jobs count: the rest of the workflow (deploy smoke,
    nix build, nightly interop that needs the lane) is not what the split
    changed. The required job must have succeeded: a red run stops early
    and would make the lane look faster than it is. When the run has other
    lane jobs beside the aggregate (after the split), every one of them must
    have run and succeeded: a prose-only change skips the legs yet its
    aggregate passes in under a minute, which is not a lane run. Wall time
    is the first lane job's start to the last one's end; runner-minutes sum
    the lane jobs' durations.
    """
    lane = lane or [required_job]
    mine = [j for j in jobs if any(j.get("name", "").startswith(p) for p in lane)]
    agg = [j for j in mine if j.get("name") == required_job]
    if not agg or agg[0].get("conclusion") != "success":
        return None
    work = [j for j in mine if j.get("name") != required_job] or agg
    if any(j.get("conclusion") != "success" for j in work):
        return None
    if not all(j.get("started_at") and j.get("completed_at") for j in mine):
        return None
    starts = [_ts(j["started_at"]) for j in mine]
    ends = [_ts(j["completed_at"]) for j in mine]
    wall = (max(ends) - min(starts)).total_seconds() / 60
    runner = sum((e - s).total_seconds() / 60 for s, e in zip(starts, ends))
    return wall, runner


def side_stats(numbers: list[tuple[float, float]]):
    if not numbers:
        return None
    return (
        statistics.median(n[0] for n in numbers),
        statistics.median(n[1] for n in numbers),
    )


def verdict(before: list, after: list, min_runs: int):
    """Return (word, wall_change, runner_change) from per-run numbers."""
    b, a = side_stats(before), side_stats(after)
    if len(before) < min_runs or len(after) < min_runs or not b or not a or not b[0] or not b[1]:
        return "INSUFFICIENT_DATA", None, None
    wall = (a[0] - b[0]) / b[0]
    runner = (a[1] - b[1]) / b[1]
    ok = wall <= -WALL_GAIN and runner <= RUNNER_MIN_COST
    return ("PASS" if ok else "FAIL"), wall, runner


def report(workflow: str, before: list, after: list, min_runs: int):
    """The markdown table and the verdict line."""
    word, wall, runner = verdict(before, after, min_runs)
    b, a = side_stats(before), side_stats(after)

    def cell(s, i):
        return f"{s[i]:.1f}" if s else "n/a"

    table = [
        f"### Lane `{workflow}`",
        "",
        "| side | runs | median wall (min) | median runner-min |",
        "|---|---|---|---|",
        f"| before | {len(before)} | {cell(b, 0)} | {cell(b, 1)} |",
        f"| after | {len(after)} | {cell(a, 0)} | {cell(a, 1)} |",
        "",
    ]
    level = "notice" if word == "PASS" else "error"
    if wall is None:
        line = f"::{level}::lane {workflow} {word} (n_before={len(before)} n_after={len(after)}, need {min_runs})"
    else:
        line = (
            f"::{level}::lane {workflow} {word} wall {wall * 100:+.0f}% "
            f"runner-min {runner * 100:+.0f}% "
            f"(n_before={len(before)} n_after={len(after)})"
        )
    return "\n".join(table), line, word


def _get(path: str, token: str):
    req = urllib.request.Request(
        API + path,
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        },
    )
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.load(r)


def fetch(repo, workflow, job, cutoff, token, event="push", branch="main", pages=10):
    """Network side: sort completed runs into before and after.

    One event and one branch only: a pull request runs a filtered subset
    and a push to main or a nightly runs the full set, so mixing them
    would compare different work. Squash merges also leave a pull
    request's commit diverged from the cutoff, so pull-request runs would
    land on the after side alone. Pushes to main are linear and comparable.
    """
    runs = []
    for page in range(1, pages + 1):
        data = _get(
            f"/repos/{repo}/actions/workflows/{workflow}/runs"
            f"?status=completed&event={event}&branch={branch}&per_page=100&page={page}",
            token,
        )["workflow_runs"]
        runs += data
        if len(data) < 100:
            break
    lane = LANES.get(workflow)
    before, after = [], []
    for run in runs:
        try:
            status = _get(
                f"/repos/{repo}/compare/{cutoff}...{run['head_sha']}?per_page=1",
                token,
            )["status"]
        except urllib.error.HTTPError:
            continue  # a commit that no longer exists (force-pushed away)
        if status in ("ahead", "identical"):
            side = after
        elif status == "behind":
            side = before
        else:
            continue
        jobs = _get(
            f"/repos/{repo}/actions/runs/{run['id']}/jobs?per_page=100", token
        )["jobs"]
        n = run_numbers(run, jobs, job, lane)
        if n:
            side.append(n)
    return before, after


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("--repo", required=True)
    p.add_argument("--workflow", required=True)
    p.add_argument("--job", required=True)
    p.add_argument("--cutoff", required=True)
    p.add_argument("--min-runs", type=int, default=3)
    p.add_argument("--event", default="push")
    p.add_argument("--branch", default="main")
    args = p.parse_args(argv)
    token = os.environ.get("GITHUB_TOKEN")
    if not token:
        print("::error::GITHUB_TOKEN is not set")
        return 2
    before, after = fetch(args.repo, args.workflow, args.job, args.cutoff, token,
                          args.event, args.branch)
    table, line, word = report(args.workflow, before, after, args.min_runs)
    print(table)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a") as f:
            f.write(table + "\n")
    print(line)
    return 0 if word == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
