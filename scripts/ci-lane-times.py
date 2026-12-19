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

Standard library only.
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


def run_numbers(run: dict, jobs: list[dict], required_job: str):
    """(wall_minutes, runner_minutes) for one run, or None to exclude it.

    A run counts only when its required job concluded success: a red run
    stops early and would make the lane look faster than it is. A skipped
    job has no timestamps worth counting and adds 0.
    """
    ok = any(
        j.get("name") == required_job and j.get("conclusion") == "success"
        for j in jobs
    )
    if not ok:
        return None
    wall = (_ts(run["updated_at"]) - _ts(run["run_started_at"])).total_seconds() / 60
    runner = 0.0
    for j in jobs:
        if j.get("conclusion") == "skipped":
            continue
        if not j.get("started_at") or not j.get("completed_at"):
            continue
        runner += (_ts(j["completed_at"]) - _ts(j["started_at"])).total_seconds() / 60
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


def fetch(repo, workflow, job, cutoff, token, limit=100):
    """Network side: sort completed runs into before and after."""
    data = _get(
        f"/repos/{repo}/actions/workflows/{workflow}/runs"
        f"?status=completed&per_page={limit}",
        token,
    )
    before, after = [], []
    for run in data["workflow_runs"]:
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
        n = run_numbers(run, jobs, job)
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
    args = p.parse_args(argv)
    token = os.environ.get("GITHUB_TOKEN")
    if not token:
        print("::error::GITHUB_TOKEN is not set")
        return 2
    before, after = fetch(args.repo, args.workflow, args.job, args.cutoff, token)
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
