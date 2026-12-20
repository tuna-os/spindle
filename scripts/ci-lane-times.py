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

Scope: the lane's own jobs (LANES), one event type (push to main, or
pull_request for the sharded Complement lane), so both sides run the same
work, the newest --window runs per side. Standard library only.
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


def fold_name(name: str) -> str:
    """One key for all matrix shards, so runs with different shard counts compare."""
    for prefix in ("Complement shard", "Rust tests shard"):
        if name.startswith(prefix):
            return prefix + "*"
    return name


def run_breakdown(jobs: list[dict], required_job: str, lane: list[str] | None = None):
    """Per-job queue and run minutes, plus busy and idle minutes, for one run.

    Call it only for a run that run_numbers accepted. Returns
    {"jobs": {key: (queue|None, run)}, "busy": m, "idle": m}. Queue is
    started_at minus created_at, run is completed_at minus started_at. Shards
    fold into one key; their queue and run are the slowest shard's, since that
    one decides when the lane ends. Busy is the length of the union of the lane
    jobs' intervals, idle is wall minus busy: time when no lane job ran, which
    is queueing or waiting between legs and the aggregate.
    """
    lane = lane or [required_job]
    mine = [j for j in jobs if any(j.get("name", "").startswith(p) for p in lane)]
    per: dict[str, tuple[float | None, float]] = {}
    spans = []
    for j in mine:
        s, e = _ts(j["started_at"]), _ts(j["completed_at"])
        spans.append((s, e))
        queue = None
        if j.get("created_at"):
            queue = (s - _ts(j["created_at"])).total_seconds() / 60
        run = (e - s).total_seconds() / 60
        key = fold_name(j["name"])
        if key in per:
            pq, pr = per[key]
            queue = queue if pq is None else pq if queue is None else max(pq, queue)
            run = max(pr, run)
        per[key] = (queue, run)
    busy = 0.0
    cur_s = cur_e = None
    for s, e in sorted(spans):
        if cur_e is None or s > cur_e:
            if cur_e is not None:
                busy += (cur_e - cur_s).total_seconds()
            cur_s, cur_e = s, e
        elif e > cur_e:
            cur_e = e
    if cur_e is not None:
        busy += (cur_e - cur_s).total_seconds()
    busy /= 60
    wall = (max(e for _, e in spans) - min(s for s, _ in spans)).total_seconds() / 60
    return {"jobs": per, "busy": busy, "idle": wall - busy}


def side_detail(runs: list[tuple]):
    """Median queue/run per job key, and median busy/idle, over a side's runs."""
    details = [r[2] for r in runs if len(r) > 2]
    if not details:
        return None
    keys = sorted({k for d in details for k in d["jobs"]})
    jobs = {}
    for k in keys:
        qs = [d["jobs"][k][0] for d in details if k in d["jobs"] and d["jobs"][k][0] is not None]
        rs = [d["jobs"][k][1] for d in details if k in d["jobs"]]
        jobs[k] = (statistics.median(qs) if qs else None, statistics.median(rs))
    return {
        "jobs": jobs,
        "busy": statistics.median(d["busy"] for d in details),
        "idle": statistics.median(d["idle"] for d in details),
    }


def detail_table(workflow: str, before: list, after: list) -> str:
    """Second markdown table: where the lane's time goes, per side and job."""
    def f(x):
        return "n/a" if x is None else f"{x:.1f}"

    rows = [
        f"### Lane `{workflow}` breakdown",
        "",
        "| side | job | median queue (min) | median run (min) |",
        "|---|---|---|---|",
    ]
    for side, runs in (("before", before), ("after", after)):
        d = side_detail(runs)
        if not d:
            continue
        for k, (q, r) in d["jobs"].items():
            rows.append(f"| {side} | {k} | {f(q)} | {f(r)} |")
    rows += ["", "| side | median busy (min) | median idle (min) |", "|---|---|---|"]
    for side, runs in (("before", before), ("after", after)):
        d = side_detail(runs)
        if d:
            rows.append(f"| {side} | {f(d['busy'])} | {f(d['idle'])} |")
    return "\n".join(rows) + "\n"


def detail_line(workflow: str, before: list, after: list) -> str:
    """The one-line breakdown printed just before the verdict line."""
    def f(x):
        return "n/a" if x is None else f"{x:.0f}"

    a, b = side_detail(after), side_detail(before)
    if not a or not b:
        return f"::notice::lane {workflow} breakdown n/a"
    aj = "; ".join(
        f"{k} run {f(r)}m queue {f(q)}m" for k, (q, r) in a["jobs"].items()
    )
    bj = "; ".join(f"{k} run {f(r)}m" for k, (_, r) in b["jobs"].items())
    return (
        f"::notice::lane {workflow} after: {aj}; busy {f(a['busy'])}m "
        f"idle {f(a['idle'])}m (before: {bj}; busy {f(b['busy'])}m)"
    )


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


def _compare(repo, base, head, token):
    """Compare status of head against base, or None for a vanished commit."""
    try:
        return _get(f"/repos/{repo}/compare/{base}...{head}?per_page=1", token)["status"]
    except urllib.error.HTTPError as e:
        if e.code in (404, 422):
            return None  # a commit that no longer exists (force-pushed away)
        raise  # 403/429 is the rate limit: fail loudly


def fetch(repo, workflow, job, cutoff, token, event="push", branch="main",
          window=10, pages=10, before_cutoff=None):
    """Network side: sort completed runs into before and after.

    One event only: a pull request runs a filtered subset and a push to main
    runs the full set, so mixing them would compare different work.
    compliance.yml shards four ways only on pull_request (a push to main runs
    one unsharded shard), so measure that lane with event=pull_request.

    push: filter by branch and sort with the compare API (main is linear).
    pull_request: `branch` would filter by the PR's head branch, and compare
    marks a PR branch forked before the cutoff "diverged", so there the side
    is the run's created_at against the cutoff commit's date, and no branch
    filter applies.

    before_cutoff (default: cutoff) moves the end of the before side back.
    Runs between before_cutoff and cutoff (an intermediate split, such as
    #1204 between the pre-#1194 baseline and #1222) are on neither side.
    With the default the two cutoffs are the same and nothing is skipped.

    Runs come newest first. Each side keeps at most `window` runs, and the
    scan stops once both are full, so old runs (a smaller suite) do not skew
    the before median and the request count stays near 2 * window.
    """
    before_cutoff = before_cutoff or cutoff
    cutoff_date = before_date = None
    if event == "pull_request":
        cutoff_date = _ts(
            _get(f"/repos/{repo}/commits/{cutoff}", token)["commit"]["committer"]["date"]
        )
        before_date = cutoff_date
        if before_cutoff != cutoff:
            before_date = _ts(
                _get(f"/repos/{repo}/commits/{before_cutoff}", token)["commit"]["committer"]["date"]
            )
    lane = LANES.get(workflow)
    before, after = [], []
    for page in range(1, pages + 1):
        q = f"status=completed&event={event}&per_page=100&page={page}"
        if event == "push":
            q += f"&branch={branch}"
        data = _get(f"/repos/{repo}/actions/workflows/{workflow}/runs?{q}", token)[
            "workflow_runs"
        ]
        for run in data:
            if len(before) >= window and len(after) >= window:
                return before, after
            if cutoff_date is not None:
                created = _ts(run["created_at"])
                if created >= cutoff_date:
                    side = after
                elif created < before_date:
                    side = before
                else:
                    continue  # between the two cutoffs
            else:
                status = _compare(repo, cutoff, run["head_sha"], token)
                if status in ("ahead", "identical"):
                    side = after
                elif status is None:
                    continue
                elif before_cutoff == cutoff:
                    if status != "behind":
                        continue
                    side = before
                elif len(before) >= window:
                    continue  # no need to classify a run the before side cannot take
                elif _compare(repo, before_cutoff, run["head_sha"], token) == "behind":
                    side = before
                else:
                    continue
            if len(side) >= window:
                continue
            jobs = _get(
                f"/repos/{repo}/actions/runs/{run['id']}/jobs?per_page=100", token
            )["jobs"]
            n = run_numbers(run, jobs, job, lane)
            if n:
                # The breakdown rides as a third element; the verdict reads
                # only the first two.
                side.append(n + (run_breakdown(jobs, job, lane),))
        if len(data) < 100:
            break
    return before, after


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("--repo", required=True)
    p.add_argument("--workflow", required=True)
    p.add_argument("--job", required=True)
    p.add_argument("--cutoff", required=True)
    p.add_argument("--before-cutoff", default=None,
                   help="end of the before side, if earlier than --cutoff")
    p.add_argument("--min-runs", type=int, default=3)
    p.add_argument("--event", default="push", choices=["push", "pull_request"])
    p.add_argument("--window", type=int, default=10,
                   help="most recent runs kept on each side")
    p.add_argument("--branch", default="main")
    args = p.parse_args(argv)
    token = os.environ.get("GITHUB_TOKEN")
    if not token:
        print("::error::GITHUB_TOKEN is not set")
        return 2
    before, after = fetch(args.repo, args.workflow, args.job, args.cutoff, token,
                          args.event, args.branch, args.window,
                          before_cutoff=args.before_cutoff or None)
    table, line, word = report(args.workflow, before, after, args.min_runs)
    breakdown = detail_table(args.workflow, before, after)
    print(table)
    print(breakdown)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a") as f:
            f.write(table + "\n" + breakdown + "\n")
    print(detail_line(args.workflow, before, after))
    print(line)
    return 0 if word == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
