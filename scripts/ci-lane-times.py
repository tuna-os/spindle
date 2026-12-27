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

--concurrency-report is a second mode (#1215): it measures what cancelling
superseded main runs saved. run_numbers drops every run whose required job
did not succeed, so it cannot see cancelled or failed runs; this mode reads
every completed run on the branch, of every event, in the --days before and
after the cutoff commit's date, and counts cancelled ones too. Read-only:
GET requests only.

Scope: the lane's own jobs (LANES), one event type (push to main, or
pull_request for the sharded Complement lane), so both sides run the same
work, the newest --window runs per side. Standard library only.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import statistics
import sys
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone

API = "https://api.github.com"
WALL_GAIN = 0.40  # wall time must fall by at least this much
RUNNER_MIN_COST = 0.25  # runner-minutes may rise by at most this much
TABLE_STEPS = 15  # costliest steps in the summary table
LINE_STEPS = 12  # and in the one-line version


def _ts(s: str) -> datetime:
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


# Jobs that make up each lane, by name prefix. The required job is the
# aggregate check that branch protection reads; after the split the work
# runs in the other jobs. Before the split only the aggregate existed, and
# it was the work, so a prefix that matches nothing is fine. A job missing
# here is left out of both numbers and can turn a FAIL into a PASS, so
# ci-lane-times-test.py checks this list against the workflows' `needs:`.
LANES = {
    "ci.yml": ["Rust quality gate", "Rust lint", "Rust tests", "Repository checks"],
    "compliance.yml": [
        "complement-suite",
        "Complement image build",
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


def run_costs(jobs: list[dict], required_job: str, lane: list[str] | None = None):
    """Runner-minutes per folded job and per (folded job, step), for one run.

    Call it only for a run that run_numbers accepted. Matrix shards are
    summed here, where run_breakdown takes the slowest: this is what the lane
    costs, not when it ends. A job with no step list, or a step that ran with
    no timestamps, is no data: its key is left out, because a sum over only
    some of the shards would look like a cheap step. A skipped step costs 0.
    """
    lane = lane or [required_job]
    per_job: dict[str, float] = {}
    per_step: dict[tuple[str, str], float] = {}
    no_steps, no_time = set(), set()
    for j in jobs:
        if not any(j.get("name", "").startswith(p) for p in lane):
            continue
        key = fold_name(j["name"])
        minutes = (_ts(j["completed_at"]) - _ts(j["started_at"])).total_seconds() / 60
        per_job[key] = per_job.get(key, 0.0) + minutes
        if not j.get("steps"):
            no_steps.add(key)
            continue
        for s in j["steps"]:
            # The measured branch chose the name: keep it on one log line.
            sk = (key, " ".join(s.get("name", "").split()))
            if s.get("conclusion") == "skipped":
                minutes = 0.0
            elif s.get("started_at") and s.get("completed_at"):
                minutes = (_ts(s["completed_at"]) - _ts(s["started_at"])).total_seconds() / 60
            else:
                no_time.add(sk)
                continue
            per_step[sk] = per_step.get(sk, 0.0) + minutes
    steps = {k: m for k, m in per_step.items() if k[0] not in no_steps and k not in no_time}
    return {"jobs": per_job, "steps": steps}


def side_costs(runs: list[tuple], kind: str) -> list[tuple]:
    """(key, median minutes) over the runs that have the key, costliest first."""
    seen: dict = {}
    for r in runs:
        costs = r[2].get("costs", {}) if len(r) > 2 else {}
        for k, m in costs.get(kind, {}).items():
            seen.setdefault(k, []).append(m)
    medians = [(k, statistics.median(ms)) for k, ms in seen.items()]
    return sorted(medians, key=lambda km: (-km[1], km[0]))


def step_table(workflow: str, before: list, after: list) -> str:
    """Third markdown table: the costliest steps of the after side.

    A split moves steps into other jobs, so a step that its job did not have
    before shows the same-named step of the before side, with its job there.
    """
    old = side_costs(before, "steps")
    exact = dict(old)

    def was(key):
        if key in exact:
            return f"{exact[key]:.1f}"
        moved = [f"{m:.1f} ({job})" for (job, step), m in old if step == key[1]]
        return ", ".join(moved) or "n/a"

    rows = [
        f"### Lane `{workflow}` costliest steps",
        "",
        "| job | step | after, median runner-min | before, median runner-min |",
        "|---|---|---|---|",
    ]
    for key, m in side_costs(after, "steps")[:TABLE_STEPS]:
        step = key[1].replace("|", "\\|")
        rows.append(f"| {key[0]} | {step} | {m:.1f} | {was(key)} |")
    return "\n".join(rows) + "\n"


def step_line(workflow: str, after: list) -> str:
    """The step costs on one line, so they reach the tail of the log."""
    steps = side_costs(after, "steps")[:LINE_STEPS]
    top = "; ".join(f"{job} / {step} {m:.1f}m" for (job, step), m in steps) or "n/a"
    line = f"::notice::lane {workflow} steps after: {top}"
    jobs = "; ".join(f"{job} {m:.1f}m" for job, m in side_costs(after, "jobs"))
    return f"{line} (runner-min per job: {jobs})" if jobs else line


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
    compliance.yml shards three ways only on pull_request (a push to main runs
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
                # The breakdown and the costs ride as a third element; the
                # verdict reads only the first two.
                detail = run_breakdown(jobs, job, lane)
                detail["costs"] = run_costs(jobs, job, lane)
                side.append(n + (detail,))
        if len(data) < 100:
            break
    return before, after


# --- concurrency report (#1215) ------------------------------------------
# Pure aggregation over run and job dicts first, the network below it.


def _span(j: dict):
    """(start, end) of a job that ran, or None: a job cancelled in the queue has no times."""
    if not (j.get("started_at") and j.get("completed_at")):
        return None
    return _ts(j["started_at"]), _ts(j["completed_at"])


def job_minutes(jobs: list[dict]) -> float:
    """Sum of job durations in minutes, whatever their conclusion."""
    return sum((e - s).total_seconds() / 60 for s, e in filter(None, map(_span, jobs)))


def peak_concurrent(jobs: list[dict]) -> int:
    """Most job intervals open at one moment (runner slots in use).

    A job that ends at the instant another starts does not overlap it, so
    ends sort before starts at the same time.
    """
    edges = []
    for span in filter(None, map(_span, jobs)):
        edges += [(span[0], 1), (span[1], -1)]
    peak = cur = 0
    for _, delta in sorted(edges):
        cur += delta
        peak = max(peak, cur)
    return peak


def failure_rate(runs: list[dict]):
    """failure / (success + failure); cancelled runs are neither. None if no run decided."""
    ok = sum(1 for r in runs if r.get("conclusion") == "success")
    bad = sum(1 for r in runs if r.get("conclusion") == "failure")
    return bad / (ok + bad) if ok + bad else None


def _percentile(values: list[float], pct: float):
    """Nearest-rank percentile, so p90 of two runs is the slower one."""
    if not values:
        return None
    ordered = sorted(values)
    return ordered[max(math.ceil(pct * len(ordered)), 1) - 1]


def _count(items) -> dict:
    out: dict = {}
    for i in items:
        out[i] = out.get(i, 0) + 1
    return out


def side_summary(runs: list[dict], jobs_by_run: dict, days: float) -> dict:
    """The numbers for one side of the cutoff.

    jobs_by_run maps a run id to its jobs. Job-minutes and the peak count
    every job, cancelled ones included: a cancelled job still held a runner.
    The peak is taken over the whole side's intervals, so runs of different
    days do not overlap unless they really ran together.
    """
    all_jobs = [j for r in runs for j in jobs_by_run.get(r["id"], [])]
    walls = [
        (_ts(r["updated_at"]) - _ts(r["run_started_at"])).total_seconds() / 60
        for r in runs
        if r.get("event") == "push" and r.get("conclusion") == "success"
        and r.get("run_started_at") and r.get("updated_at")
    ]
    return {
        "runs": len(runs),
        "events": _count(r.get("event") for r in runs),
        "conclusions": _count(r.get("conclusion") for r in runs),
        "job_min_per_day": round(job_minutes(all_jobs) / days, 1) if days else 0.0,
        "jobs_per_run": round(len(all_jobs) / len(runs), 1) if runs else None,
        "peak_jobs": peak_concurrent(all_jobs),
        "push_wall_median": statistics.median(walls) if walls else None,
        "push_wall_p90": _percentile(walls, 0.9),
        "failure_rate": failure_rate(runs),
    }


def cancelled_unattended(runs: list[dict], cutoff: datetime) -> int:
    """Cancelled schedule and workflow_dispatch runs created at or after the cutoff.

    The change cancels only superseded push runs, so this must be 0: a nightly
    or manual run that was cancelled means the concurrency group is wrong.
    """
    return sum(
        1 for r in runs
        if r.get("event") in ("schedule", "workflow_dispatch")
        and r.get("conclusion") == "cancelled"
        and _ts(r["created_at"]) >= cutoff
    )


def _fmt(x, spec=".1f"):
    return "n/a" if x is None else format(x, spec)


def concurrency_table(workflow: str, before: dict, after: dict) -> str:
    rows = [
        f"### Concurrency `{workflow}`",
        "",
        "| | before | after |",
        "|---|---|---|",
    ]

    def row(label, f):
        rows.append(f"| {label} | {f(before)} | {f(after)} |")

    def counts(key):
        return lambda d: ", ".join(f"{k} {v}" for k, v in sorted(d[key].items())) or "none"

    row("runs", lambda d: str(d["runs"]))
    row("runs per event", counts("events"))
    row("runs per conclusion", counts("conclusions"))
    row("job-min per day", lambda d: _fmt(d["job_min_per_day"]))
    row("jobs per run", lambda d: _fmt(d["jobs_per_run"]))
    row("peak concurrent jobs", lambda d: str(d["peak_jobs"]))
    row("push wall median (min)", lambda d: _fmt(d["push_wall_median"]))
    row("push wall p90 (min)", lambda d: _fmt(d["push_wall_p90"]))
    row("failure rate", lambda d: _fmt(d["failure_rate"], ".1%"))
    return "\n".join(rows) + "\n"


def _all_pages(path: str, key: str, token: str) -> list:
    sep = "&" if "?" in path else "?"
    items: list = []
    for page in range(1, 51):
        data = _get(f"{path}{sep}per_page=100&page={page}", token)[key]
        items += data
        if len(data) < 100:
            break
    return items


def fetch_side(repo, workflow, branch, start, end, token):
    """Completed runs created in [start, end) of every event, with their jobs."""
    fmt = "%Y-%m-%dT%H:%M:%SZ"
    q = (f"status=completed&branch={branch}"
         f"&created={start.strftime(fmt)}..{end.strftime(fmt)}")
    runs = _all_pages(f"/repos/{repo}/actions/workflows/{workflow}/runs?{q}",
                      "workflow_runs", token)
    jobs = {r["id"]: _all_pages(f"/repos/{repo}/actions/runs/{r['id']}/jobs", "jobs", token)
            for r in runs}
    return runs, jobs


def concurrency_report(repo, workflow, cutoff, days, branch, token, now=None):
    """(markdown table, count line, count) for the --days either side of the cutoff."""
    cutoff_date = _ts(
        _get(f"/repos/{repo}/commits/{cutoff}", token)["commit"]["committer"]["date"]
    )
    now = now or datetime.now(timezone.utc)
    span = timedelta(days=days)
    after_end = min(cutoff_date + span, now)
    b_runs, b_jobs = fetch_side(repo, workflow, branch, cutoff_date - span, cutoff_date, token)
    a_runs, a_jobs = fetch_side(repo, workflow, branch, cutoff_date, after_end, token)
    after_days = max((after_end - cutoff_date).total_seconds() / 86400, 0)
    table = concurrency_table(
        workflow,
        side_summary(b_runs, b_jobs, days),
        side_summary(a_runs, a_jobs, after_days),
    )
    n = cancelled_unattended(a_runs, cutoff_date)
    level = "notice" if n == 0 else "error"
    line = (f"::{level}::concurrency {workflow} cancelled schedule/dispatch runs "
            f"after cutoff: {n} (must be 0; after window {after_days:.1f} days)")
    return table, line, n


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("--repo", required=True)
    p.add_argument("--workflow", required=True)
    p.add_argument("--job", help="required job (not used by --concurrency-report)")
    p.add_argument("--cutoff", required=True)
    p.add_argument("--before-cutoff", default=None,
                   help="end of the before side, if earlier than --cutoff")
    p.add_argument("--min-runs", type=int, default=3)
    p.add_argument("--event", default="push", choices=["push", "pull_request"])
    p.add_argument("--window", type=int, default=10,
                   help="most recent runs kept on each side")
    p.add_argument("--branch", default="main")
    p.add_argument("--concurrency-report", action="store_true",
                   help="report what cancelling superseded runs saved (#1215)")
    p.add_argument("--days", type=int, default=7,
                   help="days either side of the cutoff for --concurrency-report")
    args = p.parse_args(argv)
    if not args.concurrency_report and not args.job:
        p.error("--job is required unless --concurrency-report is set")
    token = os.environ.get("GITHUB_TOKEN")
    if not token:
        print("::error::GITHUB_TOKEN is not set")
        return 2
    if args.concurrency_report:
        table, line, n = concurrency_report(args.repo, args.workflow, args.cutoff,
                                            args.days, args.branch, token)
        print(table)
        summary = os.environ.get("GITHUB_STEP_SUMMARY")
        if summary:
            with open(summary, "a") as f:
                f.write(table + "\n")
        print(line)
        return 0 if n == 0 else 1
    before, after = fetch(args.repo, args.workflow, args.job, args.cutoff, token,
                          args.event, args.branch, args.window,
                          before_cutoff=args.before_cutoff or None)
    table, line, word = report(args.workflow, before, after, args.min_runs)
    breakdown = "\n".join([
        detail_table(args.workflow, before, after),
        step_table(args.workflow, before, after),
    ])
    print(table)
    print(breakdown)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a") as f:
            f.write(table + "\n" + breakdown + "\n")
    print(step_line(args.workflow, after))
    print(detail_line(args.workflow, before, after))
    print(line)
    return 0 if word == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
