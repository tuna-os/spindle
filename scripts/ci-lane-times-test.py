#!/usr/bin/env python3
"""Tests for `ci-lane-times.py`, run as a plain script (no pytest).

Usage: python3 scripts/ci-lane-times-test.py
"""

import importlib.util
import pathlib

HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("lane", HERE / "ci-lane-times.py")
lane = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lane)

JOB = "Rust quality gate"


def ts(minute):
    return f"2026-12-01T{minute // 60:02d}:{minute % 60:02d}:00Z"


def run(wall):
    return {"run_started_at": ts(0), "updated_at": ts(wall)}


def job(name, start, end, conclusion="success"):
    return {"name": name, "conclusion": conclusion,
            "started_at": ts(start), "completed_at": ts(end)}


# Only the lane's jobs count; unrelated jobs in the run are ignored.
n = lane.run_numbers(
    run(30),
    [job(JOB, 0, 30), job("deploy-smoke", 0, 90), job("skipped", 0, 50, "skipped")],
    JOB,
)
assert n == (30.0, 30.0), n

# After the split: wall is first start to last end, runner-min is the sum.
LANE = ["Rust quality gate", "Rust lint", "Rust tests"]
split = [job(JOB, 20, 21), job("Rust lint", 0, 8), job("Rust tests", 1, 20), job("nix-build", 0, 99)]
assert lane.run_numbers(run(21), split, JOB, LANE) == (21.0, 28.0)
# A prose-only run: legs skipped, aggregate green. Not a lane run.
prose = [job(JOB, 0, 0), job("Rust lint", 0, 0, "skipped"), job("Rust tests", 0, 0, "skipped")]
assert lane.run_numbers(run(1), prose, JOB, LANE) is None
# A failed leg excludes the run even if the aggregate somehow passed.
bad = [job(JOB, 20, 21), job("Rust lint", 0, 8, "failure")]
assert lane.run_numbers(run(21), bad, JOB, LANE) is None
# Matrix shards share a prefix and all count.
sh = [job("complement-suite", 30, 31), job("Complement shard 1", 0, 20), job("Complement shard 2", 0, 25)]
assert lane.run_numbers(run(31), sh, "complement-suite", lane.LANES["compliance.yml"]) == (31.0, 46.0)

# A run whose required job failed is excluded.
assert lane.run_numbers(run(5), [job(JOB, 0, 5, "failure")], JOB) is None
# So is one without the required job at all.
assert lane.run_numbers(run(5), [job("other", 0, 5)], JOB) is None

# Medians, not means.
assert lane.side_stats([(10, 1), (20, 100), (30, 3)]) == (20, 3)
assert lane.side_stats([]) is None

before = [(30.0, 30.0)] * 3
# Wall -50%, runner-min +20%: pass.
assert lane.verdict(before, [(15.0, 36.0)] * 3, 3)[0] == "PASS"
# Exactly -40% and +25% are on the passing side.
assert lane.verdict(before, [(18.0, 37.5)] * 3, 3)[0] == "PASS"
# Wall only -30%: fail.
assert lane.verdict(before, [(21.0, 30.0)] * 3, 3)[0] == "FAIL"
# Runner-min +30%: fail.
assert lane.verdict(before, [(10.0, 39.0)] * 3, 3)[0] == "FAIL"
# Fewer than 3 runs after the cutoff.
assert lane.verdict(before, [(10.0, 30.0)] * 2, 3)[0] == "INSUFFICIENT_DATA"
assert lane.verdict([], [(10.0, 30.0)] * 3, 3)[0] == "INSUFFICIENT_DATA"

# The verdict is the last line, as notice on PASS and error otherwise.
table, line, word = lane.report("ci.yml", before, [(15.0, 36.0)] * 3, 3)
assert line == "::notice::lane ci.yml PASS wall -50% runner-min +20% (n_before=3 n_after=3)", line
assert "| after | 3 | 15.0 | 36.0 |" in table
_, line, _ = lane.report("ci.yml", before, [(30.0, 30.0)] * 3, 3)
assert line.startswith("::error::lane ci.yml FAIL wall +0%"), line
_, line, _ = lane.report("ci.yml", before, [], 3)
assert line.startswith("::error::lane ci.yml INSUFFICIENT_DATA"), line

# Breakdown: queue and run per job, shards folded, busy as interval union.
def bjob(name, created, start, end):
    j = job(name, start, end)
    j["created_at"] = ts(created)
    return j


bd = lane.run_breakdown(
    [bjob(JOB, 20, 24, 25), bjob("Rust lint", 0, 2, 8), bjob("Rust tests", 0, 5, 20),
     bjob("Complement shard 1", 0, 1, 11), bjob("Complement shard 2", 0, 3, 9),
     bjob("nix-build", 0, 0, 99)],
    JOB, LANE + ["Complement shard"],
)
assert bd["jobs"]["Rust lint"] == (2.0, 6.0), bd
assert bd["jobs"]["Rust tests"] == (5.0, 15.0)
assert bd["jobs"]["Complement shard*"] == (3.0, 10.0)  # slowest shard
assert bd["jobs"][JOB] == (4.0, 1.0)
# Union: [1,20] overlaps; the aggregate [24,25] is separate. Busy 19+1, wall 24.
assert bd["busy"] == 20.0 and bd["idle"] == 4.0, bd
assert lane.fold_name("Complement shard 3") == "Complement shard*"

# Medians per side, with the breakdown riding as a third tuple element.
def mk(q, r, busy, idle):
    return (30.0, 30.0, {"jobs": {"Rust tests": (q, r)}, "busy": busy, "idle": idle})


aft = [mk(1, 10, 10, 1), mk(3, 20, 12, 3), mk(5, 30, 14, 5)]
sd = lane.side_detail(aft)
assert sd["jobs"]["Rust tests"] == (3, 20) and sd["busy"] == 12 and sd["idle"] == 3
tbl = lane.detail_table("ci.yml", before, aft)
assert "| after | Rust tests | 3.0 | 20.0 |" in tbl and "| after | 12.0 | 3.0 |" in tbl, tbl
dl = lane.detail_line("ci.yml", [mk(0, 40, 40, 0)] * 3, aft)
assert dl == ("::notice::lane ci.yml after: Rust tests run 20m queue 3m; busy 12m idle 3m "
              "(before: Rust tests run 40m; busy 40m)"), dl
# Three-element runs leave the verdict unchanged.
assert lane.verdict(aft, aft, 3)[0] == "FAIL"
assert lane.report("ci.yml", before, [(15.0, 36.0, {})] * 3, 3)[1].startswith("::notice::lane ci.yml PASS wall -50%")

# fetch(): bounded scan, pull_request sorted by date, rate limit not swallowed.
import urllib.error

calls = []


def fake_get_factory(runs, compare_err=None):
    def fake(path, token):
        calls.append(path)
        if "/commits/" in path:
            return {"commit": {"committer": {"date": "2026-12-01T00:30:00Z"}}}
        if "/workflows/" in path:
            return {"workflow_runs": runs}
        if "/compare/" in path:
            if compare_err:
                raise urllib.error.HTTPError(path, compare_err, "x", {}, None)
            return {"status": "ahead"}
        return {"jobs": [job(JOB, 0, 10)]}
    return fake


many = [{"id": i, "head_sha": "s", "created_at": ts(60 + i)} for i in range(100)]
lane._get = fake_get_factory(many)
calls.clear()
b, a = lane.fetch("o/r", "ci.yml", JOB, "c", "t", window=3)
assert len(a) == 3 and not b
assert sum("/jobs" in c for c in calls) == 3, calls

# pull_request: no branch filter, no compare, side by created_at.
prs = [{"id": 1, "head_sha": "s", "created_at": "2026-12-01T01:00:00Z"},
       {"id": 2, "head_sha": "s", "created_at": "2026-11-30T01:00:00Z"}]
lane._get = fake_get_factory(prs)
calls.clear()
b, a = lane.fetch("o/r", "ci.yml", JOB, "c", "t", event="pull_request")
assert len(a) == 1 and len(b) == 1, (a, b)
assert not any("/compare/" in c or "branch=" in c for c in calls), calls

# 403 on compare is raised, 404 is skipped.
lane._get = fake_get_factory(many[:1], compare_err=403)
try:
    lane.fetch("o/r", "ci.yml", JOB, "c", "t")
    raise SystemExit("403 was swallowed")
except urllib.error.HTTPError:
    pass
lane._get = fake_get_factory(many[:1], compare_err=404)
assert lane.fetch("o/r", "ci.yml", JOB, "c", "t") == ([], [])

# fold_name and run_breakdown fold Rust test shards like Complement shards.
assert lane.fold_name("Rust tests shard 2") == "Rust tests shard*"
assert lane.fold_name("Complement shard 1") == "Complement shard*"
assert lane.fold_name("Rust tests") == "Rust tests"
bd = lane.run_breakdown(
    [bjob(JOB, 20, 21, 22), bjob("Rust tests", 0, 1, 10),
     bjob("Rust tests shard 1", 10, 11, 15), bjob("Rust tests shard 2", 10, 14, 18)],
    JOB, ["Rust quality gate", "Rust tests"])
assert bd["jobs"]["Rust tests shard*"] == (4.0, 4.0), bd
assert "Rust tests shard 1" not in bd["jobs"]

# fetch() with before_cutoff: runs between the cutoffs are skipped.
# Push: the fake compare answers by base, per head_sha.
STATUS = {("new", "s_after"): "ahead", ("new", "s_mid"): "behind",
          ("new", "s_old"): "behind", ("old", "s_mid"): "ahead",
          ("old", "s_old"): "behind"}
calls = []


def push_get(path, token):
    calls.append(path)
    if "/workflows/" in path:
        return {"workflow_runs": [{"id": i, "head_sha": sha, "created_at": ts(0)}
                                  for i, sha in enumerate(["s_after", "s_mid", "s_old"])]}
    if "/compare/" in path:
        base, head = path.split("/compare/")[1].split("?")[0].split("...")
        return {"status": STATUS[(base, head)]}
    return {"jobs": [job(JOB, 0, 10)]}


lane._get = push_get
b, a = lane.fetch("o/r", "ci.yml", JOB, "new", "t", before_cutoff="old")
assert len(a) == 1 and len(b) == 1, (a, b)
assert sum("/jobs" in c for c in calls) == 2, calls  # s_mid was never fetched
# Once the before side is full, the second compare is not made.
calls.clear()
b, a = lane.fetch("o/r", "ci.yml", JOB, "new", "t", before_cutoff="old", window=1)
assert sum("/compare/old" in c for c in calls) == 2, calls  # s_mid, s_old... then stop
# Without before_cutoff the old behaviour stands: behind means before.
calls.clear()
b, a = lane.fetch("o/r", "ci.yml", JOB, "new", "t")
assert len(a) == 1 and len(b) == 2 and not any("/compare/old" in c for c in calls)

# pull_request: dates decide, the middle is skipped.
DATES = {"new": "2026-12-02T00:00:00Z", "old": "2026-12-01T00:00:00Z"}


def pr_get(path, token):
    if "/commits/" in path:
        return {"commit": {"committer": {"date": DATES[path.rsplit("/", 1)[1]]}}}
    if "/workflows/" in path:
        return {"workflow_runs": [
            {"id": 1, "head_sha": "s", "created_at": "2026-12-03T00:00:00Z"},
            {"id": 2, "head_sha": "s", "created_at": "2026-12-01T12:00:00Z"},
            {"id": 3, "head_sha": "s", "created_at": "2026-11-30T00:00:00Z"}]}
    return {"jobs": [job(JOB, 0, 10)]}


lane._get = pr_get
b, a = lane.fetch("o/r", "ci.yml", JOB, "new", "t", event="pull_request", before_cutoff="old")
assert len(a) == 1 and len(b) == 1, (a, b)
b, a = lane.fetch("o/r", "ci.yml", JOB, "new", "t", event="pull_request")
assert len(a) == 1 and len(b) == 2, (a, b)

print("ci-lane-times-test: ok")
