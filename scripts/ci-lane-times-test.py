#!/usr/bin/env python3
"""Tests for `ci-lane-times.py`, run as a plain script (no pytest).

Usage: python3 scripts/ci-lane-times-test.py
"""

import contextlib
import importlib.util
import io
import os
import pathlib
import re
import tempfile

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

# The shared image build is lane work: it counts in wall time and in
# runner-minutes, and a run whose build failed is excluded.
COMPLIANCE = lane.LANES["compliance.yml"]


def shared(build="success"):
    return [job("Complement image build", 0, 6, build), job("Complement image contracts", 7, 12),
            job("Complement shard 1", 7, 20), job("Complement shard 2", 7, 22),
            job("complement-suite", 23, 24), job("debug-rigs", 0, 90)]


got = lane.run_numbers(run(90), shared(), "complement-suite", COMPLIANCE)
assert got == (24.0, 40.0), got  # 6 + 5 + 13 + 15 + 1; without the build 17 and 34
assert lane.run_numbers(run(90), shared("failure"), "complement-suite", COMPLIANCE) is None

# Drift guard: every job that the required job waits for is in LANES. A job
# added to a lane and not listed there would be left out of both numbers, and
# the report could say PASS for a lane that did not pass. `changes` and `plan`
# only decide what runs.
WORKFLOWS = HERE.parent / ".github" / "workflows"
PLANNERS = {"changes", "plan"}


def parse_jobs(text):
    """{job id: (display name, needed ids)}, from the workflow text (no YAML library)."""
    body = re.split(r"^jobs:[ \t]*(?:#.*)?$", text, maxsplit=1, flags=re.MULTILINE)[1]
    parts = re.split(r"^  ([\w-]+):[ \t]*(?:#.*)?$", body, flags=re.MULTILINE)[1:]
    jobs = {}
    for jid, block in zip(parts[::2], parts[1::2]):
        name = re.search(r"^    name:[ \t]*(.+?)[ \t]*(?: #.*)?$", block, re.MULTILINE)
        # The value on the key's line, then any deeper-indented lines, a
        # block list at the key's own indent, or a flow list's closing bracket.
        needs = re.search(r"^    needs:(.*(?:\n(?:     .*|    [-\]].*|[ \t]*(?:#.*)?)(?=\n|$))*)", block, re.MULTILINE)
        ids = re.findall(r"[\w-]*\w", re.sub(r"#.*", "", needs[1])) if needs else []
        jobs[jid] = (name[1].strip("'\"") if name else jid, ids)
    return jobs


def unlisted(text, root, prefixes):
    """Names of the jobs `root` waits for, itself included, that no prefix covers."""
    jobs = parse_jobs(text)
    seen, todo = set(), [root]
    while todo:
        jid = todo.pop()
        if jid not in seen:
            seen.add(jid)
            todo += jobs[jid][1]  # a KeyError here means the parser misread a needs
    names = sorted(jobs[j][0] for j in seen - PLANNERS)
    return [n for n in names if not n.startswith(tuple(prefixes))]


# Each way to write needs, a quoted name, and a job with no name.
SAMPLE = """\
on: push
jobs:
  plan:
    runs-on: x
  a:
    name: "Leg A"  # why
    needs: plan
  b:
    needs:
      - a  # not c
    steps: []
  c:
    needs: [
      b,
      plan
    ]
  d:
    needs:
    - c

    name: Gate
  other:
    needs: d
"""
assert parse_jobs(SAMPLE) == {
    "plan": ("plan", []), "a": ("Leg A", ["plan"]), "b": ("b", ["a"]),
    "c": ("c", ["b", "plan"]), "d": ("Gate", ["c"]), "other": ("other", ["d"])}, parse_jobs(SAMPLE)
assert unlisted(SAMPLE, "d", ["Gate", "Leg"]) == ["b", "c"]

for wf, root in (("ci.yml", "rust"), ("compliance.yml", "complement-suite")):
    missing = unlisted((WORKFLOWS / wf).read_text(), root, lane.LANES[wf])
    assert not missing, f"{wf}: add to LANES in ci-lane-times.py: {missing}"
# The build is reached only through the shards and the contracts, so this
# also proves that the guard follows needs past the first level.
assert unlisted((WORKFLOWS / "compliance.yml").read_text(), "complement-suite",
                [p for p in COMPLIANCE if p != "Complement image build"]) == ["Complement image build"]


# Step costs: minutes per (folded job, step), shards summed and not maxed.
def sjob(name, start, end, *steps):
    j = job(name, start, end)
    j["steps"] = [dict(job(*s[:3]), conclusion=s[3] if len(s) > 3 else "success") for s in steps]
    return j


SHARDED = [
    sjob("Rust tests", 0, 10, ("Build", 0, 8), ("Upload", 8, 10)),
    sjob("Rust tests shard 1", 10, 15, ("Run", 10, 14), ("Report", 14, 14, "skipped")),
    sjob("Rust tests shard 2", 10, 17, ("Run", 10, 16), ("Report", 16, 17)),
    sjob("nix-build", 0, 99, ("Build", 0, 99)),
]
costs = lane.run_costs(SHARDED, JOB, LANE)
assert costs["steps"] == {
    ("Rust tests", "Build"): 8.0, ("Rust tests", "Upload"): 2.0,
    ("Rust tests shard*", "Run"): 10.0, ("Rust tests shard*", "Report"): 1.0}, costs
assert costs["jobs"] == {"Rust tests": 10.0, "Rust tests shard*": 12.0}, costs

# No steps, or a step with no timestamps, is no data. It must not become a
# partial sum over the other shards. A skipped step costs nothing.
holes = [
    sjob("Rust lint", 0, 9, ("Clippy", 0, 9), ("Audit", 9, 9, "skipped")),
    job("Rust tests", 0, 10),
    sjob("Rust tests shard 1", 10, 15, ("Run", 10, 14)),
    sjob("Rust tests shard 2", 10, 17, ("Run", 10, 16)),
]
holes[0]["steps"][1].update(started_at=None, completed_at=None)
holes[3]["steps"][0]["completed_at"] = None
costs = lane.run_costs(holes, JOB, LANE)
assert costs["steps"] == {("Rust lint", "Clippy"): 9.0, ("Rust lint", "Audit"): 0.0}, costs
holes[3]["steps"] = None
assert ("Rust tests shard*", "Run") not in lane.run_costs(holes, JOB, LANE)["steps"]

# A step name comes from the measured branch: it stays on one line.
odd = lane.run_costs([sjob("Rust lint", 0, 2, ("Run a\n::error::x", 0, 2))], JOB, LANE)
assert list(odd["steps"]) == [("Rust lint", "Run a ::error::x")], odd


def costed(steps, jobs=None):
    return (30.0, 30.0, {"costs": {"steps": steps, "jobs": jobs or {}}})


LINT, GATE = "Rust lint", JOB
c_before = [costed({(GATE, "Clippy"): m, (LINT, "Fmt"): 1.0}) for m in (5.0, 6.0, 70.0)]
c_after = [costed({(LINT, "Clippy"): m, (LINT, "Fmt"): 2.0, (LINT, "a | b"): 0.5}, {LINT: m + 2})
           for m in (7.0, 8.0, 90.0)]
tbl = lane.step_table("ci.yml", c_before, c_after)
rows = [r for r in tbl.splitlines() if r.startswith("| Rust")]
# Medians, costliest first. A step that the split moved to another job shows
# the job it had before. A pipe in a step name does not break the table.
assert rows == ["| Rust lint | Clippy | 8.0 | 6.0 (Rust quality gate) |",
                "| Rust lint | Fmt | 2.0 | 1.0 |",
                "| Rust lint | a \\| b | 0.5 | n/a |"], tbl
sl = lane.step_line("ci.yml", c_after)
assert sl == ("::notice::lane ci.yml steps after: Rust lint / Clippy 8.0m; Rust lint / Fmt 2.0m; "
              "Rust lint / a | b 0.5m (runner-min per job: Rust lint 10.0m)"), sl
lots = [costed({(LINT, f"s{i:02d}"): float(i) for i in range(20)})] * 3
assert lane.step_table("ci.yml", [], lots).count("| Rust lint |") == 15
assert lane.step_line("ci.yml", lots).count("Rust lint /") == 12
assert "Rust lint / s19 19.0m" in lane.step_line("ci.yml", lots)
# Runs with no step data do not fail the report.
assert lane.step_line("ci.yml", before) == "::notice::lane ci.yml steps after: n/a"
lane.step_table("ci.yml", before, before)

# main(): steps line, breakdown line, then the verdict as the last line, and
# the step table in the job summary.
lane._get = lambda path, token: (
    {"workflow_runs": [{"id": 1, "head_sha": "s"}]} if "/workflows/" in path
    else {"status": "ahead"} if "/compare/" in path
    else {"jobs": [sjob(JOB, 0, 10, ("Test", 0, 9))]})
with tempfile.TemporaryDirectory() as tmp:
    summary = pathlib.Path(tmp) / "summary.md"
    os.environ.update(GITHUB_TOKEN="t", GITHUB_STEP_SUMMARY=str(summary))
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = lane.main(["--repo", "o/r", "--workflow", "ci.yml", "--job", JOB, "--cutoff", "c"])
    tail = out.getvalue().splitlines()[-3:]
    assert code == 1
    assert tail[0].startswith("::notice::lane ci.yml steps after: Rust quality gate / Test 9.0m"), tail
    assert tail[1].startswith("::notice::lane ci.yml breakdown"), tail
    assert tail[2].startswith("::error::lane ci.yml INSUFFICIENT_DATA"), tail
    assert "| Rust quality gate | Test | 9.0 | n/a |" in summary.read_text()

# Concurrency report (#1215): pure aggregation over run and job dicts ---

from datetime import datetime, timezone

# Jobs that only touch do not overlap; a job with no timestamps is not a slot.
touch = [job("a", 0, 10), job("b", 5, 15), job("c", 10, 20), {"name": "never", "conclusion": "cancelled"}]
assert lane.peak_concurrent(touch) == 2, lane.peak_concurrent(touch)
assert lane.peak_concurrent([]) == 0
assert lane.peak_concurrent([job("a", 0, 10), job("b", 1, 9), job("c", 2, 3)]) == 3
assert lane.job_minutes(touch) == 30.0


def crun(i, event, conclusion, wall=None, created="2026-12-02T00:00:00Z"):
    r = {"id": i, "event": event, "conclusion": conclusion, "created_at": created}
    if wall is not None:
        r.update(run_started_at=ts(0), updated_at=ts(wall))
    return r


cruns = [
    crun(1, "push", "success", 10),
    crun(2, "push", "cancelled", 3),
    crun(3, "push", "failure", 6),
    crun(4, "schedule", "success", 20),
    crun(5, "push", "success", 20),
]
cjobs = {
    1: [job("a", 0, 10), job("b", 0, 4)],
    2: [job("a", 0, 3, "cancelled"), {"name": "never", "conclusion": "cancelled"}],
    3: [job("a", 0, 6, "failure")],
    4: [job("a", 0, 20)],
    5: [job("a", 0, 20)],
}
side = lane.side_summary(cruns, cjobs, 2)
assert side["events"] == {"push": 4, "schedule": 1}, side
assert side["conclusions"] == {"success": 3, "failure": 1, "cancelled": 1}, side
assert side["job_min_per_day"] == 31.5, side  # 63 job-minutes over 2 days, the cancelled run included
assert side["jobs_per_run"] == 1.4, side
assert side["peak_jobs"] == 6, side
assert side["push_wall_median"] == 15.0 and side["push_wall_p90"] == 20.0, side
assert side["failure_rate"] == 0.25, side  # cancelled runs are not failures
empty = lane.side_summary([], {}, 7)
assert empty["failure_rate"] is None and empty["push_wall_median"] is None, empty
assert empty["job_min_per_day"] == 0.0 and empty["jobs_per_run"] is None, empty
assert lane.failure_rate([crun(1, "push", "cancelled")]) is None

cut = datetime(2026, 12, 10, tzinfo=timezone.utc)
early, late = "2026-12-09T23:00:00Z", "2026-12-10T01:00:00Z"
unattended = [
    crun(1, "schedule", "cancelled", created=late),
    crun(2, "workflow_dispatch", "cancelled", created=late),
    crun(3, "workflow_dispatch", "cancelled", created=early),  # before the change
    crun(4, "push", "cancelled", created=late),  # a superseded push is the point
    crun(5, "schedule", "success", created=late),
]
assert lane.cancelled_unattended(unattended, cut) == 2
assert lane.cancelled_unattended([], cut) == 0

# main(--concurrency-report) through a stubbed _get: only GETs, both windows read.
seen = []


def stub(path, token):
    seen.append(path)
    if "/commits/" in path:
        return {"commit": {"committer": {"date": "2026-12-10T00:00:00Z"}}}
    if "/runs?" in path:
        if "2026-12-03T00:00:00Z..2026-12-10T00:00:00Z" in path:
            return {"workflow_runs": [crun(1, "push", "success", 10, early)]}
        return {"workflow_runs": [crun(2, "push", "cancelled", 3, late),
                                  crun(3, "schedule", "cancelled", 3, late)]}
    return {"jobs": [job("a", 0, 5)]}


lane._get = stub
os.environ.pop("GITHUB_STEP_SUMMARY", None)
out = io.StringIO()
with contextlib.redirect_stdout(out):
    code = lane.main(["--repo", "o/r", "--workflow", "ci.yml", "--cutoff", "c",
                      "--concurrency-report", "--days", "7"])
text = out.getvalue()
assert code == 1, text  # a cancelled scheduled run is a violation
assert "::error::concurrency ci.yml cancelled schedule/dispatch runs after cutoff: 1" in text, text
assert any("created=2026-12-10T00:00:00Z.." in p for p in seen), seen
assert all("/jobs" in p or "/runs?" in p or "/commits/" in p for p in seen), seen

print("ci-lane-times-test: ok")
