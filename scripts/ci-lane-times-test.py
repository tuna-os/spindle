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

print("ci-lane-times-test: ok")
