#!/usr/bin/env python3
"""Tests for the Synapse importer coverage report check."""

from __future__ import annotations

import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCRIPT = HERE / "lcov-import-check.py"


def run_check(*reports: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT), *(str(report) for report in reports)],
        capture_output=True,
        text=True,
        check=False,
    )


def write_report(path: Path, source: str, hit_count: int) -> None:
    path.write_text(
        f"TN:\nSF:{source}\nDA:17,{hit_count}\nend_of_record\n",
        encoding="utf-8",
    )


def test_each_report_must_include_hit_synapse_importer_lines() -> None:
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        drill = root / "drill.lcov"
        merged = root / "merged.lcov"
        source = "crates/spindle-server/src/import/synapse/full.rs"
        write_report(drill, source, 1)
        write_report(merged, source, 0)

        result = run_check(drill, merged)

    assert result.returncode != 0, result.stdout
    assert "merged.lcov" in result.stderr, result.stderr
    assert "Synapse importer" in result.stderr, result.stderr


def test_hit_synapse_importer_lines_pass() -> None:
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        drill = root / "drill.lcov"
        merged = root / "merged.lcov"
        source = "/workspace/crates/spindle-server/src/import/synapse/full.rs"
        write_report(drill, source, 1)
        write_report(merged, source, 2)

        result = run_check(drill, merged)

    assert result.returncode == 0, result.stderr


def test_non_importer_coverage_does_not_pass() -> None:
    with tempfile.TemporaryDirectory() as work:
        report = Path(work) / "drill.lcov"
        write_report(report, "crates/spindle-server/src/main.rs", 12)

        result = run_check(report)

    assert result.returncode != 0, result.stdout
    assert "Synapse importer" in result.stderr, result.stderr


if __name__ == "__main__":
    test_each_report_must_include_hit_synapse_importer_lines()
    test_hit_synapse_importer_lines_pass()
    test_non_importer_coverage_does_not_pass()
    print("lcov-import-check tests passed")
