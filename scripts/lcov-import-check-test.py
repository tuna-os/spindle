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


def write_importer_reports(
    path: Path, synapse_hits: int, mas_hits: int
) -> None:
    path.write_text(
        "TN:\n"
        "SF:crates/spindle-server/src/import/synapse/full.rs\n"
        f"DA:17,{synapse_hits}\n"
        "end_of_record\n"
        "TN:\n"
        "SF:crates/spindle-server/src/import/mas/postgres.rs\n"
        f"DA:19,{mas_hits}\n"
        "end_of_record\n",
        encoding="utf-8",
    )


def test_each_report_must_include_hit_synapse_importer_lines() -> None:
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        drill = root / "drill.lcov"
        merged = root / "merged.lcov"
        write_importer_reports(drill, 1, 1)
        write_importer_reports(merged, 0, 1)

        result = run_check(drill, merged)

    assert result.returncode != 0, result.stdout
    assert "merged.lcov" in result.stderr, result.stderr
    assert "Synapse importer" in result.stderr, result.stderr


def test_hit_synapse_importer_lines_pass() -> None:
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        drill = root / "drill.lcov"
        merged = root / "merged.lcov"
        write_importer_reports(drill, 1, 1)
        write_importer_reports(merged, 2, 1)

        result = run_check(drill, merged)

    assert result.returncode == 0, result.stderr


def test_non_importer_coverage_does_not_pass() -> None:
    with tempfile.TemporaryDirectory() as work:
        report = Path(work) / "drill.lcov"
        write_report(report, "crates/spindle-server/src/main.rs", 12)

        result = run_check(report)

    assert result.returncode != 0, result.stdout
    assert "Synapse importer" in result.stderr, result.stderr


def test_synapse_hits_without_mas_hits_fail() -> None:
    with tempfile.TemporaryDirectory() as work:
        report = Path(work) / "drill.lcov"
        write_importer_reports(report, 12, 0)

        result = run_check(report)

    assert result.returncode != 0, result.stdout
    assert "MAS importer" in result.stderr, result.stderr


if __name__ == "__main__":
    test_each_report_must_include_hit_synapse_importer_lines()
    test_hit_synapse_importer_lines_pass()
    test_non_importer_coverage_does_not_pass()
    test_synapse_hits_without_mas_hits_fail()
    print("lcov-import-check tests passed")
