#!/usr/bin/env python3
"""Fail unless each LCOV report records hit lines for both importers."""

from __future__ import annotations

import argparse
from pathlib import Path
import sys

SYNAPSE_IMPORTER_PATH = "crates/spindle-server/src/import/synapse/"
MAS_IMPORTER_PATH = "crates/spindle-server/src/import/mas/"


def covered_importer_lines(report: Path, importer_path: str) -> int:
    source: str | None = None
    covered = 0

    try:
        lines = report.read_text(encoding="utf-8").splitlines()
    except OSError as error:
        raise ValueError(f"{report}: cannot read LCOV report: {error}") from error

    for line_number, line in enumerate(lines, start=1):
        if line.startswith("SF:"):
            source = line[3:].replace("\\", "/").lstrip("/")
        elif line.startswith("DA:"):
            fields = line[3:].split(",")
            if len(fields) < 2:
                raise ValueError(f"{report}:{line_number}: malformed DA record")
            try:
                hits = int(fields[1])
            except ValueError as error:
                raise ValueError(
                    f"{report}:{line_number}: malformed DA hit count"
                ) from error
            if source and importer_path in source and hits > 0:
                covered += 1

    return covered


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reports", nargs="+", type=Path, help="LCOV reports to check")
    arguments = parser.parse_args()

    try:
        for report in arguments.reports:
            for name, importer_path in (
                ("Synapse", SYNAPSE_IMPORTER_PATH),
                ("MAS", MAS_IMPORTER_PATH),
            ):
                count = covered_importer_lines(report, importer_path)
                if count == 0:
                    raise ValueError(
                        f"{report}: no covered {name} importer lines "
                        f"under {importer_path}"
                    )
                print(f"{report}: {count} covered {name} importer lines")
    except ValueError as error:
        print(error, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
