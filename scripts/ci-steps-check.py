#!/usr/bin/env python3
"""Hold the three Rust legs of ci.yml to the steps the old single job had.

The `rust` job was split into `rust-lint`, `rust-test` (which builds the
tests once), `rust-test-shard` (which runs them) and `repo-checks`
(#1194). A step lost in a later edit would stop gating without anything
failing, so this lists every step by name, per leg, and fails when a leg
has one more, one fewer, or the same one in two places.

    scripts/ci-steps-check.py [--workflow PATH]
"""
import argparse
import pathlib
import re
import sys

REPO = pathlib.Path(__file__).resolve().parent.parent

CHECKOUT = ["actions/checkout", "Free runner disk", "dtolnay/rust-toolchain", "Swatinem/rust-cache"]

EXPECTED = {
    "rust-lint": CHECKOUT + [
        "Check formatting",
        "Check code",
        "Check the source replay harness",
        "Lint",
    ],
    "rust-test": CHECKOUT + [
        "Install cargo-nextest",
        "Build the test archive",
        "Doc tests",
        "Upload the test archive",
        "Remove the test archive",
        "Importer tests against PostgreSQL",
        "Disk-full drill",
        "Check responses against the matrix-spec OpenAPI",
        # Reads the spec checkout the OpenAPI step fetched into tmp/.
        "Check the spec-gaps page matches the router and the pin",
    ],
    # The old `Test` step, run from the archive: every test lands in exactly
    # one hash partition.
    "rust-test-shard": ["actions/checkout", "Free runner disk", "dtolnay/rust-toolchain",
                        "Install cargo-nextest", "actions/download-artifact",
                        "Run the tests of this shard"],
    "repo-checks": CHECKOUT + [
        "Check the benchmark publishing tooling",
        "Check the dashboard matches the router",
        "Check the MSC ledger against /versions, the router and the tests",
        "Check the route-limit ledger against the router and the limiter",
        "Check every upstream pin can still be read",
        "Check the vendored ruma-state-res is its base plus the listed hunks",
        "Check the README's headline numbers are the gated ones",
        "Check for dependencies nothing uses",
        "Check every room read asks who is asking",
        "Audit the dependency graph",
        "Check the Complement ratchet",
        "Check the Synapse fixture builder",
        "Check the migration workspace safety gates",
        "Check the parity gate",
        "Check the federated benchmark's partition front",
        "Check the ESS/Kubernetes operation driver",
        "Check the observability pack names real metrics",
        "Check the example config documents every setting",
        "List routes nothing exercises",
        "Check spelling",
        "Check actions and images are pinned and workflows least-privileged",
        "Check the Rust legs of CI kept every step",
    ],
}


def legs(text):
    """Map job id -> step labels (name, else the action used), in order."""
    out, job = {}, None
    in_steps = False
    for line in text.split("\n"):
        m = re.match(r"^  ([\w-]+):\s*$", line)
        if m:
            job, in_steps = m.group(1), False
            continue
        if job and re.match(r"^    steps:\s*$", line):
            in_steps = True
            out[job] = []
            continue
        if not in_steps:
            continue
        m = re.match(r"^      - (name|uses): (.+?)\s*$", line)
        if m:
            label = m.group(2).strip("'\"")
            if m.group(1) == "uses":
                label = label.split("@")[0]
                out[job].append(label)
            else:
                out[job].append(label)
        elif re.match(r"^        uses: ", line):
            # `name:` then `uses:` in one step: the name already counted.
            continue
    return out


def check(text):
    found = legs(text)
    problems = []
    seen = {}
    for leg, want in EXPECTED.items():
        got = found.get(leg)
        if got is None:
            problems.append(f"{leg}: job missing")
            continue
        for s in sorted(set(want) - set(got)):
            problems.append(f"{leg}: step dropped: {s}")
        for s in sorted(set(got) - set(want)):
            problems.append(f"{leg}: step not in the list: {s}")
        if len(got) != len(set(got)):
            problems.append(f"{leg}: a step appears twice")
        if len(got) != len(want):
            problems.append(f"{leg}: {len(got)} steps, expected {len(want)}")
        for s in got:
            if s not in CHECKOUT and s != "Install cargo-nextest":
                if s in seen and seen[s] != leg:
                    problems.append(f"step in two legs: {s} ({seen[s]}, {leg})")
                seen[s] = leg
    return problems


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--workflow", type=pathlib.Path, default=REPO / ".github" / "workflows" / "ci.yml")
    args = p.parse_args()
    problems = check(args.workflow.read_text())
    for line in problems:
        print(line, file=sys.stderr)
    if problems:
        return 1
    print("ok: " + ", ".join(f"{k} {len(v)}" for k, v in EXPECTED.items()))
    return 0


if __name__ == "__main__":
    sys.exit(main())
