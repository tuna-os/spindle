#!/usr/bin/env python3
"""Hold the CI leg steps and shared Complement image wiring to their contracts.

The `rust` job was split into `rust-lint`, `rust-test` (which builds the
tests once), `rust-test-shard` (which runs them) and `repo-checks`
(#1194). A step lost in a later edit would stop gating without anything
failing, so this lists every step by name, per leg. The Complement image
must also have one producer and both contracts and the shard matrix must
consume its uploaded artifact.

    scripts/ci-steps-check.py [--workflow PATH]
"""
import argparse
import pathlib
import re
import sys

REPO = pathlib.Path(__file__).resolve().parent.parent

CHECKOUT = ["actions/checkout", "Free runner disk", "dtolnay/rust-toolchain", "Swatinem/rust-cache"]

# `Free runner disk` deletes in the background and touches this when done.
DISK_MARKER = "$RUNNER_TEMP/disk-freed"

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
    # No `Free runner disk`: this leg never builds the workspace.
    "repo-checks": ["actions/checkout", "dtolnay/rust-toolchain", "Swatinem/rust-cache",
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


def workflow_jobs(text):
    """Map job ids to their YAML blocks, without treating event keys as jobs."""
    jobs = {}
    in_jobs = False
    current = None
    for line in text.splitlines():
        if line == "jobs:":
            in_jobs = True
            continue
        if in_jobs and line and not line.startswith(" "):
            in_jobs = False
            current = None
        match = re.match(r"^  ([\w-]+):\s*$", line) if in_jobs else None
        if match:
            current = match.group(1)
            jobs[current] = []
        elif current is not None:
            jobs[current].append(line)
    return {job: "\n".join(lines) for job, lines in jobs.items()}


def workflow_steps(job):
    """Return each step as (name or action, full step text)."""
    lines = job.splitlines()
    starts = [
        index
        for index, line in enumerate(lines)
        if re.match(r"^      - (?:name|uses): ", line)
    ]
    steps = []
    for position, start in enumerate(starts):
        end = starts[position + 1] if position + 1 < len(starts) else len(lines)
        header = re.match(r"^      - (name|uses): (.+?)\s*$", lines[start])
        assert header is not None
        label = header.group(2).strip("'\"")
        if header.group(1) == "uses":
            label = label.split("@")[0]
        steps.append((label, "\n".join(lines[start:end])))
    return steps


def step_uses(name, step_text, action):
    """Whether a step invokes the given action, named or unnamed."""
    if name == action:
        return True
    return re.search(
        rf"(?m)^\s+uses:\s+{re.escape(action)}@", step_text
    ) is not None


def check_complement_image(text):
    """Require one image producer and artifact-backed contracts and shards."""
    jobs = workflow_jobs(text)
    problems = []
    build = jobs.get("complement-build")
    if build is None:
        problems.append("complement-build: job missing")
        build_steps = []
    else:
        build_steps = workflow_steps(build)

    named_builds = [
        step_text
        for name, step_text in workflow_steps(build or "")
        if name == "Build the Complement image"
    ]
    lane_jobs = ("complement-build", "complement-contracts", "complement-shard")
    all_build_actions = [
        (job, step_text)
        for job in lane_jobs
        for block in (jobs.get(job, ""),)
        for name, step_text in workflow_steps(block)
        if step_uses(name, step_text, "docker/build-push-action")
    ]
    if len(named_builds) != 1 or len(all_build_actions) != 1:
        problems.append(
            "complement-build: expected the sole Complement image build"
        )
    elif all_build_actions[0][0] != "complement-build":
        problems.append(
            f"{all_build_actions[0][0]}: image build must be in complement-build"
        )

    if build is not None:
        if not re.search(r"(?m)^    needs: plan\s*$", build):
            problems.append("complement-build: must depend on plan")
        if not any(
            name == "Save the Complement image"
            and "docker save complement-spindle:latest | gzip > complement-image.tar.gz"
            in step_text
            for name, step_text in build_steps
        ):
            problems.append("complement-build: saved image artifact is missing")
        uploads = [
            step_text
            for name, step_text in build_steps
            if step_uses(name, step_text, "actions/upload-artifact")
        ]
        if len(uploads) != 1 or not all(
            value in uploads[0]
            for value in ("name: complement-image", "path: complement-image.tar.gz")
        ):
            problems.append("complement-build: complement-image upload is missing")

    for consumer in ("complement-contracts", "complement-shard"):
        job = jobs.get(consumer)
        if job is None:
            problems.append(f"{consumer}: job missing")
            continue
        needs = re.search(r"(?m)^    needs:\s*(.+?)\s*$", job)
        if needs is None or "complement-build" not in needs.group(1):
            problems.append(f"{consumer}: must depend on complement-build")
        if consumer == "complement-shard" and not re.search(
            r"(?ms)^    strategy:\n.*?^        shard:",
            job,
        ):
            problems.append("complement-shard: matrix job missing")

        steps = workflow_steps(job)
        downloads = [
            index
            for index, (name, step_text) in enumerate(steps)
            if step_uses(name, step_text, "actions/download-artifact")
        ]
        if (
            len(downloads) != 1
            or "name: complement-image" not in steps[downloads[0]][1]
        ):
            problems.append(f"{consumer}: must download complement-image")

        loads = [
            index
            for index, (name, step_text) in enumerate(steps)
            if name == "Load the Complement image"
        ]
        if len(loads) != 1 or (
            "gzip -dc complement-image.tar.gz | docker load"
            not in steps[loads[0]][1]
        ):
            problems.append(f"{consumer}: must load the downloaded image")
        if len(downloads) == 1 and len(loads) == 1 and downloads[0] > loads[0]:
            problems.append(f"{consumer}: must download the image before loading it")

    return problems


def check_disk_wait(text):
    """Require the shard to wait for the background deletion before nextest.

    Without the wait the archive is extracted while the disk is still full,
    which fails only when the deletion is slow: a flake, not a red step.
    """
    steps = dict(workflow_steps(workflow_jobs(text).get("rust-test-shard", "")))

    def script(name):
        lines = steps.get(name, "").splitlines()
        return "\n".join(line for line in lines if not line.lstrip().startswith("#"))

    problems = []
    if f'touch "{DISK_MARKER}"' not in script("Free runner disk"):
        problems.append(f"rust-test-shard: Free runner disk must touch {DISK_MARKER}")
    before, _, _ = script("Run the tests of this shard").partition("cargo nextest run")
    if f'until [ -e "{DISK_MARKER}" ]' not in before:
        problems.append(f"rust-test-shard: the run step must wait for {DISK_MARKER} before nextest")
    return problems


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
    return problems + check_disk_wait(text)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--workflow", type=pathlib.Path, default=REPO / ".github" / "workflows" / "ci.yml")
    args = p.parse_args()
    problems = check(args.workflow.read_text())
    problems.extend(
        check_complement_image(
            (REPO / ".github" / "workflows" / "compliance.yml").read_text()
        )
    )
    for line in problems:
        print(line, file=sys.stderr)
    if problems:
        return 1
    print("ok: " + ", ".join(f"{k} {len(v)}" for k, v in EXPECTED.items()))
    return 0


if __name__ == "__main__":
    sys.exit(main())
