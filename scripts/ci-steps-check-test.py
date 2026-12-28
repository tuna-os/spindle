#!/usr/bin/env python3
"""Tests for ci-steps-check.py: the real workflow passes, each break fails."""
import importlib.util
import pathlib
import re
import subprocess
import tempfile
import textwrap
import unittest

HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("ci_steps_check", HERE / "ci-steps-check.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
TEXT = (HERE.parent / ".github" / "workflows" / "ci.yml").read_text()
COMPLIANCE_TEXT = (
    HERE.parent / ".github" / "workflows" / "compliance.yml"
).read_text()


def replace_in_job(text, job_id, old, new):
    lines = text.splitlines(keepends=True)
    start = next(
        index for index, line in enumerate(lines) if line == f"  {job_id}:\n"
    )
    end = next(
        (
            index
            for index in range(start + 1, len(lines))
            if re.match(r"^  [\w-]+:\s*$", lines[index])
        ),
        len(lines),
    )
    job = "".join(lines[start:end])
    return "".join(lines[:start]) + job.replace(old, new, 1) + "".join(lines[end:])


class Steps(unittest.TestCase):
    def test_workflow_is_clean(self):
        self.assertEqual(mod.check(TEXT), [])

    def test_complement_image_is_built_once_and_shared(self):
        self.assertEqual(mod.check_complement_image(COMPLIANCE_TEXT), [])

    def test_complement_contracts_must_load_the_shared_image(self):
        workflow = replace_in_job(
            COMPLIANCE_TEXT,
            "complement-contracts",
            "          name: complement-image\n",
            "          name: wrong-image\n",
        )
        problems = mod.check_complement_image(workflow)
        self.assertTrue(
            any("complement-contracts" in problem for problem in problems),
            problems,
        )

    def test_every_complement_shard_must_load_the_shared_image(self):
        workflow = replace_in_job(
            COMPLIANCE_TEXT,
            "complement-shard",
            "          name: complement-image\n",
            "          name: wrong-image\n",
        )
        problems = mod.check_complement_image(workflow)
        self.assertTrue(
            any("complement-shard" in problem for problem in problems),
            problems,
        )

    def test_consumers_must_download_before_loading(self):
        for consumer in ("complement-contracts", "complement-shard"):
            with self.subTest(consumer=consumer):
                workflow = replace_in_job(
                    COMPLIANCE_TEXT,
                    consumer,
                    "      - name: Load the Complement image\n",
                    "      - name: Renamed image load\n",
                )
                problems = mod.check_complement_image(workflow)
                self.assertTrue(
                    any(f"{consumer}: must load" in problem for problem in problems),
                    problems,
                )

                workflow = replace_in_job(
                    COMPLIANCE_TEXT,
                    consumer,
                    "      - uses: actions/download-artifact@v8.0.2\n",
                    "      - uses: actions/checkout@v7.0.1\n",
                )
                problems = mod.check_complement_image(workflow)
                self.assertTrue(
                    any(
                        f"{consumer}: must download" in problem
                        for problem in problems
                    ),
                    problems,
                )

    def test_dropped_step_fails(self):
        out = mod.check(TEXT.replace("      - name: Disk-full drill\n", "      - name: Renamed\n"))
        self.assertTrue(any("dropped: Disk-full drill" in p for p in out), out)

    def test_dropped_shard_run_fails(self):
        out = mod.check(TEXT.replace("      - name: Run the tests of this shard\n", "      - name: Renamed\n"))
        self.assertTrue(any("dropped: Run the tests of this shard" in p for p in out), out)

    def test_dropped_doc_tests_fail(self):
        out = mod.check(TEXT.replace("      - name: Doc tests\n", "      - name: Renamed\n"))
        self.assertTrue(any("dropped: Doc tests" in p for p in out), out)

    def test_dropped_shard_free_disk_fails(self):
        head, shard = TEXT.split("  rust-test-shard:\n", 1)
        out = mod.check(head + "  rust-test-shard:\n" + shard.replace("      - name: Free runner disk\n", "      - name: Renamed\n", 1))
        self.assertTrue(any("rust-test-shard: step dropped: Free runner disk" in p for p in out), out)

    def test_shard_must_wait_for_the_disk_before_nextest(self):
        # The step as it was when the deletion ran in the foreground, and the
        # ways to get the wait wrong now that it does not.
        run = "cargo nextest run --archive-file nextest.tar.zst"
        wait = "until [ -e \"$RUNNER_TEMP/disk-freed\" ]; do sleep 1; done"
        steps = {
            "no wait": f"        run: {run}\n",
            "wait after nextest": f"        run: |\n          {run}\n          {wait}\n",
            "wait in a comment": f"        run: |\n          # {wait}\n          {run}\n",
        }
        head, rest = TEXT.split("      - name: Run the tests of this shard\n", 1)
        tail = rest[rest.index("  repo-checks:\n"):]
        for case, body in steps.items():
            with self.subTest(case=case):
                out = mod.check(head + "      - name: Run the tests of this shard\n" + body + "\n" + tail)
                self.assertTrue(any("must wait for" in p for p in out), out)

    def test_shard_disk_step_must_leave_the_marker(self):
        out = mod.check(replace_in_job(TEXT, "rust-test-shard", 'touch "$RUNNER_TEMP/disk-freed"', "true"))
        self.assertTrue(any("must touch" in p for p in out), out)

    def test_step_in_two_legs_fails(self):
        extra = "      - name: Lint\n        run: true\n"
        out = mod.check(TEXT.replace("      - name: Check spelling\n", extra + "      - name: Check spelling\n"))
        self.assertTrue(any("Lint" in p for p in out), out)

    def test_missing_leg_fails(self):
        out = mod.check(TEXT.replace("  rust-lint:\n", "  rust-lint-x:\n"))
        self.assertTrue(any("rust-lint: job missing" in p for p in out), out)


class MergeLedgers(unittest.TestCase):
    """Run the merge step's own script on each layout download-artifact makes."""

    def merge(self, ledgers):
        job = mod.workflow_jobs(COMPLIANCE_TEXT)["complement-suite"]
        step = dict(mod.workflow_steps(job))["Merge the shard ledgers"]
        script = textwrap.dedent(step.split("        run: |\n", 1)[1])
        with tempfile.TemporaryDirectory() as tmp:
            for path, text in ledgers.items():
                file = pathlib.Path(tmp, "tmp/ledgers", path)
                file.parent.mkdir(parents=True, exist_ok=True)
                file.write_text(text)
            # The runner's default shell for `run`.
            done = subprocess.run(
                ["bash", "-e", "-c", script], cwd=tmp, capture_output=True, text=True
            )
            merged = pathlib.Path(tmp, "tmp/complement-results.jsonl")
            return done, merged.read_text() if merged.exists() else None

    def test_one_artifact_is_extracted_flat(self):
        done, merged = self.merge({"complement-results.jsonl": "one\n"})
        self.assertEqual((done.returncode, merged), (0, "one\n"), done.stderr)

    def test_three_artifacts_get_a_directory_each(self):
        done, merged = self.merge({
            f"complement-ledger-{n}/complement-results.jsonl": f"{n}\n" for n in (1, 2, 3)
        })
        self.assertEqual((done.returncode, merged), (0, "1\n2\n3\n"), done.stderr)

    def test_no_ledger_fails_and_says_so(self):
        done, merged = self.merge({})
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("::error::no Complement ledger", done.stdout)
        # An empty file would be uploaded as if it were a baseline.
        self.assertIsNone(merged)


if __name__ == "__main__":
    unittest.main()
