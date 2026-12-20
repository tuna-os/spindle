#!/usr/bin/env python3
"""Tests for ci-steps-check.py: the real workflow passes, each break fails."""
import importlib.util
import pathlib
import unittest

HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("ci_steps_check", HERE / "ci-steps-check.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
TEXT = (HERE.parent / ".github" / "workflows" / "ci.yml").read_text()


class Steps(unittest.TestCase):
    def test_workflow_is_clean(self):
        self.assertEqual(mod.check(TEXT), [])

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

    def test_step_in_two_legs_fails(self):
        extra = "      - name: Lint\n        run: true\n"
        out = mod.check(TEXT.replace("      - name: Check spelling\n", extra + "      - name: Check spelling\n"))
        self.assertTrue(any("Lint" in p for p in out), out)

    def test_missing_leg_fails(self):
        out = mod.check(TEXT.replace("  rust-lint:\n", "  rust-lint-x:\n"))
        self.assertTrue(any("rust-lint: job missing" in p for p in out), out)


if __name__ == "__main__":
    unittest.main()
