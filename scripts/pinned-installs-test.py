#!/usr/bin/env python3
import importlib.util
import tempfile
import unittest
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    "pi", Path(__file__).with_name("pinned-installs.py"))
pi = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pi)

WF = """name: x
on: push
permissions: {}
jobs:
  ro:
    permissions:
      contents: read
    steps:
      - run: pip install pyyaml
      - run: pip install pyyaml==6.0.3
  rw:
    permissions:
      issues: write
    steps:
      - run: pip install pyyaml==6.0.3
      - run: pip install --require-hashes -r r.txt
"""


class T(unittest.TestCase):
    def test_flags(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "a.yml").write_text(WF)
            got = pi.scan(Path(d) / "a.yml")
        self.assertEqual(len(got), 2, got)
        self.assertIn("job `ro`", got[0])
        self.assertIn("job `rw`", got[1])


if __name__ == "__main__":
    unittest.main()
