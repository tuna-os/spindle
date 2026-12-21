#!/usr/bin/env python3
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DRILL = ROOT / "synapse-import-drill.sh"
LOCK = ROOT / "requirements-synapse-import-drill.txt"


class SynapseImportDrillLockTest(unittest.TestCase):
    def test_non_admin_registration_is_non_interactive(self):
        script = DRILL.read_text()
        self.assertRegex(
            script,
            re.compile(
                r'"\$VENV/bin/register_new_matrix_user" \\\n'
                r'  -c "\$CONFIG" --user bob --password bob-drill-password --no-admin \\\n'
                r'  http://127\.0\.0\.1:8008'
            ),
        )

    def test_drill_installs_from_hashed_lock(self):
        script = DRILL.read_text()
        self.assertIn(
            '--require-hashes -r "$SCRIPT_DIR/requirements-synapse-import-drill.txt"',
            script,
        )

        lock_contents = LOCK.read_text()
        self.assertIn("matrix-synapse==1.161.0", lock_contents)
        requirements = []
        current = ""
        for line in lock_contents.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            current += " " + stripped.removesuffix("\\").strip()
            if not stripped.endswith("\\"):
                requirements.append(current.strip())
                current = ""

        self.assertTrue(requirements, "the Synapse lock must not be empty")
        for requirement in requirements:
            with self.subTest(requirement=requirement.split()[0]):
                self.assertRegex(requirement, r"^[A-Za-z0-9_.-]+==[^\s]+")
                self.assertRegex(requirement, r"--hash=sha256:[0-9a-f]{64}")


if __name__ == "__main__":
    unittest.main()
