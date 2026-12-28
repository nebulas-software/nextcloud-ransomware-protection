"""Workflow policy contract. CI runs on the two release branches and on pull requests to them."""
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
RELEASE_BRANCHES = "branches: [develop, mainline]"


class WorkflowPolicyTest(unittest.TestCase):
    def check(self, replace=None):
        with tempfile.TemporaryDirectory() as directory:
            github = Path(directory) / ".github"
            shutil.copytree(ROOT / ".github", github)
            if replace:
                workflow = github / "workflows/ci.yml"
                text = workflow.read_text()
                self.assertEqual(2, text.count(RELEASE_BRANCHES))
                workflow.write_text(text.replace(RELEASE_BRANCHES, replace))
            return subprocess.run([sys.executable, str(github / "scripts/check-workflows.py")],
                                  capture_output=True, text=True)

    def test_ci_checks_both_release_branches_and_pull_requests_to_them(self):
        self.assertEqual(2, (ROOT / ".github/workflows/ci.yml").read_text().count(RELEASE_BRANCHES))
        result = self.check()
        self.assertEqual(0, result.returncode, result.stderr)

    def test_other_branch_lists_are_rejected(self):
        for branches in ("branches: [main]", "branches: [mainline]", "branches: [develop, mainline, main]"):
            with self.subTest(branches=branches):
                result = self.check(branches)
                self.assertNotEqual(0, result.returncode)
                self.assertIn("develop and mainline", result.stderr)


if __name__ == "__main__":
    unittest.main()
