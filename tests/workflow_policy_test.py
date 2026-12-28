"""Workflow policy contract.

CI runs read-only on the two release branches and on pull requests to them. The
back-merge workflow is the only one that may write, and only in its mainline job.
"""
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
RELEASE_BRANCHES = "branches: [develop, mainline]"
CI = "workflows/ci.yml"
BACKMERGE = "workflows/mainline-backmerge.yml"
INVENTORY = "workflow-policy.json"
MAINLINE_ONLY = "    if: github.ref == 'refs/heads/mainline'\n"
WRITE_ACCESS = "      pull-requests: write\n"
BUILT_IN_TOKEN = "GH_TOKEN: ${{ github.token }}"


class WorkflowPolicyTest(unittest.TestCase):
    def check(self, path=None, old=None, new=None, count=1):
        with tempfile.TemporaryDirectory() as directory:
            github = Path(directory) / ".github"
            shutil.copytree(ROOT / ".github", github)
            if path:
                text = (github / path).read_text()
                self.assertEqual(count, text.count(old), f"{old!r} in {path}")
                (github / path).write_text(text.replace(old, new))
            return subprocess.run([sys.executable, str(github / "scripts/check-workflows.py")],
                                  capture_output=True, text=True)

    def rejected(self, message, *change, **options):
        result = self.check(*change, **options)
        self.assertNotEqual(0, result.returncode, change)
        self.assertIn(message, result.stderr)

    def test_ci_checks_both_release_branches_and_pull_requests_to_them(self):
        self.assertEqual(2, (ROOT / ".github" / CI).read_text().count(RELEASE_BRANCHES))
        result = self.check()
        self.assertEqual(0, result.returncode, result.stderr)

    def test_other_branch_lists_are_rejected(self):
        for branches in ("branches: [main]", "branches: [mainline]", "branches: [develop, mainline, main]"):
            with self.subTest(branches=branches):
                self.rejected("develop and mainline", CI, RELEASE_BRANCHES, branches, count=2)

    def test_ci_stays_read_only(self):
        self.rejected("without elevated permissions", CI, "    timeout-minutes: 15\n",
                      "    timeout-minutes: 15\n    permissions:\n      contents: write\n")
        self.rejected("read-only access", CI, "permissions:\n  contents: read\n", "permissions:\n  contents: write\n")

    def test_backmerge_is_the_only_workflow_that_may_write(self):
        inventory = json.loads((ROOT / ".github" / INVENTORY).read_text())["workflows"]
        self.assertEqual({"ci.yml": "ci", "mainline-backmerge.yml": "backmerge"},
                         {name: entry["category"] for name, entry in inventory.items()})
        self.rejected("documented purpose", INVENTORY, '"category": "backmerge"', '"category": "ci"')
        self.rejected("documented purpose", INVENTORY, '"category": "ci"', '"category": "backmerge"')

    def test_backmerge_writes_only_code_and_pull_requests_in_its_mainline_job(self):
        self.rejected("mainline job", BACKMERGE, WRITE_ACCESS, WRITE_ACCESS + "      id-token: write\n")
        self.rejected("mainline job", BACKMERGE, MAINLINE_ONLY, "")
        self.rejected("mainline job", BACKMERGE, "    if: github.event_name == 'pull_request'\n",
                      "    if: github.event_name == 'pull_request'\n    permissions:\n      contents: write\n")
        self.rejected("read-only access", BACKMERGE, "permissions:\n  contents: read\n",
                      "permissions:\n  contents: write\n")

    def test_backmerge_uses_public_runners_and_the_built_in_token(self):
        self.rejected("public runner", BACKMERGE, "    runs-on: ubuntu-latest\n",
                      "    runs-on: [self-hosted, Linux, X64, nebulas-ci]\n", count=2)
        self.rejected("built-in token", BACKMERGE, BUILT_IN_TOKEN,
                      "GH_TOKEN: ${{ secrets.BACKMERGE_APP_PRIVATE_KEY }}")

    def test_backmerge_runs_for_mainline_and_for_changes_to_itself(self):
        self.rejected("only run for mainline", BACKMERGE, "    branches: [mainline]\n",
                      "    branches: [mainline, develop]\n")
        self.rejected("only run for mainline", BACKMERGE, "  pull_request:\n    paths:\n",
                      "  pull_request_target:\n    paths:\n")


if __name__ == "__main__":
    unittest.main()
