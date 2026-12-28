import contextlib
import importlib.util
import io
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location("mainline_backmerge", Path(__file__).with_name("mainline-backmerge.py"))
backmerge = importlib.util.module_from_spec(spec)
spec.loader.exec_module(backmerge)

DEVELOP, MAINLINE, TEST_MERGE = "d" * 40, "a" * 40, "e" * 40


class FakeGitHub:
    """Answers the REST calls that the back-merge makes and records every write."""

    def __init__(self, ahead=1, mergeable=True, changes_files=True, pulls=(), subjects=("Fix login",)):
        self.ahead, self.mergeable, self.changes_files = ahead, mergeable, changes_files
        self.pulls, self.subjects = list(pulls), subjects
        self.parents = [DEVELOP, MAINLINE]
        self.pending_polls = 0
        self.unreadable_polls = 0
        self.failures = {}
        self.writes = []

    def __call__(self, method, path, body=None):
        if method != "GET":
            self.writes.append((method, path, body))
        for (failed_method, fragment), status in self.failures.items():
            if method == failed_method and fragment in path:
                raise backmerge.GitHubError(status, "refused")
        if path.startswith("compare/"):
            commits = [{"sha": f"{i:040x}", "commit": {"message": s}, "parents": [{}]} for i, s in enumerate(self.subjects)]
            return {"ahead_by": self.ahead, "commits": commits}
        if path.startswith("git/ref/heads/"):
            return {"object": {"sha": DEVELOP if path.endswith("develop") else MAINLINE}}
        if path.startswith("pulls?"):
            return self.pulls
        if method == "POST" and path == "pulls":
            return {"number": 7, "html_url": "https://example.test/7", "body": body["body"]}
        if method == "GET" and path.startswith("pulls/"):
            if self.pending_polls:
                self.pending_polls -= 1
                return {"mergeable": None, "merge_commit_sha": None}
            return {"mergeable": self.mergeable, "merge_commit_sha": TEST_MERGE}
        if path == f"git/commits/{TEST_MERGE}":
            if self.unreadable_polls:
                self.unreadable_polls -= 1
                raise backmerge.GitHubError(404, "Not Found")
            return {"tree": {"sha": "new" if self.changes_files else "same"}, "parents": [{"sha": p} for p in self.parents]}
        if path == f"git/commits/{DEVELOP}":
            return {"tree": {"sha": "same"}}
        return {}

    def written(self, method, fragment=""):
        return [body for m, path, body in self.writes if m == method and fragment in path]


def run(github, auto_merge="", starts_workflows=True):
    return backmerge.backmerge(github, "nebulas-software", auto_merge, starts_workflows, wait=lambda _seconds: None)


class BackmergeTest(unittest.TestCase):
    def test_does_nothing_when_develop_has_every_mainline_commit(self):
        github = FakeGitHub(ahead=0)
        self.assertEqual("aligned", run(github).state)
        self.assertEqual([], github.writes)

    def test_opens_a_pull_request_from_mainline_itself(self):
        github = FakeGitHub()
        result = run(github)
        self.assertEqual("changes", result.state)
        created = github.written("POST")[0]
        self.assertEqual(("mainline", "develop"), (created["head"], created["base"]))
        self.assertIn("Fix login", github.written("PATCH")[-1]["body"])

    def test_reuses_the_open_pull_request(self):
        github = FakeGitHub(pulls=[{"number": 7, "html_url": "u", "body": backmerge.MARKER}])
        run(github)
        self.assertEqual([], github.written("POST"))
        self.assertEqual(1, len(github.written("PATCH")))

    def test_keeps_the_text_of_a_pull_request_opened_by_a_person(self):
        github = FakeGitHub(pulls=[{"number": 7, "html_url": "u", "body": "My notes"}])
        run(github)
        self.assertEqual([], github.writes)

    def test_reports_a_conflict_with_resolution_steps_and_never_merges(self):
        github = FakeGitHub(mergeable=False)
        self.assertEqual("conflict", run(github, "history-only").state)
        body = github.written("PATCH")[-1]["body"]
        self.assertIn("git merge origin/mainline", body)
        self.assertNotIn("git push origin develop", body)
        self.assertEqual([], github.written("PUT"))

    def test_history_only_waits_for_the_owner_by_default(self):
        github = FakeGitHub(changes_files=False)
        self.assertEqual("history-only", run(github).state)
        self.assertEqual([], github.written("PUT"))

    def test_history_only_merges_the_exact_head_when_the_owner_opted_in(self):
        github = FakeGitHub(changes_files=False)
        self.assertEqual("merged", run(github, "history-only").state)
        self.assertEqual([{"sha": MAINLINE, "merge_method": "merge"}], github.written("PUT", "/merge"))

    def test_history_only_mode_leaves_real_changes_to_the_owner(self):
        github = FakeGitHub(changes_files=True)
        self.assertEqual("changes", run(github, "history-only").state)
        self.assertEqual([], github.written("PUT"))

    def test_all_mode_merges_real_changes_and_history(self):
        for changes_files in (True, False):
            with self.subTest(changes_files=changes_files):
                github = FakeGitHub(changes_files=changes_files)
                self.assertEqual("merged", run(github, "all").state)
                self.assertEqual([{"sha": MAINLINE, "merge_method": "merge"}], github.written("PUT", "/merge"))
                self.assertIn("The workflow merges this", github.written("PATCH")[-1]["body"])

    def test_all_mode_leaves_real_changes_when_the_merge_would_not_start_deployments(self):
        github = FakeGitHub(changes_files=True)
        with contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual("changes", run(github, "all", starts_workflows=False).state)
        self.assertEqual([], github.written("PUT"))
        self.assertIn("::warning::", output.getvalue())
        self.assertIn("BACKMERGE_APP", output.getvalue())
        self.assertIn("Merge it yourself", github.written("PATCH")[-1]["body"])

    def test_all_mode_still_merges_history_without_the_app(self):
        github = FakeGitHub(changes_files=False)
        self.assertEqual("merged", run(github, "all", starts_workflows=False).state)

    def test_all_mode_never_merges_conflicts_or_unfinished_checks(self):
        conflict, unknown = FakeGitHub(mergeable=False), FakeGitHub()
        unknown.parents = ["0" * 40, MAINLINE]
        for expected, github in (("conflict", conflict), ("unknown", unknown)):
            with self.subTest(expected):
                self.assertEqual(expected, run(github, "all").state)
                self.assertEqual([], github.written("PUT"))

    def test_rejects_an_unknown_auto_merge_value(self):
        github = FakeGitHub(changes_files=False)
        with self.assertRaises(ValueError):
            run(github, "everything")
        self.assertEqual([], github.writes)

    def test_waits_for_github_to_compute_the_test_merge(self):
        github = FakeGitHub(changes_files=False)
        github.pending_polls = 3
        self.assertEqual("history-only", run(github).state)

    def test_waits_until_the_announced_test_merge_can_be_read(self):
        github = FakeGitHub()
        github.unreadable_polls = 2
        self.assertEqual("merged", run(github, "all").state)

    def test_never_merges_when_the_test_merge_stays_unreadable(self):
        github = FakeGitHub()
        github.unreadable_polls = backmerge.POLLS
        self.assertEqual("unknown", run(github, "all").state)
        self.assertEqual([], github.written("PUT"))

    def test_other_errors_while_reading_the_test_merge_are_not_hidden(self):
        github = FakeGitHub()
        github.failures[("GET", f"git/commits/{TEST_MERGE}")] = 500
        with self.assertRaises(backmerge.GitHubError):
            run(github, "all")

    def test_ignores_a_test_merge_of_older_branch_heads(self):
        github = FakeGitHub(changes_files=False)
        github.parents = ["0" * 40, MAINLINE]
        self.assertEqual("unknown", run(github, "history-only").state)
        self.assertEqual([], github.written("PUT"))

    def test_leaves_the_pull_request_open_when_branch_rules_refuse_the_merge(self):
        github = FakeGitHub(changes_files=False)
        github.failures[("PUT", "/merge")] = 405
        # Printed for real, this would show up as a warning on every workflow run.
        with contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual("history-only", run(github, "history-only").state)
        self.assertIn("::warning::The pull request was not merged automatically", output.getvalue())

    def test_unexpected_merge_errors_are_not_hidden(self):
        github = FakeGitHub(changes_files=False)
        github.failures[("PUT", "/merge")] = 500
        with self.assertRaises(backmerge.GitHubError):
            run(github, "history-only")

    def test_names_the_setting_when_actions_may_not_open_pull_requests(self):
        github = FakeGitHub()
        github.failures[("POST", "pulls")] = 403
        with self.assertRaisesRegex(backmerge.GitHubError, "Allow GitHub Actions to create and approve pull requests"):
            run(github)

    def test_commit_subjects_cannot_mention_people_or_break_the_layout(self):
        github = FakeGitHub(subjects=("Use `@types/node` @someone\n\nbody text",))
        run(github)
        body = github.written("PATCH")[-1]["body"]
        self.assertIn("`Use '@types/node' @someone`", body)
        self.assertNotIn("body text", body)

    def test_long_commit_lists_are_shortened(self):
        github = FakeGitHub(ahead=45, subjects=tuple(f"Change {i}" for i in range(45)))
        run(github)
        body = github.written("PATCH")[-1]["body"]
        self.assertEqual(backmerge.LISTED_COMMITS, body.count("`Change "))
        self.assertIn("45 commits", body)


if __name__ == "__main__":
    unittest.main()
