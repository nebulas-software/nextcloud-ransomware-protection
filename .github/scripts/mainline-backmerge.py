#!/usr/bin/env python3
"""Open or refresh the pull request that brings mainline commits back into develop.

The pull request's head is mainline itself, so the CI results already recorded on
that commit satisfy the required checks. A branch pushed with the workflow token
would never start CI. This script has no repository-specific content; copy it unchanged.
"""

from collections import namedtuple
import json
import os
import sys
import time
import urllib.error
import urllib.request

SOURCE, TARGET = "mainline", "develop"
AUTO_MERGE_MODES = ("", "history-only", "all")
MARKER = "<!-- mainline-backmerge -->"
LISTED_COMMITS = 30
POLLS, POLL_SECONDS = 12, 5

Result = namedtuple("Result", "state url")

SUMMARIES = {
    "changes": "Merging this changes files on `develop`.",
    "history-only": "Merging this changes no file on `develop`. It only records the `mainline` history.",
    "unknown": "GitHub has not finished checking whether this merges cleanly. The next run checks again.",
    "conflict": f"""This conflicts with `develop`. Do not resolve it on `mainline`, because that would release unfinished work. Use a separate branch:

```
git fetch origin
git switch -c merge-back/mainline origin/{TARGET}
git merge origin/{SOURCE}
# resolve the conflicts, run the tests, commit
git push -u origin merge-back/mainline
```

Then open a pull request from that branch into `develop`, and merge it with a merge commit. This one closes by itself afterwards.""",
}
TITLES = {
    "changes": "Bring mainline changes back into develop",
    "history-only": "Record mainline history in develop (no file changes)",
    "unknown": "Bring mainline changes back into develop",
    "conflict": "Bring mainline changes back into develop (conflicts to resolve)",
}


class GitHubError(Exception):
    def __init__(self, status, message):
        super().__init__(f"GitHub answered {status}: {message}")
        self.status = status


def client(repository, token):
    def call(method, path, body=None):
        request = urllib.request.Request(
            f"https://api.github.com/repos/{repository}/{path}",
            method=method,
            data=None if body is None else json.dumps(body).encode(),
            headers={"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
                     "X-GitHub-Api-Version": "2022-11-28", "Content-Type": "application/json"},
        )
        try:
            with urllib.request.urlopen(request, timeout=30) as response:
                return json.load(response)
        except urllib.error.HTTPError as error:
            raise GitHubError(error.code, error.read().decode(errors="replace")[:500]) from error
    return call


def merges_itself(state, auto_merge, starts_workflows):
    # GitHub starts no workflow after a merge made with the built-in token, so real
    # changes would reach develop without CI or a development deployment.
    return (state == "history-only" and auto_merge != "") or (state == "changes" and auto_merge == "all" and starts_workflows)


def describe(state, comparison, automatic=False):
    # Code spans stop commit subjects from notifying people or adding markup.
    subjects = [commit["commit"]["message"].split("\n", 1)[0].replace("`", "'")
                for commit in comparison["commits"] if len(commit["parents"]) == 1]
    missing = f"{comparison['ahead_by']} commit{'' if comparison['ahead_by'] == 1 else 's'}"
    summary = SUMMARIES[state]
    if state in ("changes", "history-only"):
        summary += (" The workflow merges this as soon as the branch rules allow it." if automatic
                    else " Merge it yourself; the workflow will not.")
    lines = [MARKER, summary, "", f"`develop` is missing {missing} from `mainline`, merge commits included."]
    if subjects:
        lines += ["", *(f"- `{subject}`" for subject in subjects[-LISTED_COMMITS:])]
    if len(subjects) > LISTED_COMMITS:
        lines += ["", f"Only the latest {LISTED_COMMITS} are listed."]
    lines += ["", "Use a merge commit. Squash or rebase would leave the branches diverged."]
    return "\n".join(lines)


def classify(github, number, wait):
    """Return the merge outcome and the mainline commit that it was computed for."""
    for attempt in range(POLLS):
        if attempt:
            wait(POLL_SECONDS)
        heads = [github("GET", f"git/ref/heads/{branch}")["object"]["sha"] for branch in (TARGET, SOURCE)]
        pull = github("GET", f"pulls/{number}")
        if pull["mergeable"] is None:
            continue
        if not pull["mergeable"]:
            return "conflict", heads[1]
        try:
            merge = github("GET", f"git/commits/{pull['merge_commit_sha']}")
        except GitHubError as error:
            # GitHub can announce the test merge a moment before it can be read.
            if error.status != 404:
                raise
            continue
        if [parent["sha"] for parent in merge["parents"]] != heads:
            continue
        target = github("GET", f"git/commits/{heads[0]}")
        same = merge["tree"]["sha"] == target["tree"]["sha"]
        return ("history-only" if same else "changes"), heads[1]
    return "unknown", None


def backmerge(github, owner, auto_merge="", starts_workflows=False, wait=time.sleep):
    if auto_merge not in AUTO_MERGE_MODES:
        raise ValueError("BACKMERGE_AUTO_MERGE must be empty, 'history-only' or 'all'")
    comparison = github("GET", f"compare/{TARGET}...{SOURCE}")
    if comparison["ahead_by"] == 0:
        return Result("aligned", None)

    pulls = github("GET", f"pulls?state=open&base={TARGET}&head={owner}:{SOURCE}")
    if pulls:
        pull = pulls[0]
    else:
        try:
            pull = github("POST", "pulls", {"title": TITLES["unknown"], "head": SOURCE, "base": TARGET,
                                             "body": describe("unknown", comparison)})
        except GitHubError as error:
            if error.status != 403:
                raise
            raise GitHubError(403, "the workflow may not open pull requests. Turn on 'Allow GitHub Actions to create "
                              "and approve pull requests' in the organization's and repository's Actions settings.") from error

    state, head = classify(github, pull["number"], wait)
    automatic = merges_itself(state, auto_merge, starts_workflows)
    if MARKER in (pull.get("body") or ""):
        github("PATCH", f"pulls/{pull['number']}", {"title": TITLES[state], "body": describe(state, comparison, automatic)})
    if state == "changes" and auto_merge == "all" and not starts_workflows:
        print("::warning::Real changes wait for the owner because the back-merge App is not set up. "
              "Set BACKMERGE_APP_ID and BACKMERGE_APP_PRIVATE_KEY.")
    if automatic:
        try:
            github("PUT", f"pulls/{pull['number']}/merge", {"sha": head, "merge_method": "merge"})
            state = "merged"
        except GitHubError as error:
            # Branch rules or a newer head refused it. The pull request stays open for the owner.
            if error.status not in (403, 405, 409):
                raise
            print(f"::warning::The pull request was not merged automatically. {error}")
    return Result(state, pull["html_url"])


def main():
    repository = os.environ["GITHUB_REPOSITORY"]
    result = backmerge(client(repository, os.environ["GH_TOKEN"]), repository.split("/")[0],
                       os.environ.get("BACKMERGE_AUTO_MERGE", "").strip(),
                       os.environ.get("BACKMERGE_STARTS_WORKFLOWS") == "true")
    message = {
        "aligned": "develop already contains every mainline commit.",
        "merged": f"Merged mainline into develop: {result.url}",
        "conflict": f"mainline conflicts with develop: {result.url}",
    }.get(result.state, f"Back-merge pull request ready ({result.state}): {result.url}")
    print(f"::warning::{message}" if result.state == "conflict" else message)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as summary:
            summary.write(message + "\n")


if __name__ == "__main__":
    try:
        main()
    except (GitHubError, ValueError) as error:
        print(f"::error::{error}", file=sys.stderr)
        sys.exit(1)
