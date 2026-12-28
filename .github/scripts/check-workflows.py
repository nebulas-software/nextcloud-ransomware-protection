"""Check the public project's workflow inventory, runner policy and write access.

CI workflows are read-only. The back-merge workflow is the only exception: its
mainline job may write code and pull requests with the built-in token.
"""
import json
import re
from pathlib import Path

import yaml

BACKMERGE = "mainline-backmerge.yml"
BACKMERGE_PATHS = [
    ".github/workflows/mainline-backmerge.yml",
    ".github/scripts/mainline-backmerge.py",
    ".github/scripts/test_mainline_backmerge.py",
]
BACKMERGE_WRITES = {"contents": "write", "pull-requests": "write"}
MAINLINE_ONLY = "github.ref == 'refs/heads/mainline'"

github = Path(__file__).resolve().parents[1]
approved = json.loads((github / "workflow-policy.json").read_text())["workflows"]
files = {f.name: f for f in (github / "workflows").glob("*.y*ml")}
if files.keys() != approved.keys():
    raise SystemExit("Workflow files and inventory differ")
for name, path in files.items():
    entry = approved[name]
    text = path.read_text()
    data = yaml.load(text, Loader=yaml.BaseLoader)
    backmerge = name == BACKMERGE
    if entry["category"] != ("backmerge" if backmerge else "ci") or not entry["purpose"].strip():
        raise SystemExit(f"{name} must have a documented purpose in its own category")
    if data["permissions"] != {"contents": "read"} or not data["concurrency"]["group"]:
        raise SystemExit(f"{name} requires read-only access and concurrency")
    events = data["on"]
    if backmerge:
        if (
            set(events) != {"pull_request", "push", "schedule", "workflow_dispatch"}
            or events["push"] != {"branches": ["mainline"]}
            or events["pull_request"] != {"paths": BACKMERGE_PATHS}
        ):
            raise SystemExit(f"{name} must only run for mainline and for pull requests that change it")
        if "secrets." in text or text.count("GH_TOKEN: ${{ github.token }}") != 1:
            raise SystemExit(f"{name} must use the built-in token and no secret")
    elif set(events) != {"pull_request", "push"} or any(
        event["branches"] != ["develop", "mainline"] for event in events.values()
    ):
        raise SystemExit(f"{name} must only check develop and mainline and pull requests to them")
    for job_name, job in data["jobs"].items():
        if job["runs-on"] != "ubuntu-latest" or "environment" in job:
            raise SystemExit(f"{name} must use an isolated public runner without an environment")
        writes = backmerge and job_name == "backmerge"
        if writes and (job.get("permissions") != BACKMERGE_WRITES or job.get("if") != MAINLINE_ONLY):
            raise SystemExit(f"{name} may only write code and pull requests in its mainline job")
        if not writes and "permissions" in job:
            reason = "may only write code and pull requests in its mainline job" if backmerge else (
                "must run without elevated permissions")
            raise SystemExit(f"{name} {reason}")
        if not 1 <= int(job["timeout-minutes"]) <= 30:
            raise SystemExit(f"{name} needs a bounded timeout")
        for step in job["steps"]:
            if "uses" in step and not re.fullmatch(r"[\w./-]+@[a-f0-9]{40}", step["uses"]):
                raise SystemExit(f"{name} must pin actions by commit")
