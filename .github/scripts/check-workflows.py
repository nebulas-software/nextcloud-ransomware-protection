"""Check the public project's CI inventory and read-only runner policy."""
import json
import re
from pathlib import Path

import yaml

github = Path(__file__).resolve().parents[1]
approved = json.loads((github / "workflow-policy.json").read_text())["workflows"]
files = {f.name: f for f in (github / "workflows").glob("*.y*ml")}
if files.keys() != approved.keys():
    raise SystemExit("Workflow files and inventory differ")
for name, path in files.items():
    entry = approved[name]
    data = yaml.load(path.read_text(), Loader=yaml.BaseLoader)
    if entry["category"] != "ci" or not entry["purpose"].strip():
        raise SystemExit(f"{name} must have a documented CI purpose")
    if data["permissions"] != {"contents": "read"} or not data["concurrency"]["group"]:
        raise SystemExit(f"{name} requires read-only access and concurrency")
    if set(data["on"]) != {"pull_request", "push"} or any(
        event["branches"] != ["develop", "mainline"] for event in data["on"].values()
    ):
        raise SystemExit(f"{name} must only check develop and mainline and pull requests to them")
    for job in data["jobs"].values():
        if job["runs-on"] != "ubuntu-latest" or "permissions" in job or "environment" in job:
            raise SystemExit(f"{name} must use an isolated public runner without elevated permissions")
        if not 1 <= int(job["timeout-minutes"]) <= 30:
            raise SystemExit(f"{name} needs a bounded timeout")
        for step in job["steps"]:
            if "uses" in step and not re.fullmatch(r"[\w./-]+@[a-f0-9]{40}", step["uses"]):
                raise SystemExit(f"{name} must pin actions by commit")
