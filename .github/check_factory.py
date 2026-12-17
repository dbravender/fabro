"""Review checked-in Fabro environment defaults and workflow token grants."""

from pathlib import Path
import tomllib


GITHUB_RANGES = {"140.82.112.0/20", "192.30.252.0/22", "143.55.64.0/20"}
GRANTS = {
    "gh-list": {"pull_requests": "read", "issues": "read"},
    "gh-triage": {"pull_requests": "write", "issues": "read"},
    "implement-issue": {"pull_requests": "read", "issues": "read"},
    "patch-cves": {
        "vulnerability_alerts": "read", "contents": "write",
        "pull_requests": "write", "checks": "read",
    },
    "pr-simplify": {"contents": "write", "pull_requests": "write", "issues": "write"},
}


def check(path, grants):
    config = tomllib.loads(path.read_text())
    run = config.get("run", {})
    github = run.get("integrations", {}).get("github", {})
    if github.get("additional_repositories"):
        raise SystemExit(f"{path}: extra repository access needs policy review")
    for scope, level in github.get("permissions", {}).items():
        if scope not in grants or level not in ("read", grants[scope]):
            raise SystemExit(f"{path}: unapproved GitHub permission {scope}={level}")
    if not run.get("checkpoint", {}).get("skip_git_hooks", path.name != "project.toml"):
        raise SystemExit(f"{path}: checkpoint Git hooks must stay disabled")
    environments = config.get("environments", {})
    if path.name == "project.toml" and run["environment"]["id"] not in environments:
        raise SystemExit(f"{path}: missing default environment")
    for name, env in environments.items():
        network = env.get("network", {})
        ranges = set(network.get("allow", []))
        restricted = network.get("mode") == "cidr_allow_list" and ranges and ranges <= GITHUB_RANGES
        if env.get("provider") != "daytona" or not (network.get("mode") == "block" or restricted):
            raise SystemExit(f"{path}: {name} requires a restricted Daytona network")
        if env.get("lifecycle", {}).get("auto_stop") != "30m":
            raise SystemExit(f"{path}: {name} needs the reviewed idle timeout")


check(Path(".fabro/project.toml"), {})
for workflow in Path(".fabro/workflows").rglob("workflow.toml"):
    check(workflow, GRANTS.get(workflow.parent.relative_to(".fabro/workflows").as_posix(), {}))
