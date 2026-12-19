"""Audit the six local-only onboarding branches after their proof runs."""

import json
import subprocess
from pathlib import Path


HERE = Path(__file__).resolve().parent
APPS = Path(r"C:\Users\Thiago Micki\School\Purple Team Test Apps")
summaries = json.loads((HERE / "six-stack-summary.json").read_text(encoding="utf-8"))
results = []


def git(app, *args):
    return subprocess.run(["git", *args], cwd=app, capture_output=True, check=True).stdout


for summary in summaries:
    app = APPS / summary["app"]
    root = Path(git(app, "rev-parse", "--show-toplevel").decode().strip()).resolve()
    branch = git(app, "branch", "--show-current").decode().strip()
    revision = git(app, "rev-parse", "HEAD").decode().strip()
    remotes = git(app, "remote", "-v").decode().splitlines()
    changed = git(app, "diff", "--name-only", summary["starting_revision"], revision).decode().splitlines()
    tracked_dirty = git(app, "status", "--porcelain", "--untracked-files=all").decode().splitlines()
    if root != app.resolve() or branch != summary["tested_branch"] or revision != summary["tested_revision"]:
        raise SystemExit(f"Root, branch, or revision mismatch: {summary['app']}")
    if sorted(changed) != sorted(summary["local_only_commit_files"]):
        raise SystemExit(f"Unexpected local commit contents: {summary['app']} {changed}")
    if git(app, "diff", "--name-only") or git(app, "diff", "--cached", "--name-only"):
        raise SystemExit(f"Tracked app files are modified: {summary['app']}")
    if remotes:
        raise SystemExit(f"Unexpected remote configured: {summary['app']} {remotes}")
    if any(not (line[3:].replace("\\", "/").startswith(".purple-team/") or
                line[3:].replace("\\", "/") == ".github/workflows/purple-team-compose.yml")
           for line in tracked_dirty):
        raise SystemExit(f"Unexpected untracked files: {summary['app']} {tracked_dirty}")
    original = git(app, "show", f"{summary['starting_revision']}:compose.yaml")
    if (app / "compose.yaml").read_bytes() != original:
        raise SystemExit(f"Normal compose.yaml changed: {summary['app']}")
    results.append({"app": summary["app"], "git_root": str(root), "branch": branch,
                    "revision": revision, "configured_remotes": remotes,
                    "local_commit_files": changed, "uncommitted_files": tracked_dirty,
                    "normal_compose_unchanged": True, "tracked_worktree_clean": True})

output = {"count": len(results), "all_passed": len(results) == 6, "checkouts": results}
(HERE / "checkout-audit.json").write_text(json.dumps(output, indent=2, sort_keys=True) + "\n",
                                          encoding="utf-8")
print(json.dumps(output, indent=2, sort_keys=True))
