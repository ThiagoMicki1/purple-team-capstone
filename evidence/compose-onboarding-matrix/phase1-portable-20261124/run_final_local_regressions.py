"""Capture the post-fix local regression and compile checks for Phase 1."""

import json
import os
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path


ROOT = Path(__file__).resolve().parents[3]
OUTPUT = Path(__file__).resolve().parent / "final-local-regressions.json"


def run(name, command):
    env = os.environ.copy()
    for key in list(env):
        if key.upper().startswith("GIT_CONFIG_"):
            env.pop(key)
    result = subprocess.run(command, cwd=ROOT, env=env, capture_output=True, text=True)
    return {
        "name": name,
        "command": " ".join(command),
        "expected": "exit 0",
        "actual_exit_code": result.returncode,
        "stdout": result.stdout,
        "stderr": result.stderr,
    }


results = [
    run("full unittest suite", [sys.executable, "-B", "-m", "unittest", "discover", "-s", "tests", "-v"]),
    run("edited Python compile", [
        sys.executable, "-B", "-c",
        "from pathlib import Path; [compile(Path(p).read_text(encoding='utf-8'),p,'exec') "
        "for p in ['scripts/onboard_compose.py','tests/test_onboard_compose.py']]",
    ]),
]
record = {
    "recorded_utc": datetime.now(timezone.utc).isoformat(),
    "repository": str(ROOT),
    "checks": results,
    "passed": all(item["actual_exit_code"] == 0 for item in results),
}
OUTPUT.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
print(OUTPUT)
if not record["passed"]:
    raise SystemExit(1)
