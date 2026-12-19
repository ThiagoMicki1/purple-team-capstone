"""Run the three documented Compose profiles against a separate empty Docker Engine."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, required=True)
    parser.add_argument("--scratch", type=Path, required=True)
    parser.add_argument("--fixture", type=Path, required=True)
    parser.add_argument("--evidence", type=Path, required=True)
    args = parser.parse_args()
    repo, scratch, fixture_path, evidence = (path.resolve() for path in
                                        (args.repo, args.scratch, args.fixture, args.evidence))
    if scratch.exists() or evidence.exists():
        raise SystemExit("Choose fresh scratch and evidence directories; no existing path was removed.")
    if not fixture_path.is_file() or fixture_path.is_symlink():
        raise SystemExit("The approved fixture must be a regular local file.")
    evidence.mkdir(parents=True)
    scratch.mkdir(parents=True)
    environment = {key: value for key, value in os.environ.items()
                   if not key.upper().startswith("GIT_CONFIG_")}
    python = sys.executable
    installer = repo / "scripts" / "onboard_compose.py"
    profiles = {
        "juice-shop": {"ids_profile": "juice-shop", "sample": "juice-shop",
                       "fixture_check": ["--ids", "--ids-alert-test", "--approved-sqli-fixture", str(fixture_path)]},
        "vampi": {"ids_profile": "vampi", "sample": "vampi",
                  "fixture_check": ["--ids", "--approved-sqli-fixture", str(fixture_path)]},
        "wordpress": {"ids_profile": "wordpress", "sample": "wordpress",
                       "fixture_check": ["--ids", "--approved-sqli-fixture", str(fixture_path)]},
    }
    command_rows = []

    def run(name, command, cwd):
        process = subprocess.run(command, cwd=cwd, env=environment, text=True,
                                 encoding="utf-8", errors="replace", capture_output=True)
        (evidence / f"{name}.txt").write_text(process.stdout + process.stderr, encoding="utf-8")
        command_rows.append({"name": name, "command": list(map(str, command)),
                             "cwd": str(cwd), "exit_code": process.returncode})
        if process.returncode:
            raise RuntimeError(f"{name} failed with exit {process.returncode}; see saved output")
        return process.stdout.strip()

    summaries = {}
    for profile, config in profiles.items():
        work = scratch / profile
        work.mkdir()
        compose_source = repo / "tests" / "compose-onboarding" / config["sample"] / "compose.yaml"
        compose_target = work / "compose.yaml"
        compose_target.write_bytes(compose_source.read_bytes())
        run(f"{profile}-git-init", ["git", "init", "-q"], work)
        run(f"{profile}-git-safe-directory", ["git", "config", "--global", "--add", "safe.directory", str(work)], scratch)
        git_safety = ["-c", f"safe.directory={work}"]
        run(f"{profile}-git-add", ["git", *git_safety, "add", "compose.yaml"], work)
        run(f"{profile}-git-commit", ["git", *git_safety, "-c", "core.autocrlf=false",
            "-c", "user.name=Purple Team Test", "-c", "user.email=purple-team-local@example.invalid",
            "commit", "-q", "-m", "isolated fixture"], work)
        inspect = json.loads(run(f"{profile}-inspect", [python, "-B", str(installer), "inspect",
            "--compose", "compose.yaml", "--status", "prelaunch", "--ids-profile", config["ids_profile"]], work))
        first = json.loads(run(f"{profile}-install-first", [python, "-B", str(installer), "install",
            "--compose", "compose.yaml", "--status", "prelaunch", "--ids-profile", config["ids_profile"],
            "--confirm-lab-inputs"], work))
        second = json.loads(run(f"{profile}-install-repeat", [python, "-B", str(installer), "install",
            "--compose", "compose.yaml", "--status", "prelaunch", "--ids-profile", config["ids_profile"],
            "--confirm-lab-inputs"], work))
        if first.get("files_added", 0) < 1 or second.get("files_added") != 0:
            raise RuntimeError(f"{profile} repeated install was not idempotent")
        disabled = json.loads(run(f"{profile}-check-ids-off", [python, "-B", ".purple-team/onboard.py", "check"], work))
        if not disabled.get("passed") or not (200 <= disabled.get("http_status", 0) < 300):
            raise RuntimeError(f"{profile} IDS-off check did not forward ordinary traffic")
        benign = json.loads(run(f"{profile}-check-ids", [python, "-B", ".purple-team/onboard.py", "check", "--ids"], work))
        if not benign.get("passed") or benign.get("blocking_enabled"):
            raise RuntimeError(f"{profile} monitor-only input check failed")
        fixture_result = json.loads(run(f"{profile}-check-offline-fixture", [python, "-B", ".purple-team/onboard.py",
            "check", *config["fixture_check"]], work))
        if not fixture_result.get("passed") or fixture_result.get("blocking_enabled"):
            raise RuntimeError(f"{profile} approved fixture check failed")
        if profile == "juice-shop":
            alerts = fixture_result.get("ids_alerts", {})
            if not {"sqli", "xss"} <= set(alerts):
                raise RuntimeError("Juice Shop did not create both real detector incidents")
            fixture_evidence = alerts
        else:
            alert = fixture_result.get("ids_fixture_alert", {})
            if alert.get("status") != "PASS" or alert.get("model_decision", {}).get("source") != "offline_model":
                raise RuntimeError(f"{profile} fixture did not produce a real model incident")
            fixture_evidence = alert
        rollback = json.loads(run(f"{profile}-rollback", [python, "-B", ".purple-team/onboard.py", "rollback"], work))
        status = run(f"{profile}-git-status-after-rollback", ["git", *git_safety, "status", "--porcelain"], work)
        if not rollback.get("removed") or status:
            raise RuntimeError(f"{profile} rollback left generated checkout changes")
        summaries[profile] = {
            "verdict": "PASS", "compose_sha256": inspect["compose_sha256"],
            "first_install_files_added": first["files_added"],
            "repeat_install_files_added": second["files_added"],
            "ids_off_http_status": disabled["http_status"], "ids_on_http_status": benign["http_status"],
            "fixture_check_http_status": fixture_result.get("http_status"),
            "app_source_revision": fixture_result.get("app_source_revision"),
            "app_image_id": fixture_result.get("running_image_id"),
            "detector_image_id": fixture_result.get("detector_image_id"),
            "detector_startup_identity": fixture_result.get("detector_startup_identity"),
            "runtime_images": fixture_result.get("runtime_images"),
            "benign_input_handoff": fixture_result.get("input_handoff"),
            "real_fixture_alerts": fixture_evidence,
            "fixture_source": fixture_result.get("ids_fixture_source") or
                              (fixture_result.get("ids_fixture_alert", {}).get("fixture")
                               if profile != "juice-shop" else "approved-offline-fixtures"),
            "rollback_removed_files": len(rollback["removed"]), "checkout_clean": True,
            "check_cleanup": fixture_result.get("cleanup"),
        }

    value = json.loads(fixture_path.read_text(encoding="utf-8"))["value"]
    raw_leak = any(value in path.read_text(encoding="utf-8", errors="replace")
                   for path in evidence.glob("*.txt"))
    if raw_leak:
        raise RuntimeError("The approved fixture value appeared in command evidence")
    report = {"status": "PASS", "runner": {"docker_context": "isolated phase1 clean Docker Engine",
              "python": sys.version.split()[0], "fixture_value_sha256": hashlib.sha256(value.encode()).hexdigest(),
              "fixture_value_bytes": len(value.encode()), "raw_value_in_evidence": False},
              "profiles": summaries, "commands": command_rows}
    (evidence / "phase1-fresh-runner-summary.json").write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    (evidence / "phase1-fresh-runner-commands.json").write_text(
        json.dumps(command_rows, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"status": "PASS", "profiles": {name: row["verdict"] for name, row in summaries.items()},
                      "python": report["runner"]["python"], "raw_value_in_evidence": False}, sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RuntimeError) as error:
        print(json.dumps({"status": "FAIL", "error": str(error)}, sort_keys=True), file=sys.stderr)
        raise SystemExit(1)



