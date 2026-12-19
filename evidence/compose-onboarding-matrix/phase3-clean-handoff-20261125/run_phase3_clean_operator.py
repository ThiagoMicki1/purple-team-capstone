"""Run the documented discovery-to-rollback flow in a loaded empty Docker Engine."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import zipfile


FIXTURE_FILE_SHA256 = "121f22f1fcc3a900b13f3ef18927f04362856094729901eafc7429fd3aebfdfc"
DETECTOR_IMAGE_ID = "sha256:35b69258112f35dfc0afa2d0a4126c74cdf95b96ac0b5a9ba4aaa9f6d6a13472"
MODEL_VERSION = "v1-17914f353edfc958"
MODEL_THRESHOLD = 0.20708153611682614
APP_IMAGES = {
    "express": ("purple-onboarding-express:phase2-input-profiles-20261124",
                "sha256:bb0ee15dd7a7318cf0d17770320cca978a8ff14f8d2b7792216e01568e8b80f3"),
    "django": ("purple-onboarding-django:phase2-input-profiles-20261124",
               "sha256:8108906fd06f1a57bd1a3f03aa854a2a717b0aca1ddcb8f264773757a89f8ee3"),
}


def digest(path):
    result = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            result.update(chunk)
    return result.hexdigest()


def save_json(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def run(name, command, cwd, output_dir, env, check=True):
    result = subprocess.run(command, cwd=cwd, env=env, text=True, encoding="utf-8",
                            errors="replace", capture_output=True)
    output = result.stdout + result.stderr
    (output_dir / f"{name}.txt").write_text(output, encoding="utf-8")
    if check and result.returncode:
        raise RuntimeError(f"{name} failed with exit {result.returncode}; see saved output")
    return result


def run_json(name, command, cwd, output_dir, env):
    result = run(name, command, cwd, output_dir, env)
    try:
        return json.loads(result.stdout)
    except json.JSONDecodeError as error:
        raise RuntimeError(f"{name} did not return JSON") from error


def engine_inventory(env):
    commands = {
        "images": ["docker", "image", "ls", "-aq"],
        "containers": ["docker", "container", "ls", "-aq"],
        "volumes": ["docker", "volume", "ls", "-q"],
        "networks": ["docker", "network", "ls", "--format", "{{.Name}}"],
    }
    inventory = {}
    for key, command in commands.items():
        result = subprocess.run(command, env=env, text=True, encoding="utf-8",
                                errors="replace", capture_output=True, check=True)
        inventory[key] = [line.strip() for line in result.stdout.splitlines() if line.strip()]
    return inventory


def generic_form_check(framework, source, scratch_root, output_root, env):
    project = scratch_root / framework
    shutil.copytree(source / "tests" / "compose-onboarding" / framework, project)
    compose_path = project / "compose.yaml"
    compose_text = compose_path.read_text(encoding="utf-8")
    local_image = f"purple-onboarding-{framework}:local"
    pinned_image = APP_IMAGES[framework][0]
    if local_image not in compose_text:
        raise RuntimeError(f"{framework} fixture Compose file lost its expected app image")
    compose_path.write_text(compose_text.replace(local_image, pinned_image), encoding="utf-8")

    framework_evidence = output_root / framework
    framework_evidence.mkdir(parents=True, exist_ok=True)
    git_env = {**env, "GIT_CONFIG_NOSYSTEM": "1"}
    run(f"{framework}-git-init", ["git", "init", "-q"], project, framework_evidence, git_env)
    run(f"{framework}-git-add", ["git", "add", "--all"], project, framework_evidence, git_env)
    run(f"{framework}-git-commit", ["git", "-c", "user.name=Purple Team Test",
        "-c", "user.email=purple-team-local@example.invalid", "commit", "-q", "-m",
        "clean operator fixture"], project, framework_evidence, git_env)
    run(f"{framework}-safe-directory", ["git", "config", "--global", "--add",
        "safe.directory", str(project)], project, framework_evidence, git_env)
    source_revision = run(f"{framework}-revision", ["git", "rev-parse", "HEAD"],
                          project, framework_evidence, git_env).stdout.strip()

    installer = source / "scripts" / "onboard_compose.py"
    proposal = run_json(f"{framework}-discover", ["python3", "-B", str(installer),
        "discover-inputs", "--project-root", str(project), "--routes-manifest",
        "discovery-routes.json"], project, framework_evidence, git_env)
    proposal_bytes = (json.dumps(proposal, indent=2, sort_keys=True) + "\n").encode("utf-8")
    proposal_path = project / "input-proposal.json"
    proposal_path.write_bytes(proposal_bytes)
    proposal_sha = hashlib.sha256(proposal_bytes).hexdigest()
    rows = proposal.get("profiles", [])
    if len(rows) != 1 or (rows[0].get("method"), rows[0].get("route"),
            rows[0].get("field"), rows[0].get("input_type")) != ("POST", "/lookup", "q", "form"):
        raise RuntimeError(f"{framework} discovery did not propose exactly the reviewed form q field")

    approval = {
        "schema_version": 1,
        "proposal_sha256": proposal_sha,
        "approved_profiles": [{"id": "form_search_sqli", "method": "POST", "route": "/lookup",
            "field": "q", "input_type": "form", "detector": "sqli", "max_bytes": 2048}],
    }
    approval_path = project / "field-approvals.json"
    approval_path.write_text(json.dumps(approval, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    approval_sha = digest(approval_path)
    config_path = project / "input-profiles.json"
    compiled = run_json(f"{framework}-approve", ["python3", "-B", str(installer),
        "approve-inputs", "--proposal", "input-proposal.json", "--approvals",
        "field-approvals.json", "--output", "input-profiles.json"], project,
        framework_evidence, git_env)
    if compiled.get("active_configuration_changed") or compiled.get("monitoring_active"):
        raise RuntimeError(f"{framework} approval compilation unexpectedly activated monitoring")
    config = json.loads(config_path.read_text(encoding="utf-8"))
    config_sha = digest(config_path)
    if config.get("profiles") != approval["approved_profiles"]:
        raise RuntimeError(f"{framework} approved config contains an unapproved or changed field")
    shutil.copyfile(proposal_path, output_root / f"{framework}-discovery-proposal.json")
    shutil.copyfile(approval_path, output_root / f"{framework}-field-approval.json")
    shutil.copyfile(config_path, output_root / f"{framework}-approved-input-profiles.json")

    inspect = run_json(f"{framework}-inspect", ["python3", "-B", str(installer), "inspect",
        "--compose", "compose.yaml", "--status", "prelaunch", "--ids-input-profiles",
        "input-profiles.json"], project, framework_evidence, git_env)
    installed = run_json(f"{framework}-install", ["python3", "-B", str(installer), "install",
        "--compose", "compose.yaml", "--status", "prelaunch", "--ids-input-profiles",
        "input-profiles.json", "--confirm-lab-inputs"], project, framework_evidence, git_env)
    repeated = run_json(f"{framework}-repeat-install", ["python3", "-B", str(installer), "install",
        "--compose", "compose.yaml", "--status", "prelaunch", "--ids-input-profiles",
        "input-profiles.json", "--confirm-lab-inputs"], project, framework_evidence, git_env)
    if installed.get("files_added", 0) < 1 or repeated.get("files_added") != 0:
        raise RuntimeError(f"{framework} install was not idempotent")

    ids_off = run_json(f"{framework}-check-ids-off", ["python3", "-B", ".purple-team/onboard.py",
        "check"], project, framework_evidence, git_env)
    ids_on = run_json(f"{framework}-check-ids-on", ["python3", "-B", ".purple-team/onboard.py",
        "check", "--ids"], project, framework_evidence, git_env)
    handoff = ids_on.get("input_handoff", {})
    if not ids_off.get("passed") or ids_off.get("http_status") != 200:
        raise RuntimeError(f"{framework} ordinary path failed with IDS off")
    if (not ids_on.get("passed") or ids_on.get("http_status") != 200
            or ids_on.get("blocking_enabled") is not False
            or handoff.get("status") != "PASS" or handoff.get("decision_count") != 11
            or handoff.get("raw_values_in_telemetry") is not False):
        raise RuntimeError(f"{framework} signed monitor-only input handoff failed")
    no_score = set(handoff.get("no_score_cases", []))
    if not {"empty", "missing", "repeated", "unsupported_content_type"} <= no_score:
        raise RuntimeError(f"{framework} missing/unsupported inputs did not remain no-score")
    model_rows = [row for row in ids_on.get("detector_decision_summary", [])
                  if row.get("models_scored") == 1]
    if not model_rows or any(row.get("model_version") != MODEL_VERSION
            or abs(float(row.get("threshold", -1)) - MODEL_THRESHOLD) > 1e-12 for row in model_rows):
        raise RuntimeError(f"{framework} did not report the frozen model and threshold")
    if ids_on.get("detector_image_id") != DETECTOR_IMAGE_ID:
        raise RuntimeError(f"{framework} detector image ID changed")
    if ids_on.get("running_image_id") != APP_IMAGES[framework][1]:
        raise RuntimeError(f"{framework} app image ID changed")

    rollback = run_json(f"{framework}-rollback", ["python3", "-B", ".purple-team/onboard.py",
        "rollback"], project, framework_evidence, git_env)
    for generated in (proposal_path, approval_path, config_path):
        generated.unlink(missing_ok=True)
    status = run(f"{framework}-post-rollback-git-status", ["git", "status", "--porcelain"],
                 project, framework_evidence, git_env).stdout.strip()
    if not rollback.get("removed") or status or (project / ".purple-team" / "onboarding.json").exists():
        raise RuntimeError(f"{framework} rollback left generated files or config")

    return {
        "verdict": "PASS", "source_revision": source_revision,
        "app_image": APP_IMAGES[framework][0], "app_image_id": APP_IMAGES[framework][1],
        "detector_image_id": DETECTOR_IMAGE_ID, "profile_id": "form_search_sqli",
        "route": "POST /lookup", "field": "q", "input_type": "form", "max_bytes": 2048,
        "proposal_sha256": proposal_sha, "approval_sha256": approval_sha,
        "runtime_config_sha256": config_sha, "install_files_added": installed.get("files_added"),
        "repeat_install_files_added": repeated.get("files_added"), "ids_off_http_status": ids_off.get("http_status"),
        "ids_on_http_status": ids_on.get("http_status"), "decisions": handoff.get("decision_count"),
        "no_score_cases": sorted(no_score), "benign_alert_cases": handoff.get("benign_alert_cases", []),
        "raw_values_in_telemetry": handoff.get("raw_values_in_telemetry"),
        "model_version": MODEL_VERSION, "threshold": MODEL_THRESHOLD,
        "blocking_enabled": ids_on.get("blocking_enabled"),
        "rollback_files_removed": rollback.get("removed_files"), "checkout_clean_after_rollback": not status,
        "inspect_profile_count": len(inspect.get("coverage", {}).get("input_profiles", {}).get("profiles", [])),
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--bundle", type=Path, default=Path("/bundle"))
    parser.add_argument("--out", type=Path, default=Path("/out"))
    args = parser.parse_args()
    bundle, output = args.bundle.resolve(), args.out.resolve()
    output.mkdir(parents=True, exist_ok=True)
    env = {key: value for key, value in os.environ.items()
           if key not in {"DOCKER_HOST", "DOCKER_CONTEXT"}}
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    result = {"verdict": "RUNNING", "bundle_path": str(bundle)}
    failure = None
    cleanup = {}
    try:
        manifest_path = bundle / "phase3-package-manifest.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        images_tar = bundle / "images.tar"
        source_zip = bundle / "installer-source.zip"
        fixture = bundle / "approved-sqli-fixture.json"
        for label, path, expected in (
            ("images_tar", images_tar, manifest["images_tar_sha256"]),
            ("installer_source_zip", source_zip, manifest["installer_source_zip_sha256"]),
            ("approved_fixture", fixture, FIXTURE_FILE_SHA256),
        ):
            actual = digest(path)
            if actual != expected:
                raise RuntimeError(f"{label} SHA-256 does not match the package manifest")
        if digest(fixture) != FIXTURE_FILE_SHA256:
            raise RuntimeError("Approved fixture identity changed")

        before = engine_inventory(env)
        result["empty_engine_before_load"] = before
        if before["images"] or before["containers"] or before["volumes"] or set(before["networks"]) != {"bridge", "host", "none"}:
            raise RuntimeError("Inner Docker Engine was not empty before loading the saved bundle")
        info = run("inner-engine-info", ["docker", "info", "--format", "{{.ServerVersion}} {{.OperatingSystem}}"],
                   output, output, env).stdout.strip()
        result["engine"] = info
        run("bundle-load", ["docker", "load", "--input", str(images_tar)], output, output, env)
        loaded = []
        for row in manifest["images"]:
            image_id = run(f"image-{len(loaded) + 1:02d}", ["docker", "image", "inspect", "--format",
                "{{.Id}}", row["reference"]], output, output, env).stdout.strip()
            if image_id != row["image_id"]:
                raise RuntimeError(f"Loaded image ID mismatch for {row['reference']}")
            loaded.append({"reference": row["reference"], "image_id": image_id})
        result["loaded_images"] = loaded

        with tempfile.TemporaryDirectory(prefix="purple-phase3-", dir="/tmp") as temp_name:
            temp = Path(temp_name)
            source_root = temp / "source"
            source_root.mkdir()
            with zipfile.ZipFile(source_zip) as archive:
                archive.extractall(source_root)
            source_checks = []
            for row in manifest["source_files"]:
                path = source_root / row["path"]
                if not path.is_file() or digest(path) != row["sha256"]:
                    raise RuntimeError(f"Installer source hash mismatch for {row['path']}")
                source_checks.append(row["path"])
            result["verified_source_files"] = source_checks

            profiles_evidence = output / "existing-profiles"
            runner = source_root / "evidence" / "compose-onboarding-matrix" / "phase1-portable-20261124" / "run_phase1_fresh_runner.py"
            scratch = temp / "existing-profile-scratch"
            command = ["python3", "-B", str(runner), "--repo", str(source_root), "--scratch",
                       str(scratch), "--fixture", str(fixture), "--evidence", str(profiles_evidence)]
            run("existing-three-profile-clean-runner", command, source_root, output, env)
            summary_path = output / "existing-profiles" / "phase1-fresh-runner-summary.json"
            profile_summary = json.loads(summary_path.read_text(encoding="utf-8"))
            if profile_summary.get("status") != "PASS":
                raise RuntimeError("Existing Juice Shop, VAmPI, and WordPress clean-runner checks did not pass")
            result["existing_profiles"] = {name: row.get("verdict")
                for name, row in profile_summary.get("profiles", {}).items()}
            if set(result["existing_profiles"]) != {"juice-shop", "vampi", "wordpress"} or any(
                    value != "PASS" for value in result["existing_profiles"].values()):
                raise RuntimeError("One or more existing app profiles did not pass")

            scratch_root = temp / "generic-profile-scratch"
            scratch_root.mkdir()
            form_output = output / "form-profiles"
            form_output.mkdir(exist_ok=True)
            proposals = {}
            for framework in ("express", "django"):
                proposals[framework] = generic_form_check(framework, source_root, scratch_root,
                                                           form_output, env)
            proposal_files = [form_output / f"{framework}-discovery-proposal.json"
                              for framework in ("express", "django")]
            if proposal_files[0].read_bytes() != proposal_files[1].read_bytes():
                raise RuntimeError("Express and Django discovery proposals were not byte-identical")
            result["generic_form_profiles"] = proposals
            result["express_django_proposal_sha256"] = digest(proposal_files[0])
        result["verdict"] = "PASS"
    except Exception as error:  # Preserve diagnostics and still clean the isolated inner engine.
        failure = str(error)
        result["verdict"] = "FAIL"
        result["failure"] = failure
    finally:
        cleanup_commands = [
            ("docker-system-prune", ["docker", "system", "prune", "--all", "--force", "--volumes"]),
            ("docker-network-prune", ["docker", "network", "prune", "--force"]),
        ]
        for name, command in cleanup_commands:
            completed = run(name, command, output, output, env, check=False)
            cleanup[name] = {"exit_code": completed.returncode, "output_file": f"{name}.txt"}
        try:
            after = engine_inventory(env)
            cleanup["final_inventory"] = after
            cleanup["passed"] = (not after["images"] and not after["containers"]
                                 and not after["volumes"]
                                 and set(after["networks"]) == {"bridge", "host", "none"})
        except Exception as error:
            cleanup["passed"] = False
            cleanup["inventory_error"] = str(error)
        result["cleanup"] = cleanup
        if not cleanup.get("passed"):
            result["verdict"] = "FAIL"
            result["failure"] = (result.get("failure", "") + "; " if result.get("failure") else "") + "inner-engine cleanup failed"
        save_json(output / "phase3-clean-operator-results.json", result)
    if result["verdict"] != "PASS":
        raise SystemExit(failure or result.get("failure") or "Phase 3 clean operator check failed")
    print("Phase 3 clean operator flow: PASS")


if __name__ == "__main__":
    main()
