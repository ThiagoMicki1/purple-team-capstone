"""Refresh, commit, build, and locally check the six approved hosted app inputs."""

import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path


CAPSTONE = Path(r"C:\Users\Thiago Micki\School\Capstone")
APPS = Path(r"C:\Users\Thiago Micki\School\Purple Team Test Apps")
EVIDENCE = CAPSTONE / "evidence" / "compose-onboarding-matrix" / "hosted-preflight"
INSTALLER = CAPSTONE / "scripts" / "onboard_compose.py"
GENERATED = [".purple-team/onboarding.json", ".purple-team/compose.json", ".purple-team/nginx.conf",
             ".purple-team/lab.env", ".purple-team/onboard.py", ".github/workflows/purple-team-compose.yml"]
SPECS = [
    ("nextjs-catalog", 3000, "/health", "/", ["Sample Catalog", "Notebook", "Desk Lamp", "Water Bottle"], None),
    ("aspnet-catalog", 8080, "/health", "/api/products", ["Notebook", "Desk Lamp", "Water Bottle"], None),
    ("fastapi-catalog", 8000, "/health", "/api/products", ["Notebook", "Desk Lamp", "Water Bottle"], None),
    ("flask-catalog", 5000, "/health", "/", ["Sample Catalog", "Notebook", "Desk Lamp", "Water Bottle"], None),
    ("springboot-catalog", 8080, "/health", "/api/products", ["Notebook", "Desk Lamp", "Water Bottle"], None),
    ("wordpress-catalog", 80, "/wp-json/catalog/v1/health",
     "/wp-json/wp/v2/posts?slug=purple-team-sample",
     ["purple-team-sample", "Purple Team Sample Catalog", "Notebook", "Desk Lamp", "Water Bottle"], "seed"),
]
BASELINES = {item["app"]: item for item in json.loads(
    (CAPSTONE / "evidence" / "compose-onboarding-matrix" / "six-stack-summary.json").read_text(encoding="utf-8"))}


def run(args, cwd, ev, name, *, env=None, timeout=1800, check=True):
    result = subprocess.run(args, cwd=cwd, env=env, capture_output=True, text=True,
                            encoding="utf-8", errors="replace", timeout=timeout)
    ev.mkdir(parents=True, exist_ok=True)
    (ev / f"{name}.txt").write_text(
        "$ " + subprocess.list2cmdline(list(map(str, args))) + "\n" + result.stdout
        + ("\n[stderr]\n" + result.stderr if result.stderr else "")
        + f"\n[exit_code={result.returncode}]\n", encoding="utf-8")
    if check and result.returncode:
        raise RuntimeError(f"{name} failed for {cwd}; see {ev / (name + '.txt')}")
    return result


def git(app, ev, name, *args):
    return run(["git", *args], app, ev, name)


def hashes(app):
    return {path.relative_to(app).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
            for root in (app / ".purple-team", app / ".github" / "workflows" / "purple-team-compose.yml")
            for path in ([root] if root.is_file() else root.rglob("*")) if path.is_file()}


def result_json(result, path):
    data = json.loads(result.stdout)
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return data


def app_run(name, port, health, catalog_route, contains, defensive):
    app = APPS / name
    ev = EVIDENCE / name
    baseline = BASELINES[name]
    if Path(run(["git", "rev-parse", "--show-toplevel"], app, ev, "git-root").stdout.strip()).resolve() != app.resolve():
        raise RuntimeError(f"Git root mismatch: {name}")
    if git(app, ev, "starting-branch", "branch", "--show-current").stdout.strip() != "purple-team/local-onboarding":
        raise RuntimeError(f"Unexpected branch: {name}")
    if git(app, ev, "starting-sha", "rev-parse", "HEAD").stdout.strip() != baseline["tested_revision"]:
        raise RuntimeError(f"Local onboarding branch moved unexpectedly: {name}")
    if git(app, ev, "remote-audit", "remote", "-v").stdout.strip():
        raise RuntimeError(f"Remote was configured before destination review: {name}")
    staged = git(app, ev, "initial-index", "diff", "--cached", "--name-only").stdout.splitlines()
    if staged:
        raise RuntimeError(f"Pre-existing staged changes found: {name}: {staged}")
    tracked_changes = git(app, ev, "initial-tracked-diff", "diff", "--name-only").stdout.splitlines()
    expected_tracked = ["lab/Dockerfile.seed"] if name == "wordpress-catalog" else []
    if sorted(tracked_changes) != expected_tracked:
        raise RuntimeError(f"Unexpected tracked changes found: {name}: {tracked_changes}")
    if (app / "compose.yaml").read_bytes() != subprocess.run(
            ["git", "show", f"{baseline['starting_revision']}:compose.yaml"], cwd=app,
            capture_output=True, check=True).stdout:
        raise RuntimeError(f"Normal compose.yaml changed: {name}")

    archive = ev / "previous-generated-files"
    for rel in GENERATED:
        source = app / rel
        if source.is_file():
            tracked = subprocess.run(["git", "ls-files", "--error-unmatch", rel], cwd=app, capture_output=True)
            if tracked.returncode == 0:
                raise RuntimeError(f"Refusing to replace tracked generated file: {name}/{rel}")
            if source.is_symlink() or not source.resolve().is_relative_to(app.resolve()):
                raise RuntimeError(f"Unsafe generated file path: {name}/{rel}")
            dest = archive / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, dest)
            source.unlink()
    (ev / "previous-generated-hashes.json").write_text(
        json.dumps({p.relative_to(archive).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
                    for p in archive.rglob("*") if p.is_file()}, indent=2, sort_keys=True) + "\n",
        encoding="utf-8")

    args = ["python", "-B", str(INSTALLER), "--compose", "lab/compose.purple-team.yaml", "--status", "prelaunch",
            "--service", "web", "--port", str(port), "--health", health,
            "--catalog-route", catalog_route]
    if defensive:
        args += ["--defensive-service", defensive]
    for token in contains:
        args += ["--catalog-contains", token]
    inspected = result_json(run([*args[:3], "inspect", *args[3:]], app, ev, "installer-inspect"),
                            ev / "installer-inspect.json")
    installed = result_json(run([*args[:3], "install", *args[3:], "--confirm-lab-inputs"], app, ev,
                                "installer-install"), ev / "installer-install.json")
    before = hashes(app)
    reinstalled = result_json(run([*args[:3], "install", *args[3:], "--confirm-lab-inputs"], app, ev,
                                  "installer-reinstall"), ev / "installer-reinstall.json")
    after = hashes(app)
    if reinstalled["files_added"] != 0 or before != after:
        raise RuntimeError(f"Managed files changed on reinstall: {name}")
    (ev / "generated-hashes.json").write_text(json.dumps(after, indent=2, sort_keys=True) + "\n",
                                              encoding="utf-8")

    commit_files = [".github/workflows/purple-team-compose.yml", *GENERATED[:-1]]
    if defensive:
        commit_files.append("lab/Dockerfile.seed")
    run(["git", "add", "--", *commit_files], app, ev, "stage-hosted-files")
    staged = git(app, ev, "staged-hosted-files", "diff", "--cached", "--name-only").stdout.splitlines()
    if sorted(staged) != sorted(commit_files):
        raise RuntimeError(f"Unexpected hosted files staged for {name}: {staged}")
    run(["git", "-c", "user.name=Purple Team Local Verification", "-c",
         "user.email=local-proof@example.invalid", "commit", "-m", "Add verified Purple Team hosted CI"],
        app, ev, "hosted-ci-commit")
    revision = git(app, ev, "tested-revision", "rev-parse", "HEAD").stdout.strip()

    image = f"purple-team/onboarded-app:{revision}"
    run(["docker", "build", "--label", f"org.opencontainers.image.revision={revision}",
         "--tag", image, "."], app, ev, "app-image-build", timeout=2400)
    image_id = run(["docker", "image", "inspect", "--format", "{{.Id}}", image],
                   app, ev, "app-image-id").stdout.strip()
    env = dict(os.environ, PURPLE_TEAM_APP_IMAGE=image, PURPLE_TEAM_EXPECTED_IMAGE_ID=image_id)
    defensive_image_id = None
    if defensive:
        defensive_image = "purple-team/local/wordpress-seed:lab"
        run(["docker", "build", "--build-arg", f"APP_IMAGE={image}", "--file", "lab/Dockerfile.seed",
             "--tag", defensive_image, "."], app, ev, "seed-image-build", timeout=1800)
        defensive_image_id = run(["docker", "image", "inspect", "--format", "{{.Id}}", defensive_image],
                                 app, ev, "seed-image-id").stdout.strip()
        env["PURPLE_TEAM_DEFENSIVE_IMAGE_ID"] = defensive_image_id
    check = result_json(run(["python", "-B", ".purple-team/onboard.py", "check"], app, ev,
                            "installer-check", env=env, timeout=900), ev / "installer-check.json")
    catalog = check.get("catalog_response") or {}
    if not (check.get("passed") and check.get("http_status") == 200
            and check.get("expected_image_id") == image_id and check.get("running_image_id") == image_id
            and check.get("image_id_verified") and catalog.get("http_status") == 200
            and catalog.get("matched_contains") == contains and catalog.get("passed")
            and check.get("teardown") and check.get("cleanup", {}).get("passed")):
        raise RuntimeError(f"Local onboarding check failed for {name}; see {ev / 'installer-check.json'}")
    if defensive:
        cleanup = check["cleanup"]
        if (check.get("defensive_image", {}).get("image_id") != defensive_image_id
                or check.get("defensive_image", {}).get("image_id_verified") is not True
                or check.get("defensive_checks") != "passed"
                or set(cleanup["expected_volumes"]) != set(cleanup["volumes_before_teardown"])
                or cleanup["volumes_remaining"]):
            raise RuntimeError("WordPress seed identity or two-volume teardown did not verify")
    if (app / "compose.yaml").read_bytes() != subprocess.run(
            ["git", "show", f"{baseline['starting_revision']}:compose.yaml"], cwd=app,
            capture_output=True, check=True).stdout:
        raise RuntimeError(f"Normal compose.yaml changed: {name}")
    if git(app, ev, "final-status", "status", "--porcelain").stdout.strip():
        raise RuntimeError(f"Unexpected worktree changes after local verification: {name}")
    summary = {"app": name, "branch": "purple-team/local-onboarding", "revision": revision,
               "image": image, "image_id": image_id, "defensive_image_id": defensive_image_id,
               "inspect": inspected, "install_files_added": installed["files_added"],
               "reinstall_files_added": reinstalled["files_added"], "installer_check": check,
               "normal_compose_unchanged": True, "local_passed": True}
    (ev / "prehost-summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n",
                                             encoding="utf-8")
    print(json.dumps({"app": name, "revision": revision, "image_id": image_id,
                      "catalog_status": catalog.get("http_status"), "teardown": check["teardown"],
                      "evidence": str(ev)}, sort_keys=True))
    return summary


def main():
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    results = [app_run(*spec) for spec in SPECS]
    (EVIDENCE / "local-preflight-summary.json").write_text(
        json.dumps(results, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"PASS: {len(results)} hosted targets locally verified; evidence: {EVIDENCE}")


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError, subprocess.SubprocessError, json.JSONDecodeError) as error:
        print(f"FAILED: {error}", file=sys.stderr)
        sys.exit(1)
