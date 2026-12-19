"""Run the six existing local app checkouts through Purple Team onboarding."""

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path


CAPSTONE = Path(r"C:\Users\Thiago Micki\School\Capstone")
APPS = Path(r"C:\Users\Thiago Micki\School\Purple Team Test Apps")
EVIDENCE = CAPSTONE / "evidence" / "compose-onboarding-matrix"
INSTALLER = CAPSTONE / "scripts" / "onboard_compose.py"
PRODUCTS = [
    {"id": 1, "name": "Notebook", "price": 4.99},
    {"id": 2, "name": "Desk Lamp", "price": 24.5},
    {"id": 3, "name": "Water Bottle", "price": 12.0},
]
WORDPRESS_BOOTSTRAP = """#!/bin/sh
set -eu
if [ ! -f /var/www/html/wp-config.php ]; then
  cp -a /usr/src/wordpress/. /var/www/html/
  wp config create --path=/var/www/html --dbname=catalog --dbuser=catalog --dbpass=purple-lab-db-password --dbhost=db:3306 --skip-salts
  wp core install --path=/var/www/html --url=http://web --title='Purple Team Sample Catalog' --admin_user=catalog-admin --admin_password=disposable-local-password --admin_email=catalog@example.invalid --skip-email
fi
wp rewrite structure '/%postname%/' --hard --path=/var/www/html
exec sh /seed.sh
"""
PROBE_CODE = r'''import json,sys,time,urllib.error,urllib.request
checks=json.loads(sys.argv[1]); results=[]
for path,kind in checks:
    status=None; body=""; attempts=0
    for attempts in range(1,26):
        try:
            with urllib.request.urlopen("http://purple-proxy"+path, timeout=3) as response:
                status=response.status; body=response.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as error:
            status=error.code; body=error.read().decode("utf-8", "replace")
        except (OSError,urllib.error.URLError): status=None
        if status == 200: break
        time.sleep(1)
    assert status == 200, (path,status,body[:200])
    if kind == "health": assert json.loads(body) == {"status":"ok"}, (path,body)
    elif kind == "products": assert json.loads(body) == ''' + json.dumps(PRODUCTS, separators=(',', ':')) + r''', (path,body)
    elif kind == "html": assert all(name in body for name in ("Notebook","Desk Lamp","Water Bottle")), (path,body)
    elif kind == "wp-post":
        posts=json.loads(body); assert len(posts)==1 and posts[0]["slug"]=="purple-team-sample" and posts[0]["title"]["rendered"]=="Purple Team Sample Catalog" and "Notebook" in posts[0]["content"]["rendered"], (path,body[:300])
    results.append({"path":path,"http_status":status,"check":kind,"attempts":attempts,"passed":True})
print(json.dumps({"results":results,"passed":True}, sort_keys=True))
'''

SPECS = [
    ("nextjs-catalog", 3000, "/health", [["/health", "health"], ["/", "html"]]),
    ("fastapi-catalog", 8000, "/health", [["/health", "health"], ["/api/products", "products"]]),
    ("flask-catalog", 5000, "/health", [["/health", "health"], ["/", "html"]]),
    ("aspnet-catalog", 8080, "/health", [["/health", "health"], ["/api/products", "products"]]),
    ("springboot-catalog", 8080, "/health", [["/health", "health"], ["/api/products", "products"]]),
    ("wordpress-catalog", 80, "/wp-json/catalog/v1/health", [
        ["/wp-json/catalog/v1/health", "health"],
        ["/wp-json/wp/v2/posts?slug=purple-team-sample", "wp-post"],
    ]),
]


def run(args, cwd, evidence, name, *, env=None, timeout=1800, check=True):
    result = subprocess.run(args, cwd=cwd, env=env, capture_output=True,
                            text=True, encoding="utf-8", errors="replace", timeout=timeout)
    evidence.mkdir(parents=True, exist_ok=True)
    (evidence / f"{name}.txt").write_text(
        "$ " + subprocess.list2cmdline(list(map(str, args))) + "\n"
        + result.stdout + ("\n[stderr]\n" + result.stderr if result.stderr else "")
        + f"\n[exit_code={result.returncode}]\n", encoding="utf-8")
    if check and result.returncode:
        raise RuntimeError(f"{name} failed in {cwd}; see {evidence / (name + '.txt')}")
    return result


def json_output(result, path):
    data = json.loads(result.stdout)
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return data


def git(cwd, evidence, name, *args):
    return run(["git", *args], cwd, evidence, name)


def compose_file(name, port, health):
    if name != "wordpress-catalog":
        return (
            "services:\n"
            "  web:\n"
            f"    image: purple-team/local/{name}:lab\n"
            f"    expose: [\"{port}\"]\n"
            "    labels:\n"
            f"      com.purple-team.http.health: {health}\n"
        )
    return """services:
  web:
    image: purple-team/local/wordpress-catalog:lab
    depends_on:
      db:
        condition: service_healthy
      seed:
        condition: service_completed_successfully
    environment:
      WORDPRESS_DB_HOST: db:3306
      WORDPRESS_DB_NAME: catalog
      WORDPRESS_DB_USER: catalog
      WORDPRESS_DB_PASSWORD: purple-lab-db-password
    volumes:
      - wordpress-files:/var/www/html
    expose: ["80"]
    labels:
      com.purple-team.http.health: /wp-json/catalog/v1/health
  db:
    image: mariadb:11.8.5
    environment:
      MARIADB_DATABASE: catalog
      MARIADB_USER: catalog
      MARIADB_PASSWORD: purple-lab-db-password
      MARIADB_ROOT_PASSWORD: purple-lab-root-password
    volumes:
      - wordpress-db:/var/lib/mysql
    healthcheck:
      test: ["CMD", "healthcheck.sh", "--connect", "--innodb_initialized"]
      interval: 3s
      timeout: 3s
      retries: 20
  seed:
    image: purple-team/local/wordpress-seed:lab
    depends_on:
      db:
        condition: service_healthy
    environment:
      WORDPRESS_DB_HOST: db:3306
      WORDPRESS_DB_NAME: catalog
      WORDPRESS_DB_USER: catalog
      WORDPRESS_DB_PASSWORD: purple-lab-db-password
    volumes:
      - wordpress-files:/var/www/html
    command: ["sh", "/seed-before-web.sh"]
volumes:
  wordpress-files:
  wordpress-db:
"""


def resource_ids(args):
    result = subprocess.run(args, capture_output=True, text=True, encoding="utf-8", errors="replace")
    if result.returncode:
        raise RuntimeError(result.stderr)
    return [line for line in result.stdout.splitlines() if line.strip()]


def run_app(name, port, health, checks):
    app = APPS / name
    ev = EVIDENCE / name
    ev.mkdir(parents=True, exist_ok=True)
    git_root = Path(git(app, ev, "git-root", "rev-parse", "--show-toplevel").stdout.strip()).resolve()
    if git_root != app.resolve():
        raise RuntimeError(f"Git root mismatch: {git_root}")
    lab = app / "lab" / "compose.purple-team.yaml"
    commit_paths = ["lab/compose.purple-team.yaml"]
    seed_dockerfile = (
        "FROM purple-team/local/wordpress-catalog:lab AS app\n"
        "FROM wordpress:cli-2.12.0-php8.3\n"
        "COPY --from=app /usr/src/wordpress /usr/src/wordpress\n"
        "COPY seed.sh /seed.sh\n"
        "COPY lab/seed-before-web.sh /seed-before-web.sh\n"
    )
    if name == "wordpress-catalog":
        commit_paths.append("lab/Dockerfile.seed")
        commit_paths.append("lab/seed-before-web.sh")
    branch = git(app, ev, "current-branch", "branch", "--show-current").stdout.strip()
    dirty = git(app, ev, "current-status", "status", "--porcelain", "--untracked-files=all").stdout
    if branch == "purple-team/local-onboarding" and lab.is_file() and (ev / "git-start-sha.txt").is_file():
        start_sha = (ev / "git-start-sha.txt").read_text(encoding="utf-8").splitlines()[1].strip()
        branch = (ev / "git-start-branch.txt").read_text(encoding="utf-8").splitlines()[1].strip()
        dirty_paths = [line[3:].replace("\\", "/") for line in dirty.splitlines() if len(line) >= 4]
        if any(not (path.startswith(".purple-team/") or path == ".github/workflows/purple-team-compose.yml")
               for path in dirty_paths):
            raise RuntimeError(f"Refusing to overwrite unrelated changes in {app}: {dirty}")
        if lab.read_text(encoding="utf-8") != compose_file(name, port, health):
            raise RuntimeError(f"Existing lab Compose input differs in {app}")
        if name == "wordpress-catalog" and (app / "lab" / "Dockerfile.seed").read_text(encoding="utf-8") != seed_dockerfile:
            raise RuntimeError("Existing reviewed WordPress seed image Dockerfile differs")
        if name == "wordpress-catalog" and (app / "lab" / "seed-before-web.sh").read_text(encoding="utf-8") != WORDPRESS_BOOTSTRAP:
            raise RuntimeError("Existing reviewed WordPress bootstrap script differs")
        parent = git(app, ev, "tested-parent", "rev-parse", "HEAD^").stdout.strip()
        if parent != start_sha:
            raise RuntimeError("Existing local lab commit is not based on its recorded starting revision")
        if (app / "compose.yaml").read_bytes() != subprocess.run(
                ["git", "show", f"{start_sha}:compose.yaml"], cwd=app, capture_output=True, check=True).stdout:
            raise RuntimeError("Normal compose.yaml differs from its starting revision")
        revision = git(app, ev, "tested-sha", "rev-parse", "HEAD").stdout.strip()
    else:
        start_sha = git(app, ev, "git-start-sha", "rev-parse", "HEAD").stdout.strip()
        branch = git(app, ev, "git-start-branch", "branch", "--show-current").stdout.strip()
        if dirty:
            raise RuntimeError(f"Refusing to change pre-existing app edits in {app}: {dirty}")
        original_compose = (app / "compose.yaml").read_bytes()
        git(app, ev, "branch-create", "switch", "-c", "purple-team/local-onboarding")
        lab.parent.mkdir(parents=True, exist_ok=True)
        lab.write_text(compose_file(name, port, health), encoding="utf-8", newline="\n")
        if name == "wordpress-catalog":
            (app / "lab" / "Dockerfile.seed").write_text(seed_dockerfile, encoding="utf-8", newline="\n")
            (app / "lab" / "seed-before-web.sh").write_text(WORDPRESS_BOOTSTRAP, encoding="utf-8", newline="\n")
        run(["git", "add", "--", *commit_paths], app, ev, "stage-lab-input")
        staged = git(app, ev, "staged-files", "diff", "--cached", "--name-only").stdout.splitlines()
        if sorted(staged) != sorted(commit_paths):
            raise RuntimeError(f"Unexpected staged files: {staged}")
        run(["git", "-c", "user.name=Purple Team Local Verification",
             "-c", "user.email=local-proof@example.invalid", "commit", "-m",
             "Add local Purple Team lab Compose input"], app, ev, "local-input-commit")
        revision = git(app, ev, "tested-sha", "rev-parse", "HEAD").stdout.strip()
    changed = git(app, ev, "commit-files", "diff", "--name-only", start_sha, revision).stdout.splitlines()
    expected_compose = subprocess.run(["git", "show", f"{start_sha}:compose.yaml"], cwd=app,
                                      capture_output=True, check=True).stdout
    if sorted(changed) != sorted(commit_paths) or (app / "compose.yaml").read_bytes() != expected_compose:
        raise RuntimeError(f"Unexpected revision diff or changed normal compose.yaml: {changed}")

    current_manifest = app / ".purple-team" / "onboarding.json"
    if current_manifest.is_file():
        manifest = json.loads(current_manifest.read_text(encoding="utf-8"))
        current_hash = hashlib.sha256(lab.read_text(encoding="utf-8").encode()).hexdigest()
        if manifest.get("compose_sha256") != current_hash:
            archive = ev / "preseed-install-files"
            for relative in ("onboarding.json", "compose.json", "nginx.conf", "lab.env", "onboard.py"):
                source = app / ".purple-team" / relative
                tracked = subprocess.run(["git", "ls-files", "--error-unmatch", ".purple-team/" + relative],
                                         cwd=app, capture_output=True)
                if source.is_file() and tracked.returncode != 0:
                    destination = archive / relative
                    destination.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(source, destination)
                    source.unlink()

    image = f"purple-team/local/{name}:lab"
    build_args = ["docker", "build", "--label", f"org.opencontainers.image.revision={revision}",
                  "--tag", image]
    if name == "wordpress-catalog":
        build_args += ["--file", "Dockerfile"]
    build_args.append(".")
    run(build_args, app, ev, "app-image-build", timeout=2400)
    image_id = run(["docker", "image", "inspect", "--format", "{{.Id}}", image],
                   app, ev, "app-image-id").stdout.strip()
    image_revision = run(["docker", "image", "inspect", "--format",
                          "{{ index .Config.Labels \"org.opencontainers.image.revision\" }}", image],
                         app, ev, "app-image-revision").stdout.strip()
    if image_revision != revision:
        raise RuntimeError(f"Image revision label {image_revision} did not match {revision}")
    if name == "wordpress-catalog":
        seed_image = "purple-team/local/wordpress-seed:lab"
        run(["docker", "build", "--label", f"org.opencontainers.image.revision={revision}",
             "--file", "lab/Dockerfile.seed", "--tag", seed_image, "."],
            app, ev, "seed-image-build", timeout=1800)
        seed_id = run(["docker", "image", "inspect", "--format", "{{.Id}}", seed_image],
                      app, ev, "seed-image-id").stdout.strip()
    else:
        seed_id = None

    installer_args = ["python", "-B", str(INSTALLER), "--compose", "lab/compose.purple-team.yaml",
                      "--status", "prelaunch", "--service", "web", "--port", str(port), "--health", health]
    if name == "wordpress-catalog":
        installer_args += ["--defensive-service", "seed"]
    inspect_result = run([*installer_args[:3], "inspect", *installer_args[3:]], app, ev, "installer-inspect")
    inspect = json_output(inspect_result, ev / "installer-inspect.json")
    install_args = [*installer_args[:3], "install", *installer_args[3:], "--confirm-lab-inputs"]
    first_install = run(install_args, app, ev, "installer-install")
    install = json_output(first_install, ev / "installer-install.json")
    files_before = {}
    for path in [*(app / ".purple-team").rglob("*")]:
        if path.is_file():
            files_before[path.relative_to(app).as_posix()] = hashlib.sha256(path.read_bytes()).hexdigest()
    workflow = app / ".github" / "workflows" / "purple-team-compose.yml"
    if workflow.is_file():
        files_before[workflow.relative_to(app).as_posix()] = hashlib.sha256(workflow.read_bytes()).hexdigest()
    (ev / "generated-hashes-before-reinstall.json").write_text(
        json.dumps(files_before, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    reinstall = json_output(run(install_args, app, ev, "installer-reinstall"), ev / "installer-reinstall.json")
    files_after = {}
    for path in (app / ".purple-team").rglob("*"):
        if path.is_file():
            files_after[path.relative_to(app).as_posix()] = hashlib.sha256(path.read_bytes()).hexdigest()
    if workflow.is_file():
        files_after[workflow.relative_to(app).as_posix()] = hashlib.sha256(workflow.read_bytes()).hexdigest()
    (ev / "generated-hashes-after-reinstall.json").write_text(
        json.dumps(files_after, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if reinstall.get("files_added") != 0 or files_before != files_after:
        raise RuntimeError("Unchanged reinstall modified managed files")

    env = dict(os.environ)
    env["PURPLE_TEAM_APP_IMAGE"] = image
    env["PURPLE_TEAM_EXPECTED_IMAGE_ID"] = image_id
    check_result = run(["python", "-B", ".purple-team/onboard.py", "check"], app, ev,
                       "installer-check", env=env, timeout=900)
    check = json_output(check_result, ev / "installer-check.json")
    if not (check.get("passed") and check.get("http_status") == 200 and
            check.get("expected_image_id") == image_id and check.get("running_image_id") == image_id and
            check.get("image_id_verified") and check.get("teardown")):
        raise RuntimeError("Installer check did not prove expected image, HTTP 200, and teardown")
    if name == "wordpress-catalog" and check.get("defensive_checks") != "passed":
        raise RuntimeError("WordPress seed service did not pass as the defensive service")

    project = "pt-matrix-" + name
    compose = ["docker", "compose", "--env-file", ".purple-team/lab.env", "--project-name", project,
               "--file", ".purple-team/compose.json"]
    before = {"containers": [], "networks": [], "volumes": []}
    after = {"containers": [], "networks": [], "volumes": []}
    runtime_report = {"project": project, "revision": revision, "image_id": image_id,
                      "probe": None, "resources_before_teardown": before}
    try:
        run(compose + ["up", "--detach", "--no-build", "purple-proxy"], app, ev,
            "catalog-lab-up", env=env, timeout=900)
        if name == "wordpress-catalog":
            run(compose + ["run", "--rm", "--no-deps", "-T", "seed"], app, ev,
                "wordpress-seed-run", env=env, timeout=900)
        checks_json = json.dumps(checks, separators=(",", ":"))
        probe_cmd = compose + ["run", "--rm", "--no-deps", "-T", "--entrypoint", "python",
                               "purple-probe", "-c", PROBE_CODE, checks_json]
        probe_result = run(probe_cmd, app, ev, "proxy-catalog-probe", env=env, timeout=180)
        runtime_report["probe"] = json.loads(probe_result.stdout.strip().splitlines()[-1])
        for kind in before:
            if kind == "containers":
                args = ["docker", "ps", "-aq", "--filter", f"label=com.docker.compose.project={project}"]
            else:
                args = ["docker", kind[:-1] if kind.endswith("s") else kind, "ls", "-q",
                        "--filter", f"label=com.docker.compose.project={project}"]
            before[kind] = resource_ids(args)
        runtime_report["resources_before_teardown"] = before
    finally:
        down = run(compose + ["down", "--volumes", "--remove-orphans"], app, ev,
                   "catalog-lab-teardown", env=env, timeout=900, check=False)
        for kind in after:
            if kind == "containers":
                args = ["docker", "ps", "-aq", "--filter", f"label=com.docker.compose.project={project}"]
            else:
                args = ["docker", kind[:-1] if kind.endswith("s") else kind, "ls", "-q",
                        "--filter", f"label=com.docker.compose.project={project}"]
            after[kind] = resource_ids(args)
        if down.returncode:
            raise RuntimeError("Supplemental Compose teardown failed")
    runtime_report["resources_after_teardown"] = after
    runtime_report["teardown"] = not any(after.values())
    if name == "wordpress-catalog":
        runtime_report["wordpress_volumes_before_teardown"] = before["volumes"]
        runtime_report["wordpress_two_volumes_removed"] = (
            len(before["volumes"]) == 2 and not after["volumes"])
    (ev / "proxy-catalog-and-cleanup.json").write_text(
        json.dumps(runtime_report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if not runtime_report["teardown"] or not all(item["passed"] for item in runtime_report["probe"]["results"]):
        raise RuntimeError("Supplemental proxy/catalog check or cleanup did not pass")
    if name == "wordpress-catalog" and not runtime_report["wordpress_two_volumes_removed"]:
        raise RuntimeError("WordPress cleanup did not remove exactly two disposable volumes")

    summary = {
        "app": name, "git_root": str(app), "starting_branch": branch, "starting_revision": start_sha,
        "tested_branch": "purple-team/local-onboarding", "tested_revision": revision,
        "local_only_commit_files": changed, "normal_compose_unchanged": True,
        "image": image, "image_id": image_id, "image_revision_label": image_revision,
        "seed_image_id": seed_id, "installer_inspect": inspect, "installer_install": install,
        "reinstall_files_added": reinstall.get("files_added"), "reinstall_hashes_unchanged": files_before == files_after,
        "installer_check": check, "proxy_catalog": runtime_report,
        "hosted_ci": "not run; no repo creation or push authorized",
    }
    (ev / "summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"app": name, "revision": revision, "image_id": image_id,
                      "proxy_catalog": runtime_report["probe"], "reinstall": reinstall.get("files_added"),
                      "teardown": runtime_report["teardown"], "evidence": str(ev)}, sort_keys=True))
    return summary


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--app", action="append", choices=[spec[0] for spec in SPECS])
    selected = set(parser.parse_args().app or [spec[0] for spec in SPECS])
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    all_results = []
    for spec in SPECS:
        if spec[0] in selected:
            all_results.append(run_app(*spec))
    summary_path = EVIDENCE / "six-stack-summary.json"
    existing = json.loads(summary_path.read_text(encoding="utf-8")) if summary_path.exists() else []
    by_app = {item["app"]: item for item in existing}
    by_app.update({item["app"]: item for item in all_results})
    (EVIDENCE / "six-stack-summary.json").write_text(
        json.dumps([by_app[name] for name in [spec[0] for spec in SPECS] if name in by_app],
                   indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"PASS: {len(by_app)} existing local stacks; evidence: {EVIDENCE}")


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError, subprocess.SubprocessError, json.JSONDecodeError) as error:
        print(f"FAILED: {error}", file=sys.stderr)
        sys.exit(1)
