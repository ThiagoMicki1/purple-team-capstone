"""Build isolated Express/Django fixtures and verify their signed IDS events."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import secrets
import stat
import shutil
import subprocess
import sys
import tempfile
import uuid


ROOT = Path(__file__).resolve().parents[3]
EVIDENCE = Path(os.environ.get("PURPLE_PHASE4_EVIDENCE_DIR", Path(__file__).resolve().parent)).resolve()
PROFILE = ROOT / "tests" / "compose-onboarding" / "shared" / "form-search-profiles.json"
DETECTOR_ID = "sha256:35b69258112f35dfc0afa2d0a4126c74cdf95b96ac0b5a9ba4aaa9f6d6a13472"
NGINX_ID = "sha256:0dcc88822d45581e65ae329f8be769762bf628d3b2bb7d2a077d4aa5c98b30e3"
PYTHON_ID = "sha256:05a994d2344eb364cc186910f4fc8786a38215f39f00d0acc25bff33a08f4177"


NODE_PROBE = r'''const crypto = await import("node:crypto");
const secret = process.env.PURPLE_FIXTURE_AUTH_MATERIAL;
const eventSecret = process.env.PURPLE_TEAM_EVENT_SECRET;
const token = principal => `${principal}.${crypto.createHmac("sha256", secret).update(principal).digest("hex")}`;
async function request(path) {
  const result = await fetch(`http://purple-proxy${path}`, {headers: {authorization: `Bearer ${token("alice")}`}});
  return {status: result.status, ids: result.headers.get("x-purple-ids-status")};
}
const owner = await request("/rest/basket/own");
const denied = await request("/rest/basket/other");
const event = {
  app_id: process.env.PURPLE_TEAM_APP_ID, environment: process.env.PURPLE_TEAM_ENVIRONMENT,
  category: "broken_access_control", route: "/rest/basket/:id", operation: "basket.read",
  finding_id: "PT-BAC-001", source_revision: process.env.PURPLE_TEAM_SOURCE_REVISION,
  decision: "deny", rule_version: "juice-shop-policy-v1", timestamp: new Date().toISOString()
};
async function postAppEvent(payload, signature) {
  const result = await fetch("http://detector:9000/app-event", {
    method: "POST", headers: {"content-type": "application/json", "x-purple-signature": signature},
    body: JSON.stringify(payload)
  });
  return result.status;
}
const body = JSON.stringify(event);
const validSignature = crypto.createHmac("sha256", eventSecret).update(body).digest("hex");
const badSignatureStatus = await postAppEvent(event, "0".repeat(64));
const wrongScope = {...event, app_id: "wrong-app"};
const wrongBody = JSON.stringify(wrongScope);
const wrongScopeStatus = await postAppEvent(wrongScope,
  crypto.createHmac("sha256", eventSecret).update(wrongBody).digest("hex"));
console.log(JSON.stringify({owner_status: owner.status, denied_status: denied.status,
  event_delivery_status: denied.ids, bad_signature_status: badSignatureStatus,
  wrong_scope_status: wrongScopeStatus}));
'''

NODE_OUTAGE_PROBE = r'''const crypto = await import("node:crypto");
const secret = process.env.PURPLE_FIXTURE_AUTH_MATERIAL;
const token = `alice.${crypto.createHmac("sha256", secret).update("alice").digest("hex")}`;
const ordinary = await fetch("http://purple-proxy/", {headers: {authorization: `Bearer ${token}`}});
const denied = await fetch("http://purple-proxy/rest/basket/other", {headers: {authorization: `Bearer ${token}`}});
console.log(JSON.stringify({ordinary_status: ordinary.status, denied_status: denied.status,
  event_delivery_status: denied.headers.get("x-purple-ids-status")}));
'''

PYTHON_PROBE = r'''import hashlib, hmac, json, os, urllib.error, urllib.request
secret = os.environ["PURPLE_FIXTURE_AUTH_MATERIAL"].encode()
event_secret = os.environ["PURPLE_TEAM_EVENT_SECRET"].encode()
token = "alice." + hmac.new(secret, b"alice", hashlib.sha256).hexdigest()
def request(path):
    message = urllib.request.Request("http://purple-proxy" + path, headers={"Authorization": "Bearer " + token})
    try:
        with urllib.request.urlopen(message, timeout=3) as response:
            return response.status, response.headers.get("X-Purple-IDS-Status")
    except urllib.error.HTTPError as response:
        return response.code, response.headers.get("X-Purple-IDS-Status")
owner = request("/rest/basket/own")
denied = request("/rest/basket/other")
event = {
    "app_id": os.environ["PURPLE_TEAM_APP_ID"], "environment": os.environ["PURPLE_TEAM_ENVIRONMENT"],
    "category": "broken_access_control", "route": "/rest/basket/:id", "operation": "basket.read",
    "finding_id": "PT-BAC-001", "source_revision": os.environ["PURPLE_TEAM_SOURCE_REVISION"],
    "decision": "deny", "rule_version": "juice-shop-policy-v1",
    "timestamp": __import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat()
}
def post(payload, signature):
    body = json.dumps(payload, separators=(",", ":")).encode()
    message = urllib.request.Request("http://detector:9000/app-event", data=body,
        headers={"Content-Type": "application/json", "X-Purple-Signature": signature})
    try:
        with urllib.request.urlopen(message, timeout=3) as response:
            return response.status
    except urllib.error.HTTPError as response:
        return response.code
body = json.dumps(event, separators=(",", ":")).encode()
bad = post(event, "0" * 64)
wrong = dict(event, app_id="wrong-app")
wrong_body = json.dumps(wrong, separators=(",", ":")).encode()
wrong_signature = hmac.new(event_secret, wrong_body, hashlib.sha256).hexdigest()
wrong_scope = post(wrong, wrong_signature)
print(json.dumps({"owner_status": owner[0], "denied_status": denied[0],
    "event_delivery_status": denied[1], "bad_signature_status": bad,
    "wrong_scope_status": wrong_scope}, sort_keys=True))
'''

PYTHON_OUTAGE_PROBE = r'''import hashlib, hmac, json, os, urllib.error, urllib.request
secret = os.environ["PURPLE_FIXTURE_AUTH_MATERIAL"].encode()
token = "alice." + hmac.new(secret, b"alice", hashlib.sha256).hexdigest()
def get(path):
    request = urllib.request.Request("http://purple-proxy" + path, headers={"Authorization": "Bearer " + token})
    try:
        with urllib.request.urlopen(request, timeout=3) as response:
            return response.status, response.headers.get("X-Purple-IDS-Status")
    except urllib.error.HTTPError as response:
        return response.code, response.headers.get("X-Purple-IDS-Status")
ordinary = get("/")
denied = get("/rest/basket/other")
print(json.dumps({"ordinary_status": ordinary[0], "denied_status": denied[0],
    "event_delivery_status": denied[1]}, sort_keys=True))
'''


class Runner:
    def __init__(self):
        if (EVIDENCE / "phase4-app-event-report.json").exists():
            raise RuntimeError("Phase 4 report already exists; use a new evidence folder.")
        EVIDENCE.mkdir(parents=True, exist_ok=True)
        self.commands: list[dict[str, object]] = []
        self.env = {key: value for key, value in os.environ.items()
                    if not key.upper().startswith("GIT_CONFIG_")}
        if self.env.get("DOCKER_HOST") or self.env.get("DOCKER_CONTEXT"):
            raise RuntimeError("Select the local Docker context without Docker overrides.")
        self.env["PURPLE_FIXTURE_AUTH_MATERIAL"] = "purple-lab-phase4-auth-material"
        self.run_id = uuid.uuid4().hex

    def run(self, name, args, cwd, *, input_text=None, check=True, timeout=180):
        process = subprocess.run(args, cwd=cwd, env=self.env, text=True, encoding="utf-8",
                                 errors="replace", input=input_text, capture_output=True,
                                 timeout=timeout)
        safe_output = process.stdout + process.stderr
        (EVIDENCE / f"{name}.txt").write_text(safe_output, encoding="utf-8")
        self.commands.append({"name": name, "argv": [str(value) for value in args],
                              "exit_code": process.returncode})
        if check and process.returncode != 0:
            raise RuntimeError(f"{name} exited {process.returncode}; see {name}.txt")
        return process

    def json_command(self, name, args, cwd, *, input_text=None, timeout=180):
        result = self.run(name, args, cwd, input_text=input_text, timeout=timeout)
        output = result.stdout.strip()
        if not output:
            raise RuntimeError(f"{name} returned no JSON report")
        try:
            return json.loads(output)
        except json.JSONDecodeError as error:
            raise RuntimeError(f"{name} did not return one JSON report") from error


def assert_event(incidents, expected_app_id, expected_revision, minimum_occurrences=1):
    matching = [row for row in incidents if row.get("evidence", {}).get("finding_id") == "PT-BAC-001"]
    if len(matching) != 1:
        raise RuntimeError(f"Expected one app-aware incident, found {len(matching)}")
    incident = matching[0]
    evidence = incident["evidence"]
    expected = {
        "app_id": expected_app_id, "environment": "isolated-lab", "route": "/rest/basket/:id",
        "categories": ["broken_access_control"], "operation": "basket.read",
        "source": "trusted_app_event", "reason": "application_policy_denied",
        "source_revision": expected_revision, "enforcement_outcome": "app_denied",
        "gate_mode": "ids",
    }
    for key, value in expected.items():
        if evidence.get(key) != value:
            raise RuntimeError(f"Incident field {key} did not match the app policy event")
    forbidden = {"principal", "resource_id", "authorization", "cookie", "payload", "body"}
    if forbidden.intersection(evidence):
        raise RuntimeError("Incident retained an identity, resource, or request value")
    if incident.get("occurrences", 1) < minimum_occurrences:
        raise RuntimeError("Incident occurrence count did not include recovered delivery")
    return incident


def remove_temp_checkout(path: Path):
    resolved = path.resolve()
    temp_root = Path(tempfile.gettempdir()).resolve()
    if resolved.parent != temp_root or not resolved.name.startswith("purple-phase4-"):
        raise RuntimeError("Refusing to remove a checkout outside this runner's temporary directory")

    def remove_readonly(function, target, error):
        exception = error[1]
        if not isinstance(exception, PermissionError):
            raise exception
        os.chmod(target, stat.S_IREAD | stat.S_IWRITE | stat.S_IEXEC)
        function(target)

    shutil.rmtree(resolved, onerror=remove_readonly)


def framework_run(runner: Runner, framework: str, port: int, health: str):
    source = ROOT / "tests" / "compose-onboarding" / framework
    tag = f"purple-team/phase4-{framework}:{runner.run_id[:12]}"
    temp_root = Path(tempfile.mkdtemp(prefix=f"purple-phase4-{framework}-"))
    project = f"pt-p4-{framework}-{runner.run_id[:8]}"
    compose = None
    app_id = None
    revision = None
    app_image_id = None
    cleanup = {"compose_down": False, "app_image_removed": False, "checkout_removed": False}
    try:
        shutil.copytree(source, temp_root, dirs_exist_ok=True)
        shutil.copy2(PROFILE, temp_root / "input-profiles.json")
        compose_path = temp_root / "compose.yaml"
        compose_text = compose_path.read_text(encoding="utf-8").replace(
            f"purple-onboarding-{framework}:local", tag)
        compose_path.write_text(compose_text, encoding="utf-8", newline="\n")

        runner.run(f"{framework}-git-init", ["git", "init", "-q"], temp_root)
        runner.run(f"{framework}-git-add", ["git", "add", "--all"], temp_root)
        runner.run(f"{framework}-git-commit", ["git", "-c", "core.autocrlf=false", "-c",
                    "user.name=Purple Team Test", "-c", "user.email=purple-team-local@example.invalid",
                    "commit", "-q", "-m", f"isolated {framework} app-event fixture"], temp_root)
        revision = runner.run(f"{framework}-revision", ["git", "rev-parse", "HEAD"], temp_root).stdout.strip()

        runner.run(f"{framework}-build-app", ["docker", "build", "--pull=false", "--file",
                    "Dockerfile.phase2", "--tag", tag, "."], temp_root, timeout=300)
        app_image_id = runner.run(f"{framework}-image-id", ["docker", "image", "inspect",
                            "--format", "{{.Id}}", tag], temp_root).stdout.strip()
        if not app_image_id.startswith("sha256:") or len(app_image_id) != 71:
            raise RuntimeError("Built app image ID was invalid")
        if framework == "express":
            runner.run(f"{framework}-app-regression", ["docker", "run", "--rm", "--entrypoint",
                "node", tag, "--test", "health.test.mjs"], temp_root, timeout=90)
        else:
            runner.run(f"{framework}-app-compile", ["docker", "run", "--rm", "--entrypoint",
                "python", tag, "-m", "py_compile", "/app/app.py"], temp_root, timeout=90)

        installer = ROOT / "scripts" / "onboard_compose.py"
        common = ["--compose", "compose.yaml", "--status", "prelaunch", "--service", "web",
                  "--port", str(port), "--health", health,
                  "--ids-input-profiles", "input-profiles.json"]
        inspect = runner.json_command(f"{framework}-inspect", [sys.executable, "-B", str(installer),
                                        "inspect", *common], temp_root)
        app_id = inspect.get("app_id")
        if not app_id or inspect.get("coverage", {}).get("input_profiles", {}).get("schema_version") != 1:
            raise RuntimeError("Installer did not produce the expected app ID or profile contract")
        install = runner.json_command(f"{framework}-install", [sys.executable, "-B", str(installer),
                                        "install", *common, "--confirm-lab-inputs"], temp_root)
        if install.get("files_added", 0) < 1:
            raise RuntimeError("First standard install did not create managed onboarding files")
        repeat = runner.json_command(f"{framework}-install-repeat", [sys.executable, "-B", str(installer),
                                        "install", *common, "--confirm-lab-inputs"], temp_root)
        if repeat.get("files_added") != 0:
            raise RuntimeError("Standard repeat install was not idempotent")

        standard_check = runner.json_command(f"{framework}-standard-check", [sys.executable, "-B",
            ".purple-team/onboard.py", "check", "--ids"], temp_root, timeout=240)
        if (standard_check.get("passed") is not True or standard_check.get("blocking_enabled") is not False
                or standard_check.get("configured_input_probe", {}).get("status") != "PASS"
                or standard_check.get("input_handoff", {}).get("status") != "PASS"):
            raise RuntimeError("Standard installer check or configured input handoff failed")
        if standard_check.get("detector_image_id") != DETECTOR_ID:
            raise RuntimeError("Configured IDS image identity changed")

        runner.env["PURPLE_TEAM_EVENT_SECRET"] = secrets.token_hex(32)
        runner.env["PURPLE_TEAM_SOURCE_REVISION"] = revision
        compose = ["docker", "compose", "--env-file", ".purple-team/lab.env", "-p", project,
                   "-f", ".purple-team/compose.json", "-f", ".purple-team/compose.ids.json"]
        runner.run(f"{framework}-isolated-stack-up", [*compose, "up", "-d", "--wait", "purple-proxy", "detector"],
                   temp_root, timeout=240)
        app_probe = NODE_PROBE if framework == "express" else PYTHON_PROBE
        probe_cmd = ([*compose, "exec", "-T", "web", "node", "--input-type=module", "-"]
                     if framework == "express" else [*compose, "exec", "-T", "web", "python", "-"])
        probe = runner.json_command(f"{framework}-owner-and-invalid-event-probe", probe_cmd,
                                    temp_root, input_text=app_probe, timeout=90)
        if (probe.get("owner_status") != 200 or probe.get("denied_status") != 403
                or probe.get("event_delivery_status") != "204"
                or probe.get("bad_signature_status") != 403 or probe.get("wrong_scope_status") != 400):
            raise RuntimeError("Framework event, ordinary owner control, or invalid-event rejection failed")

        list_command = [*compose, "exec", "-T", "detector", "python", "-B",
                        "/protection/ids.py", "list"]
        incidents = runner.json_command(f"{framework}-incidents-before-outage", list_command, temp_root)
        incident = assert_event(incidents, app_id, revision)
        if len(incidents) != 1:
            raise RuntimeError("Invalid event created or retained an unexpected incident")

        runner.run(f"{framework}-detector-stop", [*compose, "stop", "detector"], temp_root)
        outage_probe = NODE_OUTAGE_PROBE if framework == "express" else PYTHON_OUTAGE_PROBE
        outage_cmd = ([*compose, "exec", "-T", "web", "node", "--input-type=module", "-"]
                      if framework == "express" else [*compose, "exec", "-T", "web", "python", "-"])
        outage = runner.json_command(f"{framework}-denial-during-outage", outage_cmd, temp_root,
                                     input_text=outage_probe, timeout=90)
        if (outage.get("ordinary_status") != 200 or outage.get("denied_status") != 403
                or outage.get("event_delivery_status") not in ("0", "None", None)):
            raise RuntimeError("App denial or ordinary forwarding changed during detector outage")
        runner.run(f"{framework}-detector-recovery", [*compose, "up", "-d", "--wait", "detector"],
                   temp_root, timeout=180)
        recovered = runner.json_command(f"{framework}-denial-after-recovery", probe_cmd,
                                        temp_root, input_text=app_probe, timeout=90)
        if recovered.get("event_delivery_status") != "204" or recovered.get("denied_status") != 403:
            raise RuntimeError("Signed event did not recover after detector restart")
        after = runner.json_command(f"{framework}-incidents-after-recovery", list_command, temp_root)
        incident = assert_event(after, app_id, revision, minimum_occurrences=2)
        if len(after) != 1:
            raise RuntimeError("Recovered duplicate did not update the same scoped incident")

        down = runner.run(f"{framework}-compose-cleanup", [*compose, "down", "--volumes",
            "--remove-orphans"], temp_root, timeout=180)
        cleanup["compose_down"] = down.returncode == 0
        compose = None
        rollback = runner.json_command(f"{framework}-rollback", [sys.executable, "-B",
            ".purple-team/onboard.py", "rollback"], temp_root)
        if not rollback.get("removed"):
            raise RuntimeError("Standard installer rollback removed no generated files")
        status = runner.run(f"{framework}-checkout-status", ["git", "status", "--porcelain"], temp_root)
        if status.stdout.strip():
            raise RuntimeError("Fixture checkout changed after install/check rollback")

        return {
            "framework": framework, "verdict": "PASS", "source_revision": revision,
            "app_id": app_id, "app_image_id": app_image_id, "detector_image_id": DETECTOR_ID,
            "nginx_image_id": NGINX_ID, "probe_image_id": PYTHON_ID,
            "first_install_files_added": install.get("files_added"),
            "repeat_install_files_added": repeat.get("files_added"),
            "standard_check": {key: standard_check.get(key) for key in
                                ("passed", "http_status", "blocking_enabled", "configured_input_probe",
                                 "input_handoff", "detector_startup_identity", "cleanup")},
            "app_event_probe": probe, "outage_probe": outage,
            "invalid_events_rejected": {"bad_signature_http": probe["bad_signature_status"],
                                         "wrong_app_scope_http": probe["wrong_scope_status"],
                                         "incident_count_unchanged": True},
            "incident": incident, "incident_occurrences_after_recovery": incident.get("occurrences"),
            "blocking_enabled": False, "rollback_removed_files": len(rollback.get("removed", [])),
            "checkout_clean": not status.stdout.strip(),
            "cleanup": cleanup,
        }
    finally:
        if compose is not None:
            down = runner.run(f"{framework}-compose-cleanup", [*compose, "down", "--volumes",
                "--remove-orphans"], temp_root, check=False, timeout=180)
            cleanup["compose_down"] = down.returncode == 0
        removed = runner.run(f"{framework}-remove-app-image", ["docker", "image", "rm", tag],
                             temp_root, check=False)
        cleanup["app_image_removed"] = removed.returncode == 0
        try:
            remove_temp_checkout(temp_root)
            cleanup["checkout_removed"] = not temp_root.exists()
        except OSError as error:
            cleanup["checkout_removed"] = False
            cleanup["checkout_cleanup_error"] = f"{type(error).__name__}: {error}"


def main():
    runner = Runner()
    report = {"run_id": runner.run_id, "detector_image_id": DETECTOR_ID, "frameworks": {},
              "commands": runner.commands, "status": "FAIL"}
    try:
        for framework, port, health in (("express", 3000, "/health"), ("django", 8000, "/healthz")):
            report["frameworks"][framework] = framework_run(runner, framework, port, health)
        report["status"] = "PASS"
    except Exception as error:
        report["error"] = str(error)
        raise
    finally:
        report["commands"] = runner.commands
        (EVIDENCE / "phase4-app-event-report.json").write_text(
            json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"status": report["status"], "run_id": report["run_id"],
                      "frameworks": {name: row.get("verdict") for name, row in report["frameworks"].items()}},
                     sort_keys=True))


if __name__ == "__main__":
    main()
