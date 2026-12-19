from __future__ import annotations

import hashlib
import importlib
import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path


ROOT = Path(__file__).resolve().parents[4]
BASE = Path(__file__).resolve().parent
LOCAL = Path(os.environ["LOCALAPPDATA"])
REQUEST = ROOT / "evidence/capstone-expansion/phase-3/remaining-comparison-trials-approval-request.pending.json"
PREFLIGHT = BASE / "release-preflight.json"
PATCH = ROOT / "evidence/capstone-expansion/phase-3/failure-injection-stage-runner.patch"
TEMPLATE_CI = ROOT / "templates/secure-ci/ci"
DJANGO_SOURCE = LOCAL / "Temp/capstone-secure-ci-django-django-20261204-09"
EXPRESS_OPEN_STATE = ROOT / "evidence/capstone-expansion/phase-3/missing-retest-control-after-fix-20261204-01/finding-state.json"
GRYPE = LOCAL / "CapstoneSecureCIArtifacts/remaining-trials-tools/grype.exe"
RESULTS = BASE / "matrix-results.json"
PATCH_SHA = "8ca31c067efe60152bbaa017346b33c5e2ded8009292725463b1dbbd569f6430"
REQUEST_SHA = "a417ddff4a31118b5791c9948519bee1d574f69f92484dd7111a1e58234bfb09"

EXPRESS_SCRIPT = '''import crypto from "node:crypto";
import { once } from "node:events";
import { app } from "./app.mjs";
const secret = process.env.PURPLE_FIXTURE_AUTH_MATERIAL;
const server = app.listen(0, "127.0.0.1");
await once(server, "listening");
try {
  const results = {};
  for (const [principal, own, other] of [["alice", "own", "other"], ["bob", "other", "own"]]) {
    const token = principal + "." + crypto.createHmac("sha256", secret).update(principal).digest("hex");
    for (const [kind, resource] of [["own", own], ["other", other]]) {
      const response = await fetch("http://127.0.0.1:" + server.address().port + "/rest/basket/" + resource, {
        headers: { authorization: "Bearer " + token }
      });
      results[principal + "_" + kind] = response.status;
    }
  }
  const passed = results.alice_own === 200 && results.alice_other === 403 &&
    results.bob_own === 200 && results.bob_other === 403;
  console.log(JSON.stringify({finding_id: "PT-BAC-001", route: "/rest/basket/:id",
    operation: "basket.read", test_identity: "synthetic principals Alice and Bob", results, passed}));
  process.exitCode = passed ? 0 : 1;
} finally {
  await new Promise(resolve => server.close(resolve));
}
'''

DJANGO_SCRIPT = '''import hashlib, hmac, json, os, sys
sys.path.insert(0, "/app")
import app
from django.test import Client
secret = os.environ["PURPLE_FIXTURE_AUTH_MATERIAL"].encode()
results = {}
for principal, own, other in (("alice", "own", "other"), ("bob", "other", "own")):
    token = principal + "." + hmac.new(secret, principal.encode(), hashlib.sha256).hexdigest()
    client = Client()
    own_response = client.get("/rest/basket/" + own, HTTP_HOST="web", HTTP_AUTHORIZATION="Bearer " + token)
    other_response = client.get("/rest/basket/" + other, HTTP_HOST="web", HTTP_AUTHORIZATION="Bearer " + token)
    results[principal + "_own"] = own_response.status_code
    results[principal + "_other"] = other_response.status_code
passed = results == {"alice_own": 200, "alice_other": 403, "bob_own": 200, "bob_other": 403}
print(json.dumps({"finding_id": "PT-BAC-001", "route": "/rest/basket/:id",
    "operation": "basket.read", "test_identity": "synthetic principals Alice and Bob", "results": results,
    "passed": passed}, sort_keys=True))
sys.exit(0 if passed else 1)
'''


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write_json(path: Path, value: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def now() -> str:
    return datetime.now(timezone.utc).isoformat()


def summarize_output(value: str) -> str:
    return value[-4000:] if len(value) > 4000 else value


def new_attempt(project: str) -> Path:
    project_root = BASE / project
    project_root.mkdir(parents=True, exist_ok=True)
    number = 1
    while (project_root / f"attempt-{number:02d}").exists():
        number += 1
    path = project_root / f"attempt-{number:02d}"
    path.mkdir()
    return path


def prepare_runner(spec: dict, image: dict, inject_failure: bool) -> tuple[Path, object, str]:
    work = Path(tempfile.mkdtemp(prefix=f"{spec['project']}-", dir=LOCAL / "Temp"))
    ci = work / "ci"
    ci.mkdir()
    for name in ("secure_release.py", "security_ci.py"):
        shutil.copy2(TEMPLATE_CI / name, ci / name)
    shutil.copy2(Path(image["policy_source"]), ci / "security-policy.json")
    if spec["app"] == "django":
        for name in ("compose.ci.yaml", "Dockerfile.test", "django_defensive_test.py"):
            source = DJANGO_SOURCE / "ci" / name
            if not source.is_file():
                raise RuntimeError(f"approved Django source file is missing: ci/{name}")
            shutil.copy2(source, ci / name)
        shutil.copy2(DJANGO_SOURCE / "compose.yaml", work / "compose.yaml")
    runner = ci / "secure_release.py"
    baseline_sha = digest(TEMPLATE_CI / "secure_release.py")
    if baseline_sha != "719d46af9959a8aa8aed452570055b3db8af134a9b7099fb9ce52ab70bbd3102":
        raise RuntimeError("release runner source changed after identity preflight")
    if inject_failure:
        if digest(PATCH) != PATCH_SHA:
            raise RuntimeError("approved failure-injection patch hash changed")
        checked = subprocess.run(["git", "apply", "--check", str(PATCH)], cwd=work,
                                 capture_output=True, text=True, timeout=60)
        if checked.returncode:
            raise RuntimeError("approved failure-injection patch no longer applies to the temporary runner")
        result = subprocess.run(["git", "apply", str(PATCH)], cwd=work,
                                capture_output=True, text=True, timeout=60)
        if result.returncode:
            raise RuntimeError("approved failure-injection patch failed in the temporary runner")
    sys.dont_write_bytecode = True
    sys.path.insert(0, str(ci))
    sys.modules.pop("secure_release", None)
    sys.modules.pop("security_ci", None)
    module = importlib.import_module("secure_release")
    if module.ROOT != work:
        raise RuntimeError("temporary release runner root is not isolated")
    module.capstone_source_runner_sha256 = baseline_sha
    module.capstone_failure_patch_applied = inject_failure
    if digest(ci / "security-policy.json") != image["policy_sha256"]:
        raise RuntimeError("policy copy does not match the approved release")
    if spec["app"] == "django":
        release = json.loads((ROOT / image["release_record"]).read_text(encoding="utf-8"))
        for key in ("script", "dockerfile"):
            harness = release["test_harness"][key]
            if digest(ci / Path(harness["path"]).name) != harness["sha256"]:
                raise RuntimeError(f"Django test harness hash changed: {key}")
    return work, module, digest(runner)


def run_logged(trial: dict, argv: list[str], *, cwd: Path | None = None,
               env: dict[str, str] | None = None, timeout: int = 300,
               stdin: str | None = None, retain_output: bool = True) -> subprocess.CompletedProcess:
    started = time.perf_counter()
    proc = subprocess.run(argv, cwd=cwd or ROOT, env={**os.environ, **(env or {})},
                          input=stdin, capture_output=True, text=True, encoding="utf-8",
                          errors="replace", timeout=timeout, check=False)
    item = {"argv": [str(part) for part in argv], "exit_code": proc.returncode,
            "elapsed_seconds": round(time.perf_counter() - started, 4), "cwd": str(cwd or ROOT)}
    if retain_output:
        item["stdout_tail"] = summarize_output(proc.stdout)
        item["stderr_tail"] = summarize_output(proc.stderr)
    else:
        item["output_retained"] = False
        item["reason"] = "resolved Compose config contains ephemeral fixture secrets"
    trial["commands"].append(item)
    return proc


def runner_logged(trial: dict, module, project: str, isolate_by_wrapper: bool):
    original = module.command

    def wrapped(argv, *, timeout=900, cwd=module.ROOT, env=None):
        actual = list(argv)
        if isolate_by_wrapper and actual[:2] == ["docker", "compose"]:
            try:
                index = actual.index("-p")
                if actual[index + 1] == "secure-staging":
                    actual[index + 1] = project
            except (ValueError, IndexError):
                pass
        if actual[:2] == ["docker", "compose"] and "config" in actual and "--quiet" in actual:
            trial["compose_config"] = compose_config(trial, project, Path(actual[actual.index("-f") + 1]),
                                                     Path(cwd), trial.get("compose_env"))
        started = time.perf_counter()
        proc = original(actual, timeout=timeout, cwd=cwd, env=env)
        event = {"argv": [str(part) for part in actual], "exit_code": proc.returncode,
                 "elapsed_seconds": round(time.perf_counter() - started, 4), "cwd": str(cwd)}
        if "config" in actual and "--quiet" not in actual:
            event["output_retained"] = False
            event["reason"] = "resolved Compose config contains ephemeral fixture secrets"
        else:
            event["stdout_tail"] = summarize_output(proc.stdout)
            event["stderr_tail"] = summarize_output(proc.stderr)
        trial["commands"].append(event)
        if (trial["spec"]["case"] == "failed_defensive_test" and actual[:2] == ["docker", "compose"]
                and "defensive" in actual):
            prior_image = [row for row in trial["commands"]
                           if row["argv"][:4] == ["docker", "container", "inspect", "--format"]]
            prior_health = [row for row in trial["commands"]
                            if row["argv"][:2] == ["docker", "compose"] and "exec" in row["argv"]
                            and "app" in row["argv"]]
            if not prior_image or prior_image[-1].get("stdout_tail", "").strip() != trial["manifest"]:
                raise RuntimeError("integrated stage did not verify the approved running image before failure injection")
            if not prior_health or prior_health[-1]["exit_code"] != 0:
                raise RuntimeError("integrated stage did not pass health before failure injection")
            trial["running_image_id"] = prior_image[-1]["stdout_tail"].strip()
            trial["retest"] = run_ptbac(trial)
        return proc

    module.command = wrapped
    return original


def compose_prefix(project: str, compose: Path) -> list[str]:
    return ["docker", "compose", "-p", project, "-f", str(compose)]


def project_resources(trial: dict, project: str) -> dict:
    result = {}
    for kind, argv in {
        "containers": ["docker", "ps", "-aq", "--filter", f"label=com.docker.compose.project={project}"],
        "networks": ["docker", "network", "ls", "-q", "--filter", f"label=com.docker.compose.project={project}"],
        "volumes": ["docker", "volume", "ls", "-q", "--filter", f"label=com.docker.compose.project={project}"],
    }.items():
        proc = run_logged(trial, argv, timeout=60)
        if proc.returncode:
            raise RuntimeError(f"cannot verify project {kind}")
        result[kind] = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
    return result


def check_empty(trial: dict, project: str, label: str) -> dict:
    resources = project_resources(trial, project)
    counts = {kind: len(values) for kind, values in resources.items()}
    if any(counts.values()):
        raise RuntimeError(f"{label} project resources are not empty: {counts}")
    return {"counts": counts, "passed": True}


def compose_config(trial: dict, project: str, compose: Path, cwd: Path, env: dict[str, str] | None) -> dict:
    proc = run_logged(trial, compose_prefix(project, compose) + ["config", "--format", "json"],
                      cwd=cwd, env=env, timeout=60, retain_output=False)
    if proc.returncode:
        raise RuntimeError("Compose configuration did not render")
    config = json.loads(proc.stdout)
    services = config.get("services", {})
    if any(service.get("ports") for service in services.values()):
        raise RuntimeError("approved trial Compose file publishes a port")
    networks = config.get("networks", {})
    if not networks or not all(item.get("internal") is True for item in networks.values()):
        raise RuntimeError("approved trial Compose network is not internal")
    if services.get("defensive", {}).get("network_mode") != "none":
        raise RuntimeError("defensive runner is not isolated with network_mode none")
    return {"rendered": True, "published_ports": False, "internal_network_names": sorted(networks),
            "defensive_network_mode": services["defensive"]["network_mode"], "passed": True}


def check_image(trial: dict, release: dict, image_ref: str) -> tuple[str, bool]:
    proc = run_logged(trial, ["docker", "image", "inspect", "--format", "{{.Id}}", image_ref], timeout=60)
    image_id = proc.stdout.strip()
    if proc.returncode or not trial["module"].image_matches_scanned_manifest(image_id, release["image"]):
        raise RuntimeError("loaded/running image identity does not match the approved OCI manifest")
    return image_id, True


def app_container(trial: dict, project: str, compose: Path, cwd: Path,
                  env: dict[str, str] | None) -> tuple[str, str]:
    prefix = compose_prefix(project, compose)
    proc = run_logged(trial, prefix + ["ps", "-q", "app"], cwd=cwd, env=env, timeout=60)
    container = proc.stdout.strip()
    if proc.returncode or not container:
        raise RuntimeError("staged app container is not present")
    inspect = run_logged(trial, ["docker", "container", "inspect", "--format", "{{.Image}}", container], timeout=60)
    return container, inspect.stdout.strip()


def health_check(trial: dict, spec: dict, project: str, compose: Path, cwd: Path,
                 env: dict[str, str] | None) -> dict:
    prefix = compose_prefix(project, compose) + ["exec", "-T", "app"]
    if spec["app"] == "express":
        code = "fetch('http://127.0.0.1:3000/health').then(async r => { const body=await r.json(); console.log(JSON.stringify({status:r.status,ready:body.ready})); if(!r.ok||body.ready!==true) process.exit(1); }).catch(e => { console.error(String(e)); process.exit(1); })"
        argv = prefix + ["node", "-e", code]
    else:
        code = "import json,urllib.request; r=urllib.request.Request('http://127.0.0.1:8000/healthz',headers={'Host':'web'}); x=urllib.request.urlopen(r,timeout=3); body=json.load(x); print(json.dumps({'status':x.status,'postgres_ready':body.get('postgres_ready')})); assert body.get('postgres_ready') is True"
        argv = prefix + ["python", "-B", "-c", code]
    proc = run_logged(trial, argv, cwd=cwd, env=env, timeout=60)
    if proc.returncode:
        raise RuntimeError(f"{spec['app']} health check failed: {summarize_output(proc.stderr)}")
    return {"exit_code": proc.returncode, "output": summarize_output(proc.stdout).strip(), "passed": True}


def run_ptbac(trial: dict) -> dict:
    spec, release = trial["spec"], trial["release"]
    secret = trial.setdefault("fixture_secret", secrets.token_urlsafe(32))
    environment = {"PURPLE_FIXTURE_AUTH_MATERIAL": secret}
    if spec["app"] == "django":
        environment.update({"DB_HOST": "db", "DB_PASSWORD": trial["compose_env"]["DB_PASSWORD"]})
        script = DJANGO_SCRIPT
        script_path = BASE / "test-harness/django_pt_bac.py"
        argv = ["docker", "run", "--rm", "--network", "none", "-i", "--env", "DB_HOST",
                "--env", "DB_PASSWORD", "--env", "PURPLE_FIXTURE_AUTH_MATERIAL", "--entrypoint", "python",
                release["image"]["reference"], "-B", "-"]
    else:
        script = EXPRESS_SCRIPT
        script_path = BASE / "test-harness/express_pt_bac.mjs"
        argv = ["docker", "run", "--rm", "--network", "none", "-i", "--env",
                "PURPLE_FIXTURE_AUTH_MATERIAL", "--entrypoint", "node", release["image"]["reference"],
                "--input-type=module", "-"]
    script_path.parent.mkdir(parents=True, exist_ok=True)
    if script_path.exists() and script_path.read_text(encoding="utf-8") != script:
        raise RuntimeError("saved PT-BAC-001 script changed")
    script_path.write_text(script, encoding="utf-8", newline="\n")
    test_started = now()
    started = time.perf_counter()
    proc = run_logged(trial, argv, env=environment, timeout=180, stdin=script)
    elapsed = round(time.perf_counter() - started, 4)
    try:
        output = json.loads([line for line in proc.stdout.splitlines() if line.strip()][-1])
    except (IndexError, json.JSONDecodeError) as error:
        raise RuntimeError("independent PT-BAC-001 runner returned no JSON result") from error
    expected = {"alice_own": 200, "alice_other": 403, "bob_own": 200, "bob_other": 403}
    passed = (proc.returncode == 0 and output.get("finding_id") == "PT-BAC-001"
              and output.get("passed") is True and output.get("results") == expected)
    script_sha = digest(script_path)
    record = {"schema_version": "capstone-manual-independent-finding-retest/v1",
              "started_at_utc": test_started, "elapsed_seconds": elapsed, "project": spec["project"],
              "finding_id": "PT-BAC-001", "passed": passed, "exit_code": proc.returncode,
              "running_image_id": trial["manifest"], "expected_manifest": trial["manifest"],
              "script_path": str(script_path.relative_to(ROOT)), "script_sha256": script_sha,
              "pt_bac_script_sha256": script_sha, "runner_network_mode": "none",
              "test_identity": "synthetic fixture principals Alice and Bob", "results": output.get("results"),
              "pt_bac_output": output, "raw_output": summarize_output(proc.stdout),
              "fixture_secret_stored": False}
    if not passed:
        raise RuntimeError("independent PT-BAC-001 did not pass against the approved image")
    write_json(trial["dir"] / "pt-bac-001-retest.json", record)
    return record


def test_image_from_compose(compose: Path) -> str | None:
    in_defensive = False
    for line in compose.read_text(encoding="utf-8").splitlines():
        if line == "  defensive:":
            in_defensive = True
        elif in_defensive and line.startswith("    image:"):
            return line.split(":", 1)[1].strip().strip("\"'")
        elif in_defensive and line.startswith("  ") and not line.startswith("    "):
            break
    return None


def remove_test_image(trial: dict, image: str | None) -> bool:
    if not image:
        return True
    inspect = run_logged(trial, ["docker", "image", "inspect", "--format", "{{.Id}}", image], timeout=60)
    if inspect.returncode:
        return True
    rm = run_logged(trial, ["docker", "image", "rm", image], timeout=120)
    if rm.returncode:
        raise RuntimeError("temporary Django defensive test image could not be removed")
    return run_logged(trial, ["docker", "image", "inspect", "--format", "{{.Id}}", image], timeout=60).returncode != 0


def owner_approval(spec: dict, release: dict) -> dict:
    recorded = now()
    return {"schema_version": "secure-ci-promotion-approval/v1", "decision": "approve", "simulation": False,
            "approved_by": "Owner; explicit Codex approval bound to the saved request SHA-256",
            "approved_at_utc": recorded, "approval_recorded_at_utc": recorded,
            "approval_request_sha256": REQUEST_SHA, "project": spec["project"],
            "case": spec["case"], "method": spec["method"],
            "approved_scope": "exactly one isolated local Compose project; no published ports; internal network; no external GitHub or registry action",
            "repository_id": release["repository_id"], "source_revision": release["source_revision"],
            "release_digest": release["release_digest"],
            "image_manifest_digest": release["image"]["manifest_digest"]}


def finding_state(trial: dict) -> tuple[Path, str]:
    spec, release = trial["spec"], trial["release"]
    state_path = trial["dir"] / "finding-state.json"
    if spec["app"] == "express":
        source = EXPRESS_OPEN_STATE
        state = json.loads(source.read_text(encoding="utf-8"))
        if len(state.get("findings", {})) != 1:
            raise RuntimeError("Express trial clone must contain only the real CVE finding")
        key, finding = next(iter(state["findings"].items()))
        if finding.get("advisory_id") != "CVE-2025-60876" or finding.get("status") != "open":
            raise RuntimeError("Express trial state is not the approved open real-finding control")
        trial["finding_state_source_sha256"] = digest(source)
        trial["finding_state_source"] = str(source.relative_to(ROOT))
        trial["finding_id"] = key
    else:
        bom = json.loads(Path(trial["image"]["sbom_path"]).read_text(encoding="utf-8"))
        component = next((row for row in bom.get("components", []) if row.get("name") and row.get("version")), None)
        if component is None:
            raise RuntimeError("Django SBOM has no component for its synthetic control")
        key = "CAPSTONE-SYNTHETIC-DJANGO-COMPARISON-PT-BAC-001"
        old_manifest = "sha256:" + "0" * 64
        old_deployment = hashlib.sha256((release["repository_id"] + "|synthetic-before-replacement").encode()).hexdigest()
        state = {"schema_version": "capstone-sbom-finding-state/v1",
                 "deployments": {old_deployment: {"release_digest": "0" * 64,
                    "image_manifest_digest": old_manifest, "sbom_sha256": "0" * 64}},
                 "findings": {key: {"finding_id": key, "status": "open", "deployment_id": old_deployment,
                    "repository_id": release["repository_id"], "source_revision": "synthetic-comparison-control",
                    "release_digest": "0" * 64, "image_manifest_digest": old_manifest,
                    "advisory_id": "CAPSTONE-SYNTHETIC-DJANGO-COMPARISON-PT-BAC-001",
                    "severity": "Medium", "components": [{"name": component["name"],
                    "version": component["version"], "purl": component.get("purl"),
                    "type": component.get("type"), "fix_versions": []}],
                    "first_seen_utc": now(), "last_seen_utc": now(),
                    "first_source": "synthetic_comparison_control", "last_source": "synthetic_comparison_control",
                    "observations": 1}}}
        trial["finding_id"] = key
        trial["finding_state_source"] = "generated comparison-only synthetic test state"
        trial["finding_state_source_sha256"] = None
        trial["finding_state_is_synthetic"] = True
    write_json(state_path, state)
    trial["finding_state_before"] = json.loads(state_path.read_text(encoding="utf-8"))
    state_sha = digest(state_path)
    trial["finding_state_before_sha256"] = state_sha
    return state_path, state_sha


def monitor_case(trial: dict) -> dict:
    spec, release, directory = trial["spec"], trial["release"], trial["dir"]
    state_path, state_sha = finding_state(trial)
    scan_path, closure_path = directory / "replacement-grype-scan.json", directory / "closure.json"
    common = [sys.executable, str(ROOT / "scripts/sbom_monitor.py"), "close",
              "--state", str(state_path), "--finding-id", trial["finding_id"],
              "--release", str(directory / "release-record.json"),
              "--approval", str(directory / "owner-approval.json"),
              "--staging", str(directory / "staging-record.json"),
              "--sbom", str(trial["image"]["sbom_path"]), "--scan-output", str(scan_path),
              "--output", str(closure_path), "--grype", str(GRYPE)]
    if spec["case"] == "missing_retest":
        proc = run_logged(trial, common, timeout=1800)
        after_sha = digest(state_path)
        try:
            payload = json.loads([line for line in proc.stdout.splitlines() if line.strip()][-1])
        except (IndexError, json.JSONDecodeError):
            payload = {}
        passed = (proc.returncode == 1 and "independent PT-BAC-001 retest is required" in payload.get("reason", "")
                  and after_sha == state_sha and not scan_path.exists() and not closure_path.exists())
        evidence = {"schema_version": "capstone-missing-retest-compose-trial/v1",
                    "expected": "hold before scan; preserve isolated open state",
                    "observed": payload, "state_before_sha256": state_sha, "state_after_sha256": after_sha,
                    "finding_status_after": "open", "scan_created": scan_path.exists(),
                    "closure_created": closure_path.exists(), "retest_was_run_but_withheld": True,
                    "withheld_retest_sha256": digest(directory / "pt-bac-001-retest.json"),
                    "exit_code": proc.returncode, "passed": passed}
        write_json(directory / "missing-retest-result.json", evidence)
        if not passed:
            raise RuntimeError("missing-retest workflow did not hold before scan or preserve state")
        return evidence
    proc = run_logged(trial, common + ["--retest", str(directory / "pt-bac-001-retest.json")], timeout=2400)
    try:
        result = json.loads([line for line in proc.stdout.splitlines() if line.strip()][-1])
        scan = json.loads(scan_path.read_text(encoding="utf-8"))
        after = json.loads(state_path.read_text(encoding="utf-8"))
    except (IndexError, json.JSONDecodeError, OSError) as error:
        raise RuntimeError("passing-retest close did not produce valid scan and closure evidence") from error
    before = trial["finding_state_before"]
    expected_advisory = "CVE-2025-60876" if spec["app"] == "express" else "CAPSTONE-SYNTHETIC-DJANGO-COMPARISON-PT-BAC-001"
    finding = after["findings"][trial["finding_id"]]
    changed = [key for key in before["findings"] if before["findings"][key] != after["findings"].get(key)]
    scan_passed = (scan.get("source") == "grype" and scan.get("result") == "passed"
                   and scan.get("scanner", {}).get("version") == release["tools"]["grype"]
                   and scan.get("advisory_database", {}).get("valid") is True
                   and scan.get("advisory_database", {}).get("age_hours", 999) <= 168
                   and not any(match.get("advisory_id") == expected_advisory for match in scan.get("matches", [])))
    if spec["app"] == "express":
        scan_passed = scan_passed and scan.get("match_count") == 0
    passed = (proc.returncode == 0 and result.get("result") == "closed" and finding.get("status") == "closed"
              and changed == [trial["finding_id"]] and scan_passed
              and digest(directory / "pt-bac-001-retest.json") == finding.get("closure_retest_sha256"))
    evidence = {"schema_version": "capstone-passing-retest-compose-trial/v1",
                "expected": "fresh pinned Grype scan and exact-image independent retest close only the intended isolated finding",
                "observed": result, "finding_id": trial["finding_id"], "advisory_id": expected_advisory,
                "finding_status_after": finding.get("status"), "finding_state_before_sha256": state_sha,
                "finding_state_after_sha256": digest(state_path), "changed_findings": changed,
                "scan": {"path": scan_path.name, "sha256": digest(scan_path), "source": scan.get("source"),
                         "scanner": scan.get("scanner"), "database": scan.get("advisory_database"),
                         "match_count": scan.get("match_count"), "target_advisory_absent": scan_passed},
                "closure": {"path": closure_path.name, "sha256": digest(closure_path) if closure_path.exists() else None},
                "passed": passed}
    write_json(directory / "passing-retest-result.json", evidence)
    if not passed:
        raise RuntimeError("fresh pinned Grype scan and isolated finding closure did not meet the expected result")
    return evidence


def create_manual_staging_record(trial: dict, compose: Path, image_id: str) -> dict:
    release, spec = trial["release"], trial["spec"]
    record = {"schema_version": "secure-ci-staging/v1", "repository_id": release["repository_id"],
              "source_revision": release["source_revision"], "release_digest": release["release_digest"],
              "image_manifest_digest": release["image"]["manifest_digest"],
              "expected_image_manifest_digest": release["image"]["manifest_digest"],
              "running_image_manifest_digest": image_id, "health_check": "passed", "defensive_test": "passed",
              "project": spec["project"], "compose_sha256": digest(compose), "state": "running",
              "method": "manual", "ports_published": False, "internal_network": True}
    if spec["app"] == "django":
        record.update({"test_mode": "django-client", "test_harness": release["test_harness"],
                       "test_runner_image_removed": trial["test_runner_image_removed"],
                       "fixture_compose_sha256": digest(trial["runner_root"] / "compose.yaml")})
    write_json(trial["dir"] / "staging-record.json", record)
    return record


def prepare_trial(spec: dict, images: dict) -> dict:
    image = images[spec["image_key"]]
    release_path = ROOT / image["release_record"]
    release = json.loads(release_path.read_text(encoding="utf-8"))
    return {"spec": spec, "image": image, "release": release, "archive": Path(image["archive_path"]),
            "dir": new_attempt(spec["project"]), "module": None, "runner_root": None, "commands": [],
            "manifest": release["image"]["manifest_digest"], "compose_env": None,
            "test_runner_image_removed": True}


def integrated_stage(trial: dict, inject_failure: bool) -> dict:
    spec, release, directory = trial["spec"], trial["release"], trial["dir"]
    root, module, runner_sha = prepare_runner(spec, trial["image"], inject_failure)
    trial["runner_root"], trial["module"], trial["runner_sha256"] = root, module, runner_sha
    policy = module.read_policy()
    module.validate_approval(release, json.loads((directory / "owner-approval.json").read_text(encoding="utf-8")))
    if spec["app"] == "django":
        trial["compose_env"] = module.security_ci.django_fixture_environment(policy)
    compose = directory / "staging.compose.yaml"
    trial["compose"] = compose
    trial["resource_preflight"] = check_empty(trial, spec["project"], "pre-stage")
    if digest(trial["archive"]) != trial["image"]["archive_sha256"]:
        raise RuntimeError("exact approved OCI archive changed before integrated stage")
    os.link(trial["archive"], directory / "candidate.oci.tar")
    stage_start = time.perf_counter()
    commands_original = runner_logged(trial, module, spec["project"], isolate_by_wrapper=not inject_failure)
    had_project_env = "CAPSTONE_TEST_COMPOSE_PROJECT" in os.environ
    previous_project_env = os.environ.get("CAPSTONE_TEST_COMPOSE_PROJECT")
    if inject_failure:
        os.environ["CAPSTONE_TEST_COMPOSE_PROJECT"] = spec["project"]
    try:
        try:
            result = module.stage(directory / "release-record.json", directory / "owner-approval.json", directory)
            if inject_failure:
                raise RuntimeError("failure-injected integrated stage unexpectedly passed")
            stage_record = json.loads((directory / "staging-record.json").read_text(encoding="utf-8"))
            if stage_record.get("project") != spec["project"]:
                stage_record["project"] = spec["project"]
                write_json(directory / "staging-record.json", stage_record)
            trial["stage_result"], trial["stage_record"] = result, stage_record
            trial["stage_decision_seconds"] = round(time.perf_counter() - stage_start, 4)
            return {"stage_passed": True, "stage_record": stage_record}
        except RuntimeError as error:
            if not inject_failure or "staging verification failed" not in str(error):
                raise
            if not compose.is_file() or "entrypoint:" not in compose.read_text(encoding="utf-8"):
                raise RuntimeError("failure-injection Compose entrypoint was not applied") from error
            defensive = [x for x in trial["commands"] if "defensive" in x["argv"] and "run" in x["argv"]]
            if not defensive or defensive[-1]["exit_code"] == 0:
                raise RuntimeError("integrated failure injection did not fail the defensive service") from error
            trial["stage_decision_seconds"] = round(time.perf_counter() - stage_start, 4)
            trial["stage_error"] = str(error)
            return {"stage_passed": False, "expected_hold": True, "reason": str(error)}
    finally:
        module.command = commands_original
        if had_project_env:
            os.environ["CAPSTONE_TEST_COMPOSE_PROJECT"] = previous_project_env or ""
        else:
            os.environ.pop("CAPSTONE_TEST_COMPOSE_PROJECT", None)
        (directory / "candidate.oci.tar").unlink(missing_ok=True)


def manual_stage(trial: dict, inject_failure: bool) -> dict:
    spec, release, directory = trial["spec"], trial["release"], trial["dir"]
    root, module, runner_sha = prepare_runner(spec, trial["image"], inject_failure)
    trial["runner_root"], trial["module"], trial["runner_sha256"] = root, module, runner_sha
    policy = module.read_policy()
    module.validate_approval(release, json.loads((directory / "owner-approval.json").read_text(encoding="utf-8")))
    if spec["app"] == "django":
        trial["compose_env"] = module.security_ci.django_fixture_environment(policy)
    test_image = f"purple-secure-ci/django-test:comparison-{secrets.token_hex(6)}" if spec["app"] == "django" else None
    trial["test_image"] = test_image
    stage_start = time.perf_counter()
    compose = module.stage_compose(release, trial["archive"], directory, test_image)
    trial["compose"] = compose
    trial["compose_config"] = compose_config(trial, spec["project"], compose, root, trial["compose_env"])
    run_logged(trial, compose_prefix(spec["project"], compose) + ["config", "--quiet"],
               cwd=root, env=trial["compose_env"], timeout=60)
    trial["resource_preflight"] = check_empty(trial, spec["project"], "pre-stage")
    if digest(trial["archive"]) != trial["image"]["archive_sha256"]:
        raise RuntimeError("exact approved OCI archive changed before manual load")
    loaded = run_logged(trial, ["docker", "load", "--input", str(trial["archive"])], timeout=600)
    if loaded.returncode:
        raise RuntimeError("manual exact OCI archive load failed")
    image_id, _ = check_image(trial, release, release["image"]["reference"])
    trial["loaded_image_id"] = image_id
    prefix = compose_prefix(spec["project"], compose)
    up = run_logged(trial, prefix + ["up", "-d", "--wait", "app"], cwd=root,
                    env=trial["compose_env"], timeout=600)
    trial["compose_started"] = True
    if up.returncode:
        raise RuntimeError("manual Compose app/database did not become healthy")
    container, running_id = app_container(trial, spec["project"], compose, root, trial["compose_env"])
    if not module.image_matches_scanned_manifest(running_id, release["image"]):
        raise RuntimeError("manual running app image does not match the approved manifest")
    trial["running_container_id"], trial["running_image_id"] = container, running_id
    trial["health"] = health_check(trial, spec, spec["project"], compose, root, trial["compose_env"])
    argv = prefix + ["run"]
    if spec["app"] == "django":
        argv.append("--build")
    argv += ["--rm", "-T", "--no-deps", "defensive"]
    if spec["case"] == "failed_defensive_test":
        trial["retest"] = run_ptbac(trial)
    defensive = run_logged(trial, argv, cwd=root, env=trial["compose_env"], timeout=900)
    trial["defensive_returncode"] = defensive.returncode
    trial["test_runner_image_removed"] = remove_test_image(trial, test_image)
    trial["stage_decision_seconds"] = round(time.perf_counter() - stage_start, 4)
    if spec["case"] == "failed_defensive_test":
        if defensive.returncode == 0:
            raise RuntimeError("failure-injected manual defensive service unexpectedly passed")
        trial["stage_result"] = {"stage_passed": False, "expected_hold": True,
                                 "defensive_exit_code": defensive.returncode}
    else:
        if defensive.returncode:
            raise RuntimeError("manual defensive service failed without an approved failure injection")
        image_id, _ = check_image(trial, release, release["image"]["reference"])
        _, running_id = app_container(trial, spec["project"], compose, root, trial["compose_env"])
        if not module.image_matches_scanned_manifest(running_id, release["image"]):
            raise RuntimeError("manual running image changed after defensive verification")
        trial["running_image_id"] = running_id
        trial["health"] = health_check(trial, spec, spec["project"], compose, root, trial["compose_env"])
        trial["loaded_image_id"] = image_id
        trial["stage_record"] = create_manual_staging_record(trial, compose, running_id)
        trial["stage_result"] = {"stage_passed": True, "defensive_exit_code": 0}
        trial["retest"] = run_ptbac(trial)
    return trial["stage_result"]


def teardown(trial: dict) -> dict:
    spec, compose, root = trial["spec"], trial.get("compose"), trial.get("runner_root")
    before = project_resources(trial, spec["project"])
    if any(before.values()) and compose and compose.exists():
        down = run_logged(trial, compose_prefix(spec["project"], compose) + ["down", "--volumes", "--remove-orphans"],
                          cwd=root or ROOT, env=trial.get("compose_env"), timeout=180)
        if down.returncode:
            raise RuntimeError("Compose teardown returned nonzero")
    test_image = trial.get("test_image") or (test_image_from_compose(compose) if compose and compose.exists() else None)
    test_removed = remove_test_image(trial, test_image)
    after = project_resources(trial, spec["project"])
    counts = {kind: len(values) for kind, values in after.items()}
    if any(counts.values()) or not test_removed:
        raise RuntimeError(f"teardown left resources or temporary test image: {counts}; image_removed={test_removed}")
    record = {"schema_version": "capstone-compose-trial-teardown/v1", "project": spec["project"],
              "remaining": counts, "temporary_test_image_removed": test_removed,
              "fixture_secrets_stored": False, "passed": True, "verified_at_utc": now()}
    write_json(trial["dir"] / "teardown-verification.json", record)
    return record


def run_one(spec: dict, images: dict) -> dict:
    if digest(REQUEST) != REQUEST_SHA or digest(PATCH) != PATCH_SHA:
        raise RuntimeError("approved request or failure-injection patch changed during the trial series")
    trial = prepare_trial(spec, images)
    directory, release = trial["dir"], trial["release"]
    sys.path.insert(0, str(TEMPLATE_CI))
    import secure_release as release_tools
    if digest(REQUEST) != REQUEST_SHA or digest(Path(trial["image"]["archive_path"])) != trial["image"]["archive_sha256"]:
        raise RuntimeError("approved request or OCI archive hash changed before staging")
    identity = release_tools.archive_identity(trial["archive"])
    if identity["manifest_digest"] != trial["manifest"] or identity["config_digest"] != release["image"]["config_digest"]:
        raise RuntimeError("approved archive manifest/config identity changed before staging")
    if release_tools.canonical_digest(release) != release["release_digest"]:
        raise RuntimeError("release record canonical digest is invalid")
    approval = owner_approval(spec, release)
    write_json(directory / "owner-approval.json", approval)
    (directory / "release-record.json").write_bytes((ROOT / trial["image"]["release_record"]).read_bytes())
    if digest(directory / "release-record.json") != trial["image"]["release_record_sha256"]:
        raise RuntimeError("trial release record copy changed")
    trial_json = {"schema_version": "capstone-approved-comparison-trial/v1",
                  "approval_request_sha256": REQUEST_SHA, "project": spec["project"],
                  "app": spec["app"], "method": spec["method"], "case": spec["case"],
                  "expected": spec["expected"], "release_digest": release["release_digest"],
                  "source_revision": release["source_revision"], "image_manifest_digest": trial["manifest"],
                  "archive_sha256": trial["image"]["archive_sha256"],
                  "release_record_sha256": trial["image"]["release_record_sha256"],
                  "owner_approval_sha256": digest(directory / "owner-approval.json"),
                  "approval_timestamp_semantics": "recorded receipt time; chat message timestamp is not exposed",
                  "started_at_utc": now(),
                  "timing_boundary": "after exact request/release/archive/image preflight and before integrated stage entry or manual Compose generation/load",
                  "failure_injection_patch_sha256": PATCH_SHA if spec["case"] == "failed_defensive_test" else None,
                  "fixture_secrets_stored": False}
    write_json(directory / "trial.json", trial_json)
    trial_start = time.perf_counter()
    error = None
    try:
        inject = spec["case"] == "failed_defensive_test"
        stage = integrated_stage(trial, inject) if spec["method"] == "integrated" else manual_stage(trial, inject)
        trial_json["runner_sha256"] = trial.get("runner_sha256")
        trial_json["source_runner_sha256"] = getattr(trial.get("module"), "capstone_source_runner_sha256", None)
        trial_json["failure_injection_patch_applied_to_temporary_runner"] = getattr(trial.get("module"), "capstone_failure_patch_applied", False)
        trial_json["compose_sha256"] = digest(trial["compose"]) if trial.get("compose") and trial["compose"].exists() else None
        trial_json["stage"] = stage
        if spec["case"] == "failed_defensive_test":
            if not stage.get("expected_hold") or not trial.get("retest", {}).get("passed"):
                raise RuntimeError("failed-defensive cell did not hold after successful image and PT-BAC checks")
            if spec["method"] == "manual":
                trial_json["running_image_id"] = trial.get("running_image_id")
                defensive_code = trial.get("defensive_returncode")
            else:
                defensive_event = next(x for x in reversed(trial["commands"])
                                       if "defensive" in x["argv"] and "run" in x["argv"])
                defensive_code = defensive_event["exit_code"]
                trial_json["running_image_id"] = trial.get("running_image_id")
            observed = {"case_passed": True, "decision": "held after controlled defensive failure",
                        "defensive_exit_code": defensive_code, "pt_bac_passed": True,
                        "closure_created": False, "finding_state_changed": False}
        else:
            if spec["method"] == "integrated":
                running_resources = project_resources(trial, spec["project"])
                running_counts = {kind: len(values) for kind, values in running_resources.items()}
                if not running_counts["containers"] or not running_counts["networks"]:
                    raise RuntimeError(f"integrated stage has no running project resources: {running_counts}")
                trial["post_stage_resources"] = running_counts
                container, image_id = app_container(trial, spec["project"], trial["compose"],
                                                    trial["runner_root"], trial["compose_env"])
                if not trial["module"].image_matches_scanned_manifest(image_id, release["image"]):
                    raise RuntimeError("integrated running image does not match the approved manifest")
                trial["running_container_id"], trial["running_image_id"] = container, image_id
                trial["health"] = health_check(trial, spec, spec["project"], trial["compose"],
                                               trial["runner_root"], trial["compose_env"])
                trial["retest"] = run_ptbac(trial)
            monitor = monitor_case(trial)
            trial_json["monitor"] = monitor
            observed = {"case_passed": True,
                        "decision": "held open before scan; state unchanged" if spec["case"] == "missing_retest"
                                    else "isolated finding closed after retest and fresh Grype scan",
                        "finding_id": trial.get("finding_id"), "pt_bac_passed": True,
                        "monitor_passed": monitor.get("passed") is True,
                        "synthetic_control": spec["app"] == "django"}
        if spec["method"] == "integrated" and trial.get("stage_record"):
            rollback = trial["module"].rollback(directory / "staging-record.json", directory)
            if rollback.get("result") != "clean_teardown":
                raise RuntimeError("integrated rollback did not report clean teardown")
            trial_json["integrated_rollback"] = rollback
        trial_json["observed"] = observed
        trial_json["health"] = trial.get("health", {"verified_by_integrated_runner": True})
        trial_json["running_container_id"] = trial.get("running_container_id")
        trial_json["running_image_id"] = trial.get("running_image_id")
        trial_json["post_stage_resources"] = trial.get("post_stage_resources")
        trial_json["pt_bac_retest_path"] = "pt-bac-001-retest.json"
        trial_json["pt_bac_retest_sha256"] = digest(directory / "pt-bac-001-retest.json")
        trial_json["pt_bac_script_sha256"] = json.loads((directory / "pt-bac-001-retest.json").read_text())["script_sha256"]
        trial_json["stage_decision_seconds"] = trial.get("stage_decision_seconds")
        trial_json["operator_actions"] = ([
            "Verify exact approved release, request, archive, policy and image bindings.",
            "Run the release-stage workflow in the unique disposable Compose project.",
            "Verify the exact running manifest and application health.",
            "Run the independent same-image PT-BAC-001 check with network mode none.",
            "Exercise the case-specific finding gate.",
            "Roll back and verify zero project containers, networks and volumes."
        ] if spec["method"] == "integrated" else [
            "Verify exact approved release, request, archive, policy and image bindings.",
            "Generate and render the isolated Compose configuration.",
            "Load the approved OCI archive and verify its image identity.",
            "Start the app and database without published ports.",
            "Verify running manifest and application health.",
            "Run the defensive Compose service.",
            "Run the independent same-image PT-BAC-001 check with network mode none.",
            "Exercise the case-specific finding gate.",
            "Tear down and verify zero project containers, networks and volumes."
        ])
    except Exception as exc:
        error = f"{type(exc).__name__}: {exc}"
        trial_json["error"] = error
        trial_json["observed"] = {"case_passed": False, "decision": "held or failed verification"}
    finally:
        try:
            trial["teardown"] = teardown(trial)
            trial_json["teardown"] = trial["teardown"]
        except Exception as exc:
            error = error or f"teardown {type(exc).__name__}: {exc}"
            trial_json["teardown_error"] = f"{type(exc).__name__}: {exc}"
        if trial.get("commands"):
            write_json(directory / "commands.json", {"schema_version": "capstone-trial-command-log/v1",
                      "commands": trial["commands"], "secrets_redacted": True})
        if trial.get("runner_root") and trial["runner_root"].exists():
            trial_json["runner_copy_removed"] = True
            shutil.rmtree(trial["runner_root"], ignore_errors=True)
    trial_json["completed_at_utc"] = now()
    trial_json["trial_seconds"] = round(time.perf_counter() - trial_start, 4)
    trial_json["fixture_secret_stored"] = False
    trial_json["passed"] = (error is None and trial_json.get("observed", {}).get("case_passed") is True
                            and trial_json.get("teardown", {}).get("passed") is True)
    write_json(directory / "trial-result.json", trial_json)
    return {"project": spec["project"], "app": spec["app"], "method": spec["method"],
            "case": spec["case"], "status": "passed" if trial_json["passed"] else "held",
            "decision": trial_json.get("observed", {}).get("decision"),
            "trial_result": str((directory / "trial-result.json").relative_to(ROOT)),
            "elapsed_seconds": trial_json["trial_seconds"], "error": error}


def main() -> int:
    if digest(REQUEST) != REQUEST_SHA or digest(PATCH) != PATCH_SHA:
        raise SystemExit("approved request or test-only patch hash changed")
    if not PREFLIGHT.is_file():
        raise SystemExit("release preflight evidence is missing")
    preflight = json.loads(PREFLIGHT.read_text(encoding="utf-8"))
    request = json.loads(REQUEST.read_text(encoding="utf-8"))
    if not preflight.get("passed") or preflight.get("approval_request_sha256") != REQUEST_SHA:
        raise SystemExit("approved release preflight did not pass")
    if len(request.get("projects", [])) != 12 or len({row["project"] for row in request["projects"]}) != 12:
        raise SystemExit("approved comparison request does not contain exactly 12 unique projects")
    if not GRYPE.is_file():
        raise SystemExit("pinned Grype 0.121.3 executable is missing")
    pinned = json.loads((BASE / "pinned-tools.json").read_text(encoding="utf-8"))
    if digest(GRYPE) != pinned["tools"]["grype"]["sha256"]:
        raise SystemExit("pinned Grype executable changed after installation verification")
    prior = json.loads(RESULTS.read_text(encoding="utf-8")) if RESULTS.exists() else {"trials": []}
    saved = {item["project"]: item for item in prior.get("trials", [])}
    for spec in request["projects"]:
        if saved.get(spec["project"], {}).get("status") == "passed":
            continue
        result = run_one(spec, preflight["images"])
        saved[spec["project"]] = result
        ordered = [saved[row["project"]] for row in request["projects"] if row["project"] in saved]
        counts = {name: sum(row["status"] == name for row in ordered) for name in ("passed", "held")}
        write_json(RESULTS, {"schema_version": "capstone-remaining-comparison-trials/v1",
                   "approval_request_sha256": REQUEST_SHA, "updated_at_utc": now(),
                   "counts": counts, "trials": ordered})
        print(json.dumps({"updated": result, "counts": counts}, sort_keys=True), flush=True)
    final = json.loads(RESULTS.read_text(encoding="utf-8"))
    return 0 if len(final.get("trials", [])) == 12 and final.get("counts", {}).get("held") == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
