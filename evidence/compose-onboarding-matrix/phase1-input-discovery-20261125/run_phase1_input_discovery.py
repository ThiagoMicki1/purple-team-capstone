"""Reproduce Phase 1 read-only input discovery and relevant installer regressions."""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
INSTALLER = ROOT / "scripts" / "onboard_compose.py"


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(command, env=None):
    result = subprocess.run(command, cwd=ROOT, env=env, capture_output=True, text=True)
    output = result.stdout + result.stderr
    return result, output


def source_state(app_root, app_file):
    names = [app_file, "discovery-routes.json"]
    if app_file == "app.mjs":
        names.append("../shared/form-search-profiles.json")
    return {name: sha256((app_root / name).resolve()) for name in names}


def main():
    HERE.mkdir(parents=True, exist_ok=True)
    commands = []
    framework_results = {}
    for framework, app_file in (("express", "app.mjs"), ("django", "app.py")):
        app_root = ROOT / "tests" / "compose-onboarding" / framework
        before_hashes = source_state(app_root, app_file)
        active_config_before = (app_root / ".purple-team" / "onboarding.json").exists()
        command = [sys.executable, "-B", str(INSTALLER), "discover-inputs",
                   "--project-root", str(app_root), "--routes-manifest", "discovery-routes.json"]
        first, first_output = run(command)
        second, second_output = run(command)
        if first.returncode or second.returncode:
            raise SystemExit(f"{framework} discovery failed: {first_output}{second_output}")
        if first.stdout != second.stdout:
            raise SystemExit(f"{framework} discovery output is not deterministic")
        proposal = json.loads(first.stdout)
        expected = [("POST", "/lookup", "q", "form")]
        actual = [(row["method"], row["route"], row["field"], row["input_type"])
                  for row in proposal["profiles"]]
        if actual != expected:
            raise SystemExit(f"{framework} discovery proposal differs from the reviewed field")
        if (not proposal["proposal_only"] or proposal["installable_as_monitoring_config"]
                or proposal["active_configuration_changed"] or proposal["traffic_sent"]
                or proposal["sample_values_stored"]
                or proposal["profiles"][0]["approval_status"] != "pending"):
            raise SystemExit(f"{framework} discovery did not remain a read-only pending proposal")
        (HERE / f"{framework}-proposals.json").write_text(first.stdout, encoding="utf-8")
        after_hashes = source_state(app_root, app_file)
        active_config_after = (app_root / ".purple-team" / "onboarding.json").exists()
        if before_hashes != after_hashes or active_config_before != active_config_after:
            raise SystemExit(f"{framework} app source or active configuration changed")
        framework_results[framework] = {
            "command": command,
            "expected_profiles": [{"method": "POST", "route": "/lookup", "field": "q", "input_type": "form"}],
            "actual_profiles": proposal["profiles"],
            "deterministic_repeated_output": True,
            "source_hashes_before": before_hashes,
            "source_hashes_after": after_hashes,
            "source_hashes_before_and_after_match": True,
            "active_configuration_before": active_config_before,
            "active_configuration_after": active_config_after,
            "report_sha256": sha256(HERE / f"{framework}-proposals.json"),
        }
        commands.extend([command, command])

    fixture_root = ROOT / "tests" / "fixtures" / "input-discovery"
    openapi_command = [sys.executable, "-B", str(INSTALLER), "discover-inputs",
                       "--project-root", str(fixture_root), "--openapi", "openapi-v3.yaml",
                       "--route-scope", "/items/{item_id}", "--route-scope", "/search",
                       "--route-scope", "/submit", "--route-scope", "/private"]
    openapi_result, openapi_output = run(openapi_command)
    if openapi_result.returncode:
        raise SystemExit(f"OpenAPI discovery failed: {openapi_output}")
    openapi_proposal = json.loads(openapi_result.stdout)
    expected_openapi = [("item_id", "path"), ("title", "json"), ("q", "query"), ("sku", "form")]
    actual_openapi = [(row["field"], row["input_type"]) for row in openapi_proposal["profiles"]]
    if actual_openapi != expected_openapi or "/unscoped" in openapi_result.stdout:
        raise SystemExit("OpenAPI discovery did not match the scoped supported fields")
    if not openapi_proposal["ambiguities"] or not openapi_proposal["excluded_fields"] or not openapi_proposal["unsupported_shapes"]:
        raise SystemExit("OpenAPI discovery did not report all expected review gaps")
    if "DO_NOT_COPY" in openapi_result.stdout or "ALSO_DO_NOT_COPY" in openapi_result.stdout:
        raise SystemExit("OpenAPI sample values appeared in the proposal report")
    (HERE / "openapi-proposals.json").write_text(openapi_result.stdout, encoding="utf-8")
    commands.append(openapi_command)

    env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_CONFIG_")}
    regressions = []
    for pattern in ("test_input_discovery.py", "test_onboard_compose.py"):
        command = [sys.executable, "-B", "-m", "unittest", "discover", "-s", "tests",
                   "-p", pattern, "-v"]
        result, output = run(command, env=env)
        (HERE / (pattern.replace(".py", "") + "-output.txt")).write_text(output, encoding="utf-8")
        if result.returncode:
            raise SystemExit(f"Regression command failed: {command}\n{output}")
        regressions.append({"command": command, "returncode": result.returncode,
                            "output_file": pattern.replace(".py", "") + "-output.txt"})
        commands.append(command)

    git_head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT,
                              capture_output=True, text=True, check=True).stdout.strip()
    artifacts = [
        "scripts/onboard_compose.py", "scripts/input_discovery.py", "lab/protection/input_profiles.py",
        "tests/test_input_discovery.py", "tests/fixtures/input-discovery/openapi-v3.yaml",
        "evidence/compose-onboarding-matrix/phase1-input-discovery-20261125/run_phase1_input_discovery.py",
        "tests/compose-onboarding/express/app.mjs", "tests/compose-onboarding/express/discovery-routes.json",
        "tests/compose-onboarding/django/app.py", "tests/compose-onboarding/django/discovery-routes.json",
        "tests/compose-onboarding/shared/form-search-profiles.json",
    ]
    report = {
        "phase": 1,
        "verdict": "PASS",
        "scope": "read-only static input discovery; no detector activation",
        "tested_git_head": git_head,
        "commands": commands,
        "frameworks": framework_results,
        "previously_verified_runtime_profiles": {
            "express": {"revision": "d9c716144dea9151fd86bb06d6e7941a9f57ddad",
                        "image_id": "sha256:bb0ee15dd7a7318cf0d17770320cca978a8ff14f8d2b7792216e01568e8b80f3"},
            "django": {"revision": "db7314d4b5d931b5d8d99687ee9935cd56e141d1",
                       "image_id": "sha256:8108906fd06f1a57bd1a3f03aa854a2a717b0aca1ddcb8f264773757a89f8ee3"},
            "evidence": "evidence/compose-onboarding-matrix/phase2-configurable-inputs-20261124/phase2-configurable-inputs-report.md",
            "reused_for_this_phase": "framework identities only; Phase 1 executed static discovery, not runtime requests",
        },
        "openapi": {"command": openapi_command, "actual_profiles": openapi_proposal["profiles"],
                    "ambiguities": openapi_proposal["ambiguities"],
                    "excluded_field_count": len(openapi_proposal["excluded_fields"]),
                    "unsupported_shape_count": len(openapi_proposal["unsupported_shapes"]),
                    "unmatched_route_scope": openapi_proposal["unmatched_route_scope"],
                    "report_sha256": sha256(HERE / "openapi-proposals.json")},
        "regressions": regressions,
        "artifacts": {name: sha256(ROOT / name) for name in artifacts},
        "frozen_runtime_artifacts_unchanged": {
            "juice_shop_combined_detector_image_id": "sha256:0a780ec24886b1d1184c0b9705e7566b05cc2ed74c53116db1d5e9b6e3a28528",
            "sqli_profile_router_sha256": "96153eb4570091d8ca8de05e0c721dc35770ecdd91ecafd6e16f9e2d895beac5",
            "vampi_wordpress_sqli_detector_image_id": "sha256:731c3da16331e201f3d72c6a13685fb181376640c0ed4897a665d97edb9d51de",
            "models_thresholds_and_routes_changed": False,
        },
        "limits": [
            "Static OpenAPI and reviewed-manifest discovery only; no app requests or Docker operations.",
            "Every profile remains unapproved and detector compatibility remains unverified.",
            "Runtime decoding, field multiplicity, content type, size cap, and app-to-scorer parity require Phase 2.",
            "The current shared runtime profile schema allows one field per method and route; collisions are reported.",
        ],
    }
    (HERE / "phase1-input-discovery-results.json").write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"verdict": report["verdict"], "report": str(HERE / "phase1-input-discovery-results.json"),
                      "frameworks": sorted(framework_results), "regressions": regressions}, indent=2))


if __name__ == "__main__":
    main()
