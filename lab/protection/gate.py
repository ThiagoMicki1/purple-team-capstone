"""Operate the two approved rules in the disposable recorder lab."""

import fcntl
import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from urllib.request import urlopen

from checks import finding_state
from demo import FINDINGS, decide, simulated
from runtime import APP_ID, ENVIRONMENT, save_json


STATE = Path("/gate-state")
PENDING = STATE / "release-pending.json"
ROUTES = {f"/purple-fixtures/{route}": route for route in FINDINGS}
FINDING_ROUTES = {FINDINGS[alias][0]: route for route, alias in ROUTES.items()}
APP_FINDINGS = {
    "PT-PATH-TRAVERSAL-001": {"category": "path_traversal", "route": "/ftp/:file", "operation": "file.read"},
    "PT-BAC-001": {"category": "broken_access_control", "route": "/rest/basket/:id", "operation": "basket.read"},
}
FINDING_ROUTES.update({finding: details["route"] for finding, details in APP_FINDINGS.items()})
RULE_VERSION = "fixture-gate-v1"
APP_RULE_VERSION = "juice-shop-policy-v1"
APP_APPROVAL = "owner-approved-phase2-lab"
APP_CHECKOUT = "8f2e5ba71bd43d8cf03fb6a7f1e642a34e8bc497"
APP_REPORT_SHA = "6287f3c7efa3944e412eec8ba30aee97ce2e5835768b29f3ab3a6329da47eb1a"
APP_REPORT = Path("/retests/phase2.json")
SECURE_CI_RETEST_DIR = Path("/retests/secure-ci")
APPROVED = Path("/checks/approved-revisions.json")
APPROVAL = "owner-approved-phase-4-lab"
CHECKOUT = "56b352c5efc49a0973f750bd691622e4b4098bf8"
REPORT_SHA = "22df14a5ee199c150002852953c9732d5c6895ab956e70230a1902616e2b6420"
PREVIOUS = {
    "PT-SQLI-001": "63922f8fbd484c86231519b576012a4424777b06077989dee67424ad67d12aac",
    "PT-XSS-001": "13f8dd600787a4c458bd4eaf8be989d3ce99d5f4eb84529c47e8b6dcd2c1fceb",
}
SIGNALS = {"learned", "benign", "eligible", "uncertain", "unsupported", "ineligible", "other-family"}
RELEASES = ("previous", "sql-fixed", "both-fixed")


def marker(finding, mode):
    return STATE / f"{finding}.{mode}"


def mode(finding):
    return next((item for item in ("active", "retired", "manual") if marker(finding, item).is_file()), "ids")


def evaluate(route, scored, enforce):
    alias = ROUTES[route]
    finding, family = FINDINGS[alias]
    active = enforce and mode(finding) == "active"
    control = marker(finding, "signal.json")
    stimulus = json.loads(control.read_text()) if control.is_file() else "learned"
    other = "xss" if family == "sqli" else "sqli"
    signal = {
        "learned": {**scored, "source": "offline_model",
                    "eligible": bool(scored.get("flags", {}).get(family))},
        "benign": simulated(),
        "eligible": simulated(family, .99),
        "uncertain": simulated(family, .50),
        "unsupported": simulated("unsupported", .99),
        "ineligible": simulated(family, .99, eligible=False),
        "other-family": simulated(other, .99),
    }[stimulus]
    outcome = decide({"findings": {finding: {"gate_enabled": active, "mode": "gate" if active else "ids",
                                               "ids_response": False}}}, alias, signal)
    classification = []
    if outcome["alert"]:
        fields = signal["flags"] if stimulus == "learned" else signal["scores"]
        classification = [name for name, value in fields.items() if value]
    return {"finding_id": finding, "classification": classification, "rule_version": RULE_VERSION,
            "source": "offline_model" if stimulus == "learned" else "controlled_lab",
            "reason": outcome["reason"],
            "disposition": "forwarded" if outcome["forward"] else "blocked"}


def running_app():
    try:
        with urlopen("http://app:3000/__purple_revision", timeout=1) as response:
            current = json.loads(response.read(2048))
        if (not isinstance(current, dict) or not isinstance(current.get("source_revision"), str)
                or not re.fullmatch(r"[0-9a-f]{40}", current["source_revision"])
                or not isinstance(current.get("image_id"), str)
                or not re.fullmatch(r"sha256:[0-9a-f]{64}", current["image_id"])):
            raise ValueError("Invalid running app attestation")
        return current
    except (OSError, ValueError, KeyError, TypeError) as error:
        raise ValueError("Running app revision unavailable") from error



def secure_ci_release_digest(release):
    payload = {key: value for key, value in release.items() if key != "release_digest"}
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(encoded).hexdigest()


def trusted_secure_ci_retest(finding):
    root = SECURE_CI_RETEST_DIR
    paths = {
        "report": root / "retest.json",
        "index": root / "index.json",
        "release": root / "release-record.json",
        "staging": root / "staging-record.json",
        "promotion": root / "promotion-approval.json",
        "test": root / "retest.mjs",
    }
    try:
        raw = {name: path.read_bytes() for name, path in paths.items()}
        values = {name: json.loads(content) for name, content in raw.items() if name != "test"}
    except (OSError, json.JSONDecodeError) as error:
        raise ValueError("Missing or invalid secure CI retest evidence") from error

    index, report = values["index"], values["report"]
    release, staging, approval = values["release"], values["staging"], values["promotion"]
    hashes = {name: hashlib.sha256(content).hexdigest() for name, content in raw.items()}
    if (index.get("schema_version") != "secure-ci-finding-retest-index/v1"
            or index.get("report_sha256") != hashes["report"]
            or index.get("release_record_sha256") != hashes["release"]
            or index.get("staging_record_sha256") != hashes["staging"]
            or index.get("promotion_approval_sha256") != hashes["promotion"]
            or index.get("test_script_sha256") != hashes["test"]):
        raise ValueError("Secure CI retest evidence digest mismatch")

    candidate = APP_FINDINGS[finding]
    image = release.get("image", {})
    if (release.get("schema_version") != "secure-ci-release/v1" or release.get("decision") != "eligible"
            or release.get("release_digest") != secure_ci_release_digest(release)
            or approval.get("schema_version") != "secure-ci-promotion-approval/v1"
            or approval.get("decision") != "approve" or approval.get("simulation") is not False
            or not approval.get("approved_by") or not approval.get("approved_at_utc")
            or any(approval.get(key) != release.get(key)
                   for key in ("repository_id", "source_revision", "release_digest"))
            or approval.get("image_manifest_digest") != image.get("manifest_digest")):
        raise ValueError("Secure CI release approval is invalid")

    if (staging.get("schema_version") != "secure-ci-staging/v1" or staging.get("state") != "running"
            or staging.get("repository_id") != release.get("repository_id")
            or staging.get("source_revision") != release.get("source_revision")
            or staging.get("release_digest") != release.get("release_digest")
            or staging.get("image_manifest_digest") != image.get("manifest_digest")
            or staging.get("expected_image_manifest_digest") != image.get("manifest_digest")
            or staging.get("running_image_manifest_digest") != image.get("manifest_digest")
            or staging.get("health_check") != "passed" or staging.get("defensive_test") != "passed"):
        raise ValueError("Secure CI staging does not match the approved release")

    expected_results = {"alice_own": 200, "alice_other": 403, "bob_own": 200, "bob_other": 403}
    if (report.get("schema_version") != "secure-ci-finding-retest/v1"
            or report.get("finding_id") != finding or report.get("app_id") != APP_ID
            or report.get("environment") != ENVIRONMENT or report.get("source_revision") != release.get("source_revision")
            or report.get("repository_id") != release.get("repository_id")
            or report.get("release_digest") != release.get("release_digest")
            or report.get("release_record_sha256") != hashes["release"]
            or report.get("staging_record_sha256") != hashes["staging"]
            or report.get("promotion_approval_sha256") != hashes["promotion"]
            or report.get("image_manifest_digest") != image.get("manifest_digest")
            or report.get("image_config_digest") != image.get("config_digest")
            or report.get("archive_sha256") != image.get("archive_sha256")
            or report.get("staged_image_manifest_digest") != staging.get("running_image_manifest_digest")
            or report.get("retest_container_image_id") != image.get("manifest_digest")
            or report.get("image_identity_verified") is not True
            or report.get("test_script_sha256") != hashes["test"]
            or report.get("category") != candidate["category"] or report.get("route") != candidate["route"]
            or report.get("operation") != candidate["operation"]
            or report.get("test_identity") != "synthetic principals alice and bob"
            or report.get("results") != expected_results or report.get("passed") is not True
            or report.get("gate_mode") != "manual" or report.get("independent_of_gate") is not True):
        raise ValueError("Secure CI retest does not verify the approved finding on the running image")
    return {"source_revision": release["source_revision"], "image_id": image["manifest_digest"],
            "release_digest": release["release_digest"], "report_sha256": hashes["report"]}

def trusted_app_retest(finding, evidence):
    if evidence == "secure-ci":
        return trusted_secure_ci_retest(finding)
    if evidence != "phase2" or not APP_REPORT.is_file():
        raise ValueError("Missing Phase 2 retest evidence")
    content = APP_REPORT.read_bytes()
    if hashlib.sha256(content).hexdigest() != APP_REPORT_SHA:
        raise ValueError("Untrusted or stale Phase 2 retest evidence")
    report = json.loads(content)
    candidate = APP_FINDINGS[finding]
    retest = next((row for row in report.get("findings", []) if row.get("finding_id") == finding), None)
    running = running_app()
    if (report.get("app_id") != APP_ID or report.get("environment") != ENVIRONMENT
            or report.get("source_revision") != APP_CHECKOUT or report.get("passed") is not True
            or report.get("proxy_blocking") is not False or retest is None or retest.get("passed") is not True
            or retest.get("category") != candidate["category"] or retest.get("route") != candidate["route"]
            or retest.get("operation") != candidate["operation"] or retest.get("gate_mode") != "manual"
            or report.get("gate_modes", {}).get(finding) != "manual"
            or running["source_revision"] != report.get("source_revision")
            or running["image_id"] != report.get("image_id")):
        raise ValueError("Retest does not verify the running app fix")
    return {"source_revision": running["source_revision"], "image_id": running["image_id"]}


def running_release():
    try:
        with urlopen("http://fixture-release:8000/revision", timeout=1) as response:
            current = json.loads(response.read(4096))
        if current["release"] not in RELEASES or set(current["fixtures"]) != set(PREVIOUS):
            raise ValueError("Invalid release telemetry")
        return current
    except (OSError, ValueError, KeyError, TypeError) as error:
        raise ValueError("Running revision unavailable") from error


def trusted_retest(finding, evidence):
    if PENDING.is_file():
        raise ValueError("Release is pending")
    if evidence not in ("push", "pr", "stale", "missing"):
        raise ValueError("Unknown retest evidence label")
    path = Path("/retests") / f"{evidence}.json"
    if not path.is_file():
        raise ValueError("Missing retest evidence")
    content = path.read_text(encoding="utf-8-sig")
    if hashlib.sha256(content.encode()).hexdigest() != REPORT_SHA:
        raise ValueError("Untrusted or stale retest evidence")
    report = json.loads(content)
    approved = json.loads(APPROVED.read_text())[finding]
    retest = next((row for row in report["fixtures"] if row["finding_id"] == finding), None)
    if (report.get("revision") != CHECKOUT or report.get("passed") is not True
            or report.get("proxy_blocking") is not False or finding_state(finding, approved, retest) != "verified"):
        raise ValueError("Retest does not verify the approved fix with blocking disabled")
    if running_release()["fixtures"][finding] != approved:
        raise ValueError("Approved fix is not the running revision")
    return approved


def audit(action, finding, previous, **details):
    category = APP_FINDINGS[finding]["category"] if finding in APP_FINDINGS else next(
        family for ident, family in FINDINGS.values() if ident == finding)
    entry = {"time": datetime.now(timezone.utc).isoformat(), "action": action, "app_id": APP_ID,
             "environment": ENVIRONMENT, "route": FINDING_ROUTES.get(finding), "category": category,
             "rule_version": APP_RULE_VERSION if finding in APP_FINDINGS else RULE_VERSION,
             "finding_id": finding, "previous": previous,
             "mode": mode(finding), **details}
    with (STATE / "audit.jsonl").open("a", encoding="utf-8") as log:
        log.write(json.dumps(entry, sort_keys=True) + "\n")
    print(json.dumps(entry))


def operate(action, args):
    with (STATE / "operator.lock").open("a") as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        if action == "status" and not args:
            print(json.dumps({finding: mode(finding) for finding in (*PREVIOUS, *APP_FINDINGS)}))
            return
        if action == "running" and not args:
            print(json.dumps(running_release()["fixtures"]))
            return
        if action == "app-running" and not args:
            print(json.dumps(running_app()))
            return
        if action == "audit" and not args:
            print((STATE / "audit.jsonl").read_text(), end="")
            return
        if action == "prepare-release" and len(args) == 1 and args[0] in RELEASES:
            if PENDING.is_file() and json.loads(PENDING.read_text()) != args[0]:
                raise ValueError("Another release is pending")
            save_json(PENDING, args[0])
            for finding in PREVIOUS:
                if mode(finding) == "retired":
                    marker(finding, "retired").replace(marker(finding, "active"))
                    audit(action, finding, "retired", approval=APPROVAL, release=args[0])
            return
        if action == "finish-release" and not args:
            if not PENDING.is_file() or running_release()["release"] != json.loads(PENDING.read_text()):
                raise ValueError("Prepared release is not running")
            PENDING.unlink()
            return
        if not args or args[0] not in (*PREVIOUS, *APP_FINDINGS):
            raise ValueError("Expected a supported finding ID")
        finding, *values = args
        previous = mode(finding)
        details = {}
        try:
            if finding in APP_FINDINGS:
                if action == "enable" and values == [APP_APPROVAL] and previous in ("ids", "manual"):
                    if previous == "manual":
                        marker(finding, "manual").replace(marker(finding, "active"))
                    else:
                        marker(finding, "active").touch()
                    details["approval"] = APP_APPROVAL
                elif action == "retire" and values in (["phase2"], ["secure-ci"]) and previous == "active":
                    details.update(trusted_app_retest(finding, values[0]))
                    details["checkout"] = APP_CHECKOUT if values[0] == "phase2" else details["source_revision"]
                    marker(finding, "active").replace(marker(finding, "retired"))
                elif action == "monitor" and not values and previous in ("active", "retired"):
                    marker(finding, previous).replace(marker(finding, "manual"))
                    details["approval"] = APP_APPROVAL
                else:
                    raise ValueError("Unsupported operation for this approval or mode")
            elif action == "enable" and values == [APPROVAL] and previous in ("ids", "manual"):
                if running_release()["fixtures"][finding] != PREVIOUS[finding]:
                    raise ValueError("Enabling requires a known unresolved recorder revision")
                if previous == "manual":
                    marker(finding, previous).replace(marker(finding, "active"))
                else:
                    marker(finding, "active").touch()
                details["approval"] = APPROVAL
            elif action == "signal" and len(values) == 1 and values[0] in SIGNALS:
                save_json(marker(finding, "signal.json"), values[0])
                details["signal"] = values[0]
            elif action == "retire" and len(values) == 1 and previous == "active":
                details["fixture_revision"] = trusted_retest(finding, values[0])
                details["checkout"] = CHECKOUT
                marker(finding, "active").replace(marker(finding, "retired"))
            elif action == "monitor" and not values and previous in ("active", "retired"):
                marker(finding, previous).replace(marker(finding, "manual"))
                details["approval"] = APPROVAL
            else:
                raise ValueError("Unsupported operation for this approval or mode")
        except ValueError as error:
            audit(action, finding, previous, rejected=str(error))
            raise
        audit(action, finding, previous, **details)
