"""Phase 3 Juice Shop gate proof; uses only mounted hosted evidence and lab state."""

import fcntl
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path


STATE = Path("/gate-state")
RETESTS = Path("/juice-retests")
FINDINGS = {
    "JS-LOGIN-SQLI-001": ("/api/Products", "sqli"),
    "JS-SEARCH-XSS-001": ("/rest/products/search", "xss"),
}
ROUTES = {route: finding for finding, (route, _family) in FINDINGS.items()}
SIGNALS = {"benign", "eligible", "uncertain", "ineligible", "model"}


def active(finding):
    return STATE / f"{finding}.active"


def mode(finding):
    return "gate" if active(finding).is_file() else "ids"


def audit(action, finding=None, previous=None, **details):
    row = {"time": datetime.now(timezone.utc).isoformat(), "action": action,
           "finding_id": finding, "previous": previous,
           "mode": mode(finding) if finding else None, **details}
    with (STATE / "juice-audit.jsonl").open("a", encoding="utf-8") as log:
        log.write(json.dumps(row, sort_keys=True) + "\n")
    print(json.dumps(row, sort_keys=True))


def read_candidate(name):
    if name not in {"push", "pr", "failed", "stale", "wrong-revision"}:
        raise ValueError("Unknown retest evidence label")
    report_path = RETESTS / "reports" / f"{name}.json"
    context_path = RETESTS / "contexts" / f"{name}.json"
    report_bytes = report_path.read_bytes()
    return json.loads(report_bytes), json.loads(context_path.read_text()), hashlib.sha256(report_bytes).hexdigest()


def trusted_retest(finding, evidence):
    report, context, report_sha = read_candidate(evidence)
    approved = json.loads((RETESTS / "approved.json").read_text())
    runtime = json.loads((RETESTS / "runtime.json").read_text())
    if context.get("event") != "push" or context.get("conclusion") != "success":
        raise ValueError("Retest is not from a successful push")
    if (context.get("run_id") != approved["run_id"]
            or context.get("head_sha") != approved["checkout_sha"]
            or report_sha != approved["report_sha256"]
            or report.get("checkout_sha") != approved["checkout_sha"]):
        raise ValueError("Retest is stale, untrusted, or for another revision")
    if (report.get("blocking_enabled") is not False
            or report.get("python_check") != "success"
            or report.get("defensive_checks", {}).get("dependencies") != "success"
            or report.get("defensive_checks", {}).get("JS-LOGIN-SQLI-001", {}).get("outcome") != "success"
            or report.get("defensive_checks", {}).get("JS-SEARCH-XSS-001", {}).get("outcome") != "success"):
        raise ValueError("Both defensive checks must pass with blocking disabled")
    image = report.get("image_build", {})
    lab_step = report.get("isolated_onboarding", {})
    lab = lab_step.get("report", {})
    expected_image = approved["image_id"]
    if (image.get("outcome") != "success" or image.get("expected_image_id") != expected_image
            or image.get("archive_outcome") != "success"
            or image.get("archive_sha256") != approved["image_archive_sha256"]
            or lab_step.get("step_outcome") != "success" or lab.get("passed") is not True
            or lab.get("isolated_startup") is not True
            or lab.get("http_status") != 200 or lab.get("proxy_access") is not True
            or lab.get("teardown") is not True or lab.get("image_id_verified") is not True
            or lab.get("revision") != approved["checkout_sha"]
            or lab.get("expected_image_id") != expected_image
            or lab.get("running_image_id") != expected_image):
        raise ValueError("Hosted image, proxy health, or teardown evidence did not verify")
    if (runtime.get("run_id") != approved["run_id"]
            or runtime.get("checkout_sha") != approved["checkout_sha"]
            or not runtime.get("engine_image_id")
            or runtime.get("container_image_id") != runtime.get("engine_image_id")
            or runtime.get("image_config_sha256") != expected_image
            or runtime.get("revision_label") != approved["checkout_sha"]
            or runtime.get("rootfs_diff_ids_match") is not True
            or runtime.get("image_archive_sha256") != approved["image_archive_sha256"]):
        raise ValueError("The exact hosted image content is not running")
    return {"checkout_sha": approved["checkout_sha"], "image_id": expected_image,
            "report_sha256": report_sha, "engine_image_id": runtime["engine_image_id"]}


def evaluate(route, scored, enforce):
    finding = ROUTES[route]
    family = FINDINGS[finding][1]
    signal_path = STATE / f"{finding}.signal.json"
    signal = json.loads(signal_path.read_text()) if signal_path.is_file() else "benign"
    if signal not in SIGNALS:
        raise ValueError("Invalid controlled detector decision")
    if signal == "model":
        flags = scored["flags"]
        classification = [name for name, value in flags.items() if value]
        eligible = flags.get(family) is True
        blocked = bool(enforce and mode(finding) == "gate" and eligible)
        reason = ("eligible_high_confidence" if blocked else "eligible_but_not_enforced" if eligible
                  else "other_family_only" if classification else "below_threshold")
        return {"finding_id": finding, "classification": classification,
                "source": "offline_model", "model_decision": scored, "reason": reason,
                "disposition": "blocked" if blocked else "forwarded"}
    alerted = signal != "benign"
    blocked = bool(enforce and mode(finding) == "gate" and signal == "eligible")
    return {"finding_id": finding, "classification": [family] if alerted else [],
            "source": "controlled_lab", "reason": "simulated_gate_block" if blocked else signal,
            "disposition": "blocked" if blocked else "forwarded"}


def verify_negative():
    before = {finding: mode(finding) for finding in FINDINGS}
    results = []
    for evidence in ("pr", "failed", "stale", "wrong-revision"):
        try:
            trusted_retest("JS-LOGIN-SQLI-001", evidence)
        except (OSError, KeyError, TypeError, ValueError) as error:
            result = {"evidence": evidence, "rejected": True, "reason": str(error)}
        else:
            raise AssertionError(f"Invalid {evidence} evidence was trusted")
        if {finding: mode(finding) for finding in FINDINGS} != before:
            raise AssertionError(f"{evidence} evidence changed gate state")
        results.append(result)
    print(json.dumps({"before": before, "after": before, "results": results}, indent=2))


def operate(action, args):
    with (STATE / "juice-operator.lock").open("a") as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        if action == "initialize" and not args:
            for finding in FINDINGS:
                active(finding).touch(exist_ok=True)
            print(json.dumps({finding: mode(finding) for finding in FINDINGS}, sort_keys=True))
            return
        if action == "status" and not args:
            print(json.dumps({finding: mode(finding) for finding in FINDINGS}, sort_keys=True))
            return
        if action == "verify-negative" and not args:
            verify_negative()
            return
        if action == "audit" and not args:
            print((STATE / "juice-audit.jsonl").read_text(), end="")
            return
        if action == "signal" and len(args) == 2 and args[0] in FINDINGS and args[1] in SIGNALS:
            path = STATE / f"{args[0]}.signal.json"
            path.write_text(json.dumps(args[1]) + "\n", encoding="utf-8")
            audit(action, args[0], mode(args[0]), signal=args[1])
            return
        if action == "retire" and len(args) == 2 and args[0] in FINDINGS and mode(args[0]) == "gate":
            if (STATE / "rollback-pending.json").exists():
                raise ValueError("Rollback is pending")
            details = trusted_retest(args[0], args[1])
            active(args[0]).unlink()
            (STATE / f"{args[0]}.ids").touch()
            audit(action, args[0], "gate", evidence=args[1], **details)
            return
        if action == "prepare-rollback" and not args:
            if (STATE / "rollback-pending.json").exists():
                raise ValueError("Rollback is already pending")
            (STATE / "rollback-pending.json").write_text("{}\n", encoding="utf-8")
            for finding in FINDINGS:
                ids = STATE / f"{finding}.ids"
                if ids.exists():
                    ids.unlink()
                    active(finding).touch()
                    audit(action, finding, "ids", reason="re-arm before image rollback")
            return
        if action == "finish-rollback" and not args:
            pending = STATE / "rollback-pending.json"
            if not pending.exists():
                raise ValueError("Rollback is not pending")
            runtime = json.loads((RETESTS / "runtime.json").read_text())
            approved = json.loads((RETESTS / "approved.json").read_text())
            if runtime.get("image_config_sha256") == approved["image_id"]:
                raise ValueError("Rollback image is still running")
            if any(mode(finding) != "gate" for finding in FINDINGS):
                raise ValueError("Rollback did not re-arm every Juice Shop finding")
            pending.unlink()
            audit(action, reason="older image running; gates remain active",
                  image_id=runtime.get("engine_image_id"), image_config_sha256=runtime.get("image_config_sha256"))
            return
        raise ValueError("Unsupported Juice Shop gate operation")
