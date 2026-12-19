"""Small disposable adapter for the Juice Shop findings and local retest proof."""

import fcntl
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path


STATE = Path(os.environ.get("PURPLE_GATE_STATE", "/gate-state"))
PHASE2 = Path(os.environ.get("PURPLE_GATE_PHASE2", "/phase3/phase2"))
RELEASE = Path(os.environ.get("PURPLE_GATE_RELEASE", "/phase3/release.json"))
FINDINGS = {
    "/rest/user/login": ("JS-LOGIN-SQLI-001", "sqli"),
    "/rest/products/search": ("JS-SEARCH-XSS-001", "xss"),
}
ROUTES = set(FINDINGS)


def marker(finding, state):
    return STATE / f"{finding}.{state}"


def mode(finding):
    return next((state for state in ("active", "retired") if marker(finding, state).is_file()), "ids")


def write_json(path, value):
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(value, sort_keys=True) + "\n", encoding="utf-8")
    temporary.replace(path)


def audit(action, finding, previous, **details):
    entry = {"time": datetime.now(timezone.utc).isoformat(), "action": action,
             "finding_id": finding, "previous": previous, "mode": mode(finding), **details}
    with (STATE / "audit.jsonl").open("a", encoding="utf-8") as log:
        log.write(json.dumps(entry, sort_keys=True) + "\n")
    print(json.dumps(entry, sort_keys=True))


def evaluate(route, _scored, enforce):
    finding, family = FINDINGS[route]
    signal_file = marker(finding, "signal.json")
    signal = json.loads(signal_file.read_text(encoding="utf-8")) if signal_file.is_file() else "benign"
    if signal not in ("eligible", "benign"):
        raise ValueError("Unsupported controlled signal")
    alert = signal == "eligible"
    blocked = alert and enforce and mode(finding) == "active"
    return {
        "finding_id": finding,
        "classification": [family] if alert else [],
        "source": "controlled_lab",
        "reason": "simulated_gate_block" if blocked else "simulated_ids_alert" if alert else "controlled_benign",
        "disposition": "blocked" if blocked else "forwarded",
    }


def verified_release(finding):
    release = json.loads(RELEASE.read_text(encoding="utf-8"))
    local = json.loads((PHASE2 / "local-check.json").read_text(encoding="utf-8"))
    retest = json.loads((PHASE2 / "defensive-retest.json").read_text(encoding="utf-8"))
    row = next((item for item in retest["source_findings"] if item["finding_id"] == finding), None)
    source_sha = retest["tested_app_source_revision"]
    image_id = release.get("running_image_id")
    if (release.get("host_verified") is not True
            or release.get("app_source_revision") != source_sha
            or release.get("image_revision_label") != source_sha
            or image_id != local.get("expected_image_id")
            or image_id != local.get("running_image_id")
            or local.get("passed") is not True
            or local.get("image_id_verified") is not True
            or local.get("proxy_access") is not True
            or local.get("http_status") != 200
            or local.get("teardown") is not True
            or retest.get("server_build", {}).get("exit_code") != 0
            or retest.get("image_build", {}).get("image_id") != image_id
            or retest.get("image_build", {}).get("source_revision_matches_label") is not True
            or row is None
            or row.get("after", {}).get("exit_code") != 0):
        raise ValueError("Host image or Phase 2 retest evidence does not verify this release")
    return source_sha, image_id


def operate(action, args):
    STATE.mkdir(parents=True, exist_ok=True)
    with (STATE / "operator.lock").open("a") as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        if action == "status" and not args:
            print(json.dumps({finding: mode(finding) for finding, _ in FINDINGS.values()}, sort_keys=True))
            return
        if action == "audit" and not args:
            path = STATE / "audit.jsonl"
            print(path.read_text(encoding="utf-8") if path.exists() else "", end="")
            return
        if len(args) < 1:
            raise ValueError("Expected a finding ID")
        finding, *values = args
        known = {item[0] for item in FINDINGS.values()}
        if finding not in known:
            raise ValueError("Unknown Juice Shop finding")
        previous = mode(finding)
        details = {}
        if action == "arm" and not values and previous in ("ids", "retired"):
            marker(finding, "retired").unlink(missing_ok=True)
            marker(finding, "active").touch()
        elif action == "pr-pass" and not values and previous == "active":
            report = json.loads((PHASE2 / "defensive-retest.json").read_text(encoding="utf-8"))
            row = next(item for item in report["source_findings"] if item["finding_id"] == finding)
            if (report.get("server_build", {}).get("exit_code") != 0
                    or report.get("image_build", {}).get("source_revision_matches_label") is not True
                    or row.get("after", {}).get("exit_code") != 0):
                raise ValueError("Local Phase 2 regression evidence did not pass")
            details.update(control="simulated_pr_pass", evidence="local Phase 2 regression only")
        elif action == "signal" and len(values) == 1 and values[0] in ("eligible", "benign"):
            write_json(marker(finding, "signal.json"), values[0])
            details["signal"] = values[0]
        elif action == "retire" and not values and previous == "active":
            source_sha, image_id = verified_release(finding)
            marker(finding, "active").replace(marker(finding, "retired"))
            details.update(tested_source_revision=source_sha, running_image_id=image_id)
        else:
            raise ValueError("Unsupported operation for the current finding state")
        audit(action, finding, previous, **details)


if __name__ == "__main__":
    try:
        operate(sys.argv[1], sys.argv[2:])
    except (KeyError, OSError, ValueError, TypeError) as error:
        sys.exit(str(error))
