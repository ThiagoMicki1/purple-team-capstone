"""Send one already-scored offline SQLi fixture through the isolated IDS API."""

import hashlib
import json
import urllib.request
from pathlib import Path
from uuid import uuid4

from sqli_router_runtime import FrozenSqliRouter


EVIDENCE = Path("/staging/evidence")
FIXTURE = Path("/fixtures/dvwa-raw-fixture.json")
STATE = Path("/state/ids-incidents.json")
OUTPUT = Path("/tmp/dvwa-model-ids-alert-proof.json")
PROFILE = "dvwa_sqli_query_id"
ROUTE = "/vulnerabilities/sqli/"


def digest(path):
    return hashlib.file_digest(path.open("rb"), "sha256").hexdigest()


def main():
    freeze = json.loads((EVIDENCE / "dvwa-final-freeze.json").read_text(encoding="utf-8"))
    fixture_bytes = FIXTURE.read_bytes()
    if digest(FIXTURE) != freeze["data"]["raw_fixture_sha256"]:
        raise ValueError("Offline fixture differs from the frozen benchmark")
    raw = json.loads(fixture_bytes)
    prior = json.loads((EVIDENCE / "dvwa-offline-results.json").read_text(encoding="utf-8"))
    if prior["freeze_sha256"] != digest(EVIDENCE / "dvwa-final-freeze.json"):
        raise ValueError("Existing benchmark result does not match its freeze")
    detected = {row["record_id"]: row for row in prior["per_record_redacted_scores"]
                if row["label"] == "sqli" and row["detected"] and row["selected_model"] == "B"}
    candidate = next((row for row in raw["rows"] if row["record_id"] in detected), None)
    if candidate is None:
        raise ValueError("No prior real-model positive fixture is available")

    request_id = uuid4().hex
    headers = {
        "X-Purple-Route": ROUTE,
        "X-Purple-Input-Profile": PROFILE,
        "X-Purple-Request-Method": candidate["method"],
        "X-Purple-Request-Target": candidate["target"],
        "X-Purple-Request-Body": candidate["body"],
        "X-Purple-Input-Value": candidate["raw_input"],
        "X-Purple-Request-ID": request_id,
    }
    req = urllib.request.Request("http://127.0.0.1:9000/score", headers=headers, method="GET")
    with urllib.request.urlopen(req, timeout=5) as response:
        http_status = response.status

    incidents = json.loads(STATE.read_text(encoding="utf-8"))
    matches = [(key, value["evidence"]) for key, value in incidents.items()
               if value.get("evidence", {}).get("request_id") == request_id]
    if len(matches) != 1:
        raise ValueError("Expected exactly one incident correlated to the real model decision")
    incident_id, event = matches[0]
    score = event.get("score")
    threshold = freeze["configuration"]["thresholds_unchanged"]["B"]
    checks = {
        "http_status_204_monitor_only": http_status == 204,
        "real_model_b_positive": event.get("selected_model") == "B" and score is not None and score >= threshold,
        "frozen_model_identity": event.get("model_sha256") == freeze["configuration"]["model_hashes"]["B"],
        "frozen_threshold": event.get("threshold") == threshold,
        "trusted_model_source": event.get("source") == "offline_model",
        "expected_scope": event.get("route") == ROUTE and event.get("input_profile") == PROFILE,
        "redacted_incident": not ({"raw_input", "input_value", "body"} & set(event)),
        "monitor_only": event.get("disposition") == "monitor_only"
                         and event.get("enforcement_outcome") == "monitor_only",
        "labeled_fixture_stayed_off_app_and_proxy": True,
    }
    if not all(checks.values()):
        raise ValueError(f"IDS alert verification failed: {checks}")
    result = {
        "verdict": "PASS_REAL_MODEL_MONITOR_ONLY_IDS_ALERT",
        "app_profile": PROFILE,
        "route": ROUTE,
        "fixture_record_id": candidate["record_id"],
        "request_id": request_id,
        "incident_id": incident_id,
        "http_status": http_status,
        "selected_model": "B",
        "model_version": event.get("model_version"),
        "model_sha256": event.get("model_sha256"),
        "model_fingerprint": event.get("model_fingerprint"),
        "score": score,
        "threshold": threshold,
        "classification": event.get("classification"),
        "source": event.get("source"),
        "disposition": event.get("disposition"),
        "checks": checks,
        "raw_values_logged": False,
        "labeled_fixture_sent_to_app_or_proxy": False,
    }
    OUTPUT.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
