"""Explicit operator lifecycle for one approved, expiring recorder gate."""

import argparse
import hashlib
import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path


APPROVAL_ID = "DDOS-GATE-APPROVAL-2026-12-05-02"
APPROVED_CONFIG_SHA256 = "42e03292f8401e11983b1f3a8df16f4638e76780dd371b29e30789e733722c5f"
SERVICE_ID = "capstone-ddos-recorder"
ROUTE = "/ddos-recorder/targeted"
BUNDLE = Path(os.environ.get("PURPLE_TEAM_DDOS_BUNDLE", "/ddos"))
LATEST = Path(os.environ.get("PURPLE_TEAM_DDOS_LATEST_PATH", "/state/ddos-latest-decision.json"))
STATE = Path(os.environ.get("PURPLE_TEAM_DDOS_GATE_STATE", "/gate/active.json"))


def activate(approval_id):
    if approval_id != APPROVAL_ID:
        raise ValueError("The exact owner approval ID is required")
    frozen = json.loads((BUNDLE / "frozen.json").read_text(encoding="utf-8"))
    config_bytes = (BUNDLE / "config.json").read_bytes()
    config_sha256 = hashlib.sha256(config_bytes).hexdigest()
    config = json.loads(config_bytes)
    result = json.loads((BUNDLE / "final-results.json").read_text(encoding="utf-8"))
    try:
        latest = json.loads(LATEST.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise ValueError("A trusted current model decision is required") from error
    now = datetime.now(timezone.utc)
    if not isinstance(frozen, dict) or frozen.get("status") != "frozen_before_test_read":
        raise ValueError("A verified frozen model is required")
    if (not isinstance(latest, dict) or APPROVED_CONFIG_SHA256 != config_sha256
            or frozen.get("config_sha256") != config_sha256
            or latest.get("config_sha256") != config_sha256):
        raise ValueError("Approved, frozen-file, and trusted-decision configuration hashes must agree")
    if (result.get("model_gate_eligible_for_controlled_lab_alert") is not True
            or result.get("candidate") != frozen.get("candidate")
            or result.get("test_sha256") != frozen.get("data_sha256", {}).get("sealed_test")):
        raise ValueError("The frozen candidate did not pass its final lab gates")
    issued = datetime.fromisoformat(latest["timestamp"].replace("Z", "+00:00"))
    if (latest.get("service_id") != SERVICE_ID or latest.get("route") != ROUTE
            or latest.get("decision") != "alert"
            or latest.get("model_version") != frozen.get("candidate")
            or latest.get("model_sha256") != frozen.get("model_sha256")
            or latest.get("threshold") != config.get("model_cutoff")
            or issued.tzinfo is None or (now - issued.astimezone(timezone.utc)).total_seconds() > 60
            or (now - issued.astimezone(timezone.utc)).total_seconds() < -5):
        raise ValueError("A fresh trusted alert from the approved frozen model is required")
    if STATE.exists():
        existing = json.loads(STATE.read_text(encoding="utf-8"))
        if existing.get("mode") == "active" and datetime.fromisoformat(
                existing["expires_at"].replace("Z", "+00:00")) > datetime.now(timezone.utc):
            raise ValueError("A temporary DDoS gate is already active")
    active = {"mode": "active", "approval_id": approval_id,
              "service_id": SERVICE_ID, "method": "GET", "route": ROUTE,
              "model_sha256": frozen["model_sha256"], "config_sha256": config_sha256,
              "threshold": config["model_cutoff"],
              "activated_at": now.isoformat(), "expires_at": (now + timedelta(minutes=10)).isoformat(),
              "expiry_seconds": 600}
    temporary = STATE.with_suffix(".tmp")
    temporary.write_text(json.dumps(active, sort_keys=True) + "\n", encoding="utf-8")
    temporary.replace(STATE)
    return {"mode": "active", "approval_id": approval_id, "service_id": SERVICE_ID,
            "method": "GET", "route": ROUTE, "expiry_seconds": 600,
            "model_sha256": frozen["model_sha256"], "config_sha256": config_sha256,
            "threshold": config["model_cutoff"]}


def retire(approval_id):
    if approval_id != APPROVAL_ID:
        raise ValueError("The exact owner approval ID is required")
    if not STATE.exists():
        return {"mode": "monitor", "retired": False}
    active = json.loads(STATE.read_text(encoding="utf-8"))
    if active.get("approval_id") != approval_id:
        raise ValueError("The active gate does not match this approval")
    retired = {"mode": "retired", "approval_id": approval_id,
               "retired_at": datetime.now(timezone.utc).isoformat()}
    temporary = STATE.with_suffix(".tmp")
    temporary.write_text(json.dumps(retired, sort_keys=True) + "\n", encoding="utf-8")
    temporary.replace(STATE)
    return {"mode": "monitor", "retired": True, "approval_id": approval_id}


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("operation", choices=("activate", "retire", "status"))
    parser.add_argument("--approval-id")
    args = parser.parse_args()
    if args.operation == "activate":
        result = activate(args.approval_id)
    elif args.operation == "retire":
        result = retire(args.approval_id)
    else:
        result = json.loads(STATE.read_text(encoding="utf-8")) if STATE.exists() else {"mode": "monitor"}
    print(json.dumps(result, sort_keys=True))
