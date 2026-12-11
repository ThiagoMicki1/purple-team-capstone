"""Trusted model loading and incident operations shared by both lab entry points."""

import json
import os
from importlib.metadata import version
from pathlib import Path

from offline_detector import Detector, sha256


FROZEN_SHA = "4dccb2db1743236d66ca7e191840c63bf04ad69fe87a1301a1f64443607bc137"
APP_ID = os.environ.get("PURPLE_TEAM_APP_ID", "capstone-juice-shop")
ENVIRONMENT = os.environ.get("PURPLE_TEAM_ENVIRONMENT", "isolated-lab")
RESPONSE = {
    "acknowledge": ("open", "acknowledged", "Operator accepted the alert."),
    "investigate": ("acknowledged", "investigated", "Reviewed the redacted incident evidence."),
    "document": ("investigated", "documented", "Recorded the investigation in the lab."),
    "close": ("documented", "closed", "Closed the lab incident."),
}


def load_detector():
    frozen_path, bundle = Path("/frozen.json"), Path("/bundle")
    if sha256(frozen_path) != FROZEN_SHA:
        raise ValueError("Frozen manifest digest mismatch")
    manifest = json.loads(frozen_path.read_text(encoding="utf-8"))
    frozen = manifest["candidates"][manifest["selected_organization"]]
    if (sha256(bundle / "contract.json") != frozen["contract_sha256"]
            or sha256(Path("/runtime/offline_detector.py")) != manifest["code_sha256"]["offline_detector.py"]):
        raise ValueError("Frozen detector contract or code digest mismatch")
    detector = Detector(bundle)
    contract = detector.contract
    runtime = {name: version(name) for name in contract["runtime_versions"]}
    if contract["model_version"] != frozen["model_version"] or contract["runtime_versions"] != runtime:
        raise ValueError("Frozen detector version mismatch")
    return detector, frozen


def save_json(path, data):
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(data, sort_keys=True) + "\n", encoding="utf-8")
    temporary.replace(path)


def advance_incident(incident, command, transitions=RESPONSE):
    expected, next_status, note = transitions[command]
    if incident["status"] != expected:
        raise ValueError(f"Cannot {command} incident from {incident['status']}")
    incident["status"] = next_status
    incident["history"].append({"action": command, "note": note})
