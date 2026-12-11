"""Score the predeclared inert fixtures and sign redacted local gate controls."""

import hashlib
import json
import os
import secrets
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4


PROJECT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT / "scripts"))
sys.path.insert(0, str(PROJECT / "lab" / "cmdi_lfi_acceptance"))

import freeze_cmdi_lfi
from offline_cmdi_lfi_detector import Detector, request_text, sha256
from train_detectors import write_json
from trust import (CONTRACT_SHA256, FINDINGS, MANIFEST_SHA256, MODEL_VERSION, PROFILE_ID,
                   THRESHOLDS, canonical, sign)


LOCAL = Path(os.environ["LOCALAPPDATA"]) / "CapstoneCmdiLfiExtension"
BUNDLE = LOCAL / "models" / "frozen-v2" / "separate"
FIXTURES = LOCAL / "gate-fixtures" / "phase4-predeclared"
SELECTION = PROJECT / "evidence" / "cmdi-lfi-extension" / "phase-4-fixture-selection.json"
DECISION_REPORT = PROJECT / "evidence" / "cmdi-lfi-extension" / "phase-4-fixture-decisions.json"
EXPECTED_PRIVATE_SHA = "bd723c02ff91c3108e3305b6a35ce7a2413716c1efe5f701e44301d16fe1c49f"


def input_sha(request):
    return hashlib.sha256(request_text(request).encode("utf-8")).hexdigest()


def main():
    freeze_cmdi_lfi.verify_frozen()
    root = subprocess.run(["git", "rev-parse", "--show-toplevel"], cwd=PROJECT,
                          check=True, capture_output=True, text=True).stdout.strip()
    revision = subprocess.run(["git", "rev-parse", "HEAD"], cwd=PROJECT,
                              check=True, capture_output=True, text=True).stdout.strip()
    if Path(root).resolve() != PROJECT or len(revision) != 40:
        raise ValueError("Unexpected Git root or revision")
    private_path = FIXTURES / "inputs.json"
    if sha256(private_path) != EXPECTED_PRIVATE_SHA:
        raise ValueError("Predeclared local fixture digest mismatch")
    inputs = json.loads(private_path.read_text(encoding="utf-8"))
    selection = json.loads(SELECTION.read_text(encoding="utf-8"))
    prior = json.loads(DECISION_REPORT.read_text(encoding="utf-8"))
    detector = Detector(BUNDLE)
    if (detector.contract["model_version"] != MODEL_VERSION
            or sha256(BUNDLE / "contract.json") != CONTRACT_SHA256
            or sha256(LOCAL / "models" / "frozen-v2" / "freeze-manifest.json") != MANIFEST_SHA256):
        raise ValueError("Frozen bundle differs from the reviewed model")

    run_id = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S") + "-" + secrets.token_hex(3)
    control_dir = LOCAL / "gate-control" / f"phase5-{run_id}"
    decisions_dir = control_dir / "decisions"
    decisions_dir.mkdir(parents=True, exist_ok=False)
    secret = secrets.token_bytes(32)
    (control_dir / "secret").write_text(secret.hex() + "\n", encoding="ascii")
    report = {"schema_version": 1, "run_id": run_id, "source_revision": revision,
              "model_version": MODEL_VERSION, "profile_id": PROFILE_ID,
              "model_manifest_sha256": MANIFEST_SHA256,
              "model_contract_sha256": CONTRACT_SHA256,
              "private_control_dir": control_dir.as_posix(),
              "secret_sha256": hashlib.sha256(secret).hexdigest(), "decisions": {}}

    benign_request = inputs["benign"]
    for alias, finding in FINDINGS.items():
        fixture_key = finding["family"]
        for stimulus, key in (("eligible", alias), ("benign", "benign")):
            actual_key = fixture_key if stimulus == "eligible" else key
            request = inputs[actual_key]
            fingerprint = input_sha(request)
            if fingerprint != selection["fixtures"][actual_key]["input_sha256"]:
                raise ValueError("Fixture input changed after predeclaration")
            scored = detector.score(request)
            old = prior["decisions"][actual_key]
            if scored["scores"] != old["scores"] or scored["flags"] != old["flags"]:
                raise ValueError("Frozen fixture decision differs from Phase 4 evidence")
            family = finding["family"]
            event = {
                "schema_version": 1, "stimulus": stimulus,
                "finding_id": finding["finding_id"], "family": family,
                "app_route": finding["app_route"], "operation": finding["operation"],
                "rule_version": finding["rule_version"], "profile_id": PROFILE_ID,
                "app_id": "capstone-cmdi-lfi-extension", "environment": "isolated-recorder-lab",
                "source_revision": revision, "model_version": MODEL_VERSION,
                "model_manifest_sha256": MANIFEST_SHA256,
                "model_contract_sha256": CONTRACT_SHA256,
                "input_sha256": fingerprint, "threshold": THRESHOLDS[family],
                "score": scored["scores"][family], "scores": scored["scores"],
                "flags": scored["flags"], "timestamp": datetime.now(timezone.utc).isoformat(),
                "correlation_id": uuid4().hex,
            }
            envelope = {"event": event, "signature": sign(event, secret)}
            path = decisions_dir / alias / f"{stimulus}.json"
            path.parent.mkdir(parents=True, exist_ok=True)
            write_json(path, envelope)
            report["decisions"].setdefault(alias, {})[stimulus] = {
                "finding_id": finding["finding_id"], "input_sha256": fingerprint,
                "profile_id": PROFILE_ID, "model_version": MODEL_VERSION,
                "score": event["score"], "threshold": event["threshold"],
                "flag": event["flags"][family], "flags": event["flags"],
                "envelope_sha256": sha256(path),
            }
    evidence = PROJECT / "evidence" / "cmdi-lfi-extension" / f"phase-5-control-preparation-{run_id}.json"
    write_json(evidence, report)
    print(json.dumps({"control_directory": control_dir.as_posix(), "evidence": str(evidence),
                      "source_revision": revision, "model_version": MODEL_VERSION,
                      "decisions": report["decisions"]}, indent=2))


if __name__ == "__main__":
    main()
