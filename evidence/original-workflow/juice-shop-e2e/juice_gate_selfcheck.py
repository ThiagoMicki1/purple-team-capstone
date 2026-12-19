"""Exercise the Juice Shop gate evidence rules with inert report fixtures."""

import contextlib
import hashlib
import importlib.util
import io
import json
import sys
import tempfile
import types
from pathlib import Path


fcntl = types.ModuleType("fcntl")
fcntl.LOCK_EX = 1
fcntl.flock = lambda *_args: None
sys.modules["fcntl"] = fcntl
spec = importlib.util.spec_from_file_location("juice_gate", Path(__file__).with_name("juice_gate.py"))
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)


with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    gate.STATE = root / "state"
    gate.RETESTS = root / "retests"
    gate.STATE.mkdir()
    (gate.RETESTS / "reports").mkdir(parents=True)
    (gate.RETESTS / "contexts").mkdir()
    revision, image_id, archive_sha = "a" * 40, "sha256:" + "1" * 64, "b" * 64
    report = {
        "checkout_sha": revision,
        "blocking_enabled": False,
        "python_check": "success",
        "defensive_checks": {"dependencies": "success",
                             "JS-LOGIN-SQLI-001": {"outcome": "success"},
                             "JS-SEARCH-XSS-001": {"outcome": "success"}},
        "image_build": {"outcome": "success", "expected_image_id": image_id,
                        "archive_outcome": "success", "archive_sha256": archive_sha},
        "isolated_onboarding": {"step_outcome": "success", "report": {
            "passed": True, "isolated_startup": True, "http_status": 200,
            "proxy_access": True, "teardown": True, "image_id_verified": True,
            "revision": revision, "expected_image_id": image_id,
            "running_image_id": image_id}},
    }
    raw = (json.dumps(report, sort_keys=True, separators=(",", ":")) + "\n").encode()
    approved = {"run_id": "101", "checkout_sha": revision,
                "report_sha256": hashlib.sha256(raw).hexdigest(),
                "image_archive_sha256": archive_sha, "image_id": image_id}
    runtime = {"run_id": "101", "checkout_sha": revision,
               "engine_image_id": "sha256:local-engine-id", "container_image_id": "sha256:local-engine-id",
               "image_config_sha256": image_id, "revision_label": revision,
               "rootfs_diff_ids_match": True, "image_archive_sha256": archive_sha}
    (gate.RETESTS / "approved.json").write_text(json.dumps(approved))
    (gate.RETESTS / "runtime.json").write_text(json.dumps(runtime))
    contexts = {
        "push": {"run_id": "101", "event": "push", "conclusion": "success", "head_sha": revision},
        "pr": {"run_id": "102", "event": "pull_request", "conclusion": "success", "head_sha": revision},
        "failed": {"run_id": "101", "event": "push", "conclusion": "failure", "head_sha": revision},
        "stale": {"run_id": "100", "event": "push", "conclusion": "success", "head_sha": "0" * 40},
        "wrong-revision": {"run_id": "101", "event": "push", "conclusion": "success", "head_sha": "0" * 40},
    }
    for name, context in contexts.items():
        (gate.RETESTS / "reports" / f"{name}.json").write_bytes(raw)
        (gate.RETESTS / "contexts" / f"{name}.json").write_text(json.dumps(context))
    for finding in gate.FINDINGS:
        gate.active(finding).touch()

    assert gate.trusted_retest("JS-LOGIN-SQLI-001", "push")["image_id"] == image_id
    before = {finding: gate.mode(finding) for finding in gate.FINDINGS}
    rejected = []
    for name in ("pr", "failed", "stale", "wrong-revision"):
        try:
            gate.trusted_retest("JS-LOGIN-SQLI-001", name)
        except (OSError, KeyError, TypeError, ValueError) as error:
            rejected.append({"evidence": name, "rejected": True, "reason": str(error)})
        else:
            raise AssertionError(f"Invalid {name} evidence was trusted")
    assert {finding: gate.mode(finding) for finding in gate.FINDINGS} == before

    (gate.RETESTS / "runtime.json").write_text(json.dumps({**runtime, "image_config_sha256": "sha256:" + "2" * 64}))
    try:
        gate.trusted_retest("JS-LOGIN-SQLI-001", "push")
    except ValueError as error:
        image_mismatch = str(error)
    else:
        raise AssertionError("Image mismatch was trusted")
    (gate.RETESTS / "runtime.json").write_text(json.dumps(runtime))

    signal = gate.STATE / "JS-LOGIN-SQLI-001.signal.json"
    signal.write_text(json.dumps("eligible"))
    assert gate.evaluate("/api/Products", {}, True)["disposition"] == "blocked"
    with contextlib.redirect_stdout(io.StringIO()):
        gate.operate("retire", ["JS-LOGIN-SQLI-001", "push"])
    assert gate.mode("JS-LOGIN-SQLI-001") == "ids"
    assert gate.mode("JS-SEARCH-XSS-001") == "gate"
    assert gate.evaluate("/api/Products", {}, False)["disposition"] == "forwarded"
    with contextlib.redirect_stdout(io.StringIO()):
        gate.operate("prepare-rollback", [])
        rollback_runtime = {**runtime, "image_config_sha256": "sha256:" + "2" * 64}
        (gate.RETESTS / "runtime.json").write_text(json.dumps(rollback_runtime))
        gate.operate("finish-rollback", [])
    assert all(gate.mode(finding) == "gate" for finding in gate.FINDINGS)

    print(json.dumps({"valid_push": "accepted", "negative_cases": rejected,
                      "mismatched_running_image": {"rejected": True, "reason": image_mismatch},
                      "single_finding_gate_to_ids": "passed", "rollback_rearmed_both": "passed"},
                     indent=2))
