#!/usr/bin/env python3
"""Verify aggregate-only SQLi readiness evidence and reused lab evidence."""

import ast
import hashlib
import json
import os
import re
from pathlib import Path


ROOT = Path(__file__).resolve().parent
PHASE5 = ROOT.parent
LAB = PHASE5 / "phase5-sqli-normal-gate-followup-20261123"
PRIOR_FREEZE = PHASE5 / "phase5-sqli-controlled-benchmark-20261122" / "step2-profile-router-freeze-v2.json"


def read_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def sha256(path: Path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check_local_links(path: Path, marker=None):
    text = path.read_text(encoding="utf-8")
    if marker:
        text = text.split(marker, 1)[1]
    missing = []
    for destination in re.findall(r"\[[^\]]+\]\(([^)]+)\)", text):
        if destination.startswith(("https://", "http://", "mailto:", "#")):
            continue
        local_path = destination.split("#", 1)[0]
        if local_path and not (path.parent / local_path).resolve().exists():
            missing.append(destination)
    assert not missing, f"Broken local links in {path}: {missing}"


def main():
    runner = ROOT / "audit_dvwa_public_dataset.py"
    audit_path = ROOT / "dvwa-public-source-audit.json"
    freeze_path = ROOT / "evaluation-protocol-freeze.json"
    ast.parse(runner.read_text(encoding="utf-8"))
    audit = read_json(audit_path)
    protocol = read_json(freeze_path)
    prior = read_json(PRIOR_FREEZE)
    active = read_json(LAB / "proxy-gate-active-summary.json")
    monitor = read_json(LAB / "proxy-gate-monitor-summary.json")
    positive = read_json(LAB / "positive-results-enforce-on.json")
    cleanup = read_json(LAB / "cleanup-verification.json")
    repo = ROOT.parents[3]
    source_dir = Path(os.environ["LOCALAPPDATA"]) / "Temp" / "phase5-sqli-public-audit-20261123"

    assert audit["source"]["raw_values_serialized"] is False
    assert audit["source"]["private_holdouts_opened"] is False
    assert audit["qualification"]["final_evaluation_eligible"] is False
    assert "Not certifiable" in audit["qualification"]["whole_app_holdout"]
    assert audit["candidate_sqlmap_inputs"]["distinct_values_after_2048_utf8_byte_cap"] == 57386
    assert audit["normal_traffic"]["distinct_nonempty_query_values_on_sqli_route"] == 2
    assert sha256(source_dir / "sqlmap.zip") == audit["source"]["sqlmap_archive_sha256"]
    assert sha256(source_dir / "normal-traffic-dvwa2.zip") == audit["source"]["normal_archive_sha256"]
    assert protocol["final_evaluation"]["eligible_final_rows_opened"] is False
    assert protocol["final_evaluation"]["scoring_performed"] is False
    assert protocol["primary_configuration"]["router_version"] == prior["version"]
    assert protocol["primary_configuration"]["profile_mapping"] == prior["selected_model_by_profile"]

    for label in ("A", "B"):
        configured = protocol["primary_configuration"][f"model_{label.lower()}"]
        frozen = prior["models_unchanged"][label]
        assert configured["model_sha256"] == frozen["model_sha256"]
        assert configured["threshold"] == prior["thresholds_unchanged"][label]
    assert active["status"] == "PASS"
    assert active["startup"]["router_sha256"] == protocol["primary_configuration"]["router_sha256"]
    assert monitor["status"] == "PASS"
    assert monitor["matching_real_model_incidents"] == 2
    assert monitor["incident_store_has_raw_input_fields"] is False
    assert all(row["http_status"] == 403 and row["recorder_calls"] == 0 for row in positive["branches"])
    assert cleanup["remaining_containers"] == []
    assert cleanup["remaining_networks"] == []
    assert cleanup["remaining_volumes"] == []
    check_local_links(ROOT / "readiness-verdict.md")
    check_local_links(repo / "docs" / "ten-category-coverage-matrix.md", "## SQLi independent public evaluation — 2026-11-23")
    check_local_links(repo / "docs" / "original-workflow-progress.md", "## Phase 5 SQLi independent public evaluation — 2026-11-23")

    print("PASS: source archive hashes, audit counts, data withholding, protocol/model identity, reused IDS/gate evidence, cleanup, and local evidence links")
    for path in (freeze_path, audit_path, runner):
        print(f"SHA-256 {path.name}: {sha256(path)}")


if __name__ == "__main__":
    main()
