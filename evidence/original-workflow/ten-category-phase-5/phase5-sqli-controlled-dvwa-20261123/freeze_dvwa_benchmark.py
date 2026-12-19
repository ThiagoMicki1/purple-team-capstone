#!/usr/bin/env python3
"""Freeze the controlled DVWA profile and dataset before any score is computed."""

import argparse
import hashlib
import json
from pathlib import Path


HERE = Path(__file__).resolve().parent
ROUTER_SHA = "96153eb4570091d8ca8de05e0c721dc35770ecdd91ecafd6e16f9e2d895beac5"
CHOOSER_SHA = "e6230660fbd881cac4030f559356556e811630c71ce387de10ef3e0150973d6a"
MODEL_A_SHA = "05a49b0bf0c70fa289b976010aa61b1c9ddf0902eb485c852f37dd229f5c2828"
VECTORIZER_A_SHA = "bd9ec5824b779b263e4b6ac17891ef64e9b43a86063abc1c04a8fffe145180cd"
MODEL_B_SHA = "e8f8e610ae56f9d9169b1a8bff582ec9c22bf27738e0659408a3716839d76f76"
VECTORIZER_B_SHA = "daf8b2330557e9ca4feb28a340417626bc4c9394f0b4474891ec28c7fce184cb"
CONTRACT_B_SHA = "82a450fde161f3f86dbda103eb0839ef75fafea1dcd99084b6d29fc0e0a1b0f3"
THRESHOLD_A = 0.20708153611682614
THRESHOLD_B = 0.35786529154200997


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def freeze(app_image_id: str, detector_image_id: str, proxy_image_id: str,
           database_image_id: str, source_revision: str) -> dict:
    manifest_path = HERE / "dvwa-benchmark-manifest.json"
    overlay_path = HERE / "dvwa-profile-overlay.json"
    staging_path = HERE / "dvwa-staging-report.json"
    output_path = HERE / "dvwa-final-freeze.json"
    if output_path.exists():
        raise FileExistsError("Refusing to replace the pre-score freeze")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    staging = json.loads(staging_path.read_text(encoding="utf-8"))
    if (manifest.get("status") != "FROZEN_BEFORE_SCORING"
            or manifest.get("scoring_performed") is not False
            or len(manifest.get("rows", [])) != 220
            or staging.get("status") != "PASS"
            or staging.get("scoring_performed") is not False
            or staging.get("app_source_revision") != source_revision):
        raise ValueError("Dataset or benign staging prerequisites are not ready for freezing")
    if (manifest["source"].get("sqlmap_archive_sha256")
            != "34423fb54bd77e6f5180c28d69a607f8c92eba1d04bab8915b0715c7dae944b2"):
        raise ValueError("Public DVWA source archive identity mismatch")
    result = {
        "protocol_version": "controlled-dvwa-sqli-final/v1",
        "status": "FROZEN_BEFORE_SCORING",
        "scoring_performed": False,
        "benchmark_scope": "controlled public DVWA log examples plus synthetic benign controls; not independent Phase 5 acceptance",
        "app": {
            "name": "DVWA",
            "source_revision": source_revision,
            "image_id": app_image_id,
            "route": "/vulnerabilities/sqli/",
            "profile": "dvwa_sqli_query_id",
            "input_field": "GET query parameter id / PHP $_GET['id']",
            "app_source_has_length_limit": False,
            "detector_utf8_byte_cap": 2048,
            "proxy_input": "NGINX $arg_id only, decoded once by the test profile wrapper; request target is route path only; body empty",
            "ordinary_controls_verified": True,
            "raw_values_logged": False,
        },
        "data": {
            "manifest_path": manifest_path.relative_to(HERE).as_posix(),
            "manifest_sha256": digest(manifest_path),
            "raw_fixture_sha256": manifest["raw_fixture"]["sha256"],
            "raw_fixture_row_count": 220,
            "positive_count": 120,
            "benign_count": 100,
            "positive_group_counts": manifest["allocation"]["positives_by_technique_group"],
            "source_archive_sha256": manifest["source"]["sqlmap_archive_sha256"],
            "known_source_lineage_overlap": "SQLMap generation lineage is shared with Superviz development; exact/near value overlaps with audited development rows were excluded; source-generator independence is not claimed.",
            "capstone_original_holdouts_opened": False,
        },
        "configuration": {
            "base_router_version": "profile-router-sqli-v2",
            "base_router_sha256": ROUTER_SHA,
            "base_chooser_sha256": CHOOSER_SHA,
            "profile_overlay_version": "dvwa-sqli-profile/v1",
            "profile_overlay_sha256": digest(overlay_path),
            "profile_runtime_sha256": digest(HERE / "sqli_router_runtime.py"),
            "base_runtime_sha256": digest(HERE / "base_sqli_router_runtime.py"),
            "nginx_config_sha256": digest(HERE / "nginx-dvwa-ids.conf"),
            "apache_no_access_log_config_sha256": digest(HERE / "apache-no-access-log.conf"),
            "selected_model_by_profile": {
                "juice_shop_query": "B", "vampi_username_path": "A",
                "wordpress_json_title": "B", "dvwa_sqli_query_id": "B",
            },
            "missing_or_empty_input_fallback": "existing chooser selects A when method and route context exist; otherwise no-score",
            "model_hashes": {"A": MODEL_A_SHA, "B": MODEL_B_SHA},
            "vectorizer_hashes": {"A": VECTORIZER_A_SHA, "B": VECTORIZER_B_SHA},
            "model_b_contract_sha256": CONTRACT_B_SHA,
            "thresholds_unchanged": {"A": THRESHOLD_A, "B": THRESHOLD_B},
            "detector_image_id": detector_image_id,
            "proxy_image_id": proxy_image_id,
            "database_image_id": database_image_id,
            "gate_enabled": False,
            "monitor_only": True,
        },
        "acceptance": {
            "positive_detections_minimum": 114,
            "positive_total": 120,
            "benign_false_alerts_maximum": 1,
            "benign_total": 100,
            "minimum_recall_by_positive_group": 0.80,
            "qualifying_group_minimum": 20,
            "no_score_positive_counts_as_miss": True,
            "candidate_or_threshold_changes_after_final_scoring": "forbidden for this run",
        },
        "staging_evidence_sha256": digest(staging_path),
        "frozen_before_final_scoring": True,
        "phase5_independent_acceptance_eligible": False,
        "previous_failed_evaluations_opened_or_modified": False,
        "original_capstone_holdouts_opened": False,
    }
    data = (json.dumps(result, indent=2, sort_keys=True) + "\n").encode("utf-8")
    output_path.write_bytes(data)
    return {"freeze_sha256": hashlib.sha256(data).hexdigest(), "status": result["status"],
            "manifest_sha256": result["data"]["manifest_sha256"],
            "staging_evidence_sha256": result["staging_evidence_sha256"],
            "scoring_performed": False}


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--app-image-id", required=True)
    parser.add_argument("--detector-image-id", required=True)
    parser.add_argument("--proxy-image-id", required=True)
    parser.add_argument("--database-image-id", required=True)
    parser.add_argument("--source-revision", required=True)
    args = parser.parse_args()
    print(json.dumps(freeze(args.app_image_id, args.detector_image_id, args.proxy_image_id,
                            args.database_image_id, args.source_revision), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
