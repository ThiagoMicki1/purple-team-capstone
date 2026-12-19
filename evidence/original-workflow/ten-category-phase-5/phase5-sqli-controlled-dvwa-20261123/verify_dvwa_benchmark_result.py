#!/usr/bin/env python3
"""Recompute controlled DVWA benchmark gates and verify frozen identities."""

import argparse
import hashlib
import json
from pathlib import Path
from urllib.parse import unquote_plus


HERE = Path(__file__).resolve().parent


def digest(path: Path) -> str:
    value = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            value.update(chunk)
    return value.hexdigest()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--raw-fixture", type=Path, required=True)
    args = parser.parse_args()

    manifest_path = HERE / "dvwa-benchmark-manifest.json"
    freeze_path = HERE / "dvwa-final-freeze.json"
    staging_path = HERE / "dvwa-staging-report.json"
    result_path = HERE / "dvwa-offline-results.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    fixture = json.loads(args.raw_fixture.read_text(encoding="utf-8"))["rows"]
    freeze = json.loads(freeze_path.read_text(encoding="utf-8"))
    staging = json.loads(staging_path.read_text(encoding="utf-8"))
    result = json.loads(result_path.read_text(encoding="utf-8"))
    rows = result["per_record_redacted_scores"]
    decoded_parity = len(fixture) == len(manifest["rows"]) == 220
    if decoded_parity:
        for source_row, fixture_row in zip(manifest["rows"], fixture):
            decoded = unquote_plus(fixture_row["raw_input"], encoding="utf-8", errors="strict")
            decoded_parity = (decoded_parity
                              and source_row["record_id"] == fixture_row["record_id"]
                              and source_row["decoded_value_sha256"]
                              == hashlib.sha256(decoded.encode("utf-8")).hexdigest()
                              and source_row["decoded_value_utf8_bytes"]
                              == len(decoded.encode("utf-8"))
                              and len(decoded.encode("utf-8")) <= 2048)
            if not decoded_parity:
                break

    positive = [row for row in rows if row["label"] == "sqli"]
    benign = [row for row in rows if row["label"] == "benign"]
    tp = sum(bool(row["detected"]) for row in positive)
    fp = sum(bool(row["detected"]) for row in benign)
    tn = len(benign) - fp
    fn = len(positive) - tp
    group_counts = {}
    for row in positive:
        group = group_counts.setdefault(row["group"], {"count": 0, "detections": 0})
        group["count"] += 1
        group["detections"] += int(bool(row["detected"]))

    checks = {
        "manifest_has_120_positives_100_benign": len(manifest.get("rows", [])) == 220
        and manifest["allocation"]["positive"] == 120 and manifest["allocation"]["benign"] == 100,
        "freeze_precedes_score_and_hashes_match": freeze["status"] == "FROZEN_BEFORE_SCORING"
        and freeze["scoring_performed"] is False
        and freeze["data"]["manifest_sha256"] == digest(manifest_path)
        and freeze["data"]["raw_fixture_sha256"] == digest(args.raw_fixture)
        and result["freeze_sha256"] == digest(freeze_path)
        and result["manifest_sha256"] == digest(manifest_path)
        and result["raw_fixture_sha256"] == digest(args.raw_fixture),
        "staging_profile_passed_before_freeze": staging["status"] == "PASS"
        and staging["scoring_performed"] is False,
        "offline_fixture_decodes_once_to_manifest_values": decoded_parity,
        "frozen_router_models_threshold_and_profile_match": result["model"]["sha256"]
        == freeze["configuration"]["model_hashes"]["B"]
        and result["model"]["threshold"] == freeze["configuration"]["thresholds_unchanged"]["B"]
        and result["model"]["profile_overlay_sha256"] == freeze["configuration"]["profile_overlay_sha256"],
        "tp_fn_fp_tn_recomputed": (tp, fn, fp, tn)
        == (result["overall"]["tp"], result["overall"]["fn"],
            result["overall"]["fp"], result["overall"]["tn"]),
        "all_qualifying_groups_recomputed": all(
            item["count"] == 30 and item["detections"] == 30
            for item in group_counts.values()) and len(group_counts) == 4,
        "original_holdouts_and_private_splits_stayed_sealed":
        manifest["original_capstone_holdouts_opened"] is False
        and manifest["private_split_artifacts_opened"] is False
        and freeze["original_capstone_holdouts_opened"] is False,
        "scoring_was_offline_and_outputs_redacted":
        result["raw_values_logged"] is False
        and result["labeled_rows_sent_to_app_or_proxy"] is False
        and not any(any(key in row for key in ("raw_input", "input_value", "body", "target"))
                    for row in rows),
        "independent_phase5_gate_not_misclaimed":
        result["independent_phase5_acceptance"] == "BLOCKED_NOT_CLAIMED",
    }
    output = {
        "status": "PASS" if all(checks.values()) else "FAIL",
        "checks": checks,
        "recomputed_confusion_counts": {"tp": tp, "fn": fn, "fp": fp, "tn": tn},
        "recomputed_positive_groups": group_counts,
        "raw_values_emitted": False,
    }
    output_path = HERE / "dvwa-result-verification-parity.json"
    if output_path.exists():
        raise FileExistsError("Refusing to overwrite result verification evidence")
    output_path.write_text(json.dumps(output, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(output, indent=2, sort_keys=True))
    return 0 if output["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
