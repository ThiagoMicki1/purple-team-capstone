"""Verify the frozen package, then score the sealed synthetic DDoS test once."""

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
from threadpoolctl import threadpool_limits

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lab" / "protection"))
from ddos_flow import FEATURES
from ddos_flow_benchmark import (TARGET_FPR, load_partition, metrics, paired_disagreements,
                                 sha256_file, write_json)
from train_ddos_flow import CODE_FILES


def verify_freeze(evidence_dir):
    evidence_dir = Path(evidence_dir)
    frozen_path = evidence_dir / "frozen.json"
    frozen = json.loads(frozen_path.read_text(encoding="utf-8"))
    if frozen.get("status") != "frozen_before_test_read":
        raise ValueError("DDoS artifacts were not frozen before test access")
    if (sha256_file(evidence_dir / "model.joblib") != frozen["model_sha256"]
            or sha256_file(evidence_dir / "config.json") != frozen["config_sha256"]):
        raise ValueError("Frozen DDoS model or configuration digest mismatch")
    actual_code = {name: sha256_file(ROOT / name) for name in CODE_FILES}
    if actual_code != frozen["code_sha256"]:
        raise ValueError("Frozen DDoS code digest mismatch")
    for name, expected in frozen["dependencies"].items():
        from importlib.metadata import version
        if version(name) != expected:
            raise ValueError(f"Frozen dependency version mismatch: {name}")
    return frozen


def evaluate(staging_dir, evidence_dir):
    staging_dir, evidence_dir = Path(staging_dir).resolve(), Path(evidence_dir).resolve()
    result_path = evidence_dir / "final-results.json"
    if result_path.exists():
        raise FileExistsError("A first final DDoS result already exists; refusing a second score")
    frozen = verify_freeze(evidence_dir)
    seal = json.loads((staging_dir / "sealed-test-manifest.json").read_text(encoding="utf-8"))
    if (seal.get("test_sha256") != frozen["data_sha256"]["sealed_test"]
            or sha256_file(staging_dir / "sealed-test-manifest.json") !=
            frozen["data_sha256"]["sealed_test_manifest"]
            or sha256_file(staging_dir / "cohort-manifest.json") != frozen["data_sha256"]["cohort_manifest"]):
        raise ValueError("Sealed DDoS test metadata differs from the pre-test freeze")
    marker = {"verified_utc": datetime.now(timezone.utc).isoformat(),
              "frozen_utc": frozen["frozen_utc"],
              "freeze_sha256": sha256_file(evidence_dir / "frozen.json"),
              "model_sha256": frozen["model_sha256"], "config_sha256": frozen["config_sha256"],
              "code_hashes_match": True,
              "test_artifact_sha256_from_seal": seal["test_sha256"],
              "test_rows_or_labels_read": False}
    write_json(evidence_dir / "pretest-freeze-verification.json", marker)

    test_path = staging_dir / "test-inputs.jsonl"
    if sha256_file(test_path) != seal["test_sha256"]:
        raise ValueError("Sealed DDoS test digest mismatch")
    test_data = load_partition(test_path)
    if (test_data["group_count"] != frozen["support"]["test"]["positive"] +
            frozen["support"]["test"]["benign"] or len(test_data["y"]) != frozen["test_rows"]):
        raise ValueError("DDoS test support differs from the frozen design")
    config = json.loads((evidence_dir / "config.json").read_text(encoding="utf-8"))
    model = joblib.load(evidence_dir / "model.joblib")
    with threadpool_limits(limits=1):
        model_scores = model.predict_proba(test_data["X"])[:, 1]
    model_predictions = model_scores >= config["model_cutoff"]
    rule_scores = test_data["X"][:, FEATURES.index("packets_per_second")]
    rule_predictions = rule_scores >= config["rate_rule"]["cutoff"]
    model_metrics = metrics(test_data, model_predictions)
    rule_metrics = metrics(test_data, rule_predictions)
    model_metrics["warm_p95_ms"] = config["warm_latency"]["model_p95_ms"]
    rule_metrics["warm_p95_ms"] = config["warm_latency"]["rate_rule_p95_ms"]
    model_metrics["no_score_windows"] = 0
    rule_metrics["no_score_windows"] = 0
    model_gate = (model_metrics["precision"] >= .95
                  and model_metrics["window_recall"] >= .70
                  and model_metrics["false_alerts_per_benign_window"] <= TARGET_FPR
                  and model_metrics["warm_p95_ms"] <= 20.0
                  and frozen["test_support_pass"] is True)
    result = {
        "candidate": frozen["candidate"], "evidence_class": "controlled synthetic lab",
        "claim_scope": "synthetic scenario behavior and isolated lab wiring only",
        "final_scoring_utc": datetime.now(timezone.utc).isoformat(),
        "test_sha256": seal["test_sha256"], "test_seed_sha256": seal["test_seed_sha256"],
        "test_support": {"windows": len(test_data["y"]), "episode_groups": test_data["group_count"],
                         "positive_episode_groups": frozen["support"]["test"]["positive"],
                         "benign_episode_groups": frozen["support"]["test"]["benign"]},
        "methods": {"logistic_model": model_metrics, "fixed_rate_rule": rule_metrics},
        "paired_disagreements": paired_disagreements(
            test_data["y"], model_predictions, rule_predictions),
        "numeric_lab_gates": {"precision_at_least_0_95": model_metrics["precision"] >= .95,
                              "recall_at_least_0_70": model_metrics["window_recall"] >= .70,
                              "benign_window_fpr_at_most_0_01":
                                  model_metrics["false_alerts_per_benign_window"] <= TARGET_FPR,
                              "warm_p95_at_most_20ms": model_metrics["warm_p95_ms"] <= 20.0,
                              "group_support": frozen["test_support_pass"]},
        "model_gate_eligible_for_controlled_lab_alert": model_gate,
        "no_test_tuning_after_score": True,
    }
    write_json(result_path, result)
    print(json.dumps({"candidate": frozen["candidate"], "test_scored_once": True,
                      "model": {"precision": model_metrics["precision"],
                                "window_recall": model_metrics["window_recall"],
                                "benign_window_fpr": model_metrics["false_alerts_per_benign_window"],
                                "warm_p95_ms": model_metrics["warm_p95_ms"]},
                      "rate_rule": {"precision": rule_metrics["precision"],
                                    "window_recall": rule_metrics["window_recall"],
                                    "benign_window_fpr": rule_metrics["false_alerts_per_benign_window"]},
                      "model_gate_eligible_for_controlled_lab_alert": model_gate}, sort_keys=True))
    return result


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("staging_dir")
    parser.add_argument("evidence_dir")
    arguments = parser.parse_args()
    evaluate(arguments.staging_dir, arguments.evidence_dir)
