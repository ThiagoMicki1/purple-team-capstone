"""Verify the complete freeze before opening and scoring the follow-up test once."""

import argparse
import importlib.metadata
import json
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
from threadpoolctl import threadpool_limits

from login_abuse_context_benchmark import (SCENARIOS, load_partition,
    metrics_with_onset_timing, paired_disagreements,
    paired_group_recall_interval, scenario_metrics, sha256_file)
from train_login_abuse_context import CODE_FILES, DEPENDENCIES, OLD_EVIDENCE


MODEL_FILES = {"original_features_logistic": "login_abuse_original_features.joblib",
               "context_logistic": "login_abuse_context.joblib"}


def verify_seal_metadata(frozen, seal):
    for key in ("test_sha256", "test_scenario_map_sha256", "test_seed_sha256"):
        if frozen["data_sha256"].get(key) != seal.get(key):
            raise ValueError(f"Frozen sealed-test metadata mismatch: {key}")
    for key in ("test_rows", "test_positive_groups", "test_benign_groups"):
        if frozen.get(key) != seal.get(key):
            raise ValueError(f"Frozen sealed-test support mismatch: {key}")


def verify_frozen(staging_dir, evidence_dir):
    staging_dir, evidence_dir = Path(staging_dir).resolve(), Path(evidence_dir).resolve()
    frozen = json.loads((evidence_dir / "frozen-manifest.json").read_text(encoding="utf-8"))
    config_path = evidence_dir / "model-config.json"
    config = json.loads(config_path.read_text(encoding="utf-8"))
    if frozen.get("status") != "frozen_before_test_read":
        raise ValueError("Freeze manifest status is invalid")
    actual_code = {name: sha256_file(Path(__file__).resolve().parents[1] / name)
                   for name in CODE_FILES}
    if actual_code != frozen["code_sha256"]:
        raise ValueError("Frozen source-code hash mismatch")
    if sha256_file(config_path) != frozen["config_sha256"]:
        raise ValueError("Frozen model configuration hash mismatch")
    for name, filename in MODEL_FILES.items():
        path = evidence_dir / filename
        if (frozen["models"][name]["path"] != filename
                or sha256_file(path) != frozen["models"][name]["sha256"]):
            raise ValueError(f"Frozen model hash mismatch: {name}")

    for filename, key in (("train-inputs.jsonl", "train_inputs_sha256"),
                          ("validation-inputs.jsonl", "validation_inputs_sha256")):
        if sha256_file(staging_dir / filename) != frozen["data_sha256"][key]:
            raise ValueError(f"Frozen development input hash mismatch: {filename}")
    private_path = staging_dir / "private-split-manifest.json"
    seal_path = staging_dir / "sealed-test-manifest.json"
    if (sha256_file(private_path) != frozen["data_sha256"]["private_split_manifest_sha256"]
            or sha256_file(seal_path) != frozen["data_sha256"]["sealed_test_manifest_sha256"]):
        raise ValueError("Frozen cohort manifest hash mismatch")
    private = json.loads(private_path.read_text(encoding="utf-8"))
    seal = json.loads(seal_path.read_text(encoding="utf-8"))
    if (private.get("version") != "synthetic-context-v1-random-test-seed"
            or private.get("protocol") != "PT-LOGIN-RATE-001-context-v1"
            or private.get("dataset_type") != "synthetic"
            or seal.get("dataset_version") != private["version"]
            or not seal.get("validation_test_support_pass")):
        raise ValueError("Frozen cohort version or support is invalid")
    verify_seal_metadata(frozen, seal)
    test_partition = private["partitions"]["test"]
    if (seal["test_sha256"] != test_partition["sha256"]
            or seal["test_rows"] != test_partition["rows"]
            or seal["test_positive_groups"] != test_partition["positive_groups"]
            or seal["test_benign_groups"] != test_partition["benign_groups"]
            or seal["test_seed_sha256"] != private["test_seed_sha256"]):
        raise ValueError("Sealed-test metadata differs from the private aggregate manifest")
    if sha256_file(private_path) != frozen["data_sha256"]["private_split_manifest_sha256"]:
        raise ValueError("Frozen private split manifest hash mismatch")
    for filename, key in (("cohort-preparation.json", "cohort_preparation_sha256"),
                          ("regression-tests.txt", "regression_tests_sha256")):
        if sha256_file(evidence_dir / filename) != frozen["data_sha256"][key]:
            raise ValueError(f"Frozen pre-evaluation evidence hash mismatch: {filename}")
    config_cutoffs = config["cutoffs"]
    if config_cutoffs != frozen["cutoffs"]:
        raise ValueError("Frozen cutoff configuration mismatch")
    if config["rule"]["context_early_warning_cutoff"] != config_cutoffs["context_early_warning"]:
        raise ValueError("Frozen context rule cutoff mismatch")
    current_dependencies = {name: importlib.metadata.version(name) for name in DEPENDENCIES}
    if current_dependencies != frozen["dependencies"] or current_dependencies != config["dependencies"]:
        raise ValueError("Frozen dependency versions do not match runtime")
    old_manifest = OLD_EVIDENCE / "frozen-manifest.json"
    old_result = OLD_EVIDENCE / "final-results.json"
    old_model = OLD_EVIDENCE / "login_abuse_model.joblib"
    prior = frozen["prior_frozen_result"]
    if (sha256_file(old_manifest) != prior["frozen_manifest_sha256"]
            or sha256_file(old_result) != prior["final_result_sha256"]
            or sha256_file(old_model) != prior["model_sha256"]):
        raise ValueError("The preserved v3 model or result changed")
    if abs(prior["recall"] - 0.689655172413793) > 1e-12:
        raise ValueError("The preserved v3 recall record is unexpected")
    return frozen, config, seal, private, evidence_dir


def evaluate(staging_dir, evidence_dir):
    staging_dir, evidence_dir = Path(staging_dir).resolve(), Path(evidence_dir).resolve()
    results_path = evidence_dir / "final-results.json"
    freeze_check_path = evidence_dir / "freeze-check.txt"
    if results_path.exists() or freeze_check_path.exists():
        raise FileExistsError("A prior final-evaluation attempt exists; preserve it")
    frozen, config, seal, private, evidence_dir = verify_frozen(staging_dir, evidence_dir)
    freeze_check_path.write_text(
        "PASS: source, rule, feature code, both models, preprocessing, cutoffs, dependencies, "
        "development inputs, and pre-training test seal verified before opening test rows/map.\n"
        f"Freeze: {frozen['frozen_utc']} UTC.\n"
        f"Verified: {datetime.now(timezone.utc).isoformat()}.\n"
        f"Sealed test SHA-256: {frozen['data_sha256']['test_sha256']}\n",
        encoding="utf-8")
    test_path = staging_dir / "test-inputs.jsonl"
    scenario_path = staging_dir / "sealed-test-scenario-map.json"
    if sha256_file(test_path) != frozen["data_sha256"]["test_sha256"]:
        raise ValueError("Sealed test partition hash mismatch")
    if sha256_file(scenario_path) != frozen["data_sha256"]["test_scenario_map_sha256"]:
        raise ValueError("Sealed scenario map hash mismatch")
    scenarios_by_subject = json.loads(scenario_path.read_text(encoding="utf-8"))
    model_original = joblib.load(evidence_dir / MODEL_FILES["original_features_logistic"])
    model_context = joblib.load(evidence_dir / MODEL_FILES["context_logistic"])
    with threadpool_limits(limits=1):
        data = load_partition(test_path, seal["test_rows"])
        scores_original = model_original.predict_proba(data["X"])[:, 1]
        scores_context = model_context.predict_proba(data["X_context"])[:, 1]
    observed_positive_groups = len(np.unique(data["groups"][data["y"] == 1]))
    observed_benign_groups = data["group_count"] - observed_positive_groups
    if (observed_positive_groups != seal["test_positive_groups"]
            or observed_benign_groups != seal["test_benign_groups"]):
        raise ValueError("Opened test labels do not match sealed event support")
    if set(data["subjects"].tolist()) != set(scenarios_by_subject):
        raise ValueError("Sealed scenario map does not cover test groups exactly")
    if not set(scenarios_by_subject.values()) <= SCENARIOS:
        raise ValueError("Sealed scenario map contains an unknown scenario")
    scenarios = np.asarray([scenarios_by_subject[key] for key in data["subjects"]])
    predictions = {
        "existing_rate_limit": data["fixed_rule"],
        "context_early_warning": data["early_rule_score"] >= config["cutoffs"]["context_early_warning"],
        "original_features_logistic": scores_original >= config["cutoffs"]["original_features_logistic"],
        "context_logistic": scores_context >= config["cutoffs"]["context_logistic"],
    }
    method_results = {
        name: metrics_with_onset_timing(data["y"], predicted, data["groups"], data["timestamps"])
        for name, predicted in predictions.items()
    }
    scenario_results = {
        name: scenario_metrics(data, predicted, scenarios)
        for name, predicted in predictions.items()
    }
    paired = {name: paired_disagreements(data["y"], predictions["context_logistic"], predicted)
              for name, predicted in predictions.items() if name != "context_logistic"}
    paired_recall = paired_group_recall_interval(
        data["y"], predictions["context_logistic"],
        predictions["context_early_warning"], data["groups"])
    positive_groups = method_results["context_logistic"]["support"]["positive_groups"]
    benign_groups = method_results["context_logistic"]["support"]["benign_groups"]
    support_pass = positive_groups >= 30 and benign_groups >= 100
    context_metrics = method_results["context_logistic"]
    latency = config["warm_latency"]["context_logistic"]
    stronger_rule_recall = method_results["context_early_warning"]["recall"]
    gates = {
        "recall_at_least_70_percent": context_metrics["recall"] >= 0.70,
        "false_alert_rate_at_most_1_percent":
            context_metrics["false_alert_rate_per_benign_event"] <= 0.01,
        "warm_p95_at_most_20_ms": latency["p95_ms"] is not None and latency["p95_ms"] <= 20,
        "group_support_pass": support_pass and frozen["test_support_pass"],
        "training_converged": config["training_converged"]["context_logistic"],
        "beats_context_early_warning_rule": context_metrics["recall"] > stronger_rule_recall,
    }
    result = {
        "status": "pass" if all(gates.values()) else "fail_predeclared_pilot_targets",
        "controlled_lab_evidence": True,
        "claim": "Controlled synthetic login-abuse scenarios with an offline synthetic device-recognition signal; no real app telemetry or production accuracy claim",
        "test_data_opened_and_scored_once": True,
        "dataset": {"version": config["dataset_version"], "type": config["dataset_type"],
                    "context_provenance": config["context_provenance"],
                    "test_sha256": frozen["data_sha256"]["test_sha256"],
                    "test_seed_sha256": frozen["data_sha256"]["test_seed_sha256"],
                    "label": "predeclared synthetic account-takeover onset"},
        "frozen": {"frozen_utc": frozen["frozen_utc"], "config_sha256": frozen["config_sha256"],
                   "models": frozen["models"], "cutoffs": frozen["cutoffs"],
                   "test_seal_sha256": frozen["data_sha256"]["sealed_test_manifest_sha256"]},
        "preserved_v3_result": frozen["prior_frozen_result"],
        "support": {"events": len(data["y"]), "positive_events": int(np.sum(data["y"] == 1)),
                    "benign_events": int(np.sum(data["y"] == 0)),
                    "positive_groups": positive_groups, "benign_groups": benign_groups},
        "observed_label_prevalence": float(np.mean(data["y"] == 1)),
        "empty_prior_history_rows": data["empty_history_rows"], "no_score_rows": 0,
        "methods": method_results, "per_scenario": scenario_results,
        "paired_disagreements_context_logistic_vs_each": paired,
        "paired_positive_group_recall_difference_context_minus_early_rule": paired_recall,
        "latency": config["warm_latency"], "model_size_bytes": config["model_size_bytes"],
        "acceptance": gates,
        "score_selection": "same validation benign-event false-alert budget (1%) for both rules and both logistic models",
        "scored_utc": datetime.now(timezone.utc).isoformat(),
    }
    results_path.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"status": result["status"], "support": result["support"],
                      "recall": {name: value["recall"] for name, value in method_results.items()},
                      "false_alert_rate_per_benign_event": {
                          name: value["false_alert_rate_per_benign_event"]
                          for name, value in method_results.items()},
                      "acceptance": gates}, sort_keys=True))
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("staging_dir")
    parser.add_argument("evidence_dir")
    args = parser.parse_args()
    evaluate(args.staging_dir, args.evidence_dir)
