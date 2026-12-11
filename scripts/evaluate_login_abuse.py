"""Verify the frozen login-abuse candidate, then open its sealed test inputs once."""

import argparse
import importlib.metadata
import json
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
from threadpoolctl import threadpool_limits

from login_abuse_benchmark import (load_partition, method_metrics,
                                  paired_disagreements, sha256_file)
from train_login_abuse import CODE_FILES


def verify_frozen(staging_dir, evidence_dir):
    staging_dir = Path(staging_dir).resolve()
    evidence_dir = Path(evidence_dir).resolve()
    frozen = json.loads((evidence_dir / "frozen-manifest.json").read_text(encoding="utf-8"))
    config_path = evidence_dir / "model-config.json"
    model_path = evidence_dir / "login_abuse_model.joblib"
    if frozen.get("status") != "frozen_before_test_read":
        raise ValueError("Freeze manifest status is not valid")
    actual_code = {name: sha256_file(Path(__file__).resolve().parents[1] / name)
                   for name in CODE_FILES}
    if actual_code != frozen["code_sha256"]:
        raise ValueError("Frozen source code hash mismatch")
    if sha256_file(config_path) != frozen["config_sha256"]:
        raise ValueError("Frozen model configuration hash mismatch")
    if sha256_file(model_path) != frozen["model_sha256"]:
        raise ValueError("Frozen model artifact hash mismatch")
    if sha256_file(staging_dir / "train-inputs.jsonl") != frozen["data_sha256"]["train_inputs_sha256"]:
        raise ValueError("Frozen training inputs hash mismatch")
    if sha256_file(staging_dir / "validation-inputs.jsonl") != frozen["data_sha256"]["validation_inputs_sha256"]:
        raise ValueError("Frozen validation inputs hash mismatch")
    seal = json.loads((staging_dir / "sealed-test-manifest.json").read_text(encoding="utf-8"))
    if seal["test_sha256"] != frozen["data_sha256"]["sealed_test_sha256"]:
        raise ValueError("Frozen test digest does not match the pre-training seal")
    if seal["test_scenario_map_sha256"] != frozen["data_sha256"]["sealed_test_scenario_map_sha256"]:
        raise ValueError("Frozen scenario-map digest does not match the pre-training seal")
    if seal["test_seed_sha256"] != frozen["data_sha256"]["test_seed_sha256"]:
        raise ValueError("Frozen test-seed digest does not match the pre-training seal")
    if (seal["test_rows"] != frozen["test_rows"]
            or seal["test_positive_groups"] != frozen["test_positive_groups"]
            or seal["test_benign_groups"] != frozen["test_benign_groups"]
            or seal["dataset_version"] != "synthetic-scenarios-v2-random-test-seed"
            or not seal["validation_test_support_pass"]):
        raise ValueError("Frozen test support or version does not match the seal")
    if sha256_file(staging_dir / "private-split-manifest.json") != \
            frozen["data_sha256"]["private_split_manifest_sha256"]:
        raise ValueError("Frozen split manifest hash mismatch")
    config = json.loads(config_path.read_text(encoding="utf-8"))
    if config["cutoff"] != frozen["cutoff"] or config["baseline"] != frozen["baseline"]:
        raise ValueError("Frozen cutoff or baseline configuration mismatch")
    if config.get("dataset_type") != "synthetic" or \
            config.get("dataset_version") != "synthetic-scenarios-v2-random-test-seed":
        raise ValueError("Frozen candidate is not the authorized synthetic cohort")
    current_dependencies = {name: importlib.metadata.version(name) for name in
                            ("numpy", "scikit-learn", "scipy", "joblib", "threadpoolctl")}
    if current_dependencies != frozen["dependencies"]:
        raise ValueError("Frozen dependency versions do not match the runtime")
    return frozen, config, seal, model_path


def evaluate(staging_dir, evidence_dir):
    staging_dir = Path(staging_dir).resolve()
    evidence_dir = Path(evidence_dir).resolve()
    results_path = evidence_dir / "final-results.json"
    if results_path.exists():
        raise FileExistsError("The first final result already exists and will not be overwritten")
    frozen, config, seal, model_path = verify_frozen(staging_dir, evidence_dir)
    check_time = datetime.now(timezone.utc).isoformat()
    freeze_check_path = evidence_dir / "freeze-check.txt"
    if freeze_check_path.exists():
        raise FileExistsError("A prior freeze-check record exists; preserve it and use a new attempt record")
    freeze_check_path.write_text(
        f"PASS: source, model, preprocessing/configuration, threshold, baseline, dependencies, "
        f"development inputs, and pre-training test seal verified before opening test inputs.\n"
        f"Freeze manifest: frozen at {frozen['frozen_utc']} UTC.\n"
        f"Verified at {check_time}.\n"
        f"Sealed test SHA-256: {frozen['data_sha256']['sealed_test_sha256']}\n",
        encoding="utf-8")
    if not frozen["test_support_pass"]:
        result = {"status": "held_insufficient_group_support", "test_opened": False,
                  "support": {"positive_groups": seal["test_positive_groups"],
                              "benign_groups": seal["test_benign_groups"]}}
        results_path.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        return result

    test_path = staging_dir / "test-inputs.jsonl"
    scenario_path = staging_dir / "sealed-test-scenario-map.json"
    if sha256_file(scenario_path) != frozen["data_sha256"]["sealed_test_scenario_map_sha256"]:
        raise ValueError("Sealed test scenario map hash mismatch")
    scenarios_by_subject = json.loads(scenario_path.read_text(encoding="utf-8"))
    test_sha256 = sha256_file(test_path)
    if test_sha256 != frozen["data_sha256"]["sealed_test_sha256"]:
        raise ValueError("Sealed test partition hash mismatch")
    model = joblib.load(model_path)
    with threadpool_limits(limits=1):
        data = load_partition(test_path, seal["test_rows"])
        scores = model.predict_proba(data["X"])[:, 1]
    model_predictions = scores >= frozen["cutoff"]
    rule_predictions = data["rule"]
    model_metrics = method_metrics(data["y"], model_predictions, data["groups"], data["timestamps"])
    rule_metrics = method_metrics(data["y"], rule_predictions, data["groups"], data["timestamps"])
    observed_support = model_metrics["support"]
    support_pass = observed_support["positive_groups"] >= 30 and observed_support["benign_groups"] >= 100
    latency = config["warm_latency"]
    quality_pass = (
        support_pass and frozen["test_support_pass"] and frozen["cutoff"] is not None
        and model_metrics["recall"] >= 0.70
        and model_metrics["false_alert_rate_per_benign_window"] <= 0.01
        and latency["p95_ms"] is not None and latency["p95_ms"] <= latency["target_ms"]
        and config["training_converged"]
    )
    if set(data["subjects"].tolist()) != set(scenarios_by_subject):
        raise ValueError("Sealed scenario map does not cover the test subjects exactly")
    allowed_scenarios = {"takeover_after_six_failures", "takeover_after_four_failures",
                         "valid_credential_takeover", "ordinary_success", "typo_retries",
                         "benign_failures", "benign_rapid_failure_burst"}
    if not set(scenarios_by_subject.values()) <= allowed_scenarios:
        raise ValueError("Sealed scenario map contains an unknown scenario")
    scenarios = np.asarray([scenarios_by_subject[key] for key in data["subjects"]])
    per_scenario = {}
    for scenario in sorted(set(scenarios.tolist())):
        selected = scenarios == scenario
        per_scenario[scenario] = {
            "groups": int(len(np.unique(data["groups"][selected]))),
            "events": int(np.sum(selected)),
            "model": method_metrics(data["y"][selected], model_predictions[selected],
                                    data["groups"][selected], data["timestamps"][selected]),
            "fixed_rule": method_metrics(data["y"][selected], rule_predictions[selected],
                                         data["groups"][selected], data["timestamps"][selected]),
        }
    result = {
        "status": "pass" if quality_pass else "fail_predeclared_pilot_targets",
        "controlled_lab_evidence": True,
        "claim": "Controlled synthetic login-abuse scenario benchmark only; no production accuracy claim",
        "dataset": {"version": config["dataset_version"],
                    "type": config["dataset_type"],
                    "source_archive_sha256": frozen["data_sha256"]["source_archive_sha256"],
                    "test_sha256": test_sha256,
                    "test_seed_sha256": frozen["data_sha256"]["test_seed_sha256"],
                    "synthetic_feature_values": True,
                    "label": config["label"],
                    "development_scenario_counts": config["development_scenario_counts"]},
        "frozen": {"frozen_utc": frozen["frozen_utc"], "model_sha256": frozen["model_sha256"],
                   "config_sha256": frozen["config_sha256"], "cutoff": frozen["cutoff"],
                   "baseline": frozen["baseline"]},
        "support": observed_support,
        "observed_label_prevalence": int(np.sum(data["y"] == 1)) / len(data["y"]),
        "empty_prior_history_rows": data["empty_history_rows"],
        "no_score_rows": 0,
        "model": model_metrics,
        "fixed_rule": rule_metrics,
        "paired_disagreements": paired_disagreements(data["y"], model_predictions, rule_predictions),
        "per_scenario": per_scenario,
        "model_size_bytes": config["model_size_bytes"],
        "latency": latency,
        "acceptance": {"recall_at_least_70_percent": model_metrics["recall"] >= 0.70,
                       "false_alert_rate_at_most_1_percent":
                       model_metrics["false_alert_rate_per_benign_window"] <= 0.01,
                       "warm_p95_at_most_20_ms": latency["p95_ms"] <= latency["target_ms"],
                       "group_support_pass": support_pass,
                       "training_converged": config["training_converged"]},
        "scored_utc": datetime.now(timezone.utc).isoformat(),
    }
    results_path.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"status": result["status"], "model": result["model"],
                      "fixed_rule": result["fixed_rule"],
                      "paired_disagreements": result["paired_disagreements"],
                      "acceptance": result["acceptance"]}, sort_keys=True))
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("staging_dir")
    parser.add_argument("evidence_dir")
    args = parser.parse_args()
    evaluate(args.staging_dir, args.evidence_dir)
