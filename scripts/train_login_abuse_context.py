"""Train and freeze the PT-LOGIN-RATE-001 context follow-up before test access."""

import argparse
import importlib.metadata
import json
import sys
import warnings
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
from sklearn.exceptions import ConvergenceWarning
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from threadpoolctl import threadpool_limits

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lab" / "protection"))
sys.path.insert(0, str(ROOT / "scripts"))
from login_abuse_features import FEATURES, WINDOW_SECONDS
from login_abuse_context_features import FEATURES_WITH_CONTEXT
from login_abuse_context_benchmark import (iter_examples, load_partition,
    measure_latency, metrics_with_onset_timing, paired_disagreements,
    select_context_cutoff, sha256_file)


CODE_FILES = (
    "AGENTS.md", "task_plan.md", "docs/login-abuse-ml-plan.md",
    "docs/login-abuse-ml-protocol-v3-synthetic.md",
    "docs/login-abuse-ml-context-protocol.md", "requirements-detector.txt",
    "lab/protection/login_abuse_features.py",
    "lab/protection/login_abuse_context_features.py",
    "scripts/prepare_login_abuse_context_synthetic.py",
    "scripts/login_abuse_benchmark.py",
    "scripts/login_abuse_context_benchmark.py",
    "scripts/train_login_abuse_context.py",
    "scripts/evaluate_login_abuse_context.py",
    "tests/test_login_abuse_ml.py", "tests/test_login_abuse_context.py",
)
DEPENDENCIES = ("numpy", "scikit-learn", "scipy", "joblib", "threadpoolctl")
OLD_EVIDENCE = ROOT / "evidence" / "login-abuse-ml"


def fit_model(X, y):
    model = make_pipeline(
        StandardScaler(),
        LogisticRegression(C=1.0, class_weight="balanced", solver="liblinear",
                           max_iter=1000, random_state=17),
    )
    with warnings.catch_warnings(record=True) as caught, threadpool_limits(limits=1):
        warnings.simplefilter("always", ConvergenceWarning)
        model.fit(X, y)
    converged = not any(issubclass(item.category, ConvergenceWarning) for item in caught)
    return model, converged


def train(staging_dir, evidence_dir):
    staging_dir, evidence_dir = Path(staging_dir).resolve(), Path(evidence_dir).resolve()
    private_path = staging_dir / "private-split-manifest.json"
    seal_path = staging_dir / "sealed-test-manifest.json"
    private = json.loads(private_path.read_text(encoding="utf-8"))
    seal = json.loads(seal_path.read_text(encoding="utf-8"))
    if (private.get("dataset_type") != "synthetic"
            or private.get("version") != "synthetic-context-v1-random-test-seed"
            or private.get("context_provenance") != "offline synthetic signal; not trusted app telemetry"
            or private.get("protocol") != "PT-LOGIN-RATE-001-context-v1"
            or not private.get("labels_assigned_before_device_state")
            or private.get("labels_derived_from_rule_or_model")
            or seal.get("dataset_version") != private.get("version")):
        raise ValueError("Training accepts only the frozen synthetic context cohort")
    for name in ("validation", "test"):
        support = private["partitions"][name]
        if (support["positive_groups"] < 30 or support["benign_groups"] < 100
                or not support["rows"]):
            raise ValueError(f"{name} partition does not meet frozen group support")
    checks = {
        "test_sha256": private["partitions"]["test"]["sha256"],
        "test_seed_sha256": private["test_seed_sha256"],
        "test_rows": private["partitions"]["test"]["rows"],
        "test_positive_groups": private["partitions"]["test"]["positive_groups"],
        "test_benign_groups": private["partitions"]["test"]["benign_groups"],
        "validation_test_support_pass": private["validation_test_support_pass"],
    }
    if (any(seal.get(key) != value for key, value in checks.items())
            or seal.get("test_rows") != private["partitions"]["test"]["rows"]
            or not seal.get("validation_test_support_pass")):
        raise ValueError("Synthetic cohort support or seal consistency check failed")

    train_path = staging_dir / "train-inputs.jsonl"
    validation_path = staging_dir / "validation-inputs.jsonl"
    for name, path in (("train", train_path), ("validation", validation_path)):
        if sha256_file(path) != private["partitions"][name]["sha256"]:
            raise ValueError(f"{name} input digest differs from its manifest")
    train_data = load_partition(train_path, private["partitions"]["train"]["rows"])
    validation = load_partition(validation_path, private["partitions"]["validation"]["rows"])
    if len(np.unique(train_data["y"])) != 2:
        raise ValueError("Training partition must contain both labels")

    original, original_converged = fit_model(train_data["X"], train_data["y"])
    contextual, contextual_converged = fit_model(train_data["X_context"], train_data["y"])
    with threadpool_limits(limits=1):
        original_scores = original.predict_proba(validation["X"])[:, 1]
        context_scores = contextual.predict_proba(validation["X_context"])[:, 1]
    cutoffs = {
        "fixed_rate_limit": None,
        "context_early_warning": select_context_cutoff(validation["y"], validation["early_rule_score"]),
        "original_features_logistic": select_context_cutoff(validation["y"], original_scores),
        "context_logistic": select_context_cutoff(validation["y"], context_scores),
    }
    predictions = {
        "fixed_rate_limit": validation["fixed_rule"],
        "context_early_warning": validation["early_rule_score"] >= cutoffs["context_early_warning"],
        "original_features_logistic": original_scores >= cutoffs["original_features_logistic"],
        "context_logistic": context_scores >= cutoffs["context_logistic"],
    }
    validation_metrics = {
        name: metrics_with_onset_timing(validation["y"], predicted,
                                       validation["groups"], validation["timestamps"])
        for name, predicted in predictions.items()
    }
    models = {"original_features_logistic": original, "context_logistic": contextual}
    latencies = {
        "fixed_rate_limit": measure_latency(validation_path, "fixed_rule"),
        "context_early_warning": measure_latency(validation_path, "early_rule"),
        "original_features_logistic": measure_latency(
            validation_path, "original_model", model=original),
        "context_logistic": measure_latency(
            validation_path, "context_model", model=contextual),
    }

    prior_manifest_path = OLD_EVIDENCE / "frozen-manifest.json"
    prior_result_path = OLD_EVIDENCE / "final-results.json"
    prior_model_path = OLD_EVIDENCE / "login_abuse_model.joblib"
    prior_manifest = json.loads(prior_manifest_path.read_text(encoding="utf-8"))
    prior_result = json.loads(prior_result_path.read_text(encoding="utf-8"))
    prior_model_sha = sha256_file(prior_model_path)
    if (prior_manifest.get("model_sha256") != prior_model_sha
            or abs(prior_result["model"]["recall"] - 0.689655172413793) > 1e-12):
        raise ValueError("Preserved v3 artifact or 68.97% result does not match expected evidence")
    if evidence_dir.exists():
        if {path.name for path in evidence_dir.iterdir()} != {
                "cohort-preparation.json", "regression-tests.txt"}:
            raise FileExistsError("Refusing to overwrite follow-up evidence")
    else:
        evidence_dir.mkdir(parents=True)
    model_paths = {
        "original_features_logistic": evidence_dir / "login_abuse_original_features.joblib",
        "context_logistic": evidence_dir / "login_abuse_context.joblib",
    }
    for name, model in models.items():
        joblib.dump(model, model_paths[name], compress=3)
    config = {
        "study": "PT-LOGIN-RATE-001 trusted-context follow-up v1",
        "dataset_version": private["version"], "dataset_type": "synthetic",
        "context_provenance": private["context_provenance"],
        "feature_contract": {
            "original": list(FEATURES), "contextual": list(FEATURES_WITH_CONTEXT),
            "device_state_values": ["recognized", "unfamiliar", "unknown"],
            "device_state_encoding": {"recognized": [0, 0], "unfamiliar": [1, 0], "unknown": [0, 1]},
        },
        "window_seconds": WINDOW_SECONDS,
        "classifier": {"type": "LogisticRegression", "C": 1.0, "class_weight": "balanced",
                       "solver": "liblinear", "max_iter": 1000, "random_state": 17},
        "preprocessing": "separate StandardScaler fitted on train only for each logistic model",
        "rule": {"existing": "alert after 10 prior failures in 300 seconds",
                 "context_early_warning": "prior_failures_5m + 2 unfamiliar + 1 unknown",
                 "context_early_warning_cutoff": cutoffs["context_early_warning"]},
        "cutoffs": cutoffs,
        "threshold_selection": "validation maximum recall with <=1% false alerts per benign event; ties use lower cutoff; zero-alert point allowed",
        "validation": {"support": {"events": len(validation["y"]),
                                    "groups": validation["group_count"],
                                    "positive_events": int(np.sum(validation["y"] == 1)),
                                    "benign_events": int(np.sum(validation["y"] == 0))},
                       "methods": validation_metrics,
                       "paired_disagreements_vs_early_rule": {
                           name: paired_disagreements(validation["y"], predicted,
                               predictions["context_early_warning"])
                           for name, predicted in predictions.items() if name != "context_early_warning"},
                       "empty_prior_history_rows": validation["empty_history_rows"],
                       "no_score_rows": 0},
        "warm_latency": latencies,
        "model_size_bytes": {name: path.stat().st_size for name, path in model_paths.items()},
        "training_converged": {"original_features_logistic": original_converged,
                               "context_logistic": contextual_converged},
        "training_iterations": {"original_features_logistic": int(original[-1].n_iter_[0]),
                                "context_logistic": int(contextual[-1].n_iter_[0])},
        "dependencies": {name: importlib.metadata.version(name) for name in DEPENDENCIES},
        "prior_frozen_result": {
            "model_sha256": prior_model_sha,
            "frozen_manifest_sha256": sha256_file(prior_manifest_path),
            "final_result_sha256": sha256_file(prior_result_path),
            "recall": prior_result["model"]["recall"]},
        "created_utc": datetime.now(timezone.utc).isoformat(),
    }
    config_path = evidence_dir / "model-config.json"
    config_path.write_text(json.dumps(config, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    code_hashes = {name: sha256_file(ROOT / name) for name in CODE_FILES}
    data_hashes = {
        "train_inputs_sha256": sha256_file(train_path),
        "validation_inputs_sha256": sha256_file(validation_path),
        "private_split_manifest_sha256": sha256_file(private_path),
        "sealed_test_manifest_sha256": sha256_file(seal_path),
        "test_sha256": seal["test_sha256"],
        "test_scenario_map_sha256": seal["test_scenario_map_sha256"],
        "test_seed_sha256": seal["test_seed_sha256"],
        "cohort_preparation_sha256": sha256_file(evidence_dir / "cohort-preparation.json"),
        "regression_tests_sha256": sha256_file(evidence_dir / "regression-tests.txt"),
    }
    frozen = {
        "status": "frozen_before_test_read", "frozen_utc": datetime.now(timezone.utc).isoformat(),
        "protocol": "PT-LOGIN-RATE-001-context-v1", "candidate": "pt-login-rate-context-followup-v1",
        "models": {name: {"path": path.name, "sha256": sha256_file(path)}
                   for name, path in model_paths.items()},
        "config_sha256": sha256_file(config_path), "code_sha256": code_hashes,
        "data_sha256": data_hashes, "test_support_pass": seal["validation_test_support_pass"],
        "test_rows": seal["test_rows"], "test_positive_groups": seal["test_positive_groups"],
        "test_benign_groups": seal["test_benign_groups"], "cutoffs": cutoffs,
        "dependencies": config["dependencies"], "prior_frozen_result": config["prior_frozen_result"],
    }
    frozen_path = evidence_dir / "frozen-manifest.json"
    frozen_path.write_text(json.dumps(frozen, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    report = {"candidate": frozen["candidate"], "cutoffs": cutoffs,
              "validation": validation_metrics, "warm_latency": latencies,
              "training_converged": config["training_converged"],
              "model_sha256": {name: row["sha256"] for name, row in frozen["models"].items()},
              "test_sha256_sealed": seal["test_sha256"],
              "test_seed_sha256_sealed": seal["test_seed_sha256"]}
    (evidence_dir / "validation-results.json").write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"candidate": frozen["candidate"], "cutoffs": cutoffs,
                      "model_sha256": report["model_sha256"],
                      "test_sha256_frozen": seal["test_sha256"],
                      "test_seed_sha256_frozen": seal["test_seed_sha256"],
                      "validation_recall": {name: row["recall"]
                                            for name, row in validation_metrics.items()},
                      "training_converged": config["training_converged"],
                      "latency_p95_ms": {name: row["p95_ms"] for name, row in latencies.items()}},
                     sort_keys=True))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("staging_dir")
    parser.add_argument("evidence_dir")
    args = parser.parse_args()
    train(args.staging_dir, args.evidence_dir)
