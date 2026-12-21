"""Fit and freeze one validation-selected login-abuse logistic regression."""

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
from login_abuse_features import FEATURES, WINDOW_SECONDS
from login_abuse_benchmark import (iter_examples, load_partition, method_metrics,
                                   select_cutoff, sha256_file)


CODE_FILES = (
    "docs/login-abuse-ml-protocol.md",
    "docs/login-abuse-ml-protocol-v2-synthetic.md",
    "docs/login-abuse-ml-protocol-v3-synthetic.md",
    "docs/login-abuse-ml-plan.md",
    "requirements-detector.lock",
    "lab/protection/login_abuse_features.py",
    "scripts/prepare_login_abuse.py",
    "scripts/prepare_login_abuse_synthetic.py",
    "scripts/prepare_login_abuse_synthetic_v3.py",
    "scripts/login_abuse_benchmark.py",
    "scripts/train_login_abuse.py",
    "scripts/evaluate_login_abuse.py",
)


def train(staging_dir, evidence_dir):
    staging_dir = Path(staging_dir).resolve()
    evidence_dir = Path(evidence_dir).resolve()
    private = json.loads((staging_dir / "private-split-manifest.json").read_text(encoding="utf-8"))
    sealed = json.loads((staging_dir / "sealed-test-manifest.json").read_text(encoding="utf-8"))
    if private.get("dataset_type") != "synthetic" or \
            private.get("version") != "synthetic-scenarios-v2-random-test-seed":
        raise ValueError("This training entry point accepts only the frozen synthetic cohort")
    test_partition = private["partitions"]["test"]
    if (not private["validation_test_support_pass"]
            or not sealed["validation_test_support_pass"]
            or private["version"] != sealed["dataset_version"]
            or private["test_seed_sha256"] != sealed["test_seed_sha256"]
            or test_partition["sha256"] != sealed["test_sha256"]
            or test_partition["rows"] != sealed["test_rows"]
            or test_partition["positive_groups"] != sealed["test_positive_groups"]
            or test_partition["benign_groups"] != sealed["test_benign_groups"]):
        raise ValueError("Synthetic cohort support or sealed-manifest consistency check failed")
    if not private["validation_test_support_pass"]:
        print("confirmatory_support_pass=false; fitting remains exploratory")
    train_path = staging_dir / "train-inputs.jsonl"
    validation_path = staging_dir / "validation-inputs.jsonl"
    model_path = evidence_dir / "login_abuse_model.joblib"
    config_path = evidence_dir / "model-config.json"
    frozen_path = evidence_dir / "frozen-manifest.json"
    if any(path.exists() for path in (model_path, config_path, frozen_path)):
        raise FileExistsError("Refusing to overwrite an existing frozen login-abuse candidate")

    train_data = load_partition(train_path, private["partitions"]["train"]["rows"])
    validation_data = load_partition(validation_path, private["partitions"]["validation"]["rows"])
    if len(np.unique(train_data["y"])) != 2:
        raise ValueError("Training partition must contain both labels")
    model = make_pipeline(
        StandardScaler(),
        LogisticRegression(C=1.0, class_weight="balanced", solver="liblinear",
                           max_iter=1000, random_state=17),
    )
    with warnings.catch_warnings(record=True) as caught, threadpool_limits(limits=1):
        warnings.simplefilter("always", ConvergenceWarning)
        model.fit(train_data["X"], train_data["y"])
    converged = not any(issubclass(item.category, ConvergenceWarning) for item in caught)
    with threadpool_limits(limits=1):
        validation_scores = model.predict_proba(validation_data["X"])[:, 1]
    cutoff = select_cutoff(validation_data["y"], validation_scores)
    validation_predictions = validation_scores >= cutoff
    with threadpool_limits(limits=1):
        model_metrics = method_metrics(
            validation_data["y"], validation_predictions,
            validation_data["groups"], validation_data["timestamps"])
        rule_metrics = method_metrics(
            validation_data["y"], validation_data["rule"],
            validation_data["groups"], validation_data["timestamps"])

    latency = []
    with threadpool_limits(limits=1):
        for index, item in enumerate(iter_examples(validation_path, model=model)):
            if index >= 1000:
                latency.append(item["latency_ns"] / 1_000_000)
            if index >= 10_999:
                break
    latency_report = {
        "scope": "warm per-event feature projection plus predict_proba; validation stream",
        "warmup_events": min(1000, private["partitions"]["validation"]["rows"]),
        "measured_events": len(latency),
        "p50_ms": float(np.percentile(latency, 50)) if latency else None,
        "p95_ms": float(np.percentile(latency, 95)) if latency else None,
        "target_ms": 20.0,
    }

    joblib.dump(model, model_path, compress=3)
    config = {
        "model_version": "pt-login-rate-logreg-v3-synthetic",
        "cutoff": cutoff,
        "threshold_selected_on": "validation only; maximum recall under 1% benign-window false alerts",
        "feature_names": list(FEATURES),
        "window_seconds": WINDOW_SECONDS,
        "preprocessing": "StandardScaler fitted on train only",
        "classifier": {"type": "LogisticRegression", "C": 1.0,
                       "class_weight": "balanced", "solver": "liblinear",
                       "max_iter": 1000, "random_state": 17},
        "baseline": {"name": "PT-LOGIN-RATE-001 fixed rate limit",
                     "window_seconds": WINDOW_SECONDS, "failed_attempts": 10,
                     "fires_on": "request arrival after 10 prior failures"},
        "label": private.get("label", "Is Account Takeover"),
        "dataset_version": private["version"],
        "dataset_type": private.get("dataset_type", "public"),
        "dataset_archive_sha256": private.get("archive_sha256"),
        "development_scenario_counts": private.get("scenario_counts"),
        "split_support_pass": private["validation_test_support_pass"],
        "validation": {
            "model": model_metrics, "fixed_rule": rule_metrics,
            "paired_disagreements": {
                "model_only": int(np.sum(validation_predictions & ~validation_data["rule"])),
                "rule_only": int(np.sum(validation_data["rule"] & ~validation_predictions)),
            },
            "empty_prior_history_rows": validation_data["empty_history_rows"],
            "no_score_rows": 0,
        },
        "warm_latency": latency_report,
        "model_size_bytes": model_path.stat().st_size,
        "training_converged": converged,
        "training_iterations": int(model[-1].n_iter_[0]),
        "dependencies": {name: importlib.metadata.version(name) for name in
                          ("numpy", "scikit-learn", "scipy", "joblib", "threadpoolctl")},
        "created_utc": datetime.now(timezone.utc).isoformat(),
    }
    config_path.write_text(json.dumps(config, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    code_hashes = {name: sha256_file(ROOT / name) for name in CODE_FILES}
    data_hashes = {
        "train_inputs_sha256": sha256_file(train_path),
        "validation_inputs_sha256": sha256_file(validation_path),
        "sealed_test_sha256": sealed["test_sha256"],
        "sealed_test_scenario_map_sha256": sealed["test_scenario_map_sha256"],
        "test_seed_sha256": sealed["test_seed_sha256"],
        "private_split_manifest_sha256": sha256_file(staging_dir / "private-split-manifest.json"),
        "source_archive_sha256": private.get("archive_sha256"),
    }
    frozen = {
        "status": "frozen_before_test_read",
        "frozen_utc": datetime.now(timezone.utc).isoformat(),
        "candidate": config["model_version"],
        "model_sha256": sha256_file(model_path),
        "config_sha256": sha256_file(config_path),
        "code_sha256": code_hashes,
        "data_sha256": data_hashes,
        "test_support_pass": private["validation_test_support_pass"],
        "test_rows": sealed["test_rows"],
        "test_positive_groups": sealed["test_positive_groups"],
        "test_benign_groups": sealed["test_benign_groups"],
        "baseline": config["baseline"],
        "cutoff": cutoff,
        "dependencies": config["dependencies"],
    }
    frozen_path.write_text(json.dumps(frozen, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    validation_report = {
        "candidate": frozen["candidate"], "model": model_metrics,
        "fixed_rule": rule_metrics, "cutoff": cutoff,
        "false_alert_budget": 0.01, "warm_latency": latency_report,
        "training_converged": converged,
        "support_pass": private["validation_test_support_pass"],
        "model_sha256": frozen["model_sha256"],
    }
    (evidence_dir / "validation-results.json").write_text(
        json.dumps(validation_report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"candidate": frozen["candidate"], "cutoff": cutoff,
                      "model_sha256": frozen["model_sha256"],
                      "test_sha256_frozen": sealed["test_sha256"],
                      "test_seed_sha256_frozen": sealed["test_seed_sha256"],
                      "support_pass": private["validation_test_support_pass"],
                      "validation_recall": model_metrics["recall"],
                      "validation_false_alert_rate": model_metrics["false_alert_rate_per_benign_window"],
                      "latency_p95_ms": latency_report["p95_ms"]}, sort_keys=True))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("staging_dir")
    parser.add_argument("evidence_dir")
    args = parser.parse_args()
    train(args.staging_dir, args.evidence_dir)
