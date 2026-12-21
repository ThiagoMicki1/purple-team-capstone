"""Fit and freeze the protocol's logistic model and rate rule using train/validation only."""

import importlib.metadata
import json
import sys
import time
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
from ddos_flow import FEATURES, project
from ddos_flow_benchmark import (TARGET_FPR, load_partition, metrics, paired_disagreements,
                                 select_cutoff, sha256_file, write_json)


CODE_FILES = (
    "docs/ddos-flow-data-audit.md", "docs/ddos-flow-protocol-synthetic-v1.md",
    "docs/ddos-flow-runbook.md", "docs/ddos-flow-runtime-followup.md",
    "requirements-detector.lock", "lab/Detector.Dockerfile", "lab/Detector.Dockerfile.dockerignore",
    "lab/protection/ddos_flow.py", "lab/protection/ids.py", "lab/protection/runtime.py",
    "lab/protection/input_profiles.py",
    "lab/ddos_flow/compose.yaml", "lab/ddos_flow/demo.py", "lab/ddos_flow/gate_operator.py",
    "lab/ddos_flow/proxy.py", "lab/ddos_flow/recorder.py",
    "scripts/prepare_ddos_synthetic.py", "scripts/ddos_flow_benchmark.py",
    "scripts/train_ddos_flow.py", "scripts/evaluate_ddos_flow.py",
    "tests/test_ddos_flow.py",
)


def latency(model, rows, rule_cutoff, repeats=3000):
    model_ms, rule_ms = [], []
    summary = rows[0]["summary"]
    with threadpool_limits(limits=1):
        for _ in range(300):
            sample = project(summary)
            model.predict_proba(sample.reshape(1, -1))
            _ = sample[0] >= rule_cutoff
        for index in range(repeats):
            started = time.perf_counter_ns()
            sample = project(summary)
            model.predict_proba(sample.reshape(1, -1))
            model_ms.append((time.perf_counter_ns() - started) / 1_000_000)
            started = time.perf_counter_ns()
            sample = project(summary)
            _ = sample[0] >= rule_cutoff
            rule_ms.append((time.perf_counter_ns() - started) / 1_000_000)
    return {"scope": "warm in-process score call; excludes window acquisition",
            "warmup_calls": 300, "measured_calls": repeats,
            "model_p50_ms": float(np.percentile(model_ms, 50)),
            "model_p95_ms": float(np.percentile(model_ms, 95)),
            "rate_rule_p50_ms": float(np.percentile(rule_ms, 50)),
            "rate_rule_p95_ms": float(np.percentile(rule_ms, 95)), "target_p95_ms": 20.0}


def train(staging_dir, evidence_dir):
    staging_dir, evidence_dir = Path(staging_dir).resolve(), Path(evidence_dir).resolve()
    evidence_dir.mkdir(parents=True, exist_ok=False)
    cohort = json.loads((staging_dir / "cohort-manifest.json").read_text(encoding="utf-8"))
    seal = json.loads((staging_dir / "sealed-test-manifest.json").read_text(encoding="utf-8"))
    if (cohort.get("protocol") != "ddos-flow-synthetic-v1"
            or cohort.get("evidence_class") != "controlled synthetic lab"
            or not cohort.get("validation_test_support_pass")
            or not seal.get("validation_test_support_pass")
            or seal.get("test_scenario_counts_sealed") is not True
            or cohort.get("test_seed_sha256") != seal.get("test_seed_sha256")):
        raise ValueError("Synthetic cohort support or test seal metadata failed")
    for split in ("train", "validation", "test"):
        support = cohort["partitions"][split]["groups"]
        if (support != {"positive": 30, "benign": 120}
                or cohort["partitions"][split]["rows"] != 1050):
            raise ValueError(f"Unexpected fixed cohort design in {split}")
    train_path = staging_dir / "train-inputs.jsonl"
    validation_path = staging_dir / "validation-inputs.jsonl"
    if any((evidence_dir / name).exists() for name in ("model.joblib", "config.json", "frozen.json")):
        raise FileExistsError("Refusing to overwrite a frozen DDoS candidate")

    train_data = load_partition(train_path)
    validation_data = load_partition(validation_path)
    if train_data["group_count"] != 150 or validation_data["group_count"] != 150:
        raise ValueError("Training and validation must contain the frozen group counts")
    if len(np.unique(train_data["y"])) != 2:
        raise ValueError("Training partition must contain both labels")

    model = make_pipeline(StandardScaler(), LogisticRegression(
        C=1.0, class_weight="balanced", solver="liblinear", max_iter=1000,
        random_state=20261205))
    with warnings.catch_warnings(record=True) as caught, threadpool_limits(limits=1):
        warnings.simplefilter("always", ConvergenceWarning)
        model.fit(train_data["X"], train_data["y"])
    converged = not any(issubclass(item.category, ConvergenceWarning) for item in caught)
    validation_scores = model.predict_proba(validation_data["X"])[:, 1]
    model_selection = select_cutoff(validation_data["y"], validation_scores)
    rule_selection = select_cutoff(validation_data["y"], validation_data["X"][:, 0])
    model_validation_predictions = validation_scores >= model_selection["cutoff"]
    rule_validation_predictions = validation_data["X"][:, 0] >= rule_selection["cutoff"]
    validation_results = {
        "model": metrics(validation_data, model_validation_predictions),
        "rate_rule": metrics(validation_data, rule_validation_predictions),
        "paired_disagreements": paired_disagreements(
            validation_data["y"], model_validation_predictions, rule_validation_predictions),
    }
    model_path = evidence_dir / "model.joblib"
    joblib.dump(model, model_path, compress=3)
    config = {
        "model_version": "pt-ddos-flow-logreg-synthetic-v1",
        "feature_names": list(FEATURES), "window_seconds": 10,
        "preprocessing": "StandardScaler fitted on train only",
        "classifier": {"type": "LogisticRegression", "C": 1.0,
                       "class_weight": "balanced", "solver": "liblinear",
                       "max_iter": 1000, "random_state": 20261205},
        "model_cutoff": model_selection["cutoff"],
        "model_cutoff_selection": model_selection,
        "rate_rule": {"name": "fixed packets-per-second rule",
                      "expression": "packets_per_second >= cutoff",
                      "cutoff": rule_selection["cutoff"],
                      "cutoff_selection": rule_selection},
        "false_alert_budget": TARGET_FPR,
        "validation_results": validation_results,
        "warm_latency": latency(model, validation_data["rows"], rule_selection["cutoff"]),
        "training_converged": converged,
        "training_iterations": int(model[-1].n_iter_[0]),
        "dependencies": {name: importlib.metadata.version(name) for name in
                          ("numpy", "scikit-learn", "scipy", "joblib", "threadpoolctl")},
        "dataset_type": "synthetic", "evidence_class": "controlled synthetic lab",
        "created_utc": datetime.now(timezone.utc).isoformat(),
    }
    config_path = evidence_dir / "config.json"
    write_json(config_path, config)
    code_hashes = {name: sha256_file(ROOT / name) for name in CODE_FILES}
    runtime_hashes = {"ddos_flow.py": code_hashes["lab/protection/ddos_flow.py"],
                      "ids.py": code_hashes["lab/protection/ids.py"]}
    frozen = {
        "status": "frozen_before_test_read", "frozen_utc": datetime.now(timezone.utc).isoformat(),
        "evidence_class": "controlled synthetic lab", "candidate": config["model_version"],
        "model_sha256": sha256_file(model_path), "config_sha256": sha256_file(config_path),
        "runtime_code_sha256": runtime_hashes, "code_sha256": code_hashes,
        "data_sha256": {
            "train_inputs": sha256_file(train_path),
            "validation_inputs": sha256_file(validation_path),
            "sealed_test": seal["test_sha256"],
            "sealed_test_manifest": sha256_file(staging_dir / "sealed-test-manifest.json"),
            "cohort_manifest": sha256_file(staging_dir / "cohort-manifest.json"),
            "test_seed": seal["test_seed_sha256"],
        },
        "support": {name: cohort["partitions"][name]["groups"] for name in ("train", "validation", "test")},
        "test_rows": seal["test_rows"], "test_support_pass": seal["validation_test_support_pass"],
        "model_cutoff": model_selection["cutoff"], "rate_rule_cutoff": rule_selection["cutoff"],
        "policy": {"mode": "monitor_only", "service_id": "capstone-ddos-recorder",
                   "route": "/ddos-recorder/targeted", "method": "GET", "deny_status": 403,
                   "expiry_seconds": 600,
                   "controls": ["/ddos-recorder/control", "/ddos-recorder/below-threshold"],
                   "approval_request_id": "DDOS-GATE-APPROVAL-2026-12-05-01",
                   "alert_only_default": True,
                   "temporary_gate_requires_separate_owner_approval": True},
        "dependencies": config["dependencies"], "training_converged": converged,
    }
    write_json(evidence_dir / "frozen.json", frozen)
    write_json(evidence_dir / "validation-results.json", {
        "candidate": frozen["candidate"], "evidence_class": frozen["evidence_class"],
        "model_cutoff": model_selection, "rate_rule_cutoff": rule_selection,
        "methods": validation_results, "warm_latency": config["warm_latency"],
        "model_sha256": frozen["model_sha256"], "frozen_utc": frozen["frozen_utc"],
    })
    print(json.dumps({"candidate": frozen["candidate"],
                      "model_sha256": frozen["model_sha256"],
                      "model_cutoff": model_selection["cutoff"],
                      "rate_rule_cutoff": rule_selection["cutoff"],
                      "validation_model_recall": validation_results["model"]["window_recall"],
                      "validation_rate_rule_recall": validation_results["rate_rule"]["window_recall"],
                      "validation_test_support_pass": seal["validation_test_support_pass"],
                      "test_scenario_metrics_read": False,
                      "frozen_utc": frozen["frozen_utc"]}, sort_keys=True))
    return frozen


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("staging_dir")
    parser.add_argument("evidence_dir")
    arguments = parser.parse_args()
    train(arguments.staging_dir, arguments.evidence_dir)
