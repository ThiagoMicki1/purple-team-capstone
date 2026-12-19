"""Compare frozen and input-only XSS detectors on grouped calibration data."""

import hashlib
import importlib.util
import json
import os
import statistics
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

import joblib
import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression


HERE = Path(__file__).resolve().parent
ROOT = Path(__file__).resolve().parents[4]
TEMP = Path(os.environ["LOCALAPPDATA"]) / "Temp/phase5-xss-improvement-20261124/development"
BASELINE = ROOT / "evidence/phase-3/default/shared"
PREVIOUS = ROOT / "evidence/original-workflow/ten-category-phase-5/phase5-experiments-20261120/bundles/separate-route-free-keys-v2"
PRIOR_SCRIPT = ROOT / "evidence/original-workflow/ten-category-phase-5/phase5-experiments-20261120/compare_dev_candidates.py"
EXPECTED_SPLITS = {
    "fit-rows.json": "a77fdcb09060e03d2a52cfe4ddeab728a2056f2d5e7c737883522fa8d373eea8",
    "calibration-rows-v2.json": "fdca532b3d3bbfc8a4a2c1198bc5e262031c5479d954d6a74329d6fafb5905d5",
}
FPR_LIMIT = 0.01
RECALL_LIMIT = 0.95
GROUP_RECALL_LIMIT = 0.80
MAX_FEATURES = 50_000


sys.path.insert(0, str(ROOT / "scripts"))
from offline_detector import Detector, request_text  # noqa: E402


def sha_file(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def import_prior_preprocessor():
    spec = importlib.util.spec_from_file_location("prior_candidate_code", PRIOR_SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.preprocess


def load_rows(name):
    path = TEMP / name
    if sha_file(path) != EXPECTED_SPLITS[name]:
        raise ValueError(f"Development split hash changed: {name}")
    return json.loads(path.read_text(encoding="utf-8"))["rows"]


def extract_value(row):
    if (not isinstance(row.get("value"), str) or row.get("method") != "GET"
            or row.get("body") != "" or len(row["target"].encode("utf-8")) > 2048):
        return None
    parsed = urlsplit(row["target"])
    pairs = parse_qsl(parsed.query, keep_blank_values=True, strict_parsing=True, max_num_fields=2)
    if parsed.path != "/search" or len(pairs) != 1 or pairs[0][0] != "q" or pairs[0][1] != row["value"]:
        return None
    return pairs[0][1]


def timed_scores(rows, scorer):
    scores, elapsed = [], []
    for row in rows:
        value = extract_value(row)
        if value is None:
            scores.append(None)
            continue
        start = time.perf_counter_ns()
        score = float(scorer(row, value))
        elapsed.append((time.perf_counter_ns() - start) / 1_000_000)
        scores.append(score)
    return scores, elapsed


def metrics(rows, scores, threshold):
    records = []
    for row, score in zip(rows, scores, strict=True):
        records.append({"label": row["label"], "group": row["group"],
                        "pattern_family": row["pattern_family"],
                        "detected": score is not None and score >= threshold,
                        "no_score": score is None})
    positives = [r for r in records if r["label"] == "xss"]
    benign = [r for r in records if r["label"] == "benign"]
    tp = sum(r["detected"] for r in positives)
    fp = sum(r["detected"] for r in benign)
    fn, tn = len(positives) - tp, len(benign) - fp
    group_rows = defaultdict(list)
    family_rows = defaultdict(list)
    benign_rows = defaultdict(list)
    for record in records:
        if record["label"] == "xss":
            group_rows[record["group"]].append(record)
            family_rows[record["pattern_family"]].append(record)
        else:
            benign_rows[record["group"]].append(record)

    def group_recall(data):
        n = len(data)
        found = sum(r["detected"] for r in data)
        return {"detected": found, "positives": n,
                "misses": n - found, "recall": found / n if n else 0.0,
                "qualifies": n >= 20}

    recall = tp / len(positives) if positives else 0.0
    fpr = fp / len(benign) if benign else 0.0
    group_metrics = {name: group_recall(data) for name, data in sorted(group_rows.items())}
    family_metrics = {name: group_recall(data) for name, data in sorted(family_rows.items())}
    source_groups_ok = all(g["recall"] >= GROUP_RECALL_LIMIT for g in group_metrics.values() if g["qualifies"])
    pattern_families_ok = all(g["recall"] >= GROUP_RECALL_LIMIT for g in family_metrics.values() if g["qualifies"])
    return {
        "rows": len(records), "positives": len(positives), "benign": len(benign),
        "tp": tp, "fn": fn, "fp": fp, "tn": tn,
        "precision": tp / (tp + fp) if tp + fp else 0.0,
        "recall": recall, "false_positive_rate": fpr,
        "no_score_total": sum(r["no_score"] for r in records),
        "no_score_positives": sum(r["no_score"] for r in positives),
        "positive_source_groups": group_metrics, "positive_pattern_families": family_metrics,
        "false_alerts_by_benign_group": {name: sum(r["detected"] for r in data)
                                          for name, data in sorted(benign_rows.items())},
        "development_gates": {
            "recall_at_least_95_percent": recall >= RECALL_LIMIT,
            "false_alert_rate_at_most_1_percent": fp <= int(len(benign) * FPR_LIMIT),
            "all_source_groups_with_20_plus_at_least_80_percent": source_groups_ok,
            "all_pattern_families_with_20_plus_at_least_80_percent_diagnostic": pattern_families_ok,
            "all_groups_with_20_plus_at_least_80_percent": source_groups_ok,
        },
    }


def latency_summary(values):
    if not values:
        return {"scored": 0, "median_ms": None, "p95_ms": None}
    ordered = sorted(values)
    return {"scored": len(values), "median_ms": statistics.median(ordered),
            "p95_ms": ordered[max(0, int(0.95 * len(ordered)) - 1)]}


def passes_dev_gates(result):
    gates = result["development_gates"]
    return all(gates[name] for name in (
        "recall_at_least_95_percent", "false_alert_rate_at_most_1_percent",
        "all_groups_with_20_plus_at_least_80_percent"))


def choose_threshold(rows, scores):
    benign_n = sum(row["label"] == "benign" for row in rows)
    max_fp = int(benign_n * FPR_LIMIT)
    finite = np.asarray([score for score in scores if score is not None], dtype=float)
    candidates = np.unique(np.append(finite, np.nextafter(finite.max(), np.inf)))
    feasible = []
    all_candidates = []
    for threshold in candidates:
        result = metrics(rows, scores, float(threshold))
        groups_ok = result["development_gates"]["all_groups_with_20_plus_at_least_80_percent"]
        row = (groups_ok, result["recall"], -result["fp"], float(threshold), result)
        all_candidates.append(row)
        if result["fp"] <= max_fp:
            feasible.append(row)
    selected = max(feasible or all_candidates, key=lambda item: item[:4])
    return selected[3], selected[4], bool(feasible)


def main():
    fit_rows = load_rows("fit-rows.json")
    cal_rows = load_rows("calibration-rows-v2.json")
    if not fit_rows or not cal_rows:
        raise ValueError("Empty development split")
    baseline_contract = json.loads((BASELINE / "contract.json").read_text(encoding="utf-8"))
    prior_contract = json.loads((PREVIOUS / "contract.json").read_text(encoding="utf-8"))
    baseline = Detector(BASELINE)
    preprocess = import_prior_preprocessor()
    prior_vectorizer = joblib.load(PREVIOUS / "vectorizer.joblib")
    prior_model = joblib.load(PREVIOUS / "xss.joblib")
    for name, expected in prior_contract["files"].items():
        if sha_file(PREVIOUS / name) != expected:
            raise ValueError(f"Prior candidate artifact hash mismatch: {name}")

    calibration = {}
    fixed_thresholds = {}
    def baseline_score(row, _value):
        return baseline.probabilities([request_text(row)])[0, 1]
    fixed_thresholds["frozen_request_model"] = baseline_contract["thresholds"]["xss"]
    calibration["frozen_request_model"], latency_a = timed_scores(cal_rows, baseline_score)

    def prior_score(row, _value):
        text = preprocess(row, "route-free-keys-v2")
        features = prior_vectorizer.transform([text])
        return prior_model.predict_proba(features)[0, 1]
    fixed_thresholds["previous_encoded_request_candidate"] = prior_contract["thresholds"]["xss"]
    calibration["previous_encoded_request_candidate"], latency_b = timed_scores(cal_rows, prior_score)

    results = {}
    latencies = {"frozen_request_model": latency_a,
                 "previous_encoded_request_candidate": latency_b}
    for name, scores in calibration.items():
        fixed = fixed_thresholds.get(name)
        if fixed is not None:
            results[name + "_fixed"] = {"threshold": fixed,
                                        **metrics(cal_rows, scores, fixed),
                                        "latency_ms": latency_summary(latencies[name])}
        threshold, report, benign_budget_available = choose_threshold(cal_rows, scores)
        results[name + "_calibrated"] = {
            "threshold": threshold, "benign_budget_available": benign_budget_available,
            **report, "latency_ms": latency_summary(latencies[name]),
            "selection_uses_calibration_rows": True,
        }

    value_artifacts = None
    if not passes_dev_gates(results["frozen_request_model_calibrated"]):
        fit_text = [extract_value(row) for row in fit_rows]
        if any(value is None for value in fit_text):
            raise ValueError("Fit row violates verified xss_search input contract")
        labels = np.asarray([row["label"] == "xss" for row in fit_rows])
        vectorizer = TfidfVectorizer(analyzer="char", ngram_range=(3, 5), max_features=MAX_FEATURES)
        fit_features = vectorizer.fit_transform(fit_text)
        value_model = LogisticRegression(random_state=1729, max_iter=1000, class_weight="balanced")
        value_model.fit(fit_features, labels)
        artifact_dir = HERE / "artifacts"
        artifact_dir.mkdir(exist_ok=True)
        vectorizer_path = artifact_dir / "xss-input-only-vectorizer.joblib"
        model_path = artifact_dir / "xss-input-only-model.joblib"
        joblib.dump(vectorizer, vectorizer_path)
        joblib.dump(value_model, model_path)
        model_hash, vectorizer_hash = sha_file(model_path), sha_file(vectorizer_path)

        def value_score(_row, value):
            features = vectorizer.transform([value])
            return value_model.predict_proba(features)[0, list(value_model.classes_).index(True)]
        value_scores, latency_c = timed_scores(cal_rows, value_score)
        threshold, report, benign_budget_available = choose_threshold(cal_rows, value_scores)
        results["new_decoded_value_model_calibrated"] = {
            "threshold": threshold, "benign_budget_available": benign_budget_available,
            **report, "latency_ms": latency_summary(latency_c),
            "selection_uses_calibration_rows": True,
        }
        value_artifacts = {"model_sha256": model_hash, "vectorizer_sha256": vectorizer_hash,
                           "fit_rows": len(fit_rows), "features": {"field": "decoded q value only",
                               "analyzer": "char", "ngram_range": [3, 5], "max_features": MAX_FEATURES,
                               "class_weight": "balanced", "max_iter": 1000},
                           "version_seed": "p5-xss-input-only-20261124-v1"}

    selected_name = next((name for name in (
        "frozen_request_model_calibrated",
        "previous_encoded_request_candidate_calibrated",
        "new_decoded_value_model_calibrated",
    ) if name in results and passes_dev_gates(results[name])), None)
    result = {
        "status": "DEVELOPMENT_COMPARISON_COMPLETE",
        "protocol": "xss-dev-calibration/v1",
        "fit_sha256": EXPECTED_SPLITS["fit-rows.json"],
        "calibration_sha256": EXPECTED_SPLITS["calibration-rows-v2.json"],
        "fit_rows": len(fit_rows), "calibration_rows": len(cal_rows),
        "threshold_selection": {"max_false_alerts": int(sum(r["label"] == "benign" for r in cal_rows) * FPR_LIMIT),
                                "minimum_recall": RECALL_LIMIT,
                                "minimum_qualifying_group_recall": GROUP_RECALL_LIMIT,
                                "acceptance_group_definition": "predeclared source groups carried from the prior failed benchmark; pattern-family scores are disclosed diagnostics, not a replacement group taxonomy",
                                "policy": "Within the benign false-alert budget, prefer all qualifying source groups >=80%, then higher overall recall, then fewer false alerts, then the higher threshold."},
        "configurations": results,
        "candidate_selection": {"development_candidate": selected_name,
                                "meets_all_development_gates": selected_name is not None,
                                "input_only_model_fitted_only_after_frozen_threshold_calibration_fell_short": value_artifacts is not None,
                                "final_scoring_performed": False},
        "artifacts": {"new_decoded_value_model": value_artifacts},
        "no_score": {"invalid_or_missing_runtime_inputs_in_calibration": sum(
            extract_value(row) is None for row in cal_rows),
            "empty_values_are_scoreable": True,
            "staging_missing_or_over_limit_cases": "reused from pinned input handoff report"},
        "raw_values_logged": False,
        "labeled_rows_sent_to_app_or_proxy": False,
        "original_holdouts_opened": False,
        "limitations": ["Calibration results select thresholds and are not independent final evidence.",
                        "All data is projected to one Juice Shop search profile; no app attribution is present.",
                        "Mendeley source lineage overlap with the frozen baseline's training data cannot be ruled out."]
    }
    output = HERE / "xss-development-comparison.json"
    output.write_text(json.dumps(result, indent=2, sort_keys=True, allow_nan=False) + "\n", encoding="utf-8")
    print(json.dumps({"status": result["status"], "selected_candidate": selected_name,
                      "configurations": {name: {"threshold": data["threshold"], "tp": data["tp"],
                          "fn": data["fn"], "fp": data["fp"], "tn": data["tn"],
                          "no_score": data["no_score_total"], "recall": data["recall"],
                          "fpr": data["false_positive_rate"], "group_recall": data["positive_source_groups"],
                          "latency_ms": data["latency_ms"]} for name, data in results.items()},
                      "result": str(output), "raw_values_emitted": False}, indent=2))


if __name__ == "__main__":
    main()
