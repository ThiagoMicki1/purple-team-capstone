"""Choose higher-precision thresholds on calibration with recall margin, then check dev-eval."""

import importlib.util
import json
import os
from pathlib import Path

import joblib

ROOT = Path(__file__).resolve().parents[4]
HERE = Path(__file__).resolve().parent
TEMP = Path(os.environ["LOCALAPPDATA"]) / "Temp/phase5-xss-precision-20261124"
SPLITS = TEMP / "splits"
ARTIFACTS = HERE / "artifacts"
PREPARED = HERE / "xss-precision-split-manifest.json"
MODULE_PATH = HERE / "compare_xss_precision_candidates.py"
MIN_CAL_RECALL = 0.98
MIN_CAL_GROUP_RECALL = 0.90
MAX_CAL_FPR = 0.01


def main():
    spec = importlib.util.spec_from_file_location("xss_precision_compare", MODULE_PATH)
    compare = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(compare)
    manifest = json.loads(PREPARED.read_text(encoding="utf-8"))
    fit_manifest_hash = compare.sha_file(PREPARED)
    cal = compare.load_rows("calibration-rows.json", manifest["split_file_hashes"]["calibration"])
    dev = compare.load_rows("development_evaluation-rows.json", manifest["split_file_hashes"]["development_evaluation"])
    reports = {}
    candidates = [
        ("dedicated_context_c1", "context", "dedicated_context_c1-model.joblib", "dedicated_context_c1-vectorizer.joblib"),
        ("dedicated_context_c025", "context", "dedicated_context_c025-model.joblib", "dedicated_context_c025-vectorizer.joblib"),
        ("dedicated_decoded_c1", "decoded", "dedicated_decoded_c1-model.joblib", "dedicated_decoded_c1-vectorizer.joblib"),
        ("dedicated_decoded_c025", "decoded", "dedicated_decoded_c025-model.joblib", "dedicated_decoded_c025-vectorizer.joblib"),
        ("combined_context_and_decoded", "combined", "combined_context_and_decoded-model.joblib", "combined_context_and_decoded-vectorizer.joblib"),
    ]
    for name, representation, model_name, vectorizer_name in candidates:
        model_path, vectorizer_path = ARTIFACTS / model_name, ARTIFACTS / vectorizer_name
        if not model_path.exists() or not vectorizer_path.exists():
            continue
        model, vectorizer = joblib.load(model_path), joblib.load(vectorizer_path)
        def text_for(row):
            context = compare.request_text(row)
            if representation == "context":
                return context
            if representation == "decoded":
                return row["value"]
            return context + "\n" + row["value"]
        score_sets, latency_sets = {}, {}
        for split, rows in (("calibration", cal), ("development_evaluation", dev)):
            scores, elapsed = compare.timed_scores(
                rows, lambda row: compare.positive_probability(model, vectorizer.transform([text_for(row)]))[0])
            score_sets[split], latency_sets[split] = scores, elapsed
        scores = score_sets["calibration"]
        benign_count = sum(row["label"] == "benign" for row in cal)
        max_fp = int(benign_count * MAX_CAL_FPR)
        thresholds = sorted(set(float(score) for score in scores), reverse=True)
        feasible = []
        for threshold in thresholds:
            metrics = compare.metrics(cal, scores, threshold)
            gates = metrics["development_gates"]
            groups_ok = all(group["rate"] >= MIN_CAL_GROUP_RECALL
                            for group in metrics["positive_groups"].values() if group["n"] >= 20)
            if (metrics["fp"] <= max_fp and metrics["recall"] >= MIN_CAL_RECALL and groups_ok):
                feasible.append((threshold, metrics))
        if not feasible:
            reports[name] = {"status": "NO_CALIBRATION_THRESHOLD_MEETS_MARGIN"}
            continue
        threshold, cal_metrics = max(feasible, key=lambda item: item[0])
        eval_metrics = compare.metrics(dev, score_sets["development_evaluation"], threshold)
        gates = eval_metrics["development_gates"]
        passes = all(gates.values())
        reports[name] = {
            "status": "PASS_DEVELOPMENT" if passes else "FAIL_DEVELOPMENT_EVALUATION",
            "representation": representation, "threshold": threshold,
            "calibration_targets": {"recall_min": MIN_CAL_RECALL, "group_recall_min": MIN_CAL_GROUP_RECALL,
                                    "false_alert_rate_max": MAX_CAL_FPR, "calibration_max_fp": max_fp},
            "calibration": cal_metrics,
            "development_evaluation": eval_metrics,
            "latency_ms": {split: compare.latency_summary(values) for split, values in latency_sets.items()},
            "artifacts": {"model_sha256": compare.sha_file(model_path),
                          "vectorizer_sha256": compare.sha_file(vectorizer_path),
                          "model_path": str(model_path), "vectorizer_path": str(vectorizer_path)},
        }
    preference = ["dedicated_context_c1", "dedicated_context_c025", "dedicated_decoded_c1",
                  "dedicated_decoded_c025", "combined_context_and_decoded"]
    selected = next((name for name in preference if reports.get(name, {}).get("status") == "PASS_DEVELOPMENT"), None)
    result = {"status": "THRESHOLD_MARGIN_EXPERIMENT_COMPLETE",
              "split_manifest_sha256": fit_manifest_hash,
              "threshold_selection": {"calibration_only": True, "minimum_recall": MIN_CAL_RECALL,
                                      "minimum_group_recall": MIN_CAL_GROUP_RECALL,
                                      "maximum_fpr": MAX_CAL_FPR,
                                      "criterion": "highest threshold satisfying the predeclared margin"},
              "development_candidates": reports, "selected": selected,
              "final_scoring_performed": False, "raw_values_logged": False,
              "labeled_rows_sent_to_app_or_proxy": False, "holdouts_opened": False}
    out = HERE / "xss-precision-development-margin90.json"
    out.write_text(json.dumps(result, indent=2, sort_keys=True, allow_nan=False) + "\n", encoding="utf-8")
    print(json.dumps({"status": result["status"], "selected": selected,
                      "candidates": {name: {"status": item.get("status"), "threshold": item.get("threshold"),
                          "calibration": {key: item.get("calibration", {}).get(key) for key in ("tp","fn","fp","tn","recall","false_positive_rate")},
                          "development_evaluation": {key: item.get("development_evaluation", {}).get(key) for key in ("tp","fn","fp","tn","recall","false_positive_rate")},
                          "group_recall": item.get("development_evaluation", {}).get("positive_groups"),
                          "fp_by_group": item.get("development_evaluation", {}).get("false_alerts_by_benign_input_group"),
                          "latency_ms": item.get("latency_ms"), "artifacts": item.get("artifacts")}
                          for name,item in reports.items()}, "raw_values_emitted": False}, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
