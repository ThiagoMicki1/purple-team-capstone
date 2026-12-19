"""Train and compare XSS candidates using fit, calibration and unseen-dev groups only."""

import hashlib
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

ROOT = Path(__file__).resolve().parents[4]
HERE = Path(__file__).resolve().parent
TEMP = Path(os.environ["LOCALAPPDATA"]) / "Temp/phase5-xss-precision-20261124"
SPLITS = TEMP / "splits"
BASE = ROOT / "evidence/phase-3/default/shared"
ARTIFACTS = HERE / "artifacts"
SEED = 20261124
sys.path.insert(0, str(ROOT / "scripts"))
from offline_detector import Detector, request_text  # noqa: E402


def sha_file(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def load_rows(name, expected):
    path = SPLITS / name
    if sha_file(path) != expected:
        raise ValueError(f"Frozen development split changed: {name}")
    rows = json.loads(path.read_text(encoding="utf-8"))["rows"]
    for row in rows:
        if row["input_profile"] != "xss_search" or row["method"] != "GET" or row["body"] != "":
            raise ValueError("Development row violates runtime contract")
        if len(row["target"].encode("utf-8")) > 2048:
            raise ValueError("Development target exceeds runtime cap")
        parsed = urlsplit(row["target"])
        q = parse_qsl(parsed.query, keep_blank_values=True, strict_parsing=True, max_num_fields=1)
        if parsed.path != "/search" or q != [("q", row["value"])]:
            raise ValueError("Development row query mapping failed round trip")
    return rows


def metrics(rows, scores, threshold):
    records = []
    for row, score in zip(rows, scores, strict=True):
        records.append({"label": row["label"], "source_type": row["source_type"],
                        "input_group": row["input_group"], "pattern_family": row["pattern_family"],
                        "detected": score is not None and score >= threshold,
                        "no_score": score is None})
    pos = [row for row in records if row["label"] == "xss"]
    neg = [row for row in records if row["label"] == "benign"]
    tp = sum(row["detected"] for row in pos)
    fp = sum(row["detected"] for row in neg)
    fn, tn = len(pos) - tp, len(neg) - fp
    def by(field, rows_in, metric):
        buckets = defaultdict(list)
        for row in rows_in:
            buckets[row[field]].append(row)
        result = {}
        for name, bucket in sorted(buckets.items()):
            if metric == "recall":
                found = sum(row["detected"] for row in bucket)
                result[name] = {"tp": found, "fn": len(bucket) - found,
                                "n": len(bucket), "rate": found / len(bucket) if bucket else 0.0}
            else:
                found = sum(row["detected"] for row in bucket)
                result[name] = {"fp": found, "tn": len(bucket) - found,
                                "n": len(bucket), "rate": found / len(bucket) if bucket else 0.0}
        return result
    groups = by("pattern_family", pos, "recall")
    return {
        "rows": len(rows), "positives": len(pos), "benign": len(neg),
        "tp": tp, "fn": fn, "fp": fp, "tn": tn,
        "precision": tp / (tp + fp) if tp + fp else 0.0,
        "recall": tp / len(pos) if pos else 0.0,
        "false_positive_rate": fp / len(neg) if neg else 0.0,
        "no_score_total": sum(row["no_score"] for row in records),
        "no_score_positives": sum(row["no_score"] for row in pos),
        "positive_groups": groups,
        "false_alerts_by_benign_source": by("source_type", neg, "false_alerts"),
        "false_alerts_by_benign_input_group": by("input_group", neg, "false_alerts"),
        "development_gates": {
            "recall_at_least_95_percent": tp / len(pos) >= 0.95 if pos else False,
            "false_alert_rate_at_most_1_percent": fp <= int(len(neg) * 0.01),
            "all_positive_groups_with_20_plus_recall_at_least_80_percent": all(
                value["rate"] >= 0.80 for value in groups.values() if value["n"] >= 20),
        },
    }


def latency_summary(elapsed):
    ordered = sorted(elapsed)
    return {"scored": len(ordered), "median_ms": statistics.median(ordered),
            "p95_ms": ordered[max(0, int(0.95 * len(ordered)) - 1)] if ordered else None}


def choose_threshold(rows, scores):
    benign_count = sum(row["label"] == "benign" for row in rows)
    max_fp = int(benign_count * 0.01)
    finite = np.asarray([score for score in scores if score is not None], dtype=float)
    candidates = np.unique(np.append(finite, np.nextafter(finite.max(), np.inf)))
    feasible = []
    for threshold in candidates:
        result = metrics(rows, scores, float(threshold))
        gates = result["development_gates"]
        if (result["fp"] <= max_fp and gates["recall_at_least_95_percent"]
                and gates["all_positive_groups_with_20_plus_recall_at_least_80_percent"]):
            feasible.append((float(threshold), result["recall"], -result["fp"], result))
    if not feasible:
        threshold = float(np.median(finite))
        return threshold, metrics(rows, scores, threshold), False
    # Keep the highest threshold that preserves the development recall and FPR limits.
    threshold, _, _, report = max(feasible)
    return threshold, report, True


def timed_scores(rows, score_fn):
    scores, elapsed = [], []
    for row in rows:
        start = time.perf_counter_ns()
        value = score_fn(row)
        elapsed.append((time.perf_counter_ns() - start) / 1_000_000)
        scores.append(float(value))
    return scores, elapsed


def train_classifier(features, labels, c_value):
    model = LogisticRegression(C=c_value, class_weight=None, max_iter=1000,
                               random_state=SEED, solver="liblinear")
    model.fit(features, labels)
    return model


def positive_probability(model, features):
    classes = list(model.classes_)
    index = classes.index(True) if True in classes else classes.index(1)
    return model.predict_proba(features)[:, index]


def candidate_report(name, scores_by_split, latencies, calibration_rows, eval_rows):
    threshold, cal_metrics, feasible = choose_threshold(calibration_rows, scores_by_split["calibration"])
    eval_metrics = metrics(eval_rows, scores_by_split["development_evaluation"], threshold)
    return {"name": name, "threshold_selected_on_calibration": threshold,
            "calibration_feasible_at_1_percent_fpr": feasible,
            "calibration": cal_metrics, "development_evaluation": eval_metrics,
            "latency_ms": {split: latency_summary(latencies[split]) for split in latencies}}


def main():
    manifest = json.loads((HERE / "xss-precision-split-manifest.json").read_text(encoding="utf-8"))
    split_hashes = manifest["split_file_hashes"]
    fit = load_rows("fit-rows.json", split_hashes["fit"])
    calibration = load_rows("calibration-rows.json", split_hashes["calibration"])
    development = load_rows("development_evaluation-rows.json", split_hashes["development_evaluation"])
    labels = np.asarray([row["label"] == "xss" for row in fit], dtype=bool)
    frozen_detector = Detector(BASE)
    base_contract = json.loads((BASE / "contract.json").read_text(encoding="utf-8"))
    original_threshold = float(base_contract["thresholds"]["xss"])
    lower_threshold = 0.12230724995156012

    latencies = {}
    def baseline_fn(row):
        return frozen_detector.score({"method": row["method"], "target": row["target"], "body": row["body"]})["scores"]["xss"]
    score_sets = {name: {} for name in ("frozen_request_model", "lower_threshold_request_model")}
    for split_name, rows in (("calibration", calibration), ("development_evaluation", development)):
        scores, elapsed = timed_scores(rows, baseline_fn)
        score_sets["frozen_request_model"][split_name] = scores
        score_sets["lower_threshold_request_model"][split_name] = scores
        latencies.setdefault("frozen_request_model", {})[split_name] = elapsed
        latencies.setdefault("lower_threshold_request_model", {})[split_name] = elapsed

    # The context candidate uses the exact deployed request serializer and frozen vectorizer.
    base_vectorizer = joblib.load(BASE / "tfidf.joblib")
    fit_context = base_vectorizer.transform([request_text(row) for row in fit])
    candidate_models = {}
    candidate_vectors = {"context": base_vectorizer}
    context_model = train_classifier(fit_context, labels, 1.0)
    candidate_models["dedicated_context_c1"] = ("context", context_model)

    # The decoded-value comparator uses only q after the exact app mapping has been checked.
    decoded_vectorizer = TfidfVectorizer(analyzer="char", ngram_range=(2, 5), min_df=2,
                                          max_features=100_000, sublinear_tf=True,
                                          dtype=np.float32)
    fit_decoded = decoded_vectorizer.fit_transform([row["value"] for row in fit])
    decoded_model = train_classifier(fit_decoded, labels, 1.0)
    candidate_vectors["decoded"] = decoded_vectorizer
    candidate_models["dedicated_decoded_c1"] = ("decoded", decoded_model)

    # A lower-complexity regularized alternative checks whether the errors need a softer margin.
    context_soft = train_classifier(fit_context, labels, 0.25)
    decoded_soft = train_classifier(fit_decoded, labels, 0.25)
    candidate_models["dedicated_context_c025"] = ("context", context_soft)
    candidate_models["dedicated_decoded_c025"] = ("decoded", decoded_soft)

    ARTIFACTS.mkdir(parents=True, exist_ok=True)
    saved = {}
    for name, (representation, model) in candidate_models.items():
        vectorizer = candidate_vectors[representation]
        model_path = ARTIFACTS / f"{name}-model.joblib"
        vectorizer_path = ARTIFACTS / f"{name}-vectorizer.joblib"
        joblib.dump(model, model_path)
        joblib.dump(vectorizer, vectorizer_path)
        saved[name] = {"representation": representation,
                       "model_path": str(model_path), "vectorizer_path": str(vectorizer_path),
                       "model_sha256": sha_file(model_path), "vectorizer_sha256": sha_file(vectorizer_path),
                       "fit_rows": len(fit), "features": {"analyzer": "char",
                           "ngram_range": [2, 5] if representation == "decoded" else "frozen baseline vectorizer",
                           "class_weight": None, "C": 1.0 if name.endswith("c1") else 0.25,
                           "fit_fields": "decoded q only" if representation == "decoded" else "deployed method, encoded target, body"}}

    results = {}
    configs = {"frozen_request_model": original_threshold,
               "lower_threshold_request_model": lower_threshold}
    for name, threshold in configs.items():
        results[name] = {"threshold_fixed": threshold,
                         "calibration": metrics(calibration, score_sets[name]["calibration"], threshold),
                         "development_evaluation": metrics(development, score_sets[name]["development_evaluation"], threshold),
                         "latency_ms": {split: latency_summary(latencies[name][split])
                                        for split in ("calibration", "development_evaluation")}}

    candidate_scores = {}
    candidate_latencies = {}
    for name, (representation, model) in candidate_models.items():
        vectorizer = candidate_vectors[representation]
        score_sets_for_model, latency_for_model = {}, {}
        for split_name, rows in (("calibration", calibration), ("development_evaluation", development)):
            if representation == "context":
                texts = [request_text(row) for row in rows]
            else:
                texts = [row["value"] for row in rows]
            scores, elapsed = timed_scores(rows, lambda row, text_iter=iter(texts), vec=vectorizer, mdl=model:
                                           positive_probability(mdl, vec.transform([next(text_iter)]))[0])
            score_sets_for_model[split_name] = scores
            latency_for_model[split_name] = elapsed
        candidate_scores[name] = score_sets_for_model
        candidate_latencies[name] = latency_for_model
        results[name] = candidate_report(name, score_sets_for_model, latency_for_model, calibration, development)
        results[name]["artifacts"] = saved[name]

    context_name, decoded_name = "dedicated_context_c1", "dedicated_decoded_c1"
    context_threshold = results[context_name]["threshold_selected_on_calibration"]
    decoded_threshold = results[decoded_name]["threshold_selected_on_calibration"]
    context_eval = [score >= context_threshold for score in candidate_scores[context_name]["development_evaluation"]]
    decoded_eval = [score >= decoded_threshold for score in candidate_scores[decoded_name]["development_evaluation"]]
    pos_indices = [i for i, row in enumerate(development) if row["label"] == "xss"]
    complement = {"context_only_positive_detections": sum(context_eval[i] and not decoded_eval[i] for i in pos_indices),
                  "decoded_only_positive_detections": sum(decoded_eval[i] and not context_eval[i] for i in pos_indices),
                  "both_positive_detections": sum(context_eval[i] and decoded_eval[i] for i in pos_indices)}
    combined_tested = False
    if complement["context_only_positive_detections"] and complement["decoded_only_positive_detections"]:
        combined_tested = True
        combined_vectorizer = TfidfVectorizer(analyzer="char", ngram_range=(2, 5), min_df=2,
                                              max_features=100_000, sublinear_tf=True,
                                              dtype=np.float32)
        def combined_text(row):
            return request_text(row) + "\n" + row["value"]
        combined_fit = combined_vectorizer.fit_transform([combined_text(row) for row in fit])
        combined_model = train_classifier(combined_fit, labels, 1.0)
        combined_scores, combined_latency = {}, {}
        for split_name, rows in (("calibration", calibration), ("development_evaluation", development)):
            texts = [combined_text(row) for row in rows]
            scores, elapsed = timed_scores(rows, lambda row, text_iter=iter(texts):
                                           positive_probability(combined_model,
                                               combined_vectorizer.transform([next(text_iter)]))[0])
            combined_scores[split_name], combined_latency[split_name] = scores, elapsed
        results["combined_context_and_decoded"] = candidate_report(
            "combined_context_and_decoded", combined_scores, combined_latency, calibration, development)
        model_path = ARTIFACTS / "combined_context_and_decoded-model.joblib"
        vectorizer_path = ARTIFACTS / "combined_context_and_decoded-vectorizer.joblib"
        joblib.dump(combined_model, model_path)
        joblib.dump(combined_vectorizer, vectorizer_path)
        results["combined_context_and_decoded"]["artifacts"] = {
            "model_sha256": sha_file(model_path), "vectorizer_sha256": sha_file(vectorizer_path),
            "fit_rows": len(fit), "representation": "request context + decoded q", "C": 1.0}
    else:
        results["combined_context_and_decoded"] = {"status": "NOT_TESTED_SEPARATE_INPUTS_NOT_COMPLEMENTARY",
                                                     "reason": "one or both representations added no unique positives on development evaluation"}

    # Use dev-evaluation only to reject/select among candidates; thresholds remain calibration-only.
    eligible = []
    order = ["dedicated_context_c1", "dedicated_context_c025", "dedicated_decoded_c1",
             "dedicated_decoded_c025", "combined_context_and_decoded"]
    for name in order:
        item = results.get(name, {})
        dev = item.get("development_evaluation", {})
        gates = dev.get("development_gates", {})
        if (gates.get("recall_at_least_95_percent") and gates.get("false_alert_rate_at_most_1_percent")
                and gates.get("all_positive_groups_with_20_plus_recall_at_least_80_percent")):
            eligible.append(name)
    selected = eligible[0] if eligible else None
    result = {
        "status": "DEVELOPMENT_COMPARISON_COMPLETE",
        "protocol": "xss-precision/v1",
        "split_manifest_sha256": sha_file(HERE / "xss-precision-split-manifest.json"),
        "split_hashes": split_hashes,
        "fit_rows": len(fit), "calibration_rows": len(calibration),
        "development_evaluation_rows": len(development),
        "calibration_threshold_rule": "Choose the highest threshold that retains at least 95% overall recall, at most 1% false alerts, and at least 80% recall in each positive family with >=20 examples.",
        "development_evaluation_role": "Separate template-group holdout unseen during threshold calibration; used only to select/reject development candidates, not final acceptance.",
        "fixed_comparators": results["frozen_request_model"],
        "fixed_lower_threshold_comparator": results["lower_threshold_request_model"],
        "candidate_results": {name: results[name] for name in candidate_models},
        "complementarity": complement,
        "combined_representation": results["combined_context_and_decoded"],
        "development_candidate": selected,
        "candidate_passes_development_gates": selected is not None,
        "candidate_order_preference": order,
        "raw_values_logged": False,
        "labeled_rows_sent_to_app_or_proxy": False,
        "original_holdouts_opened": False,
        "final_scoring_performed": False,
        "limitations": ["Public-source labels lack per-row app execution outcomes and app attribution.",
                        "Results apply only to the projected Juice Shop xss_search profile.",
                        "Synthetic controls are reported separately from public-source controls."],
    }
    out = HERE / "xss-precision-development-comparison.json"
    out.write_text(json.dumps(result, indent=2, sort_keys=True, allow_nan=False) + "\n", encoding="utf-8")
    compact = {"status": result["status"], "development_candidate": selected}
    compact["fixed"] = {
        name: {"threshold": data.get("threshold_fixed"),
               "calibration": {k: data["calibration"].get(k) for k in ("tp", "fn", "fp", "tn", "precision", "recall", "false_positive_rate", "no_score_total")},
               "development_evaluation": {k: data["development_evaluation"].get(k) for k in ("tp", "fn", "fp", "tn", "precision", "recall", "false_positive_rate", "no_score_total")}}
        for name, data in (("frozen_request_model", results["frozen_request_model"]),
                           ("lower_threshold_request_model", results["lower_threshold_request_model"]))}
    compact["candidates"] = {name: {"threshold": data.get("threshold_selected_on_calibration"),
                                     "calibration": {k:data.get("calibration",{}).get(k) for k in ("tp","fn","fp","tn","precision","recall","false_positive_rate","no_score_total")},
                                     "development_evaluation": {k:data.get("development_evaluation",{}).get(k) for k in ("tp","fn","fp","tn","precision","recall","false_positive_rate","no_score_total")},
                                     "development_gates": data.get("development_evaluation",{}).get("development_gates"),
                                     "positive_groups": data.get("development_evaluation",{}).get("positive_groups"),
                                     "false_alerts_by_source": data.get("development_evaluation",{}).get("false_alerts_by_benign_source"),
                                     "false_alerts_by_input_group": data.get("development_evaluation",{}).get("false_alerts_by_benign_input_group")}
                         for name,data in result["candidate_results"].items()}
    compact["complementarity"] = complement
    compact["combined_status"] = results["combined_context_and_decoded"].get("status", "TESTED")
    compact["raw_values_emitted"] = False
    print(json.dumps(compact, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
