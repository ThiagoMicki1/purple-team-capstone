"""Development-only threshold and syntax-filter comparison; emits aggregates only."""
import hashlib
import json
import re
import sys
import time
from pathlib import Path
from urllib.parse import urlencode, urlsplit

import joblib
import numpy as np
from threadpoolctl import threadpool_limits

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
DEV_DIR = ROOT / "evidence/original-workflow/ten-category-phase-5/phase5-sqli-value-dev-20261120"
SYNTH_DIR = ROOT / "evidence/original-workflow/ten-category-phase-5/phase5-sqli-synthetic-dev-20261121"
CANDIDATE_DIR = ROOT / "evidence/original-workflow/ten-category-phase-5/phase5-sqli-superviz26-ids-staging-20261121/candidate-package-v1"
OLD_DIR = ROOT / "evidence/phase-3/default/shared"
OUTPUT = HERE / "development-recalibration-q-readiness.json"
sys.path.insert(0, str(DEV_DIR))
sys.path.insert(0, str(SYNTH_DIR))
import run_sqli_dev_calibrated as prior
import run_sqli_synthetic_comparison as synthetic
from offline_detector import request_text

OLD_THRESHOLD = 0.20708153611682614
OLD_VERSION = "v1-17914f353edfc958"
FROZEN_THRESHOLD = 0.35786529154200997
FROZEN_FINGERPRINT = "b6a234a6bab4b2b10c99a1f814a91e92e014c594eec6a2d24bece5c497421804"
FROZEN_MODEL_SHA = "e8f8e610ae56f9d9169b1a8bff582ec9c22bf27738e0659408a3716839d76f76"
FROZEN_VECTORIZER_SHA = "daf8b2330557e9ca4feb28a340417626bc4c9394f0b4474891ec28c7fce184cb"

RULES = (
    re.compile(r"(?i)\bunion\s+(?:all\s+)?select\b"),
    re.compile(r"(?i)\b(?:or|and)\s+(?:['\"]?\w+['\"]?\s*=\s*['\"]?\w+['\"]?|\d+\s*=\s*\d+)"),
    re.compile(r"(?i)(?:--|#|/\*)"),
    re.compile(r"(?i)\b(?:sleep|benchmark|pg_sleep|waitfor|extractvalue|updatexml)\s*\("),
)

# These synthetic controls are deliberately split by family; no family crosses roles.
CALIBRATION_USERNAMES = {
    "cal_apostrophe_person": [f"O'Person{i:02d}" for i in range(30)],
    "cal_apostrophe_possessive": [f"Maker{i:02d}'s guide" for i in range(30)],
    "cal_contraction": [f"isn't-a-match-{i:02d}" for i in range(30)],
    "cal_technical": [f"sql-reference-user-{i:02d}" for i in range(30)],
}
EVALUATION_USERNAMES = {
    "eval_apostrophe_person": [f"D'User{i:02d}" for i in range(30)],
    "eval_apostrophe_possessive": [f"editor{i:02d}'s-index" for i in range(30)],
    "eval_contraction": [f"can't-find-{i:02d}" for i in range(30)],
    "eval_technical": [f"union-station-user-{i:02d}" for i in range(30)],
}


def digest(path):
    h = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for block in iter(lambda: stream.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def normalize(value):
    return prior.duplicate_key(value, alnum=True)


def make_control_rows(groups):
    rows = []
    for group, values in groups.items():
        for value in values:
            value = prior.bound_value(synthetic.js_slice_200(value))
            rows.append({"label": "benign", "group": group, "value": value, "present": bool(value)})
    return rows


def assert_clean_split(data, cal_controls, eval_controls):
    cal_keys = {normalize(row["value"]) for row in cal_controls}
    eval_keys = {normalize(row["value"]) for row in eval_controls}
    source_keys = {normalize(value) for _row, value in data["train_pairs"] + data["validation_pairs"]}
    assert not cal_keys & eval_keys
    assert not cal_keys & source_keys and not eval_keys & source_keys
    assert len(cal_keys) == len(cal_controls) and len(eval_keys) == len(eval_controls)
    assert not ({row["group"] for row in cal_controls} & {row["group"] for row in eval_controls})


def sql_rule(value):
    return any(rule.search(value) for rule in RULES)


def row_values(row):
    # The deployed value branch inspects only q. Parameter names remain extraction metadata.
    values = synthetic.nonempty_q(row)
    return values[:1]


def q_support(rows):
    counts = {"sqli_with_q": 0, "sqli_without_q": 0,
              "benign_with_q": 0, "benign_without_q": 0}
    for row in rows:
        has_q = bool(synthetic.nonempty_q(row))
        key = ("sqli" if row["label"] == "sqli" else "benign") + ("_with_q" if has_q else "_without_q")
        counts[key] += 1
    return counts


def score_candidate(model, vectorizer, values):
    if not values or not values[0]:
        return 0.0
    return float(model.predict_proba(vectorizer.transform([values[0]]))[0, list(model.classes_).index(True)])


def wilson(k, n):
    if not n:
        return None
    z = 1.959963984540054
    p = k / n
    den = 1 + z*z/n
    center = (p + z*z/(2*n))/den
    half = z*((p*(1-p)/n + z*z/(4*n*n))**0.5)/den
    return [max(0.0, center-half), min(1.0, center+half)]


def metrics(rows, flags):
    tp = sum(r["label"] == "sqli" and f for r, f in zip(rows, flags, strict=True))
    fn = sum(r["label"] == "sqli" and not f for r, f in zip(rows, flags, strict=True))
    fp = sum(r["label"] == "benign" and f for r, f in zip(rows, flags, strict=True))
    tn = sum(r["label"] == "benign" and not f for r, f in zip(rows, flags, strict=True))
    return {"n": len(rows), "tp": tp, "fn": fn, "fp": fp, "tn": tn,
            "precision": tp/(tp+fp) if tp+fp else 0.0,
            "recall": tp/(tp+fn) if tp+fn else 0.0,
            "false_positive_rate": fp/(fp+tn) if fp+tn else 0.0,
            "recall_wilson_95": wilson(tp, tp+fn), "fpr_wilson_95": wilson(fp, fp+tn)}


def run():
    if OUTPUT.exists():
        raise RuntimeError("Refusing to overwrite existing development evidence")
    contract = json.loads((CANDIDATE_DIR / "contract.json").read_text(encoding="utf-8"))
    assert contract["model_fingerprint"] == FROZEN_FINGERPRINT
    assert contract["threshold"] == FROZEN_THRESHOLD
    assert digest(CANDIDATE_DIR / "model.joblib") == FROZEN_MODEL_SHA
    assert digest(CANDIDATE_DIR / "vectorizer.joblib") == FROZEN_VECTORIZER_SHA
    data = synthetic.load_development()
    cal_controls = make_control_rows(CALIBRATION_USERNAMES)
    eval_controls = make_control_rows(EVALUATION_USERNAMES)
    assert_clean_split(data, cal_controls, eval_controls)
    calibration_support = q_support(data["calibration_rows"])
    evaluation_support = q_support(data["evaluation_rows"])
    if not calibration_support["sqli_with_q"] or not evaluation_support["sqli_with_q"]:
        report = {
            "status": "blocked_exact_input_coverage",
            "input_field": "decoded nonempty q value only",
            "approved_train_q_support": q_support(data["train"]),
            "approved_validation_q_support": q_support(data["validation"]),
            "grouped_calibration_q_support": calibration_support,
            "grouped_evaluation_q_support": evaluation_support,
            "synthetic_benign_controls": {
                "calibration_rows": len(cal_controls),
                "evaluation_rows": len(eval_controls),
                "template_families_crossed": 0,
            },
            "threshold_selected": False,
            "model_or_threshold_changed": False,
            "reason": "A valid development calibration and evaluation require scored positives from the exact deployed q field; missing-input positives are misses and cannot select a threshold.",
            "raw_values_persisted": False,
            "original_capstone_holdouts_opened": False,
        }
        OUTPUT.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(json.dumps({"status": report["status"],
                          "calibration_positive_q": calibration_support["sqli_with_q"],
                          "evaluation_positive_q": evaluation_support["sqli_with_q"],
                          "report_sha256": digest(OUTPUT)}, sort_keys=True))
        return

    candidate = joblib.load(CANDIDATE_DIR / "model.joblib")
    vectorizer = joblib.load(CANDIDATE_DIR / "vectorizer.joblib")
    old_contract = json.loads((OLD_DIR / "contract.json").read_text(encoding="utf-8"))
    assert old_contract["model_version"] == OLD_VERSION
    old_vectorizer = joblib.load(OLD_DIR / "tfidf.joblib")
    old_model = joblib.load(OLD_DIR / "shared.joblib")
    sqli_index = list(old_model.classes_).index("sqli")

    cal_rows = list(data["calibration_rows"])
    eval_rows = list(data["evaluation_rows"])
    # The threshold is selected on grouped development calibration rows plus new calibration controls.
    cal_inputs = []
    for row in cal_rows:
        vals = row_values(row)
        cal_inputs.append({"label": row["label"], "group": row["group"],
                           "value": vals[0] if vals else "", "present": bool(vals), "source": "mendeley_calibration"})
    cal_inputs += [{**r, "source": "synthetic_calibration_control"} for r in cal_controls]
    cal_scores = [score_candidate(candidate, vectorizer, [r["value"]] if r["present"] else [])
                  for r in cal_inputs]
    labels = [r["label"] for r in cal_inputs]
    groups = [r["group"] for r in cal_inputs]
    present = [r["present"] for r in cal_inputs]
    tuned_threshold, cal_metrics, cal_recall95 = prior.choose_threshold(labels, cal_scores, present, groups)

    eval_inputs = []
    for row in eval_rows:
        vals = row_values(row)
        eval_inputs.append({"label": row["label"], "group": row["group"],
                             "value": vals[0] if vals else "", "present": bool(vals),
                             "source": "mendeley_evaluation", "request": row})
    eval_inputs += [{**r, "source": "synthetic_evaluation_control"} for r in eval_controls]
    all_dev = eval_inputs
    old_scores = []
    model_scores = []
    rule_flags = []
    model_times, old_times, rule_times = [], [], []
    with threadpool_limits(limits=1):
        for row in all_dev:
            has_value = row["present"]
            old_record = row.get("request")
            if old_record is None and has_value:
                old_record = {"method": "GET", "target": "/rest/products/search?" +
                              urlencode({"q": row["value"]}), "body": ""}
            start = time.perf_counter_ns()
            if old_record is not None:
                old_text = request_text({key: old_record[key] for key in ("method", "target", "body")})
                old_score = float(old_model.predict_proba(old_vectorizer.transform([old_text]))[0, sqli_index])
            else:
                old_score = 0.0
            old_times.append((time.perf_counter_ns()-start)/1e6)
            start = time.perf_counter_ns()
            model_score = score_candidate(candidate, vectorizer, [row["value"]] if has_value else [])
            model_times.append((time.perf_counter_ns()-start)/1e6)
            start = time.perf_counter_ns()
            rule = bool(has_value and sql_rule(row["value"]))
            rule_times.append((time.perf_counter_ns()-start)/1e6)
            old_scores.append(old_score)
            model_scores.append(model_score)
            rule_flags.append(rule)

    def summarize(rows, scores, old_scores_for_rows, rule_decisions):
        has = [r["present"] for r in rows]
        candidate_frozen = [ok and s >= FROZEN_THRESHOLD for s, ok in zip(scores, has, strict=True)]
        candidate_tuned = [ok and s >= tuned_threshold for s, ok in zip(scores, has, strict=True)]
        rule_only = [ok and rule for ok, rule in zip(has, rule_decisions, strict=True)]
        combined = [old_flag if not ok else (s >= tuned_threshold and rule)
                    for s, ok, rule, old_flag in zip(scores, has, rule_decisions,
                                                     [s >= OLD_THRESHOLD for s in old_scores_for_rows], strict=True)]
        old_flags = [s >= OLD_THRESHOLD for s in old_scores_for_rows]
        return {
            "rows": len(rows), "no_score": sum(not ok for ok in has),
            "old_full_request_baseline": metrics(rows, old_flags),
            "frozen_input_model": metrics(rows, candidate_frozen),
            "development_recalibrated_input_model": metrics(rows, candidate_tuned),
            "syntax_rule_only": metrics(rows, rule_only),
            "recalibrated_model_AND_syntax_rule": metrics(rows, combined),
            "groups": {name: metrics([r for r in rows if r["group"] == name],
                                     [flag for r, flag in zip(rows, combined, strict=True) if r["group"] == name])
                       for name in sorted({r["group"] for r in rows})},
        }

    # Current IDS falls back to the old model only when q is absent; the Mendeley set has no
    # equivalent app mapping, so the baseline is reported on source request rows only.
    report = {
        "status": "development_only_threshold_and_rule_comparison",
        "candidate_fingerprint": FROZEN_FINGERPRINT,
        "model_sha256": FROZEN_MODEL_SHA,
        "vectorizer_sha256": FROZEN_VECTORIZER_SHA,
        "frozen_threshold": FROZEN_THRESHOLD,
        "development_threshold": float(tuned_threshold),
        "threshold_calibration": {
            "method": "existing grouped Mendeley calibration rows plus separate generated benign username calibration families",
            "calibration_rows": len(cal_inputs), "benign_synthetic_controls": len(cal_controls),
            "candidate_calibration_metrics": cal_metrics,
            "recall_95_rule_met_on_calibration": cal_recall95,
            "input_field": "decoded nonempty q value; identifiers are extraction metadata only",
        },
        "evaluation": summarize(all_dev, model_scores, old_scores, rule_flags),
        "evaluation_by_source": {
            name: summarize([r for r in all_dev if r["source"] == name],
                            [s for r, s in zip(all_dev, model_scores, strict=True) if r["source"] == name],
                            [s for r, s in zip(all_dev, old_scores, strict=True) if r["source"] == name],
                            [f for r, f in zip(all_dev, rule_flags, strict=True) if r["source"] == name])
            for name in sorted({r["source"] for r in all_dev})},
        "evaluation_split": {
            "mendeley_validation_group_split": "existing hash-frozen calibration/evaluation groups",
            "synthetic_control_families_crossed": 0,
            "synthetic_evaluation_benign_controls": len(eval_controls),
            "exact_and_normalized_overlap_checks": "passed against approved source rows and between synthetic roles",
            "whole_app_identity_available": False,
            "independent_final_reserve_used": False,
        },
        "rule_version": "sqli-syntax-filter-dev-v1",
        "rule_patterns": [p.pattern for p in RULES],
        "latency_ms_p95": {
            "input_model": float(np.percentile(model_times, 95)),
            "old_model_on_source_rows": float(np.percentile(old_times, 95)),
            "model_plus_rule_total": float(np.percentile(
                [m+r if row["present"] else old for row, m, r, old in
                 zip(all_dev, model_times, rule_times, old_times, strict=True)], 95)),
        },
        "source_exports": {"train_sha256": prior.TRAIN_SHA, "validation_sha256": prior.VALIDATION_SHA},
        "candidate_artifact_sha256": {
            "model": digest(CANDIDATE_DIR / "model.joblib"),
            "vectorizer": digest(CANDIDATE_DIR / "vectorizer.joblib"),
            "contract": digest(CANDIDATE_DIR / "contract.json"),
        },
        "raw_values_persisted": False,
        "original_capstone_holdouts_opened": False,
    }
    OUTPUT.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"saved": True, "threshold": report["development_threshold"],
                      "mendeley_eval_rows": len(eval_rows), "synthetic_controls": len(eval_controls),
                      "report_sha256": digest(OUTPUT)}, sort_keys=True))


if __name__ == "__main__":
    run()
