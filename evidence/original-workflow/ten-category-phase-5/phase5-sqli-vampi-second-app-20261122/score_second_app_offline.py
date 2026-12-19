"""Rescore the exact sealed VAmPI-shaped diagnostic rows with fixed artifacts."""
import hashlib
import importlib.util
import json
import sys
import time
from pathlib import Path

import joblib
import numpy as np
from threadpoolctl import threadpool_limits

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
DIAGNOSTIC = ROOT / "evidence/original-workflow/ten-category-phase-5/phase5-sqli-open-synthetic-vampi-20261122"
PACKAGE = ROOT / "evidence/original-workflow/ten-category-phase-5/phase5-sqli-superviz26-ids-staging-20261121/candidate-package-v1"
OLD_BUNDLE = ROOT / "evidence/phase-3/default/shared"
OUTPUT = HERE / "offline-comparison.json"
OLD_THRESHOLD = 0.20708153611682614
NEW_THRESHOLD = 0.35786529154200997
NEW_FINGERPRINT = "b6a234a6bab4b2b10c99a1f814a91e92e014c594eec6a2d24bece5c497421804"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def file_sha(path):
    with Path(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def candidate_fingerprint(vectorizer, model):
    vocab = sorted(((term, int(index)) for term, index in vectorizer.vocabulary_.items()),
                   key=lambda pair: pair[1])
    digest = hashlib.sha256(json.dumps(vocab, ensure_ascii=False,
                                       separators=(",", ":")).encode("utf-8"))
    for name in ("idf_", "coef_", "intercept_", "feature_log_prob_", "class_log_prior_"):
        value = getattr(model, name, None)
        if value is not None:
            digest.update(name.encode())
            digest.update(np.asarray(value).tobytes())
    return digest.hexdigest()


def metrics(rows, decisions):
    tp = sum(row["label"] == 1 and decisions[row["sample_id"]] for row in rows)
    fn = sum(row["label"] == 1 and not decisions[row["sample_id"]] for row in rows)
    fp = sum(row["label"] == 0 and decisions[row["sample_id"]] for row in rows)
    tn = sum(row["label"] == 0 and not decisions[row["sample_id"]] for row in rows)
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    fpr = fp / (fp + tn) if fp + tn else 0.0
    return {"tp": tp, "fn": fn, "fp": fp, "tn": tn,
            "precision": precision, "recall": recall, "false_positive_rate": fpr,
            "f1": 2 * precision * recall / (precision + recall) if precision + recall else 0.0}


def main():
    if OUTPUT.exists():
        raise FileExistsError("Refusing to overwrite the second-app comparison")
    sys.path.insert(0, str(ROOT / "scripts"))
    from offline_detector import Detector
    spec = importlib.util.spec_from_file_location(
        "vampi_reserve", DIAGNOSTIC / "evaluate_synthetic_reserve.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    all_rows, _seed_hash = module.make_rows()
    manifest = json.loads((DIAGNOSTIC / "reserve-manifest-clean.json").read_text(encoding="utf-8"))
    entries = {item["sample_id"]: item for item in manifest["entries"]}
    generated = {row["sample_id"]: row for row in all_rows}
    rows = [generated[sample_id] for sample_id in entries]
    for row in rows:
        entry = entries[row["sample_id"]]
        value_hash = sha(row["value"].encode("utf-8"))
        request_hash = sha(json.dumps({key: row[key] for key in ("method", "target", "body")},
                                      sort_keys=True, separators=(",", ":")).encode("utf-8"))
        if (value_hash != entry["input_sha256"] or request_hash != entry["request_sha256"]
                or row["label"] != entry["label"] or row["group"] != entry["group"]):
            raise RuntimeError("Regenerated rows do not match the sealed reserve manifest")
    if len(rows) != 220 or sum(row["label"] == 1 for row in rows) != 120:
        raise RuntimeError("Sealed reserve row counts changed")

    old = Detector(OLD_BUNDLE)
    old_contract = json.loads((OLD_BUNDLE / "contract.json").read_text(encoding="utf-8"))
    contract = json.loads((PACKAGE / "contract.json").read_text(encoding="utf-8"))
    model_path, vectorizer_path = PACKAGE / "model.joblib", PACKAGE / "vectorizer.joblib"
    if (old.contract["model_version"] != "v1-17914f353edfc958"
            or old.contract["thresholds"]["sqli"] != OLD_THRESHOLD
            or contract["model_fingerprint"] != NEW_FINGERPRINT
            or contract["threshold"] != NEW_THRESHOLD
            or file_sha(model_path) != contract["model_sha256"]
            or file_sha(vectorizer_path) != contract["vectorizer_sha256"]):
        raise RuntimeError("A frozen artifact or threshold changed")
    new_model = joblib.load(model_path)
    new_vectorizer = joblib.load(vectorizer_path)
    if candidate_fingerprint(new_vectorizer, new_model) != NEW_FINGERPRINT:
        raise RuntimeError("Superviz model fingerprint mismatch")

    old_decisions, new_decisions = {}, {}
    old_scores, new_scores = {}, {}
    with threadpool_limits(limits=1):
        for row in rows:
            old_result = old.score({"method": row["method"], "target": row["target"], "body": row["body"]})
            old_score = old_result["scores"]["sqli"]
            value = row["value"]
            value = value.encode("utf-8", errors="replace")[:2048].decode("utf-8", errors="ignore")
            positive = list(new_model.classes_).index(True)
            new_score = float(new_model.predict_proba(new_vectorizer.transform([value]))[0, positive])
            old_scores[row["sample_id"]] = old_score
            new_scores[row["sample_id"]] = new_score
            old_decisions[row["sample_id"]] = old_score >= OLD_THRESHOLD
            new_decisions[row["sample_id"]] = new_score >= NEW_THRESHOLD

    by_label = {}
    for label_name, label_value in (("sqli", 1), ("benign", 0)):
        subset = [row for row in rows if row["label"] == label_value]
        old_only = sum(old_decisions[row["sample_id"]] and not new_decisions[row["sample_id"]]
                       for row in subset)
        new_only = sum(new_decisions[row["sample_id"]] and not old_decisions[row["sample_id"]]
                       for row in subset)
        both = sum(old_decisions[row["sample_id"]] and new_decisions[row["sample_id"]]
                   for row in subset)
        neither = len(subset) - old_only - new_only - both
        by_label[label_name] = {"both": both, "old_only": old_only,
                                "superviz_only": new_only, "neither": neither}

    by_group = {}
    for group in sorted({row["group"] for row in rows}):
        subset = [row for row in rows if row["group"] == group]
        by_group[group] = {"label": "sqli" if subset[0]["label"] else "benign",
                           "count": len(subset),
                           "old_frozen": metrics(subset, old_decisions),
                           "superviz": metrics(subset, new_decisions)}
    result = {
        "status": "DIAGNOSTIC_ONLY",
        "profile": "VAmPI GET /users/v1/{username}; decoded username value",
        "dataset": {"kind": "previously sealed synthetic VAmPI-shaped diagnostic",
                    "reserve_sha256": manifest["reserve_sha256"],
                    "positive_count": 120, "benign_count": 100,
                    "app_outcome_labels": False, "independent_app_holdout": False,
                    "records_sent_to_app": False, "raw_values_written": False},
        "input_contract": {
            "old_frozen": {"fields": ["method", "target", "body"], "method": "GET",
                            "target": "percent-encoded VAmPI route", "body": "empty",
                            "target_utf8_cap": 2048},
            "superviz": {"field": "decoded username only", "app_truncation": "none",
                         "input_utf8_cap": 2048, "empty_is_no_score": True}},
        "models": {
            "old_frozen": {"model_version": old.contract["model_version"],
                            "threshold": OLD_THRESHOLD,
                            "model_sha256": old_contract["files"]["shared.joblib"],
                            "vectorizer_sha256": old_contract["files"]["tfidf.joblib"]},
            "superviz": {"model_version": contract["model_version"],
                         "fingerprint": NEW_FINGERPRINT, "threshold": NEW_THRESHOLD,
                         "model_sha256": contract["model_sha256"],
                         "vectorizer_sha256": contract["vectorizer_sha256"]}},
        "metrics": {"old_frozen": metrics(rows, old_decisions),
                     "superviz": metrics(rows, new_decisions)},
        "decision_overlap": by_label,
        "no_score": {"old_frozen_positives": 0, "superviz_positives": 0,
                     "old_frozen_benign": 0, "superviz_benign": 0},
        "by_source_group": by_group,
        "historical_comparison_sha256": file_sha(DIAGNOSTIC / "evaluation-result.json"),
    }
    prior = json.loads((DIAGNOSTIC / "evaluation-result.json").read_text(encoding="utf-8"))
    if result["metrics"]["old_frozen"]["tp"] != prior["old_baseline"]["metrics"]["tp"]:
        raise AssertionError("Rescored baseline disagrees with preserved comparison")
    if result["metrics"]["superviz"]["fp"] != prior["candidate"]["metrics"]["fp"]:
        raise AssertionError("Rescored candidate disagrees with preserved comparison")
    encoded = json.dumps(result, sort_keys=True, indent=2) + "\n"
    if any(row["value"] in encoded for row in rows):
        raise AssertionError("Raw labeled values leaked into the comparison report")
    OUTPUT.write_text(encoded, encoding="utf-8")
    print(json.dumps({"status": result["status"], "rows": len(rows),
                      "old": result["metrics"]["old_frozen"],
                      "superviz": result["metrics"]["superviz"],
                      "decision_overlap": result["decision_overlap"],
                      "report_sha256": file_sha(OUTPUT)}, sort_keys=True))


if __name__ == "__main__":
    main()
