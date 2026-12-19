"""Fit and compare non-promotable SQLi/XSS candidates on frozen dev exports."""

import hashlib
import json
import os
import re
import sys
import time
import unicodedata
from collections import Counter, defaultdict
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

import joblib
import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from threadpoolctl import threadpool_limits


ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "evidence" / "original-workflow" / "ten-category-phase-5" /
                       "phase5-dev-diagnostics-20261120"))

from offline_detector import BOUNDS, Detector, request_text, sha256  # noqa: E402
from train_detectors import INPUT_DIGESTS, load_inputs  # noqa: E402
from diagnose_dev_model_vs_rules import RULES  # noqa: E402


OUT = Path(__file__).resolve().parent
MODEL_SOURCE = ROOT / "evidence" / "phase-3" / "default" / "shared"
FAMILIES = ("sqli", "xss")
SEED = 1729
MAX_FEATURES = 50_000
NGRAMS = (3, 5)
BENIGN_FPR_LIMIT = 0.01
RECALL_LIMIT = 0.95


def norm_text(value):
    return unicodedata.normalize("NFKC", value)


def preprocess(row, representation):
    """All learned and rule baselines use only the approved method/target/body fields."""
    method = row["method"].encode("utf-8")[:BOUNDS["method"]].decode("utf-8", errors="ignore").upper()
    target = row["target"].encode("utf-8")[:BOUNDS["target"]].decode("utf-8", errors="ignore")
    body = row["body"].encode("utf-8")[:BOUNDS["body"]].decode("utf-8", errors="ignore")
    try:
        pairs = parse_qsl(urlsplit(target).query, keep_blank_values=True, max_num_fields=512)
    except ValueError:
        pairs = []
    if representation == "route-and-key-free-v2":
        target_feature = "&".join(value for _, value in pairs)
    elif representation == "route-free-keys-v2":
        target_feature = "&".join(f"{norm_text(key).casefold()}={value}" for key, value in pairs)
    else:
        raise ValueError(f"unknown representation: {representation}")
    return json.dumps([method, norm_text(target_feature), norm_text(body)],
                      ensure_ascii=False, separators=(",", ":"))


def choose_threshold(scores, labels, family, group_ids):
    positive = labels == family
    benign = labels == "benign"
    groups = defaultdict(lambda: [0, 0])
    for group, is_positive in zip(group_ids, positive, strict=True):
        if is_positive:
            groups[group][1] += 1
    eligible = [group for group, (_, n) in groups.items() if n >= 20]
    best_fpr = None
    best_any = None
    candidates = np.unique(np.concatenate((scores, [np.nextafter(scores.max(), np.inf)])))
    for threshold in candidates:
        flags = scores >= threshold
        tp = int(np.sum(flags & positive))
        fp_benign = int(np.sum(flags & benign))
        recall = tp / int(positive.sum())
        benign_fpr = fp_benign / max(int(benign.sum()), 1)
        group_recalls = []
        for group, (_, n) in groups.items():
            if n >= 20:
                rows = np.asarray(group_ids) == group
                group_recalls.append(int(np.sum(flags & positive & rows)) / n)
        group_ok = all(value >= 0.80 for value in group_recalls)
        row = (group_ok, recall, -benign_fpr, float(threshold))
        if best_any is None or row > best_any:
            best_any = row
        if benign_fpr <= BENIGN_FPR_LIMIT:
            if best_fpr is None or row > best_fpr:
                best_fpr = row
    selected = best_fpr or best_any
    return selected[3], {
        "meets_development_recall_and_benign_limits": bool(best_fpr and selected[1] >= RECALL_LIMIT and selected[0]),
        "meets_development_benign_fpr_limit": bool(best_fpr),
        "development_recall_target": RECALL_LIMIT,
        "development_benign_fpr_limit": BENIGN_FPR_LIMIT,
        "eligible_positive_groups": len(eligible),
        "group_recall_limit": 0.80,
        "threshold_selection": "maximize recall subject to <=1% benign FPR; then group criterion when available",
    }


def summarize(labels, flags, family, groups):
    positive = labels == family
    benign = labels == "benign"
    tp = int(np.sum(flags & positive))
    fp_all = int(np.sum(flags & ~positive))
    fp_benign = int(np.sum(flags & benign))
    fn = int(np.sum(~flags & positive))
    group_counts = defaultdict(lambda: [0, 0])
    for label, flag, group in zip(labels, flags, groups, strict=True):
        if label == family:
            group_counts[group][1] += 1
            group_counts[group][0] += int(flag)
    group_recalls = [detected / total for detected, total in group_counts.values() if total >= 20]
    n_positive = int(positive.sum())
    n_benign = int(benign.sum())
    return {
        "positives": n_positive,
        "benign_controls": n_benign,
        "detections": tp,
        "misses": fn,
        "false_alerts_all_other_classes": fp_all,
        "benign_false_alerts": fp_benign,
        "recall": tp / max(n_positive, 1),
        "benign_false_alert_rate": fp_benign / max(n_benign, 1),
        "detections_of_120_equivalent": tp / max(n_positive, 1) * 120,
        "benign_alerts_per_100_equivalent": fp_benign / max(n_benign, 1) * 100,
        "eligible_positive_groups": len(group_recalls),
        "minimum_eligible_group_recall": min(group_recalls) if group_recalls else None,
        "eligible_groups_below_80_percent": sum(value < 0.80 for value in group_recalls),
    }


def score_model(scores, rows, labels, groups, family, frozen_threshold=None):
    if frozen_threshold is None:
        threshold, selection = choose_threshold(scores, labels, family, groups)
    else:
        threshold, selection = frozen_threshold, {"threshold_selection": "unchanged frozen v1 threshold"}
    flags = scores >= threshold
    return threshold, selection, summarize(labels, flags, family, groups)


def fit_candidates(train_rows, validation_rows, out):
    labels_train = np.asarray([row["label"] for row in train_rows])
    labels_val = np.asarray([row["label"] for row in validation_rows])
    groups = np.asarray([row["group"] for row in validation_rows])
    group_values = np.unique(groups)
    group_ids = np.searchsorted(group_values, groups)
    splits = {"train_rows": len(train_rows), "validation_rows": len(validation_rows),
              "validation_group_count": len(group_values),
              "train_validation_group_overlap": bool(set(row["group"] for row in train_rows) & set(groups))}
    if splits["train_validation_group_overlap"]:
        raise ValueError("train and validation payload groups overlap")

    texts = {
        rep: ([preprocess(row, rep) for row in train_rows],
              [preprocess(row, rep) for row in validation_rows])
        for rep in ("route-free-keys-v2", "route-and-key-free-v2")
    }
    frozen = Detector(MODEL_SOURCE)
    if frozen.contract["model_version"] != "v1-17914f353edfc958":
        raise ValueError("unexpected frozen model baseline")
    frozen_scores = frozen.probabilities([request_text(row) for row in validation_rows])
    report = {
        "scope": "development-only; diagnostic candidates, not eligible for promotion",
        "development_exports": {"sha256": INPUT_DIGESTS, **splits},
        "candidate_input_contract": {
            "version": "pt-http-text/2-experimental",
            "approved_fields": ["method", "target", "body"],
            "bounds_utf8_bytes": BOUNDS,
            "route_identifiers_removed": True,
            "query_key_identifiers_removed_in_values_only": True,
            "host_headers_app_ids_and_response_fields_used": False,
            "same_preprocessor_used_for_each_candidate_train_and_validation": True,
        },
        "candidate_models": {},
        "candidate_latency": {},
        "models_fitted": True,
        "frozen_baseline": {"model_version": frozen.contract["model_version"],
                            "thresholds": frozen.contract["thresholds"], "families": {}},
        "rule_baseline": {"name": "existing fixed syntax rules; diagnostic only", "families": {}},
        "selection_limits": {"recall": RECALL_LIMIT, "benign_false_alert_rate": BENIGN_FPR_LIMIT,
                             "group_recall": 0.80, "note": "Applied to dev threshold selection, not a final evaluation."},
        "app_ids_in_source_exports": any("app_id" in row for row in train_rows + validation_rows),
        "whole_app_holdout_possible_from_source_exports": False,
        "final_candidate_frozen": False,
        "independent_final_set_scored": False,
        "original_holdouts_opened": False,
    }
    for index, family in enumerate(FAMILIES):
        report["frozen_baseline"]["families"][family] = summarize(
            labels_val, frozen_scores[:, index] >= frozen.contract["thresholds"][family], family, group_ids)

    for representation, (train_text, val_text) in texts.items():
        vectorizer = TfidfVectorizer(analyzer="char", ngram_range=NGRAMS, max_features=MAX_FEATURES)
        train_features = vectorizer.fit_transform(train_text)
        validation_features = vectorizer.transform(val_text)
        models = {}
        names = ("shared", "separate") if representation == "route-free-keys-v2" else ("separate",)
        for organization in names:
            model_dir = out / "bundles" / f"{organization}-{representation}"
            model_dir.mkdir(parents=True, exist_ok=True)
            state = {"vectorizer.joblib": vectorizer}
            if organization == "shared":
                model = LogisticRegression(random_state=SEED, max_iter=1000, class_weight="balanced")
                model.fit(train_features, labels_train)
                state["shared.joblib"] = model
                scores = model.predict_proba(validation_features)[:, [list(model.classes_).index(f) for f in FAMILIES]]
                models[organization] = scores
            else:
                scores = np.empty((len(validation_rows), len(FAMILIES)))
                for column, family in enumerate(FAMILIES):
                    model = LogisticRegression(random_state=SEED, max_iter=1000, class_weight="balanced")
                    model.fit(train_features, labels_train == family)
                    state[f"{family}.joblib"] = model
                    scores[:, column] = model.predict_proba(validation_features)[:, 1]
                models[organization] = scores
            for filename, obj in state.items():
                joblib.dump(obj, model_dir / filename, compress=3)
            file_hashes = {filename: sha256(model_dir / filename) for filename in state}
            fam_results = {}
            thresholds = {}
            for column, family in enumerate(FAMILIES):
                threshold, selection, metrics = score_model(
                    models[organization][:, column], validation_rows, labels_val, group_ids, family)
                thresholds[family] = threshold
                fam_results[family] = {"threshold": threshold, "selection": selection, **metrics}
            model_material = json.dumps({
                "contract_version": "pt-http-text/2-experimental",
                "representation": representation,
                "organization": organization,
                "files": file_hashes,
                "thresholds": thresholds,
                "threshold_policy": report["selection_limits"],
            }, sort_keys=True).encode()
            model_version = "p5dev-" + hashlib.sha256(model_material).hexdigest()[:16]
            contract = {
                "model_version": model_version,
                "contract_version": "pt-http-text/2-experimental",
                "representation": representation,
                "organization": organization,
                "feature_fields": ["method", "target", "body"],
                "bounds_utf8_bytes": BOUNDS,
                "thresholds": thresholds,
                "files": file_hashes,
                "scope": "offline diagnostic only; not production or staging eligible",
            }
            contract_path = model_dir / "contract.json"
            contract_path.write_text(json.dumps(contract, indent=2, sort_keys=True) + "\n",
                                     encoding="utf-8")
            def score_one(text):
                features = state["vectorizer.joblib"].transform([text])
                if organization == "shared":
                    fitted = state["shared.joblib"]
                    return fitted.predict_proba(features)[:, [list(fitted.classes_).index(f) for f in FAMILIES]][0]
                return np.asarray([state[f"{f}.joblib"].predict_proba(features)[0, 1] for f in FAMILIES])

            report["candidate_latency"][f"{organization}-{representation}"] = benchmark(
                representation, score_one, validation_rows)
            report["candidate_models"][f"{organization}-{representation}"] = {
                "model_version": model_version,
                "representation": representation,
                "organization": organization,
                "training_rows": len(train_rows),
                "validation_rows": len(validation_rows),
                "configuration": {"analyzer": "char", "ngram_range": NGRAMS,
                                  "max_features": MAX_FEATURES, "class_weight": "balanced",
                                  "calibration": "per-family dev threshold selection"},
                "artifacts": {**file_hashes, "contract.json": sha256(contract_path)},
                "contract": contract,
                "families": fam_results,
                "eligible_for_final": False,
                "limitations": ["No app IDs; no whole-app holdout.",
                                 "Validation is same-parent development data used for threshold selection.",
                                 "No exact deployed Juice Shop q-profile positive support.",
                                 "No independent final set scored."],
            }

    # Existing pattern rules are applied to the exact same route-free, key-free text representation.
    val_text = texts["route-and-key-free-v2"][1]
    for family, patterns in RULES.items():
        flags = np.asarray([any(pattern.search(text) for pattern in patterns.values()) for text in val_text])
        report["rule_baseline"]["families"][family] = summarize(labels_val, flags, family, group_ids)
    (out / "candidate-development-comparison.json").write_text(
        json.dumps(report, indent=2, sort_keys=True, allow_nan=False) + "\n", encoding="utf-8")
    return report


def benchmark(rep, detector, rows):
    subset = rows[:1000]
    elapsed = []
    for row in subset:
        start = time.perf_counter_ns()
        text = preprocess(row, rep)
        detector(text)
        elapsed.append((time.perf_counter_ns() - start) / 1e6)
    return {"scope": "preprocess plus vectorize plus model score",
            "samples": len(elapsed), "p50_ms": float(np.percentile(elapsed, 50)),
            "p95_ms": float(np.percentile(elapsed, 95))}


def self_check():
    base = {"method": "GET", "body": "", "target": "/search?q=blue%20bike"}
    moved = {**base, "target": "/other/route?z=blue+bike"}
    keyed = preprocess(base, "route-free-keys-v2")
    keyless = preprocess(base, "route-and-key-free-v2")
    encoded = preprocess({**base, "target": "/search?q=%2527"}, "route-and-key-free-v2")
    assert preprocess(moved, "route-and-key-free-v2") == keyless
    assert preprocess(moved, "route-free-keys-v2") != keyed
    assert 'blue bike' in keyless
    assert all(field not in keyless for field in ("/search", "q"))
    assert "%27" in encoded and "'" not in encoded
    return {"passed": True, "path_removed": True, "key_removed_in_keyless_representation": True}


def main():
    out = OUT
    train_rows, validation_rows = load_inputs()
    with threadpool_limits(limits=1):
        report = fit_candidates(train_rows, validation_rows, out)
    report["preprocessor_self_check"] = self_check()
    (out / "candidate-development-comparison.json").write_text(
        json.dumps(report, indent=2, sort_keys=True, allow_nan=False) + "\n", encoding="utf-8")
    print(json.dumps({
        "report": str(out / "candidate-development-comparison.json"),
        "preprocessor_self_check": report["preprocessor_self_check"],
        "frozen": report["frozen_baseline"],
        "rules": report["rule_baseline"],
        "candidates": {name: {"version": row["model_version"], "families": row["families"]}
                       for name, row in report["candidate_models"].items()},
        "whole_app_holdout_possible": report["whole_app_holdout_possible_from_source_exports"],
        "final_scored": report["independent_final_set_scored"],
    }, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
