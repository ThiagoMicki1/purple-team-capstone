import hashlib
import importlib.util
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path
from urllib.parse import parse_qsl, quote, urlsplit

import joblib
import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from threadpoolctl import threadpool_limits


ROOT = Path.cwd()
RUNNER = ROOT / "evidence/original-workflow/ten-category-phase-5/phase5-sqli-value-dev-20261120/run_sqli_dev_calibrated.py"
EXPECTED_FINGERPRINT = "0f846003ef78f75fdf808ecbc5bf7f8c3c3065e51ca7526ddcb4dfe6e7d895a6"
FIXED_THRESHOLD = 0.5692707254805902
OUT = ROOT / "evidence/original-workflow/ten-category-phase-5/phase5-sqli-ids-staging-20261121"
BUNDLE = OUT / "candidate-model"


def load_runner():
    spec = importlib.util.spec_from_file_location("sqli_dev_runner", RUNNER)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def app_q(row, runner):
    target = row.get("target", "")
    parsed = urlsplit(target if "://" in target else
                      "http://fixture.invalid" + (target if target.startswith("/") else "/" + target))
    params = parse_qsl(parsed.query, keep_blank_values=True, encoding="utf-8", errors="replace")
    q_values = [value for key, value in params if key == "q"]
    if len(q_values) != 1 or not q_values[0]:
        return None
    return runner.bound_value(q_values[0])


def metrics(labels, old, new):
    out = {}
    for name, flags in (
        ("old_frozen", old),
        ("input_only", new),
        ("either", [a or (b is True) for a, b in zip(old, new, strict=True)]),
    ):
        tp = sum(flag and label == "sqli" for label, flag in zip(labels, flags, strict=True))
        fp = sum(flag and label == "benign" for label, flag in zip(labels, flags, strict=True))
        fn = sum((not flag) and label == "sqli" for label, flag in zip(labels, flags, strict=True))
        tn = sum((not flag) and label == "benign" for label, flag in zip(labels, flags, strict=True))
        out[name] = {
            "tp": int(tp), "fn": int(fn), "fp": int(fp), "tn": int(tn),
            "precision": tp / (tp + fp) if tp + fp else None,
            "recall": tp / (tp + fn) if tp + fn else None,
            "false_positive_rate": fp / (fp + tn) if fp + tn else None,
        }
    return out


def overlap(labels, old, new):
    rows = {}
    for label in ("sqli", "benign"):
        selected = [i for i, value in enumerate(labels) if value == label]
        rows[label] = {
            "old_only": sum(old[i] and new[i] is not True for i in selected),
            "new_only": sum(new[i] is True and not old[i] for i in selected),
            "both": sum(old[i] and new[i] is True for i in selected),
            "neither": sum(not old[i] and new[i] is not True for i in selected),
        }
    return rows


def state_hash(runner, vectorizer, model):
    return runner.state_hash(vectorizer, model)


def main():
    runner = load_runner()
    train, train_digest = runner.read_rows("train", runner.TRAIN_SHA)
    validation, validation_digest = runner.read_rows("validation", runner.VALIDATION_SHA)
    assert not ({row["group"] for row in train} & {row["group"] for row in validation})

    train_values = [(row, value) for row in train for value in runner.query_values(row)]
    validation_values = [(row, value) for row in validation for value in runner.query_values(row)]
    train_normal = {runner.duplicate_key(value, alnum=True) for _, value in train_values}
    validation_normal = {runner.duplicate_key(value, alnum=True) for _, value in validation_values}
    clean_validation = [row for row in validation if not any(
        runner.duplicate_key(value, alnum=True) in train_normal
        for value in runner.query_values(row))]

    training = {}
    labels_by_key = defaultdict(set)
    for row, value in train_values:
        key = runner.duplicate_key(value, alnum=True)
        labels_by_key[key].add(row["label"])
        training.setdefault((key, row["label"]), value)
    conflicts = {key for key, labels in labels_by_key.items() if len(labels) > 1}
    training = {(key, label): value for (key, label), value in training.items()
                if key not in conflicts}
    x_train = [value for value in training.values()]
    y_train = np.asarray([label == "sqli" for _key, label in training])
    train_keys = {runner.duplicate_key(value, alnum=True) for _, value in train_values}
    validation_keys = {runner.duplicate_key(value, alnum=True) for _, value in validation_values}
    synthetic_train = [(group, runner.bound_value(value))
                       for group, value in runner.training_controls()
                       if runner.duplicate_key(value, alnum=True) not in train_keys | validation_keys]
    assert len(synthetic_train) == 200
    x_train.extend(value for _group, value in synthetic_train)
    y_train = np.concatenate((y_train, np.zeros(len(synthetic_train), dtype=bool)))

    vectorizer = TfidfVectorizer(analyzer="char", ngram_range=(1, 5),
                                 max_features=50000, sublinear_tf=True, dtype=np.float64)
    features = vectorizer.fit_transform(x_train)
    model = LogisticRegression(C=1.0, class_weight="balanced", max_iter=1000,
                               random_state=runner.SEED, solver="lbfgs")
    with threadpool_limits(limits=1):
        model.fit(features, y_train)
    fingerprint = state_hash(runner, vectorizer, model)
    assert fingerprint == EXPECTED_FINGERPRINT, fingerprint

    BUNDLE.mkdir(parents=True, exist_ok=True)
    vectorizer_path = BUNDLE / "vectorizer.joblib"
    model_path = BUNDLE / "model.joblib"
    joblib.dump(vectorizer, vectorizer_path, compress=3)
    joblib.dump(model, model_path, compress=3)
    contract = {
        "contract_version": "pt-sqli-value/1-dev",
        "model_fingerprint": fingerprint,
        "threshold": FIXED_THRESHOLD,
        "configuration": {
            "analyzer": "char", "ngram_range": [1, 5], "max_features": 50000,
            "sublinear_tf": True, "classifier": "LogisticRegression",
            "C": 1.0, "class_weight": "balanced", "random_state": runner.SEED,
        },
        "preprocessing": "one decoded q value; parameter name discarded; UTF-8 bound 2048 bytes; empty value is no score",
        "training_export_sha256": train_digest,
        "validation_export_sha256": validation_digest,
        "synthetic_benign_controls": 200,
        "vectorizer_sha256": runner.sha256(vectorizer_path),
        "model_sha256": runner.sha256(model_path),
        "runtime_versions": {
            name: __import__("importlib.metadata", fromlist=["version"]).version(name)
            for name in ("scikit-learn", "joblib", "numpy")
        },
    }
    (BUNDLE / "contract.json").write_text(
        json.dumps(contract, indent=2, sort_keys=True, allow_nan=False) + "\n", encoding="utf-8")
    loaded_vectorizer = joblib.load(vectorizer_path)
    loaded_model = joblib.load(model_path)
    assert state_hash(runner, loaded_vectorizer, loaded_model) == fingerprint
    assert contract["threshold"] == FIXED_THRESHOLD

    old_vectorizer = joblib.load(runner.BASELINE / "tfidf.joblib")
    old_model = joblib.load(runner.BASELINE / "shared.joblib")
    old_index = list(old_model.classes_).index("sqli")
    baseline_contract = json.loads((runner.BASELINE / "contract.json").read_text(encoding="utf-8"))
    old_threshold = runner.BASELINE_SQLI_THRESHOLD
    assert baseline_contract["model_version"] == runner.BASELINE_VERSION
    assert baseline_contract["thresholds"]["sqli"] == old_threshold

    def score_rows(rows):
        labels, old_flags, new_flags, values = [], [], [], []
        old_texts = []
        for row in rows:
            value = app_q(row, runner)
            if value is None:
                continue
            target = "/rest/products/search?q=" + quote(value, safe="-_.!~*'()")
            labels.append(row["label"])
            values.append(value)
            old_texts.append(runner.request_text({
                "method": "GET", "target": target, "body": ""
            }))
        old_scores = old_model.predict_proba(old_vectorizer.transform(old_texts))[:, old_index]
        new_scores = loaded_model.predict_proba(loaded_vectorizer.transform(values))[:, 1]
        old_flags = [float(score) >= old_threshold for score in old_scores]
        new_flags = [float(score) >= FIXED_THRESHOLD for score in new_scores]
        return labels, old_flags, new_flags

    train_q = [row for row in train if app_q(row, runner) is not None]
    validation_q = [row for row in clean_validation if app_q(row, runner) is not None]
    scored = {}
    for name, rows in (("train_in_sample_diagnostic", train_q),
                       ("clean_validation_diagnostic", validation_q)):
        labels, old_flags, new_flags = score_rows(rows)
        scored[name] = {
            "rows": len(labels), "class_counts": dict(Counter(labels)),
            "metrics": metrics(labels, old_flags, new_flags),
            "overlap": overlap(labels, old_flags, new_flags),
            "recall_is_independent": False,
            "input_projection": "synthetic GET /rest/products/search?q=<source q value>; no app attribution in source",
        }

    report = {
        "scope": "SQLi only; XSS and independent reserves not accessed.",
        "candidate_materialization": {
            "fingerprint": fingerprint, "threshold": FIXED_THRESHOLD,
            "candidate_reproduced": True, "model_or_threshold_selection_changed": False,
            "artifact_files": {
                name: hashlib.sha256((BUNDLE / name).read_bytes()).hexdigest()
                for name in ("contract.json", "vectorizer.joblib", "model.joblib")
            },
        },
        "baseline": {"version": runner.BASELINE_VERSION, "threshold": old_threshold},
        "source": {
            "name": "Multi-Class Web Attack Dataset v2; approved train and validation exports only",
            "license": "CC BY 4.0 as recorded in docs/dataset-audit.md",
            "train_export_sha256": train_digest, "validation_export_sha256": validation_digest,
            "group_overlap": 0,
            "clean_validation_rows": len(clean_validation),
            "app_identity": "not present; values are projected to the Juice Shop search route for diagnostic comparison",
            "q_parameter_rows": {
                "train": dict(Counter(row["label"] for row in train_q)),
                "clean_validation": dict(Counter(row["label"] for row in validation_q)),
            },
            "independent_final": "unavailable; original holdouts and final reserves remain sealed",
        },
        "offline_metrics": scored,
        "limits": [
            "Training q examples were part of candidate fitting and are in-sample diagnostics only.",
            "Clean validation contains no q-parameter SQLi positives, so validation recall is undefined.",
            "Source app identity and actual Juice Shop request lineage are unavailable; these are synthetic route projections.",
            "No source values are written to this report.",
        ],
    }
    report_path = OUT / "offline-sqli-juice-shape-diagnostic.json"
    report_path.write_text(json.dumps(report, indent=2, sort_keys=True, allow_nan=False) + "\n",
                            encoding="utf-8")
    print(json.dumps({
        "report": str(report_path),
        "fingerprint": fingerprint,
        "threshold": FIXED_THRESHOLD,
        "artifact_hashes": report["candidate_materialization"]["artifact_files"],
        "offline": {
            name: {"class_counts": block["class_counts"], "metrics": block["metrics"]}
            for name, block in scored.items()
        },
    }, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
