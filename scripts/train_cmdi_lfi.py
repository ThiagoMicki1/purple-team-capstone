"""Fit, validate and benchmark only the fresh CMDi/path-traversal development exports."""

import json
import math
import os
import platform
import sys
from hashlib import sha256 as hash_bytes
from importlib.metadata import version
from pathlib import Path

import joblib
import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.multioutput import ClassifierChain
from threadpoolctl import threadpool_info, threadpool_limits

from offline_cmdi_lfi_detector import BOUNDS, CONFIGURATION, CONTRACT_VERSION, FAMILIES, PREPROCESSING
from offline_cmdi_lfi_detector import Detector, request_text, self_check, sha256
from train_detectors import DRAWS, METRICS, QUALITY, RUNTIME, SEED, TIMED, WARMUP
from train_detectors import benchmark, interval, ratios, write_json


ROOT = Path(os.environ["LOCALAPPDATA"]) / "CapstoneCmdiLfiExtension"
DEVELOPMENT = ROOT / "development"
EXPECTED_INPUTS = {
    "train": "5c976f1f7dc7ad2441d0fae710afbd9005f183edcfe431ebbd3181a61e17eb9d",
    "validation": "21a7896c1cb67f5857e074458a978f25ec6798abbd798510d39994fbc165ad0f",
}
ORGANIZATIONS = ("baseline", "separate", "shared")
OTHER_ATTACK = "other_attack"
MAX_FEATURES = PREPROCESSING["max_features"]
PILOT_TARGETS = {"quality": QUALITY, "runtime": RUNTIME}


def load_part(part):
    path = DEVELOPMENT / f"{part}-inputs.jsonl"
    if sha256(path) != EXPECTED_INPUTS[part]:
        raise ValueError(f"{part} extension development export digest mismatch")
    rows = []
    with path.open(encoding="utf-8") as source:
        for line in source:
            row = json.loads(line)
            if (set(row) != {"method", "target", "body", "labels", "benign", "other_attack", "group"}
                    or not isinstance(row["labels"], list)
                    or not set(row["labels"]).issubset(FAMILIES)
                    or type(row["benign"]) is not bool
                    or type(row["other_attack"]) is not bool
                    or not isinstance(row["group"], str) or not row["group"]):
                raise ValueError(f"Invalid {part} extension row schema")
            if any(not isinstance(row[field], str) or len(row[field].encode("utf-8")) > limit
                   for field, limit in BOUNDS.items()):
                raise ValueError(f"Invalid {part} extension input bounds")
            rows.append(row)
    if not rows:
        raise ValueError(f"Empty {part} extension development export")
    return rows


def self_check_training():
    scores = np.array([.9, .7, .8, .1])
    labels = np.array(["os_command_injection", "benign", "os_command_injection", OTHER_ATTACK])
    assert choose_threshold(scores, labels, "os_command_injection") == .8
    assert row_counts(scores >= .8, labels, "os_command_injection").sum(0).tolist() == [2, 0, 0, 2, 0, 1]


def row_counts(flags, labels, family):
    positive = labels == family
    benign = labels == "benign"
    return np.column_stack((
        flags & positive, flags & ~positive, ~flags & positive, ~flags & ~positive,
        flags & benign, benign,
    ))


def choose_threshold(scores, labels, family):
    positive = labels == family
    benign = labels == "benign"
    order = np.argsort(-scores, kind="mergesort")
    sorted_scores = scores[order]
    ends = np.r_[np.flatnonzero(sorted_scores[1:] != sorted_scores[:-1]), len(scores) - 1]
    tp = np.cumsum(positive[order], dtype=np.int64)[ends]
    fp = np.cumsum(~positive[order], dtype=np.int64)[ends]
    benign_fp = np.cumsum(benign[order], dtype=np.int64)[ends]
    thresholds = np.r_[sorted_scores[ends], np.nextafter(scores.max(), np.inf)]
    tp = np.r_[tp, 0]
    fp = np.r_[fp, 0]
    benign_fp = np.r_[benign_fp, 0]
    fn = int(positive.sum()) - tp
    precision = np.divide(tp, tp + fp, out=np.full(tp.shape, np.nan), where=(tp + fp) != 0)
    recall = tp / positive.sum()
    f1 = np.divide(2 * tp, 2 * tp + fp + fn, out=np.full(tp.shape, np.nan),
                   where=(2 * tp + fp + fn) != 0)
    benign_fpr = benign_fp / benign.sum()
    best = None
    for index, candidate in enumerate(thresholds):
        meets = (np.isfinite(precision[index]) and precision[index] >= QUALITY["precision"]
                 and recall[index] >= QUALITY["recall"]
                 and benign_fpr[index] <= QUALITY["benign_fpr"])
        rank = (bool(meets), f1[index] if np.isfinite(f1[index]) else -1,
                -benign_fpr[index], candidate)
        if best is None or rank > best:
            best = rank
    return float(best[-1])


def evaluation_labels(rows, family):
    return np.asarray([
        family if family in row["labels"] else "benign" if row["benign"] else OTHER_ATTACK
        for row in rows
    ])


def evaluate_family(scores, labels, rows, group_ids, draws, family, threshold):
    flags = scores >= threshold
    counts = row_counts(flags, labels, family)
    totals = counts.sum(0)
    values = ratios(totals)
    grouped = np.zeros((draws.shape[1], counts.shape[1]), dtype=np.int64)
    np.add.at(grouped, group_ids, counts)
    boot = np.stack([ratios(grouped[sample].sum(0)) for sample in draws])
    positive = labels == family
    benign = labels == "benign"
    other_family = "path_traversal" if family == "os_command_injection" else "os_command_injection"
    other_family_only = np.asarray([
        other_family in row["labels"] and family not in row["labels"]
        and not row["other_attack"] and not row["benign"] for row in rows
    ])
    other_attack_negative = np.asarray([row["other_attack"] for row in rows]) & ~positive
    support = {}
    for name, mask in (("positive", positive), ("negative", ~positive),
                       ("benign", benign), ("other_family_only", other_family_only),
                       ("other_attack_negative", other_attack_negative)):
        support[name] = {"rows": int(mask.sum()), "groups": len(np.unique(group_ids[mask]))}
    metrics = dict(zip(METRICS, values))
    quality_misses = [name for name, limit in QUALITY.items()
                      if not math.isfinite(metrics[name]) or
                      (metrics[name] > limit if name == "benign_fpr" else metrics[name] < limit)]
    result = {
        "cutoff": threshold,
        "confusion": dict(zip(("tp", "fp", "fn", "tn"), map(int, totals[:4]))),
        "benign_false_positives": int(totals[4]),
        "other_family_only_false_positives": int((flags & other_family_only).sum()),
        "other_attack_negative_false_positives": int((flags & other_attack_negative).sum()),
        "support": support,
        "metrics": {key: float(value) if math.isfinite(value) else None
                    for key, value in metrics.items()},
        "intervals_95": {name: interval(boot[:, column]) for column, name in enumerate(METRICS)},
        "quality_misses": quality_misses,
    }
    return result, boot


def train(output):
    train_rows, validation = load_part("train"), load_part("validation")
    train_groups = {row["group"] for row in train_rows}
    validation_groups = {row["group"] for row in validation}
    if train_groups & validation_groups:
        raise ValueError("Train and validation group overlap")
    train_texts = [request_text(row) for row in train_rows]
    validation_texts = [request_text(row) for row in validation]
    train_y = np.asarray([[family in row["labels"] for family in FAMILIES] for row in train_rows])
    if any(not train_y[:, index].any() or train_y[:, index].all() for index in range(len(FAMILIES))):
        raise ValueError("Train must contain positive and negative examples for both families")
    validation_labels = {family: evaluation_labels(validation, family) for family in FAMILIES}
    validation_groups, group_ids = np.unique([row["group"] for row in validation], return_inverse=True)
    draws = np.random.default_rng(SEED).integers(len(validation_groups), size=(DRAWS, len(validation_groups)))
    vectorizer = TfidfVectorizer(
        analyzer=PREPROCESSING["analyzer"], ngram_range=tuple(PREPROCESSING["ngram_range"]),
        max_features=PREPROCESSING["max_features"], lowercase=PREPROCESSING["lowercase"],
        norm=PREPROCESSING["norm"], use_idf=PREPROCESSING["use_idf"],
        smooth_idf=PREPROCESSING["smooth_idf"], sublinear_tf=PREPROCESSING["sublinear_tf"],
        binary=PREPROCESSING["binary"], min_df=PREPROCESSING["min_df"],
        max_df=PREPROCESSING["max_df"], dtype=np.float64,
    )
    train_features = vectorizer.fit_transform(train_texts)
    validation_features = vectorizer.transform(validation_texts)
    priors = {family: float(train_y[:, index].mean()) for index, family in enumerate(FAMILIES)}
    config = {"model": CONFIGURATION, "preprocessing": PREPROCESSING,
              "bootstrap_draws": DRAWS, "bootstrap_seed": SEED,
              "pilot_targets": PILOT_TARGETS}
    dependencies = {name: version(name) for name in
                    ("numpy", "scikit-learn", "scipy", "joblib", "threadpoolctl")}
    code = {name: sha256(Path(__file__).with_name(name)) for name in
            ("train_cmdi_lfi.py", "offline_cmdi_lfi_detector.py", "train_detectors.py", "offline_detector.py")}
    report = {
        "evaluation_set": "extension validation only",
        "dataset_version": "SR-BH 2020 Harvard Dataverse v1.2",
        "input_sha256": EXPECTED_INPUTS,
        "configuration": config,
        "platform": platform.platform(), "python": sys.version,
        "architecture": platform.machine(), "logical_cpu_count": os.cpu_count(),
        "dependencies": dependencies,
        "workers": 1, "native_threads": threadpool_info(),
        "code_sha256": code,
        "pilot": {"quality": QUALITY, "runtime": RUNTIME},
        "organizations": {},
    }
    raw_scores, bootstrap = {}, {}
    for organization in ORGANIZATIONS:
        bundle = output / organization
        bundle.mkdir()
        objects = {}
        if organization != "baseline":
            objects["tfidf.joblib"] = vectorizer
            if organization == "separate":
                for index, family in enumerate(FAMILIES):
                    model = LogisticRegression(random_state=SEED, max_iter=1000)
                    model.fit(train_features, train_y[:, index])
                    if max(model.n_iter_) >= model.max_iter:
                        raise RuntimeError(f"{family} model reached fit iteration limit")
                    objects[f"{family}.joblib"] = model
            else:
                model = ClassifierChain(
                    LogisticRegression(random_state=SEED, max_iter=1000),
                    order=[0, 1], chain_method="predict_proba", random_state=SEED,
                )
                model.fit(train_features, train_y)
                if any(max(estimator.n_iter_) >= estimator.max_iter for estimator in model.estimators_):
                    raise RuntimeError("Shared model reached fit iteration limit")
                objects["shared.joblib"] = model
        for name, value in objects.items():
            joblib.dump(value, bundle / name, compress=3)
        contract = {
            "contract_version": CONTRACT_VERSION,
            "model_family": "cmdi_lfi_extension",
            "organization": organization,
            "families": list(FAMILIES),
            "feature_fields": list(BOUNDS),
            "bounds_utf8_bytes": BOUNDS,
            "preprocessing": PREPROCESSING,
            "configuration": CONFIGURATION,
            "pilot_targets": PILOT_TARGETS,
            "validation_input_sha256": EXPECTED_INPUTS["validation"],
            "runtime_versions": dependencies,
            "training_input_sha256": EXPECTED_INPUTS["train"],
            "files": {name: sha256(bundle / name) for name in objects},
        }
        if organization == "baseline":
            contract["priors"] = priors
        if organization == "shared":
            contract["shared_model"] = {
                "architecture": "classifier_chain", "chain_order": list(FAMILIES),
                "chain_method": "predict_proba",
            }
        model_results = {}
        org_bootstrap = {}
        shared_scores = (objects["shared.joblib"].predict_proba(validation_features)
                         if organization == "shared" else None)
        if shared_scores is not None and shared_scores.shape != (len(validation), len(FAMILIES)):
            raise ValueError("Shared classifier returned an invalid validation output shape")
        for index, family in enumerate(FAMILIES):
            if organization == "baseline":
                scores = np.full(len(validation), priors[family])
            elif organization == "separate":
                scores = objects[f"{family}.joblib"].predict_proba(validation_features)[:, 1]
            else:
                scores = shared_scores[:, index]
            if not np.isfinite(scores).all() or (scores < 0).any() or (scores > 1).any():
                raise ValueError("Model produced invalid validation probabilities")
            threshold = choose_threshold(scores, validation_labels[family], family)
            model_results[family], org_bootstrap[family] = evaluate_family(
                scores, validation_labels[family], validation, group_ids, draws, family, threshold,
            )
            raw_scores.setdefault(organization, {})[family] = scores.tolist()
        contract["thresholds"] = {family: model_results[family]["cutoff"] for family in FAMILIES}
        contract["model_version"] = "cmdi-lfi-v2-" + hash_bytes(
            json.dumps(contract, sort_keys=True).encode()
        ).hexdigest()[:16]
        contract_path = bundle / "contract.json"
        write_json(contract_path, contract)
        timing = benchmark(Detector(bundle), validation)
        timing["bundle_bytes"] = sum(path.stat().st_size for path in
                                     (contract_path, *(bundle / name for name in objects)))
        runtime_misses = [key for key, limit in RUNTIME.items() if timing[key] > limit]
        for result in model_results.values():
            result["disposition"] = ("IDS-only" if result["quality_misses"] or runtime_misses
                                     else "validation pilot met; final evaluation pending")
        macro_f1 = float(np.mean([result["metrics"]["f1"] for result in model_results.values()]))
        report["organizations"][organization] = {
            "families": model_results, "timing": timing, "runtime_misses": runtime_misses,
            "macro_f1": macro_f1, "contract_sha256": sha256(contract_path),
            "contract": contract, "inert_check": self_check(bundle),
        }
        bootstrap[organization] = org_bootstrap
        print(organization, macro_f1, timing, flush=True)
    report["shared_minus_separate_intervals_95"] = {
        family: {name: interval(bootstrap["shared"][family][:, column]
                                - bootstrap["separate"][family][:, column])
                 for column, name in enumerate(METRICS)}
        for family in FAMILIES
    }
    report["selected_organization"] = max(("separate", "shared"), key=lambda organization: (
        report["organizations"][organization]["macro_f1"],
        -report["organizations"][organization]["timing"]["p95_ms"],
        -report["organizations"][organization]["timing"]["bundle_bytes"],
    ))
    write_json(output / "validation-scores.json", raw_scores)
    report["validation_scores_sha256"] = sha256(output / "validation-scores.json")
    write_json(output / "validation-report.json", report)


def main():
    if len(sys.argv) != 2:
        raise SystemExit("usage: python -B scripts/train_cmdi_lfi.py <new-output-under-extension-models>")
    output = Path(sys.argv[1]).resolve()
    models_root = (ROOT / "models").resolve()
    if not output.is_relative_to(models_root):
        raise ValueError("Training output must stay under the extension models directory")
    output.mkdir(parents=True, exist_ok=False)
    self_check_training()
    with threadpool_limits(limits=1):
        train(output)


if __name__ == "__main__":
    main()
