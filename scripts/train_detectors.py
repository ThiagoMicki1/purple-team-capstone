"""Fit and benchmark on the two authorized Phase 3 exports."""

import argparse
import json
import math
import os
import platform
import sys
from hashlib import sha256 as hash_bytes
from importlib.metadata import version
from pathlib import Path
from time import perf_counter_ns

import joblib
import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from threadpoolctl import threadpool_info, threadpool_limits

from offline_detector import BOUNDS, CONTRACT_VERSION, FAMILIES, Detector, request_text, self_check, sha256


SEED = 1729
DRAWS = 2000
WARMUP = 200
TIMED = 1000
QUALITY = {"precision": .95, "recall": .70, "benign_fpr": .01}
RUNTIME = {"p95_ms": 20, "bundle_bytes": 50 * 1024**2}
INPUT_DIGESTS = {
    "train": "34ecdde8fc9153419e1414377bce6408f0c124b7433feba8d317c5c14acdc88b",
    "validation": "94b734e18cf9dd608cf9defbc117f5180e369bbcb57ba5e097383c68fc565bfc",
}
ORGANIZATIONS = ("baseline", "separate", "shared")
METRICS = ("precision", "recall", "f1", "benign_fpr")


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True, allow_nan=False) + "\n",
                    encoding="utf-8")


def load_inputs():
    stage = Path(os.environ["LOCALAPPDATA"]) / "CapstonePhase2Staging"
    data = {}
    for part, expected in INPUT_DIGESTS.items():
        path = stage / f"{part}-inputs.jsonl"
        if sha256(path) != expected:
            raise ValueError(f"{part} export digest mismatch")
        with path.open(encoding="utf-8") as source:
            data[part] = [json.loads(line) for line in source]
        for row in data[part]:
            if row["label"] not in ("benign", *FAMILIES) or not row["group"]:
                raise ValueError(f"Invalid {part} label or group")
    return data["train"], data["validation"]


def ratios(counts):
    tp, fp, fn, _, benign_fp, benign = counts
    nums = np.array([tp, tp, 2 * tp, benign_fp])
    denoms = np.array([tp + fp, tp + fn, 2 * tp + fp + fn, benign])
    return np.divide(nums, denoms, out=np.full(nums.shape, np.nan), where=denoms != 0)


def row_counts(flags, labels, family):
    positive = labels == family
    benign = labels == "benign"
    return np.column_stack((
        flags & positive, flags & ~positive, ~flags & positive, ~flags & ~positive,
        flags & benign, benign,
    ))


def misses(values):
    return [name for name, limit in QUALITY.items()
            if not math.isfinite(values[name]) or
            (values[name] > limit if name == "benign_fpr" else values[name] < limit)]


def cutoff(scores, labels, family):
    best = None
    for candidate in np.append(np.unique(scores), np.nextafter(scores.max(), np.inf)):
        values = dict(zip(METRICS, ratios(row_counts(scores >= candidate, labels, family).sum(0))))
        f1 = values["f1"] if math.isfinite(values["f1"]) else -1
        rank = (not misses(values), f1, -values["benign_fpr"], candidate)
        if best is None or rank > best:
            best = rank
    return float(best[-1])


def interval(draws):
    values = draws[np.isfinite(draws)]
    return {"valid_draws": len(values), "limits": np.percentile(values, [2.5, 97.5]).tolist()
            if len(values) >= .95 * DRAWS else None}


def evaluate(scores, labels, group_ids, draws, family, threshold):
    flags = scores >= threshold
    counts = row_counts(flags, labels, family)
    totals = counts.sum(0)
    values = dict(zip(METRICS, ratios(totals)))
    grouped = np.zeros((draws.shape[1], counts.shape[1]), dtype=np.int64)
    np.add.at(grouped, group_ids, counts)
    boot = np.stack([ratios(grouped[sample].sum(0)) for sample in draws])
    positive, benign = labels == family, labels == "benign"
    other = ~positive & ~benign
    support = {}
    for name, mask in (("positive", positive), ("negative", ~positive),
                       ("benign", benign), ("other_family_only", other)):
        support[name] = {"rows": int(mask.sum()), "groups": len(np.unique(group_ids[mask]))}
    return {
        "cutoff": threshold,
        "confusion": dict(zip(("tp", "fp", "fn", "tn"), map(int, totals[:4]))),
        "benign_false_positives": int(totals[4]),
        "other_family_only_false_positives": int((flags & other).sum()),
        "support": support,
        "metrics": {k: float(v) if math.isfinite(v) else None for k, v in values.items()},
        "intervals_95": {name: interval(boot[:, col]) for col, name in enumerate(METRICS)},
        "quality_misses": misses(values),
    }, boot


def benchmark(detector, rows):
    order = np.random.default_rng(SEED).permutation(len(rows))[:WARMUP + TIMED]
    assert len(order) == WARMUP + TIMED
    for i in order[:WARMUP]:
        detector.score(rows[i])
    elapsed = []
    for i in order[WARMUP:]:
        before = perf_counter_ns()
        detector.score(rows[i])
        elapsed.append((perf_counter_ns() - before) / 1e6)
    p50, p95 = np.percentile(elapsed, [50, 95])
    sizes = [sum(len(rows[i][key].encode()) for key in BOUNDS) for i in order[WARMUP:]]
    size_distribution = dict(zip(("min", "p50", "p95", "max"),
                                 np.percentile(sizes, [0, 50, 95, 100]).tolist()))
    return {"p50_ms": p50, "p95_ms": p95, "input_bytes": size_distribution,
            "warmup": WARMUP, "timed": TIMED}


def train(output, weighting):
    train_rows, validation = load_inputs()
    train_labels = np.asarray([row["label"] for row in train_rows])
    labels = np.asarray([row["label"] for row in validation])
    groups, group_ids = np.unique([row["group"] for row in validation], return_inverse=True)
    draws = np.random.default_rng(SEED).integers(len(groups), size=(DRAWS, len(groups)))
    vectorizer = TfidfVectorizer(analyzer="char", ngram_range=(3, 5), max_features=50000)
    config = {"seed": SEED, "ngram_range": [3, 5], "max_features": 50000,
              "class_weight": weighting, "solver": "lbfgs", "max_iter": 1000, "C": 1.0,
              "input_bounds_utf8_bytes": BOUNDS, "bootstrap_draws": DRAWS}
    train_features = vectorizer.fit_transform(map(request_text, train_rows))
    validation_texts = [request_text(row) for row in validation]
    priors = {label: float((train_labels == label).mean()) for label in FAMILIES}
    report = {
        "evaluation_set": "grouped public validation", "dataset_version": "10.17632/zhzd5j9ffy.2",
        "input_sha256": INPUT_DIGESTS, "configuration": config,
        "platform": platform.platform(), "python": sys.version,
        "architecture": platform.machine(), "logical_cpu_count": os.cpu_count(),
        "dependencies": {name: version(name) for name in
                         ("numpy", "scikit-learn", "scipy", "joblib", "threadpoolctl")},
        "workers": 1, "native_threads": threadpool_info(),
        "code_sha256": {name: sha256(Path(__file__).with_name(name)) for name in
                        ("train_detectors.py", "offline_detector.py")},
        "pilot": {"quality": QUALITY, "runtime": RUNTIME}, "organizations": {},
    }
    results = report["organizations"]
    raw_scores = {}
    sampled = {}
    for organization in ORGANIZATIONS:
        bundle = output / organization
        bundle.mkdir()
        model_state = {}
        if organization != "baseline":
            model_state["tfidf.joblib"] = vectorizer
            targets = ({"shared": train_labels} if organization == "shared"
                       else {family: train_labels == family for family in FAMILIES})
            for name, target in targets.items():
                model = LogisticRegression(random_state=SEED, max_iter=1000, class_weight=weighting)
                model.fit(train_features, target)
                if max(model.n_iter_) >= model.max_iter:
                    raise RuntimeError(f"{organization}/{name} reached fit iteration limit")
                model_state[f"{name}.joblib"] = model
        for name, obj in model_state.items():
            joblib.dump(obj, bundle / name, compress=3)
        contract = {
            "contract_version": CONTRACT_VERSION, "organization": organization,
            "files": {name: sha256(bundle / name) for name in model_state},
            "feature_fields": list(BOUNDS), "bounds_utf8_bytes": BOUNDS,
            "runtime_versions": report["dependencies"],
        }
        if organization == "baseline":
            contract["priors"] = priors
        path = bundle / "contract.json"
        write_json(path, contract)
        scores = Detector(bundle).probabilities(validation_texts)
        assert scores.shape == (len(validation), len(FAMILIES)) and np.isfinite(scores).all()
        raw_scores[organization] = dict(zip(FAMILIES, scores.T.tolist()))
        families = {}
        sampled[organization] = {}
        for col, family in enumerate(FAMILIES):
            threshold = cutoff(scores[:, col], labels, family)
            families[family], sampled[organization][family] = evaluate(
                scores[:, col], labels, group_ids, draws, family, threshold,
            )
        contract["thresholds"] = {family: row["cutoff"] for family, row in families.items()}
        contract["model_version"] = "v1-" + hash_bytes(
            json.dumps(contract, sort_keys=True).encode()
        ).hexdigest()[:16]
        write_json(path, contract)
        timing = benchmark(Detector(bundle), validation)
        timing["bundle_bytes"] = sum((bundle / name).stat().st_size for name in
                                     ("contract.json", *model_state))
        runtime_misses = [key for key, limit in RUNTIME.items() if timing[key] > limit]
        for row in families.values():
            row["disposition"] = ("IDS-only" if row["quality_misses"] or runtime_misses
                                  else "validation pilot met; final evaluation pending")
        results[organization] = {
            "families": families, "timing": timing, "runtime_misses": runtime_misses,
            "macro_f1": float(np.mean([row["metrics"]["f1"] for row in families.values()])),
            "contract_sha256": sha256(path), "contract": contract,
            "inert_check": self_check(bundle),
        }
        print(organization, results[organization]["macro_f1"], timing, flush=True)
    report["shared_minus_separate_intervals_95"] = {
        family: {name: interval(sampled["shared"][family][:, col] -
                                sampled["separate"][family][:, col])
                 for col, name in enumerate(METRICS)} for family in FAMILIES
    }
    report["selected_organization"] = max(("separate", "shared"), key=lambda org: (
        results[org]["macro_f1"], -results[org]["timing"]["p95_ms"],
        -results[org]["timing"]["bundle_bytes"],
    ))
    write_json(output / "validation-scores.json", raw_scores)
    report["validation_scores_sha256"] = sha256(output / "validation-scores.json")
    write_json(output / "validation-report.json", report)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--balanced", action="store_true")
    args = parser.parse_args()
    args.output.mkdir(parents=True)
    labels = np.array(["sqli", "benign", "xss"])
    assert cutoff(np.array([.9, .8, .1]), labels, "sqli") == .9
    with threadpool_limits(limits=1):
        train(args.output, "balanced" if args.balanced else None)
