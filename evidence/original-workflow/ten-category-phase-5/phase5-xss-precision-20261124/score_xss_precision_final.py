"""Score the sealed XSS benchmark with the frozen decoded-q candidate."""

import argparse
import html
import hashlib
import json
import statistics
import time
import unicodedata
from collections import Counter, defaultdict
from pathlib import Path
from urllib.parse import parse_qsl, unquote, urlsplit

import joblib


HERE = Path(__file__).resolve().parent
EXPECTED_FREEZE_SHA256 = "82ac2adec8e48fed59b6c24907dce3709efba876f45a478014e41d05cc010e8b"
EXPECTED_MODEL_SHA256 = "700aec00d810ccdc9b6e7790566d91076c161ced1715033c088af244dcb31ef5"
EXPECTED_VECTORIZER_SHA256 = "ef172c210a8bd8b178c7c90342565edeaa9462a9682bf92ea2e12d32822ba7ed"
EXPECTED_MANIFEST_SHA256 = "9278a6601a46c2c8ce08806da3ef7c296b6186996ccfb33aa00977d5b79af88e"
EXPECTED_FIXTURE_SHA256 = "8030d9980754b4adeec811a37343d4bd91e008bb49c3d1ada3bb56fe59250ff3"


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def normalized_value_hash(value):
    for _ in range(3):
        decoded = unquote(value)
        if decoded == value:
            break
        value = decoded
    normalized = unicodedata.normalize("NFKC", html.unescape(value)).casefold()
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


def extract_q(row):
    if (row.get("input_profile") != "xss_search" or row.get("method") != "GET"
            or row.get("body") != "" or not isinstance(row.get("target"), str)
            or len(row["target"].encode("utf-8")) > 2048):
        return None
    try:
        parsed = urlsplit(row["target"])
        pairs = parse_qsl(parsed.query, keep_blank_values=True, strict_parsing=True, max_num_fields=2)
    except ValueError:
        return None
    if parsed.scheme or parsed.netloc or parsed.fragment or parsed.path != "/search":
        return None
    if len(pairs) != 1 or pairs[0][0] != "q":
        return None
    return pairs[0][1]


def wilson(success, total):
    if not total:
        return None
    z = 1.959963984540054
    p = success / total
    denominator = 1 + z * z / total
    center = (p + z * z / (2 * total)) / denominator
    margin = z * ((p * (1 - p) / total + z * z / (4 * total * total)) ** 0.5) / denominator
    return [max(0.0, center - margin), min(1.0, center + margin)]


def metrics(rows):
    positives = [row for row in rows if row["label"] == "xss"]
    benign = [row for row in rows if row["label"] == "benign"]
    tp = sum(row["detected"] for row in positives)
    fp = sum(row["detected"] for row in benign)
    fn, tn = len(positives) - tp, len(benign) - fp
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / len(positives) if positives else 0.0
    fpr = fp / len(benign) if benign else 0.0
    return {
        "rows": len(rows), "positives": len(positives), "benign": len(benign),
        "tp": tp, "fn": fn, "fp": fp, "tn": tn,
        "precision": precision, "precision_wilson_95": wilson(tp, tp + fp),
        "recall": recall, "recall_wilson_95": wilson(tp, len(positives)),
        "false_positive_rate": fpr, "false_positive_rate_wilson_95": wilson(fp, len(benign)),
        "f1": 2 * precision * recall / (precision + recall) if precision + recall else 0.0,
        "accuracy": (tp + tn) / len(rows) if rows else 0.0,
        "no_score_total": sum(row["no_score"] for row in rows),
        "no_score_positives": sum(row["no_score"] for row in positives),
        "median_latency_ms": statistics.median(row["latency_ms"] for row in rows) if rows else None,
        "p95_latency_ms": sorted(row["latency_ms"] for row in rows)[max(0, int(0.95 * len(rows)) - 1)] if rows else None,
    }


def grouped(rows, field):
    groups = defaultdict(list)
    for row in rows:
        groups[row[field]].append(row)
    return {name: metrics(bucket) for name, bucket in sorted(groups.items())}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--manifest", type=Path, default=HERE / "xss-precision-split-manifest.json")
    parser.add_argument("--freeze", type=Path, default=HERE / "xss-precision-final-freeze.json")
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--model", type=Path, default=HERE / "artifacts/dedicated_decoded_c1-model.joblib")
    parser.add_argument("--vectorizer", type=Path, default=HERE / "artifacts/dedicated_decoded_c1-vectorizer.joblib")
    parser.add_argument("--output", type=Path, default=HERE / "xss-precision-offline-results.json")
    args = parser.parse_args()

    freeze_bytes = args.freeze.read_bytes()
    freeze = json.loads(freeze_bytes)
    manifest_bytes = args.manifest.read_bytes()
    manifest = json.loads(manifest_bytes)
    if (hashlib.sha256(freeze_bytes).hexdigest() != EXPECTED_FREEZE_SHA256
            or sha256(args.manifest) != EXPECTED_MANIFEST_SHA256
            or sha256(args.input) != EXPECTED_FIXTURE_SHA256
            or sha256(args.model) != EXPECTED_MODEL_SHA256
            or sha256(args.vectorizer) != EXPECTED_VECTORIZER_SHA256
            or freeze.get("final_scoring_performed") is not False
            or freeze.get("sealed") is not True
            or freeze.get("model_sha256") != EXPECTED_MODEL_SHA256
            or freeze.get("vectorizer_sha256") != EXPECTED_VECTORIZER_SHA256
            or freeze.get("threshold") != 0.7574261506846934
            or freeze.get("final_manifest_sha256") != EXPECTED_MANIFEST_SHA256
            or freeze.get("final_fixture_sha256") != EXPECTED_FIXTURE_SHA256
            or manifest.get("final_scoring_performed") is not False
            or manifest.get("original_capstone_holdouts_opened") is not False):
        raise ValueError("Frozen candidate, preprocessing, manifest, or fixture identity changed")
    if args.output.exists():
        raise FileExistsError("Refusing to overwrite a final evaluation result")

    rows = json.loads(args.input.read_text(encoding="utf-8"))["rows"]
    expected_rows = {row["record_id"]: row for row in manifest["final_rows"]}
    if len(rows) != 220 or len(expected_rows) != 220 or len({row["record_id"] for row in rows}) != 220:
        raise ValueError("Final fixture must contain 220 unique frozen rows")
    if Counter(row["label"] for row in rows) != {"xss": 120, "benign": 100}:
        raise ValueError("Final fixture class counts changed")

    model, vectorizer = joblib.load(args.model), joblib.load(args.vectorizer)
    classes = list(model.classes_)
    positive_index = classes.index(True) if True in classes else classes.index(1)
    scored, latencies = [], []
    for row in rows:
        frozen = expected_rows.get(row.get("record_id"))
        if frozen is None or any(row.get(field) != frozen.get(field) for field in
                                 ("label", "source_type", "input_group", "pattern_family", "template_group")):
            raise ValueError("Final row metadata differs from the frozen manifest")
        if not isinstance(row.get("value"), str) or normalized_value_hash(row["value"]) != frozen["value_sha256"]:
            raise ValueError("Final row value does not match the frozen digest")
        if len(row.get("target", "").encode("utf-8")) != frozen["target_utf8_bytes"]:
            raise ValueError("Final row target length differs from the frozen manifest")
        start = time.perf_counter_ns()
        value = extract_q(row)
        if value is not None and value != row["value"]:
            raise ValueError("Decoded q does not match the fit/evaluation value")
        score = None
        if value is not None:
            features = vectorizer.transform([value])
            score = float(model.predict_proba(features)[0][positive_index])
        elapsed = (time.perf_counter_ns() - start) / 1_000_000
        latencies.append(elapsed)
        scored.append({"record_id": row["record_id"], "label": row["label"],
                       "source_type": row["source_type"], "input_group": row["input_group"],
                       "pattern_family": row["pattern_family"], "template_group": row["template_group"],
                       "score": score, "detected": score is not None and score >= freeze["threshold"],
                       "no_score": score is None, "latency_ms": elapsed})

    overall = metrics(scored)
    positive_groups = {name: {**values, "qualifies": values["positives"] >= 20,
                              "group_recall": values["recall"]}
                       for name, values in grouped([row for row in scored if row["label"] == "xss"],
                                                   "pattern_family").items()}
    technical = [row for row in scored if row["label"] == "benign"
                 and row["input_group"] in {"technical_text", "technical_terms", "documentation_snippet"}]
    gates = {
        "detections_at_least_114_of_120": overall["tp"] >= 114,
        "false_alerts_at_most_1_of_100": overall["fp"] <= 1,
        "each_positive_group_with_20_or_more_at_least_80_percent": all(
            group["group_recall"] >= 0.80 for group in positive_groups.values() if group["qualifies"]),
    }
    result = {
        "verdict": "PASS_CONTROLLED_XSS" if all(gates.values()) else "FAIL_CONTROLLED_XSS",
        "scope": "controlled projected Juice Shop xss_search profile; public-source labels are not observed app outcomes",
        "candidate": freeze["candidate_version"], "model_sha256": EXPECTED_MODEL_SHA256,
        "vectorizer_sha256": EXPECTED_VECTORIZER_SHA256, "threshold": freeze["threshold"],
        "input_contract": freeze["input_contract"],
        "source": manifest["source"], "source_independence_limits": manifest["limits"],
        "fit_split_hashes": manifest["split_file_hashes"],
        "split_manifest_sha256": EXPECTED_MANIFEST_SHA256,
        "freeze_sha256": EXPECTED_FREEZE_SHA256,
        "fixture_sha256": EXPECTED_FIXTURE_SHA256,
        "overall": overall,
        "positive_groups": positive_groups,
        "benign_input_groups": grouped([row for row in scored if row["label"] == "benign"], "input_group"),
        "benign_sources": grouped([row for row in scored if row["label"] == "benign"], "source_type"),
        "technical_text_cohort": metrics(technical),
        "latency_ms": {"median": statistics.median(latencies),
                       "p95": sorted(latencies)[max(0, int(0.95 * len(latencies)) - 1)],
                       "max": max(latencies)},
        "gates": gates,
        "per_record_redacted_scores": scored,
        "raw_values_logged": False, "labeled_rows_sent_to_app_or_proxy": False,
        "original_capstone_holdouts_opened": False, "final_scoring_performed": True,
    }
    args.output.write_text(json.dumps(result, indent=2, sort_keys=True, allow_nan=False) + "\n",
                           encoding="utf-8")
    print(json.dumps({"verdict": result["verdict"], "overall": overall, "positive_groups": positive_groups,
                      "technical_text_cohort": result["technical_text_cohort"], "gates": gates,
                      "model_sha256": EXPECTED_MODEL_SHA256, "threshold": freeze["threshold"],
                      "output": str(args.output), "raw_values_emitted": False,
                      "holdouts_opened": False}, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
