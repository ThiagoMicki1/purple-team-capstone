"""Score the sealed controlled XSS set with the exact frozen detector bundle."""

import argparse
import hashlib
import json
import statistics
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def wilson(success, total):
    if total == 0:
        return None
    z = 1.959963984540054
    p = success / total
    denominator = 1 + z * z / total
    center = (p + z * z / (2 * total)) / denominator
    margin = z * ((p * (1 - p) / total + z * z / (4 * total * total)) ** 0.5) / denominator
    return [max(0.0, center - margin), min(1.0, center + margin)]


def metrics(rows):
    positive = [row for row in rows if row["label"] == "xss"]
    benign = [row for row in rows if row["label"] == "benign"]
    tp = sum(row["detected"] for row in positive)
    fp = sum(row["detected"] for row in benign)
    fn, tn = len(positive) - tp, len(benign) - fp
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    fpr = fp / (fp + tn) if fp + tn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {"rows": len(rows), "positives": len(positive), "benign": len(benign),
            "tp": tp, "fn": fn, "fp": fp, "tn": tn, "detections": tp,
            "misses": fn, "false_alerts": fp,
            "no_score_total": sum(row["no_score"] for row in rows),
            "no_score_positives": sum(row["no_score"] for row in positive),
            "precision": precision, "precision_wilson_95": wilson(tp, tp + fp),
            "recall": recall, "recall_wilson_95": wilson(tp, len(positive)),
            "false_positive_rate": fpr, "false_positive_rate_wilson_95": wilson(fp, len(benign)),
            "f1": f1, "accuracy": (tp + tn) / len(rows) if rows else 0.0}


def run(manifest_path, freeze_path, input_path, bundle):
    contract_path = bundle / "contract.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    freeze_bytes = freeze_path.read_bytes()
    freeze = json.loads(freeze_bytes)
    contract = json.loads(contract_path.read_text(encoding="utf-8"))
    if (freeze.get("status") != "FROZEN_BEFORE_SCORING"
            or freeze.get("scoring_performed") is not False
            or freeze.get("manifest_sha256") != sha(manifest_path)
            or freeze.get("raw_fixture_sha256") != sha(input_path)
            or freeze.get("contract_sha256") != sha(contract_path)
            or freeze.get("model_sha256") != contract["files"]["shared.joblib"]
            or freeze.get("vectorizer_sha256") != contract["files"]["tfidf.joblib"]
            or freeze.get("model_version") != contract["model_version"]
            or freeze.get("threshold") != contract["thresholds"]["xss"]
            or freeze.get("scoring_script_sha256") != sha(Path(__file__))
            or freeze.get("request_text_preprocessor_sha256") != sha(Path("/scoring/offline_detector.py"))
            or manifest.get("curation_script_sha256") != freeze.get("curation_script_sha256")
            or manifest.get("scoring_script_sha256") != freeze.get("scoring_script_sha256")):
        raise ValueError("Freeze, manifest, fixture, or model identity mismatch")
    if sha(input_path) != manifest["raw_fixture_sha256"] or manifest.get("raw_values_in_manifest") is not False:
        raise ValueError("Raw fixture or manifest redaction check failed")
    if sha(bundle / "shared.joblib") != contract["files"]["shared.joblib"] or sha(bundle / "tfidf.joblib") != contract["files"]["tfidf.joblib"]:
        raise ValueError("Frozen model files differ from the contract")
    sys.path.insert(0, "/scoring")
    from offline_detector import Detector

    detector = Detector(bundle)
    raw_rows = json.loads(input_path.read_text(encoding="utf-8"))["rows"]
    if len(raw_rows) != 220 or len({row["record_id"] for row in raw_rows}) != 220:
        raise ValueError("Frozen benchmark must contain 220 distinct rows")
    if Counter(row["label"] for row in raw_rows) != {"xss": 120, "benign": 100}:
        raise ValueError("Frozen class counts do not match the acceptance design")

    scored, times = [], []
    for row in raw_rows:
        if (row.get("input_profile") != "xss_search" or row.get("method") != "GET"
                or row.get("body") != "" or len(row["target"].encode("utf-8")) > 2048):
            raise ValueError("Input row violates the verified runtime contract")
        parsed = urlsplit(row["target"])
        query = parse_qsl(parsed.query, keep_blank_values=True, strict_parsing=True, max_num_fields=1)
        if parsed.path != "/search" or len(query) != 1 or query[0][0] != "q":
            raise ValueError("Projected input does not match the xss_search profile")
        start = time.perf_counter_ns()
        result = detector.score({"method": row["method"], "target": row["target"], "body": row["body"]})
        elapsed = (time.perf_counter_ns() - start) / 1_000_000
        times.append(elapsed)
        score = result["scores"]["xss"]
        scored.append({"record_id": row["record_id"], "label": row["label"],
                       "group": row["group"], "pattern_family": row["pattern_family"],
                       "score": score, "detected": result["flags"]["xss"],
                       "no_score": score is None, "latency_ms": elapsed})

    overall = metrics(scored)
    groups = defaultdict(list)
    profiles = defaultdict(list)
    for row in scored:
        profiles["xss_search"].append(row)
        if row["label"] == "xss":
            groups[row["group"]].append(row)
    group_metrics = {name: {**metrics(rows), "group_recall": metrics(rows)["recall"],
                            "qualifies_for_recall_gate": len(rows) >= 20}
                     for name, rows in sorted(groups.items())}
    group_gate = all(group["group_recall"] >= 0.8 for group in group_metrics.values()
                     if group["qualifies_for_recall_gate"])
    gates = {"detections_at_least_114_of_120": overall["tp"] >= 114,
             "false_alerts_at_most_1_of_100": overall["fp"] <= 1,
             "all_positive_groups_with_20_or_more_recall_at_least_80_percent": group_gate}
    pattern_rows = defaultdict(list)
    for row in scored:
        pattern_rows[row["pattern_family"]].append(row)
    per_pattern = {name: metrics(rows) for name, rows in sorted(pattern_rows.items())}
    return {
        "verdict": "PASS_CONTROLLED_XSS" if all(gates.values()) else "FAIL_CONTROLLED_XSS",
        "scope": "one projected Juice Shop xss_search profile; not independent app validation or rendered-DOM evidence",
        "model_version": contract["model_version"],
        "model_sha256": contract["files"]["shared.joblib"],
        "vectorizer_sha256": contract["files"]["tfidf.joblib"],
        "threshold": contract["thresholds"]["xss"],
        "manifest_sha256": sha(manifest_path),
        "freeze_sha256": hashlib.sha256(freeze_bytes).hexdigest(),
        "raw_fixture_sha256": sha(input_path),
        "overall": overall,
        "per_profile": {name: metrics(rows) for name, rows in profiles.items()},
        "positive_group_metrics": group_metrics,
        "pattern_family_metrics": per_pattern,
        "gates": gates,
        "latency_ms": {"median": statistics.median(times),
                       "p95": sorted(times)[max(0, int(0.95 * len(times)) - 1)],
                       "max": max(times)},
        "per_record_redacted_scores": scored,
        "raw_values_logged": False,
        "labeled_rows_sent_to_app_or_proxy": False,
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--manifest", type=Path, default=Path("/inputs/xss-final-manifest.json"))
    parser.add_argument("--freeze", type=Path, default=Path("/inputs/xss-final-freeze.json"))
    parser.add_argument("--input", type=Path, default=Path("/inputs/xss-final-fixture.json"))
    parser.add_argument("--bundle", type=Path, default=Path("/bundle"))
    args = parser.parse_args()
    print(json.dumps(run(args.manifest, args.freeze, args.input, args.bundle), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
