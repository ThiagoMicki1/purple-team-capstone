"""Recompute the frozen controlled XSS score without reading raw payload values."""

import json
import math
import statistics
from collections import Counter, defaultdict
from pathlib import Path


HERE = Path(__file__).resolve().parent
SCORE = HERE / "xss-offline-results.json"
MANIFEST = HERE / "xss-final-manifest.json"
FREEZE = HERE / "xss-final-freeze.json"


def wilson(success, total):
    if not total:
        return None
    z = 1.959963984540054
    p = success / total
    denominator = 1 + z * z / total
    center = (p + z * z / (2 * total)) / denominator
    margin = z * math.sqrt(p * (1 - p) / total + z * z / (4 * total * total)) / denominator
    return [max(0.0, center - margin), min(1.0, center + margin)]


def confusion(rows):
    positives = [row for row in rows if row["label"] == "xss"]
    benign = [row for row in rows if row["label"] == "benign"]
    tp = sum(row["detected"] for row in positives)
    fp = sum(row["detected"] for row in benign)
    fn, tn = len(positives) - tp, len(benign) - fp
    return {"rows": len(rows), "positives": len(positives), "benign": len(benign),
            "tp": tp, "fn": fn, "fp": fp, "tn": tn,
            "precision": tp / (tp + fp) if tp + fp else 0.0,
            "precision_wilson_95": wilson(tp, tp + fp),
            "recall": tp / len(positives) if positives else 0.0,
            "false_positive_rate": fp / len(benign) if benign else 0.0,
            "f1": 2 * tp / (2 * tp + fp + fn) if 2 * tp + fp + fn else 0.0,
            "accuracy": (tp + tn) / len(rows) if rows else 0.0,
            "recall_wilson_95": wilson(tp, len(positives)),
            "false_positive_rate_wilson_95": wilson(fp, len(benign))}


def main():
    score = json.loads(SCORE.read_text(encoding="utf-8-sig"))
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    freeze = json.loads(FREEZE.read_text(encoding="utf-8"))
    rows = score["per_record_redacted_scores"]
    manifest_rows = {row["record_id"]: row for row in manifest["positive_rows"] + manifest["benign_rows"]}
    positive_ids = {row["record_id"] for row in manifest["positive_rows"]}
    assert len(rows) == 220 and len(manifest_rows) == 220
    assert {row["record_id"] for row in rows} == set(manifest_rows)
    for row in rows:
        expected_label = "xss" if row["record_id"] in positive_ids else "benign"
        metadata = manifest_rows[row["record_id"]]
        assert (row["label"], row["group"], row["pattern_family"]) == (
            expected_label, metadata["group"], metadata["pattern_family"])
        assert row["no_score"] is False
    recomputed = confusion(rows)
    for key, value in recomputed.items():
        if isinstance(value, list):
            assert all(abs(a - b) < 1e-12 for a, b in zip(value, score["overall"][key], strict=True))
        elif isinstance(value, float):
            assert abs(value - score["overall"][key]) < 1e-12
        else:
            assert value == score["overall"][key]
    groups = defaultdict(list)
    benign_groups = Counter()
    for row in rows:
        if row["label"] == "xss":
            groups[row["group"]].append(row)
        else:
            benign_groups[row["group"]] += row["detected"]
    group_counts = {}
    for name, data in sorted(groups.items()):
        group_metrics = confusion(data)
        group_metrics["group_recall"] = group_metrics["recall"]
        group_metrics["qualifies_for_recall_gate"] = group_metrics["positives"] >= 20
        group_counts[name] = group_metrics
    assert set(group_counts) == set(score["positive_group_metrics"])
    for name, expected in group_counts.items():
        recorded = score["positive_group_metrics"][name]
        for key, value in expected.items():
            if isinstance(value, list):
                assert all(abs(a - b) < 1e-12 for a, b in zip(value, recorded[key], strict=True))
            elif isinstance(value, float):
                assert abs(value - recorded[key]) < 1e-12
            else:
                assert value == recorded[key]
    times = sorted(row["latency_ms"] for row in rows)
    latency = {"median": statistics.median(times), "p95": times[max(0, int(0.95 * len(times)) - 1)],
               "max": max(times)}
    for key, value in latency.items():
        assert abs(value - score["latency_ms"][key]) < 1e-12
    gates = {"detections_at_least_114_of_120": recomputed["tp"] >= 114,
             "false_alerts_at_most_1_of_100": recomputed["fp"] <= 1,
             "all_positive_groups_with_20_or_more_recall_at_least_80_percent": all(
                 v["recall"] >= 0.8 for v in group_counts.values() if v["positives"] >= 20)}
    assert gates == score["gates"]
    assert score["model_version"] == freeze["model_version"]
    assert score["model_sha256"] == freeze["model_sha256"]
    assert score["vectorizer_sha256"] == freeze["vectorizer_sha256"]
    assert score["threshold"] == freeze["threshold"]
    assert score["raw_values_logged"] is False and score["labeled_rows_sent_to_app_or_proxy"] is False
    result = {"verification": "PASS_SCORE_RECOMPUTATION",
              "benchmark_verdict": score["verdict"], "overall": recomputed,
              "positive_group_metrics": group_counts,
              "false_alerts_by_benign_group": dict(sorted(benign_groups.items())),
              "gates": gates, "latency_ms": latency,
              "model_version": score["model_version"], "threshold": score["threshold"],
              "manifest_sha256": score["manifest_sha256"], "freeze_sha256": score["freeze_sha256"],
              "raw_values_emitted": False}
    out = HERE / "xss-final-result-verification.json"
    out.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
