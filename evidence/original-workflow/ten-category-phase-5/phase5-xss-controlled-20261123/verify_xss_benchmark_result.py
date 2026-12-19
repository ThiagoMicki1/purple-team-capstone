"""Independently check redacted XSS scores against the frozen fixture metadata."""

import argparse
import hashlib
import json
import os
from collections import Counter, defaultdict
from pathlib import Path


HERE = Path(__file__).resolve().parent


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--result", type=Path, default=HERE / "xss-offline-results.json")
    parser.add_argument("--manifest", type=Path, default=HERE / "xss-final-manifest.json")
    parser.add_argument("--freeze", type=Path, default=HERE / "xss-final-freeze.json")
    parser.add_argument("--bundle", type=Path, default=Path("evidence/phase-3/default/shared"))
    parser.add_argument("--raw", type=Path, default=Path(os.environ["LOCALAPPDATA"]) / "Temp/phase5-xss-controlled-20261123/xss-final-fixture.json")
    parser.add_argument("--out", type=Path, default=HERE / "xss-result-verification.json")
    args = parser.parse_args()

    result = json.loads(args.result.read_text(encoding="utf-8"))
    manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
    freeze = json.loads(args.freeze.read_text(encoding="utf-8"))
    contract_path = args.bundle / "contract.json"
    contract = json.loads(contract_path.read_text(encoding="utf-8"))
    fixture = json.loads(args.raw.read_text(encoding="utf-8"))
    raw_rows = fixture["rows"]
    scored = result["per_record_redacted_scores"]

    expected = {row["record_id"]: row for row in raw_rows}
    scored_ids = [row["record_id"] for row in scored]
    counts = Counter(row["label"] for row in scored)
    checks = {
        "manifest_hash_matches_freeze": sha(args.manifest) == freeze["manifest_sha256"] == result["manifest_sha256"],
        "fixture_hash_matches_freeze": sha(args.raw) == freeze["raw_fixture_sha256"] == result["raw_fixture_sha256"],
        "freeze_hash_matches_result": sha(args.freeze) == result["freeze_sha256"],
        "frozen_model_matches": result["model_sha256"] == contract["files"]["shared.joblib"] == sha(args.bundle / "shared.joblib"),
        "frozen_vectorizer_matches": result["vectorizer_sha256"] == contract["files"]["tfidf.joblib"] == sha(args.bundle / "tfidf.joblib"),
        "threshold_matches_freeze": result["threshold"] == contract["thresholds"]["xss"] == freeze["threshold"],
        "model_version_matches": result["model_version"] == contract["model_version"] == freeze["model_version"],
        "all_220_fixture_rows_scored_once": len(scored) == 220 and len(set(scored_ids)) == 220 and set(scored_ids) == set(expected),
        "class_counts_match": counts == Counter({"xss": 120, "benign": 100}),
        "labels_and_groups_match_frozen_fixture": all(row["label"] == expected[row["record_id"]]["label"] and row["group"] == expected[row["record_id"]]["group"] and row["pattern_family"] == expected[row["record_id"]]["pattern_family"] for row in scored),
        "no_score_positives_counted_as_misses": all(not row["no_score"] or (row["label"] == "xss" and not row["detected"]) for row in scored),
        "raw_values_not_emitted": all(not ({"target", "body", "raw_value", "input_value"} & set(row)) for row in scored) and result["raw_values_logged"] is False,
        "labeled_rows_not_sent_to_app_or_proxy": result["labeled_rows_sent_to_app_or_proxy"] is False,
    }

    tp = sum(row["label"] == "xss" and row["detected"] for row in scored)
    fn = 120 - tp
    fp = sum(row["label"] == "benign" and row["detected"] for row in scored)
    tn = 100 - fp
    group_rows = defaultdict(list)
    for row in scored:
        if row["label"] == "xss":
            group_rows[row["group"]].append(row)
    group_metrics = {
        name: {"positives": len(rows), "detections": sum(row["detected"] for row in rows),
              "misses": len(rows) - sum(row["detected"] for row in rows),
              "recall": sum(row["detected"] for row in rows) / len(rows),
              "qualifies_for_recall_gate": len(rows) >= 20}
        for name, rows in sorted(group_rows.items())
    }
    gates = {
        "detections_at_least_114_of_120": tp >= 114,
        "false_alerts_at_most_1_of_100": fp <= 1,
        "all_groups_with_20_or_more_recall_at_least_80_percent": all(metric["recall"] >= 0.8 for metric in group_metrics.values() if metric["qualifies_for_recall_gate"]),
    }
    checks["reported_confusion_counts_match"] = (
        result["overall"]["tp"] == tp and result["overall"]["fn"] == fn
        and result["overall"]["fp"] == fp and result["overall"]["tn"] == tn
    )
    checks["reported_acceptance_gates_match"] = result["gates"] == {
        "detections_at_least_114_of_120": gates["detections_at_least_114_of_120"],
        "false_alerts_at_most_1_of_100": gates["false_alerts_at_most_1_of_100"],
        "all_positive_groups_with_20_or_more_recall_at_least_80_percent": gates["all_groups_with_20_or_more_recall_at_least_80_percent"],
    }
    checks["reported_group_recall_matches"] = all(
        result["positive_group_metrics"][name]["group_recall"] == metric["recall"]
        for name, metric in group_metrics.items()
    )
    report = {
        "verdict": "PASS_VERIFICATION" if all(checks.values()) else "FAIL_VERIFICATION",
        "checks": checks,
        "confusion": {"tp": tp, "fn": fn, "fp": fp, "tn": tn,
                      "precision": tp / (tp + fp) if tp + fp else 0.0,
                      "recall": tp / 120, "false_positive_rate": fp / 100},
        "groups": group_metrics,
        "acceptance_gates": gates,
        "model_version": result["model_version"],
        "model_sha256": result["model_sha256"],
        "vectorizer_sha256": result["vectorizer_sha256"],
        "threshold": result["threshold"],
        "manifest_sha256": sha(args.manifest),
        "freeze_sha256": sha(args.freeze),
        "raw_fixture_sha256": sha(args.raw),
        "raw_values_emitted": False,
    }
    args.out.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2, sort_keys=True))
    if not all(checks.values()):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
