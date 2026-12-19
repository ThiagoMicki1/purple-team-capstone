"""Recompute final XSS gates from the redacted, frozen-score output."""

import hashlib
import json
from collections import defaultdict
from pathlib import Path


HERE = Path(__file__).resolve().parent
MANIFEST_SHA256 = "9278a6601a46c2c8ce08806da3ef7c296b6186996ccfb33aa00977d5b79af88e"
MODEL_SHA256 = "700aec00d810ccdc9b6e7790566d91076c161ced1715033c088af244dcb31ef5"
VECTORIZER_SHA256 = "ef172c210a8bd8b178c7c90342565edeaa9462a9682bf92ea2e12d32822ba7ed"
THRESHOLD = 0.7574261506846934


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def metric(rows):
    positive = [row for row in rows if row["label"] == "xss"]
    benign = [row for row in rows if row["label"] == "benign"]
    tp = sum(row["detected"] for row in positive)
    fp = sum(row["detected"] for row in benign)
    fn, tn = len(positive) - tp, len(benign) - fp
    return {"rows": len(rows), "positives": len(positive), "benign": len(benign),
            "tp": tp, "fn": fn, "fp": fp, "tn": tn,
            "precision": tp / (tp + fp) if tp + fp else 0.0,
            "recall": tp / len(positive) if positive else 0.0,
            "false_positive_rate": fp / len(benign) if benign else 0.0,
            "no_score_total": sum(row["no_score"] for row in rows),
            "no_score_positives": sum(row["no_score"] for row in positive)}


def group(rows, field):
    values = defaultdict(list)
    for row in rows:
        values[row[field]].append(row)
    return {name: metric(items) for name, items in sorted(values.items())}


def main():
    manifest_path = HERE / "xss-precision-split-manifest.json"
    freeze_path = HERE / "xss-precision-final-freeze.json"
    result_path = HERE / "xss-precision-offline-results.json"
    manifest, freeze, result = [json.loads(path.read_text(encoding="utf-8"))
                                for path in (manifest_path, freeze_path, result_path)]
    records = result["per_record_redacted_scores"]
    frozen = {row["record_id"]: row for row in manifest["final_rows"]}
    assert sha(manifest_path) == MANIFEST_SHA256
    assert result["model_sha256"] == MODEL_SHA256
    assert result["vectorizer_sha256"] == VECTORIZER_SHA256
    assert result["threshold"] == THRESHOLD == freeze["threshold"]
    assert result["freeze_sha256"] == sha(freeze_path)
    assert len(records) == 220 and len(frozen) == 220
    assert len({row["record_id"] for row in records}) == 220
    assert {row["record_id"] for row in records} == set(frozen)
    for row in records:
        expected = frozen[row["record_id"]]
        assert all(row[field] == expected[field] for field in
                   ("label", "source_type", "input_group", "pattern_family", "template_group"))
        assert row["detected"] == (row["score"] is not None and row["score"] >= THRESHOLD)
        assert row["no_score"] == (row["score"] is None)
        assert not ({"value", "target", "body", "raw_input"} & set(row))

    overall = metric(records)
    positives = [row for row in records if row["label"] == "xss"]
    benign = [row for row in records if row["label"] == "benign"]
    pos_groups = group(positives, "pattern_family")
    benign_groups = group(benign, "input_group")
    benign_sources = group(benign, "source_type")
    technical = metric([row for row in benign if row["input_group"] in
                        {"technical_text", "technical_terms", "documentation_snippet"}])
    gates = {"detections_at_least_114_of_120": overall["tp"] >= 114,
             "false_alerts_at_most_1_of_100": overall["fp"] <= 1,
             "each_positive_group_with_20_or_more_at_least_80_percent": all(
                 values["recall"] >= 0.8 for values in pos_groups.values() if values["positives"] >= 20)}
    assert overall == {key: result["overall"][key] for key in overall}
    assert pos_groups == {name: {key: result["positive_groups"][name][key]
                                  for key in values}
                         for name, values in pos_groups.items()}
    assert benign_groups == {name: {key: result["benign_input_groups"][name][key]
                                     for key in values}
                            for name, values in benign_groups.items()}
    assert benign_sources == {name: {key: result["benign_sources"][name][key]
                                      for key in values}
                             for name, values in benign_sources.items()}
    assert technical == {key: result["technical_text_cohort"][key] for key in technical}
    assert gates == result["gates"]
    assert result["verdict"] == ("PASS_CONTROLLED_XSS" if all(gates.values()) else "FAIL_CONTROLLED_XSS")
    assert result["raw_values_logged"] is False
    assert result["original_capstone_holdouts_opened"] is False
    assert result["labeled_rows_sent_to_app_or_proxy"] is False

    evidence = {"verification": "PASS_REDACTED_SCORE_RECOMPUTATION",
                "verdict": result["verdict"], "metrics_recomputed": overall,
                "positive_group_metrics": pos_groups, "benign_input_groups": benign_groups,
                "benign_sources": benign_sources, "technical_text_cohort": technical,
                "gates": gates, "result_sha256": sha(result_path),
                "manifest_sha256": MANIFEST_SHA256, "model_sha256": MODEL_SHA256,
                "vectorizer_sha256": VECTORIZER_SHA256, "threshold": THRESHOLD,
                "raw_values_read": False, "holdouts_opened": False}
    output = HERE / "xss-precision-final-result-verification.json"
    output.write_text(json.dumps(evidence, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(evidence, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
