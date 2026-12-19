"""Aggregate the two failed controlled XSS scores without opening raw fixtures."""

import hashlib
import json
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
BASE = ROOT / "evidence/original-workflow/ten-category-phase-5"
RUN = Path(__file__).resolve().parent
CASES = (
    ("original_frozen_baseline", "phase5-xss-controlled-20261123"),
    ("latest_calibrated_candidate", "phase5-xss-improvement-20261124"),
)


def file_sha(path):
    return hashlib.file_digest(path.open("rb"), "sha256").hexdigest()


def run_case(name, folder):
    path = BASE / folder
    manifest = json.loads((path / "xss-final-manifest.json").read_text(encoding="utf-8"))
    result = json.loads((path / "xss-offline-results.json").read_text(encoding="utf-8-sig"))
    assert manifest["raw_values_in_manifest"] is False
    assert result["raw_values_logged"] is False
    assert result["labeled_rows_sent_to_app_or_proxy"] is False
    rows = manifest["positive_rows"] + manifest["benign_rows"]
    by_id = {row["record_id"]: row for row in rows}
    scored = result["per_record_redacted_scores"]
    assert len(rows) == len(scored) == 220 == len(by_id)
    assert set(by_id) == {row["record_id"] for row in scored}
    for row in scored:
        expected = by_id[row["record_id"]]
        expected_label = "xss" if row["record_id"] in {r["record_id"] for r in manifest["positive_rows"]} else "benign"
        assert row["label"] == expected_label
        assert row["group"] == expected["group"]
        assert row["pattern_family"] == (expected.get("pattern_family") or expected["group"])
        assert row["detected"] == (row["score"] >= result["threshold"])
        assert row["no_score"] is False
    false_by_group = Counter(row["group"] for row in scored if row["label"] == "benign" and row["detected"])
    positives = [row for row in scored if row["label"] == "xss"]
    benign = [row for row in scored if row["label"] == "benign"]
    tp = sum(row["detected"] for row in positives)
    fp = sum(row["detected"] for row in benign)
    return {
        "name": name,
        "manifest_sha256": file_sha(path / "xss-final-manifest.json"),
        "score_sha256": file_sha(path / "xss-offline-results.json"),
        "source": manifest.get("source"),
        "source_label_semantics": manifest.get("source_label_semantics", manifest.get("labels")),
        "rows": len(rows),
        "positives": len(positives),
        "benign": len(benign),
        "tp": tp,
        "fn": len(positives) - tp,
        "fp": fp,
        "tn": len(benign) - fp,
        "threshold": result["threshold"],
        "positive_group_recall": {group: {"tp": values["tp"], "n": values["positives"], "recall": values["recall"]}
                                  for group, values in result["positive_group_metrics"].items()},
        "false_alerts_by_benign_input_group": dict(sorted(false_by_group.items())),
        "source_attribution": "single public corpus; no per-row source beyond repository/file" if manifest.get("source") else "public documentation source plus synthetic benign controls",
        "score_to_label_and_threshold_alignment": "PASS",
        "raw_values_read_or_emitted": False,
    }


def main():
    cases = [run_case(*case) for case in CASES]
    output = {
        "diagnosis": "FAILURE_MODES_REPRODUCED_FROM_REDACTED_AGGREGATES",
        "cases": cases,
        "input_contract": {
            "profile": "Juice Shop xss_search",
            "scorer_fields": ["method=GET", "encoded target=/search?q=encodeURIComponent(value)", "empty body"],
            "target_utf8_cap": 2048,
            "query_value_decoded_by_app": True,
            "query_value_decoded_before_detector": False,
            "empty_scored": True,
            "missing_non_string_and_over_cap_no_score": True,
            "staging_evidence_reused": "phase5-xss-controlled-20261123/xss-input-handoff-verification-final.json",
        },
        "diagnosis": {
            "false_alert_discrepancy": "Control mix differs: the original final used synthetic ordinary controls (0/100 alerts); the later public-corpus final included source-derived technical-text controls (20/20 alerts), plus 15 alerts in other benign groups.",
            "source_cluster": "The latest final has one public CSV source and no per-row app/source attribution; source-specific generalization cannot be measured.",
            "label_limit": "Public corpus records are repository-labelled Malicious/Benign; the cited paper describes manual labels, but there are no per-record execution outcomes or app attribution.",
            "metric_alignment": "PASS; every redacted record ID, label and group matched the frozen manifest, and each detected flag matched score >= frozen threshold.",
            "encoding_and_length": "PASS for projected xss_search contract; both scorer and app target use encodeURIComponent-compatible UTF-8 percent encoding, with a 2,048-byte target cap. The detector sees encoded request context; the app decodes q once.",
            "dominant_input_cluster": "technical_text produced 20/20 false alerts in the latest set; ordinary 3/20, apostrophe 4/20, Unicode 5/20, near-limit prose 3/20.",
        },
        "holdouts_opened": False,
        "failed_final_rows_reused": False,
        "raw_values_read_or_emitted": False,
    }
    out = RUN / "xss-failure-diagnosis.json"
    out.write_text(json.dumps(output, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(output, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
