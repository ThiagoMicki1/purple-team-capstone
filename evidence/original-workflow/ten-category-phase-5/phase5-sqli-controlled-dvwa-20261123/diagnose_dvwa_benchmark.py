#!/usr/bin/env python3
"""Summarize controlled DVWA false alerts without emitting example values."""

import json
from collections import defaultdict
from pathlib import Path


HERE = Path(__file__).resolve().parent
RESULT = HERE / "dvwa-offline-results.json"
OUTPUT = HERE / "dvwa-error-analysis.json"


def main():
    result = json.loads(RESULT.read_text(encoding="utf-8"))
    controls = defaultdict(lambda: {"count": 0, "false_alerts": 0})
    positive_groups = {}
    for row in result["per_record_redacted_scores"]:
        if row["label"] == "benign":
            summary = controls[str(row["input_bytes"])]
            summary["count"] += 1
            summary["false_alerts"] += int(row["detected"])
        else:
            group = positive_groups.setdefault(row["group"], {"count": 0, "detections": 0})
            group["count"] += 1
            group["detections"] += int(row["detected"])

    one_byte = controls.get("1", {"count": 0, "false_alerts": 0})
    two_byte = controls.get("2", {"count": 0, "false_alerts": 0})
    three_byte = controls.get("3", {"count": 0, "false_alerts": 0})
    output = {
        "benchmark_verdict": result["verdict"],
        "model_sha256": result["model"]["sha256"],
        "threshold": result["model"]["threshold"],
        "benign_false_alerts_by_utf8_byte_length": dict(sorted(controls.items(), key=lambda item: int(item[0]))),
        "positive_detections_by_technique_group": {
            key: {**value, "recall": value["detections"] / value["count"]}
            for key, value in sorted(positive_groups.items())
        },
        "interpretation": (
            "All benign rows were synthetic integer IDs. False alerts by UTF-8 byte length were "
            f"1 byte {one_byte['false_alerts']}/{one_byte['count']}, "
            f"2 bytes {two_byte['false_alerts']}/{two_byte['count']}, and "
            f"3 bytes {three_byte['false_alerts']}/{three_byte['count']}. This localizes the failed "
            "gate to the numeric synthetic controls; it does not estimate a real-world DVWA benign "
            "false-alert rate. No model or threshold was changed."
        ),
        "raw_values_emitted": False,
    }
    OUTPUT.write_text(json.dumps(output, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(output, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
