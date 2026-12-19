"""Score the frozen eval-only SQLi/XSS set with the baked detector."""
from collections import Counter, defaultdict
import hashlib
import json
import math
from pathlib import Path

import runtime

DATA = Path("/eval/phase5-sqli-xss-eval-v1.jsonl")
EXPECTED_DATA_SHA256 = "486c9ee761ecb171401ead8a07eda5a191e42e585407315bacd28aaea2267c1d"
EXPECTED_IMAGE = "sha256:e0537cf92a25197c96456f4c6ffee0579889ed3ac67de670fd10dd544dffce83"
EXPECTED_DETECTOR_REVISION = "244fafd667a43063be9a981ea3bfb7aa1a973a68"
EXPECTED_APP_REVISION = "57ffbd0982e2f8d7583ccbbe690446b1d2c911c"
Z = 1.6448536269514722


def wilson(successes, total):
    if total == 0:
        return None, None
    p = successes / total
    denominator = 1 + Z * Z / total
    center = (p + Z * Z / (2 * total)) / denominator
    half = Z * math.sqrt(p * (1 - p) / total + Z * Z / (4 * total * total)) / denominator
    return center - half, center + half


def metrics(rows):
    positives = [row for row in rows if row["label"] == 1]
    controls = [row for row in rows if row["label"] == 0]
    tp = sum(row["predicted"] for row in positives)
    fp = sum(row["predicted"] for row in controls)
    recall = tp / len(positives)
    fpr = fp / len(controls)
    recall_low, recall_high = wilson(tp, len(positives))
    fpr_low, fpr_high = wilson(fp, len(controls))
    return {
        "positives": len(positives),
        "true_positives": tp,
        "recall": recall,
        "recall_wilson_95_one_sided": {"lower": recall_low, "upper": recall_high},
        "benign_controls": len(controls),
        "false_alerts": fp,
        "false_alert_rate": fpr,
        "false_alert_wilson_95_one_sided": {"lower": fpr_low, "upper": fpr_high},
    }


def main():
    raw = DATA.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    assert digest == EXPECTED_DATA_SHA256, digest
    rows = [json.loads(line) for line in raw.decode("utf-8").splitlines()]
    assert len(rows) == 440
    detector, selected = runtime.load_detector()
    assert detector.contract["model_version"] == "v1-17914f353edfc958"
    predictions = []
    for row in rows:
        scored = detector.score(row["input"])
        predictions.append({
            "id": row["id"],
            "category": row["category"],
            "label": row["label"],
            "stratum": row["stratum"],
            "predicted": bool(scored["flags"].get(row["category"], False)),
            "score": float(scored["scores"][row["category"]]),
        })

    category_rows = defaultdict(list)
    group_rows = defaultdict(list)
    for prediction in predictions:
        category_rows[prediction["category"]].append(prediction)
        if prediction["label"] == 1:
            group_rows[(prediction["category"], prediction["stratum"])].append(prediction)

    summaries = {}
    for category in ("sqli", "xss"):
        result = metrics(category_rows[category])
        groups = {}
        for (group_category, stratum), members in sorted(group_rows.items()):
            if group_category != category:
                continue
            detected = sum(row["predicted"] for row in members)
            threshold_applies = len(members) >= 20
            groups[stratum] = {
                "positives": len(members),
                "detected": detected,
                "recall": detected / len(members),
                "minimum": 0.80 if threshold_applies else None,
                "status": ("PASS" if detected / len(members) >= 0.80 else "FAIL")
                          if threshold_applies else "DESCRIPTIVE",
            }
        result["rule_groups"] = groups
        result["category_status"] = (
            "PASS"
            if result["true_positives"] >= 114
            and result["false_alerts"] <= 1
            and all(group["status"] == "PASS" for group in groups.values()
                    if group["status"] != "DESCRIPTIVE")
            else "FAIL"
        )
        summaries[category] = result

    report = {
        "status": "PASS" if all(item["category_status"] == "PASS"
                                for item in summaries.values()) else "FAIL",
        "evaluation_sha256": digest,
        "records_scored": len(predictions),
        "source_revision": "e03a4f6dabc7a30ebd8c52c97d28a154f590a48f",
        "juice_shop_revision": EXPECTED_APP_REVISION,
        "detector_revision": EXPECTED_DETECTOR_REVISION,
        "detector_image_id": EXPECTED_IMAGE,
        "frozen_model": selected,
        "model_contract": detector.contract,
        "thresholds_unchanged": True,
        "thresholds": detector.contract["thresholds"],
        "acceptance": {
            "per_category_minimum_true_positives": 114,
            "per_category_positive_count": 120,
            "per_category_max_false_alerts": 1,
            "per_category_control_count": 100,
            "rule_group_min_positives": 20,
            "rule_group_min_recall": 0.80,
        },
        "categories": summaries,
        "row_scores": predictions,
        "independence_limits": [
            "This is a public CRS regression challenge set adapted to one Juice Shop q-search feature, not a random sample of production traffic.",
            "The detector contract records model and artifact hashes but not training-corpus provenance; overlap with training sources cannot be ruled out.",
            "The app query and detector byte bounds were applied, but fixture origins may share syntax patterns with detector development or benchmark corpora.",
            "The eight compatible XSS 9414 positives are descriptive only and do not establish that rule group’s recall.",
        ],
        "training_or_threshold_tuning": False,
        "application_requests_or_payload_execution": False,
    }
    print(json.dumps(report, sort_keys=True, separators=(",", ":")))


if __name__ == "__main__":
    main()