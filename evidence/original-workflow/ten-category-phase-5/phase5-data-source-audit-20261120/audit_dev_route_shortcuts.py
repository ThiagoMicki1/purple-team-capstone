import json
import sys
from collections import Counter, defaultdict
from pathlib import Path
from urllib.parse import urlsplit

sys.path.insert(0, "scripts")
from train_detectors import INPUT_DIGESTS, load_inputs
from offline_detector import Detector

train, validation = load_inputs()  # verifies only the two authorized development exports
bundle = Path("evidence/phase-3/default/shared")
detector = Detector(bundle)
assert detector.contract["model_version"] == "v1-17914f353edfc958"
assert detector.contract["feature_fields"] == ["method", "target", "body"]
thresholds = detector.contract["thresholds"]

def split_summary(rows):
    labels = Counter(row["label"] for row in rows)
    by_group = defaultdict(Counter)
    by_path = defaultdict(Counter)
    app_id_rows = 0
    for row in rows:
        by_group[row["group"]][row["label"]] += 1
        by_path[urlsplit(row["target"]).path or "/"][row["label"]] += 1
        app_id_rows += "app_id" in row
    pure_paths = {path for path, counts in by_path.items() if len(counts) == 1}
    pure_rows = sum(sum(by_path[path].values()) for path in pure_paths)
    return {
        "rows": len(rows),
        "class_counts": dict(sorted(labels.items())),
        "distinct_paths": len(by_path),
        "single_label_paths": len(pure_paths),
        "rows_on_single_label_paths": pure_rows,
        "row_share_on_single_label_paths": pure_rows / len(rows),
        "rows_with_app_id": app_id_rows,
        "positive_groups": {
            family: {
                "groups": sum(counts[family] > 0 for counts in by_group.values()),
                "groups_with_at_least_20": sum(counts[family] >= 20 for counts in by_group.values()),
            } for family in ("sqli", "xss")
        },
    }

original, path_masked = [], []
for row in validation:
    original.append(detector.score(row))
    parsed = urlsplit(row["target"])
    masked = {
        "method": row["method"],
        "target": "/" + (("?" + parsed.query) if parsed.query else ""),
        "body": row["body"],
    }
    path_masked.append(detector.score(masked))

comparison = {}
for family in ("sqli", "xss"):
    comparison[family] = {}
    positive = [i for i, row in enumerate(validation) if row["label"] == family]
    benign = [i for i, row in enumerate(validation) if row["label"] == "benign"]
    for name, scores in (("original", original), ("path_masked", path_masked)):
        tp = sum(scores[i]["flags"][family] for i in positive)
        fp = sum(scores[i]["flags"][family] for i in benign)
        comparison[family][name] = {
            "positives": len(positive), "true_positives": tp,
            "recall": tp / len(positive) if positive else None,
            "benign_controls": len(benign), "false_alerts": fp,
            "benign_fpr": fp / len(benign) if benign else None,
        }
    comparison[family]["path_ablation"] = {
        "flag_changes": sum(original[i]["flags"][family] != path_masked[i]["flags"][family]
                            for i in range(len(validation))),
        "mean_absolute_score_change": sum(
            abs(original[i]["scores"][family] - path_masked[i]["scores"][family])
            for i in range(len(validation))) / len(validation),
    }

report = {
    "purpose": "development-only app/route shortcut diagnostic",
    "model_version": detector.contract["model_version"],
    "feature_fields": detector.contract["feature_fields"],
    "thresholds_unchanged": thresholds,
    "development_exports_sha256": INPUT_DIGESTS,
    "train": split_summary(train),
    "validation": split_summary(validation),
    "frozen_validation_original_vs_path_masked": comparison,
    "training_performed": False,
    "final_set_opened": False,
    "original_holdouts_opened": False,
    "raw_values_emitted": False,
}
assert report["training_performed"] is False
assert report["final_set_opened"] is False
assert report["original_holdouts_opened"] is False
assert report["raw_values_emitted"] is False
output = Path("evidence/original-workflow/ten-category-phase-5/phase5-data-source-audit-20261120/dev-route-shortcut-audit.json")
output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
print(json.dumps(report, indent=2, sort_keys=True))
