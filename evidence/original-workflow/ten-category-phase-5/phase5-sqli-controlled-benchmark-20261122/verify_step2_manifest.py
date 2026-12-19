import hashlib
import json
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).parent
MANIFEST = ROOT / "step2-data-readiness-and-frozen-manifest.json"
WAMM_SHA = "2631c31b8f4bdc389365274e6f22d9753534ef1e2eab52f3d1fd20c4f6bc65c9"
MENDELEY_SHA = "0cbe84d443ae3c9b0cbf364c796ab255a72b7ca7137688e79c9a751be092bb95"

def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def main():
    d = json.loads(MANIFEST.read_text(encoding="utf-8"))
    assert d["status"] == "FROZEN_BEFORE_MODEL_DEVELOPMENT"
    assert d["model_development_started"] is False
    assert d["final_metrics_opened"] is False
    assert d["checks"]["original_capstone_holdouts_opened"] is False
    assert d["checks"]["private_split_artifacts_opened"] is False
    assert d["checks"]["raw_values_in_manifest"] is False
    assert d["sources"]["sealed_final"]["sha256"] == WAMM_SHA
    assert d["sources"]["development_calibration"]["sha256"] == MENDELEY_SHA
    rows = d["frozen_manifests"]["final_rows"]
    assert len(rows) == 220
    assert Counter(row["label"] for row in rows) == {1: 120, 0: 100}
    assert len({row["sample_hash"] for row in rows}) == 220
    assert len({row["value_hash"] for row in rows}) == 220
    assert all(set(row) == {"sample_hash", "value_hash", "related_group_hash", "positive_group_id", "pattern_family", "source", "input_profile", "app_group_hash", "label", "label_confidence"} for row in rows)
    by_group = defaultdict(set)
    for row in rows:
        by_group[row["related_group_hash"]].add(row["label"])
    assert not any(len(labels) > 1 for labels in by_group.values())
    qualifying = Counter(row["positive_group_id"] for row in rows if row["label"] == 1)
    assert qualifying and all(count >= 20 for count in qualifying.values())
    assert sum(qualifying.values()) == 120
    synthetic = d["frozen_manifests"]["synthetic_benign_rows"]
    assert Counter(row["split"] for row in synthetic) == {"development": 200, "calibration": 100}
    assert all("value" not in row and "raw" not in row for row in synthetic)
    assert d["sources"]["synthetic_development_controls"]["counts"] == {"development": 200, "calibration": 100, "final": 0}
    assert d["checks"]["positive_qualifying_group_count"] == 2
    devcal = d["frozen_manifests"]["development_calibration_groups"]
    assert len({row["group_hash"] for row in devcal}) == len(devcal)
    final_templates = set(by_group)
    assert not final_templates & {row["group_hash"] for row in devcal}
    assert {row["split"] for row in devcal} <= {"development", "calibration"}
    counts = {split: dict(sum((Counter(row["class_counts"]) for row in devcal if row["split"] == split), Counter())) for split in ("development", "calibration")}
    wamm = d["sources"]["sealed_final"]
    assert wamm["final_counts"] == {"sqli": 120, "benign": 100}
    row_meta = d["frozen_manifests"]["development_calibration_row_manifest"]
    row_path = ROOT / row_meta["file"]
    row_data = json.loads(row_path.read_text(encoding="utf-8"))
    assert sha(row_path) == row_meta["sha256"] and len(row_data["rows"]) == row_meta["rows"]
    assert row_data["raw_values_serialized"] is False
    assert Counter(row["split"] for row in row_data["rows"]) == {"development": 34325, "calibration": 8459}
    assert all("value" not in row and "raw" not in row for row in row_data["rows"])
    assert wamm["app_attribution"].startswith("stable anonymized Host group")
    assert wamm["input_profile"].startswith("source request had exactly one nonempty query parameter")
    print(json.dumps({"result":"PASS","manifest_sha256":sha(MANIFEST),"final_counts":{"sqli":120,"benign":100},"positive_pattern_groups":dict(qualifying),"final_template_groups":len(final_templates),"development_counts":counts["development"],"calibration_counts":counts["calibration"],"dev_cal_groups":len(devcal),"cross_label_exact_or_template_overlap":0,"dev_cal_final_template_overlap":0,"source_rights":{"Mendeley":"CC BY 4.0","WAMM":"CC BY 4.0"},"app_identity":"anonymized Host group; not independently named/verified","holdouts_opened":False,"private_splits_opened":False,"raw_values_in_manifest":False,"model_development_started":False},sort_keys=True))

if __name__ == "__main__":
    main()


