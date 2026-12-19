import hashlib
import importlib.util
import json
import os
from collections import Counter
from pathlib import Path

HERE = Path(__file__).parent
SOURCE = HERE / "freeze_step2_manifest.py"
MANIFEST = HERE / "step2-data-readiness-and-frozen-manifest.json"
ROW_MANIFEST = HERE / "step2-development-calibration-row-manifest.json"
PROFILE = "single_query_value_projected_to_juice_shop_q"

def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def main():
    freezer = load("phase5_step2_freezer", SOURCE)
    controls = load("phase5_synthetic_controls", HERE / "synthetic_controls.py")
    mendeley_path = Path(os.environ["LOCALAPPDATA"]) / "CapstonePhase5NewSourceAudit-20261120" / "mendeley-sqli-v1.csv"
    mendeley = freezer.read_mendeley(mendeley_path)
    d = json.loads(MANIFEST.read_text(encoding="utf-8"))
    train = controls.generate("development")
    calibration = controls.generate("calibration")
    public_value_hashes = set(mendeley["values_by_hash"])
    public_template_hashes = {row["group_hash"] for row in mendeley["manifest"]}
    final = d["frozen_manifests"]["final_rows"]
    final_value_hashes = {row["value_hash"] for row in final}
    final_template_hashes = {row["related_group_hash"] for row in final}
    synth_value_hashes = {row["value_hash"] for row in train + calibration}
    synth_templates_by_split = {
        "development": {row["template_hash"] for row in train},
        "calibration": {row["template_hash"] for row in calibration},
    }
    assert len(train) == 200 and len(calibration) == 100
    assert len(synth_value_hashes) == len(train) + len(calibration)
    assert not synth_value_hashes & (public_value_hashes | final_value_hashes)
    assert not (synth_templates_by_split["development"] | synth_templates_by_split["calibration"]) & (public_template_hashes | final_template_hashes)
    assert not synth_templates_by_split["development"] & synth_templates_by_split["calibration"]

    mendeley_splits = {row["group_hash"]: row["split"] for row in mendeley["manifest"]}
    devcal_rows = []
    for value_hash, group_hash, label in sorted(mendeley["rows"]):
        value = mendeley["values_by_hash"][value_hash]
        split = mendeley_splits[group_hash]
        family = freezer.family(value) if label == "malicious" else "benign"
        devcal_rows.append({"sample_hash": freezer.digest("mendeley-v1|" + value_hash + "|" + group_hash + "|" + label),
                            "value_hash": value_hash, "related_group_hash": group_hash,
                            "pattern_family": family, "source": "mendeley_normal_malicious_sqli_v1",
                            "label_confidence": "publisher_binary_label_not_app_outcome; sampled review supports 23/30 malicious and 30/30 benign",
                            "input_profile": PROFILE, "app_group_hash": None,
                            "label": 1 if label == "malicious" else 0, "split": split})
    synthetic_rows = []
    for row in train + calibration:
        synthetic_rows.append({"sample_hash": controls.sha("sample|" + row["group"] + "|" + row["value_hash"]),
                               "value_hash": row["value_hash"], "related_group_hash": row["group_hash"],
                               "pattern_family": row["family"], "source": "synthetic_juice_shop_controls_v1",
                               "label_confidence": "benign_by_construction_synthetic_control",
                               "input_profile": PROFILE, "app_group_hash": None,
                               "label": 0, "split": row["split"]})
    combined = devcal_rows + synthetic_rows
    assert len({row["sample_hash"] for row in combined}) == len(combined)
    assert not ({row["value_hash"] for row in combined} & final_value_hashes)
    mendeley_row_groups = {row["related_group_hash"] for row in devcal_rows}
    assert not mendeley_row_groups & final_template_hashes
    assert not ({row["related_group_hash"] for row in synthetic_rows} & mendeley_row_groups)
    assert not ({row["related_group_hash"] for row in synthetic_rows} & final_template_hashes)
    assert all(row["split"] in ("development", "calibration") for row in combined)
    assert Counter((row["split"], row["label"]) for row in synthetic_rows) == Counter({("development", 0): 200, ("calibration", 0): 100})
    ROW_MANIFEST.write_text(json.dumps({"manifest_version":"phase5-sqli-dev-cal-rows/v1",
                                        "source_sha256":freezer.MENDELEY_SHA,
                                        "development_calibration_manifest_sha256_before_link":sha(MANIFEST),
                                        "raw_values_serialized":False,
                                        "rows":sorted(combined,key=lambda row:row["sample_hash"])},
                                       indent=2,sort_keys=True)+"\n",encoding="utf-8")

    group_counts = Counter((row["split"], row["group_hash"]) for row in train + calibration)
    mendeley_groups = [row for row in d["frozen_manifests"]["development_calibration_groups"]
                       if row.get("source") != "synthetic_juice_shop_controls_v1"]
    assert not ({row["group_hash"] for row in mendeley_groups} & {group for _split, group in group_counts})
    for (split, group), count in sorted(group_counts.items()):
        mendeley_groups.append({"group_hash": group, "split": split, "class_counts": {"normal": count},
                                "source": "synthetic_juice_shop_controls_v1", "pattern_family": "synthetic_benign",
                                "synthetic": True})
    mendeley_groups.sort(key=lambda row: (row["split"], row["group_hash"]))
    d["frozen_manifests"]["development_calibration_groups"] = mendeley_groups
    d["frozen_manifests"]["development_calibration_row_manifest"] = {
        "file": ROW_MANIFEST.name, "sha256": sha(ROW_MANIFEST), "rows": len(combined)}
    d["frozen_manifests"]["synthetic_benign_rows"] = sorted(synthetic_rows, key=lambda row: row["sample_hash"])
    for row in final:
        row["label_confidence"] = "WAMM_request_level_source_class_not_independent_app_outcome"
    d["sources"]["synthetic_development_controls"] = {
        "name": "Deterministic synthetic Juice Shop ordinary-search controls v1",
        "license": "Synthetic records authored for this local experiment; no external data reuse",
        "source": "fixed generator in synthetic_controls.py",
        "counts": {"development": len(train), "calibration": len(calibration), "final": 0},
        "families": {"development": dict(Counter(row["family"] for row in train)),
                     "calibration": dict(Counter(row["family"] for row in calibration))},
        "group_counts": {"development": len({row["group"] for row in train}),
                         "calibration": len({row["group"] for row in calibration})},
        "generator_sha256": sha(HERE / "synthetic_controls.py"),
        "values_hashed_not_serialized": True,
        "app_identity": "projected Juice Shop q profile, not observed traffic",
    }
    positive_families = Counter(row["positive_group_id"] for row in final if row["label"] == 1)
    d["checks"]["positive_qualifying_group_count"] = sum(count >= 20 for count in positive_families.values())
    d["checks"]["positive_related_example_group_count"] = len({row["related_group_hash"] for row in final if row["label"] == 1})
    d["checks"]["synthetic_controls_in_final"] = 0
    d["checks"]["synthetic_exact_overlap_with_public_or_final"] = 0
    d["checks"]["synthetic_template_overlap_with_public_or_final"] = 0
    d["checks"]["synthetic_template_groups_cross_dev_cal"] = 0
    d["checks"]["development_calibration_rows_manifest_frozen"] = True
    d["checks"]["model_development_started"] = False
    d["checks"]["final_metrics_opened"] = False
    MANIFEST.write_text(json.dumps(d, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"result":"FROZEN_BEFORE_MODEL_DEVELOPMENT","synthetic_counts":{"development":len(train),"calibration":len(calibration),"final":0},
                      "development_calibration_rows":len(combined),"row_manifest_sha256":sha(ROW_MANIFEST),
                      "synthetic_families":d["sources"]["synthetic_development_controls"]["families"],
                      "cross_source_exact_overlap":0,"cross_source_template_overlap":0,"cross_split_template_overlap":0,
                      "dev_cal_group_records":len(mendeley_groups),"raw_values_written":False},sort_keys=True))

if __name__ == "__main__":
    main()

