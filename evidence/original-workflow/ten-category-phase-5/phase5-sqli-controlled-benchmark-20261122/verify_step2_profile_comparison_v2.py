import hashlib
import json
from collections import Counter
from pathlib import Path

HERE = Path(__file__).parent


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    comparison = json.loads((HERE / "step2-profile-comparison-inputcaps-v2.json").read_text(encoding="utf-8"))
    manifest = json.loads((HERE / "step2-profile-devcal-manifest-v2.json").read_text(encoding="utf-8"))
    freeze = json.loads((HERE / "step2-profile-router-freeze-v2.json").read_text(encoding="utf-8"))
    rows = manifest["rows"]
    assert comparison["raw_values_serialized"] is False
    assert manifest["raw_values_serialized"] is False
    assert comparison["final_rows_or_scores_opened"] is False
    assert comparison["prior_failed_final_values_reused"] is False
    assert comparison["development_calibration_manifest_sha256"] == sha(HERE / "step2-profile-devcal-manifest-v2.json")
    assert freeze["development_calibration_manifest_sha256"] == sha(HERE / "step2-profile-devcal-manifest-v2.json")
    assert freeze["profile_comparison_sha256"] == sha(HERE / "step2-profile-comparison-inputcaps-v2.json")
    assert freeze["selected_model_by_profile"] == {"juice_shop_query": "B", "vampi_username_path": "A", "wordpress_json_title": "B"}
    assert freeze["thresholds_unchanged"] == {"A": 0.20708153611682614, "B": 0.35786529154200997}
    assert len(rows) == 42656 and len({row["sample_hash"] for row in rows}) == 42656
    assert not any("value" in row or "raw" in row for row in rows)
    development = [row for row in rows if row["split"] == "development"]
    calibration = [row for row in rows if row["split"] == "calibration"]
    assert not ({row["group_hash"] for row in development} & {row["group_hash"] for row in calibration})
    assert Counter((row["split"], row["source"]) for row in rows) == Counter({("development", "mendeley_normal_malicious_sqli_v1"): 34004, ("development", "synthetic_juice_shop_controls_v1"): 200, ("calibration", "mendeley_normal_malicious_sqli_v1"): 8352, ("calibration", "synthetic_juice_shop_controls_v1"): 100})
    assert comparison["input_preprocessing"]["juice_shop_query"].startswith("app cap 200 UTF-16")
    assert comparison["input_preprocessing"]["vampi_username_path"].startswith("no app truncation observed")
    assert comparison["input_preprocessing"]["wordpress_json_title"].startswith("no app title truncation established")
    assert all(comparison["profiles"][profile][model][split]["overall"]["no_score"] == 0 for profile in comparison["profiles"] for model in ("A", "B") for split in ("development", "calibration"))
    assert comparison["profiles"]["vampi_username_path"]["overlap"]["development"]["positive"] == {"A_only": 405, "B_only": 382, "both": 17600, "neither": 10}
    assert comparison["profiles"]["wordpress_json_title"]["overlap"]["development"]["positive"]["B_only"] == 7236
    print(json.dumps({"result": "PASS", "devcal_rows": len(rows), "route": freeze["selected_model_by_profile"], "thresholds_unchanged": True, "profile_specific_preprocessing": True, "raw_values_serialized": False, "final_opened": False}, sort_keys=True))


if __name__ == "__main__":
    main()
