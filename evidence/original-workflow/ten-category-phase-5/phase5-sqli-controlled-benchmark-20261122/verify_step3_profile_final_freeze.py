import hashlib
import json
from collections import Counter
from pathlib import Path

HERE = Path(__file__).parent


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    manifest_path = HERE / "step3-profile-final-manifest.json"
    attest_path = HERE / "step3-profile-final-preopen-attestation.json"
    scorer_path = HERE / "score_step3_profile_final-attempted-v1.py"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    attest = json.loads(attest_path.read_text(encoding="utf-8"))
    prior = json.loads((HERE / "step2-data-readiness-and-frozen-manifest.json").read_text(encoding="utf-8"))
    old = json.loads((HERE / "step4-final-decisions-redacted.json").read_text(encoding="utf-8"))
    dev = json.loads((HERE / "step2-profile-devcal-manifest-v2.json").read_text(encoding="utf-8"))
    router = json.loads((HERE / "step2-profile-router-freeze-v2.json").read_text(encoding="utf-8"))
    rows = manifest["rows"]

    assert manifest["status"] == "FROZEN_BEFORE_FINAL_SCORING"
    assert attest["status"] == "PREOPEN_ATTESTED_BEFORE_MODEL_SCORING"
    assert attest["scores_opened"] is False
    assert attest["final_manifest_sha256"] == sha(manifest_path)
    assert attest["scorer_expected_sha256"] == sha(scorer_path)
    assert attest["candidate_freeze_sha256"] == sha(HERE / "step2-profile-router-freeze-v2.json")
    assert router["selected_model_by_profile"] == {"juice_shop_query": "B", "vampi_username_path": "A", "wordpress_json_title": "B"}
    assert router["thresholds_unchanged"] == {"A": 0.20708153611682614, "B": 0.35786529154200997}
    assert manifest["profile_router_freeze_sha256"] == sha(HERE / "step2-profile-router-freeze-v2.json")
    assert manifest["source"]["archive_sha256"] == "2631c31b8f4bdc389365274e6f22d9753534ef1e2eab52f3d1fd20c4f6bc65c9"
    assert manifest["source"]["license"] == "CC BY 4.0"
    assert manifest["source"]["row_app_attribution"] == "one anonymized Host group; no named application"
    assert manifest["previous_failed_final"]["rows_excluded"] == len(old["rows"]) == 220
    assert manifest["overlap_checks"]["final_source_template_overlap_with_prior_final"] == 0
    assert manifest["overlap_checks"]["final_source_template_overlap_with_development_calibration"] == 0
    assert manifest["overlap_checks"]["final_exact_value_overlap_with_development_calibration"] == 0
    assert manifest["raw_values_serialized"] is False and attest["raw_values_serialized"] is False
    assert manifest["original_capstone_holdouts_or_private_splits_opened"] is False
    assert all(not any(key in row for key in ("value", "raw", "request", "body")) for row in rows)
    assert len(rows) == 220 and len({row["sample_hash"] for row in rows}) == 220
    assert len({row["value_hash"] for row in rows}) == 220
    assert Counter((row["profile"], row["label"]) for row in rows) == Counter({("juice_shop_query", 1): 40, ("vampi_username_path", 1): 40, ("wordpress_json_title", 1): 40, ("juice_shop_query", 0): 34, ("vampi_username_path", 0): 33, ("wordpress_json_title", 0): 33})
    assert Counter(row["positive_group_id"] for row in rows if row["label"] == 1) == Counter({"time": 100, "union": 20})
    assert Counter(row["source"] for row in rows) == Counter({"WAMM_DS_Augmented_v2": 200, "synthetic_benign_v2": 20})

    old_groups = {row["related_group_hash"] for row in old["rows"]}
    old_values = {row["value_hash"] for row in old["rows"]}
    dev_groups = {row["group_hash"] for row in dev["rows"]}
    dev_q_values = {row["q_value_hash"] for row in dev["rows"]}
    assert not ({row["source_template_group_hash"] for row in rows} & old_groups)
    assert not ({row["q_value_hash"] for row in rows} & old_values)
    assert not ({row["source_template_group_hash"] for row in rows} & dev_groups)
    assert not ({row["q_value_hash"] for row in rows} & dev_q_values)
    positive_group_sizes = Counter(row["related_group_hash"] for row in rows if row["label"])
    assert max(positive_group_sizes.values()) <= 10
    assert manifest["final_scores_opened"] is False
    print(json.dumps({"result": "PASS", "rows": len(rows), "previous_final_rows_excluded": manifest["previous_failed_final"]["rows_excluded"], "profile_counts": manifest["counts"]["by_profile"], "positive_groups": manifest["counts"]["positive_by_family"], "raw_values_serialized": False, "scores_opened": False}, sort_keys=True))


if __name__ == "__main__":
    main()
