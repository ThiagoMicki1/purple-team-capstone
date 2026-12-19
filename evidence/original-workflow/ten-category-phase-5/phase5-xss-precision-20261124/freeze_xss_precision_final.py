"""Freeze the development-selected XSS candidate before final scoring."""

import hashlib
import json
import os
from collections import Counter
from pathlib import Path


ROOT = Path(__file__).resolve().parents[4]
HERE = Path(__file__).resolve().parent
TEMP = Path(os.environ["LOCALAPPDATA"]) / "Temp/phase5-xss-precision-20261124"
MANIFEST = HERE / "xss-precision-split-manifest.json"
VERIFY = HERE / "xss-precision-split-verification.json"
MODEL = HERE / "artifacts/dedicated_decoded_c1-model.joblib"
VECTORIZER = HERE / "artifacts/dedicated_decoded_c1-vectorizer.joblib"
THRESHOLD = 0.7574261506846934
MODEL_SHA256 = "700aec00d810ccdc9b6e7790566d91076c161ced1715033c088af244dcb31ef5"
VECTORIZER_SHA256 = "ef172c210a8bd8b178c7c90342565edeaa9462a9682bf92ea2e12d32822ba7ed"
MANIFEST_SHA256 = "9278a6601a46c2c8ce08806da3ef7c296b6186996ccfb33aa00977d5b79af88e"
FIXTURE_SHA256 = "8030d9980754b4adeec811a37343d4bd91e008bb49c3d1ada3bb56fe59250ff3"


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def main():
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    verification = json.loads(VERIFY.read_text(encoding="utf-8"))
    fixture = TEMP / "xss-final-fixture.json"
    assert verification["verification"] == "PASS_GROUPED_SPLIT_AND_FINAL_MANIFEST"
    assert verification["holdouts_opened"] is False
    assert manifest["final_scoring_performed"] is False
    assert manifest["original_capstone_holdouts_opened"] is False
    assert manifest["final_fixture_path_outside_repo"] == str(fixture)
    assert manifest["final_fixture_sha256"] == FIXTURE_SHA256
    assert sha256(MANIFEST) == MANIFEST_SHA256
    assert sha256(fixture) == FIXTURE_SHA256
    assert sha256(MODEL) == MODEL_SHA256
    assert sha256(VECTORIZER) == VECTORIZER_SHA256
    rows = manifest["final_rows"]
    assert Counter(row["label"] for row in rows) == {"xss": 120, "benign": 100}
    assert Counter(row["pattern_family"] for row in rows if row["label"] == "xss") == {
        "encoded_or_obfuscated": 24, "event_handler": 24, "javascript_uri": 24,
        "markup_or_script": 24, "other_malicious": 24,
    }
    assert manifest["final_allocation"]["technical_text_cohort"]["total"] == 36
    assert manifest["input_contract"]["profile"] == "xss_search"

    freeze = {
        "protocol": "phase5-xss-final-freeze/v1",
        "candidate": "dedicated_decoded_c1",
        "candidate_version": "p5-xss-decoded-q-char-v1-20261124",
        "model_sha256": MODEL_SHA256,
        "vectorizer_sha256": VECTORIZER_SHA256,
        "algorithm": "character TF-IDF (2,5), min_df=2, max_features=100000, sublinear_tf; logistic regression C=1, liblinear, no class weights",
        "threshold": THRESHOLD,
        "threshold_selection": {
            "split": "grouped calibration only",
            "minimum_overall_recall": 0.98,
            "minimum_positive_group_recall": 0.90,
            "maximum_false_positive_rate": 0.01,
        },
        "candidate_selection": "development-evaluation group used to choose among frozen candidates; no final data read",
        "input_contract": {
            "profile": "Juice Shop xss_search",
            "method": "GET",
            "path": "/search",
            "parameter": "q decoded once from the signed target",
            "model_feature": "decoded q only",
            "body": "empty",
            "target_utf8_cap": 2048,
            "empty_value_scored": True,
            "missing_nonstring_overlimit": "no score; counted as a miss for positive records",
        },
        "acceptance": {
            "minimum_detections": 114,
            "positives": 120,
            "maximum_false_alerts": 1,
            "benign_controls": 100,
            "minimum_positive_group_recall": 0.80,
        },
        "final_manifest_sha256": MANIFEST_SHA256,
        "final_fixture_sha256": FIXTURE_SHA256,
        "split_manifest_sha256": MANIFEST_SHA256,
        "failed_final_row_and_template_groups_excluded": 2,
        "source": manifest["source"],
        "final_allocation": manifest["final_allocation"],
        "original_capstone_holdouts_opened": False,
        "raw_values_logged": False,
        "labeled_rows_sent_to_app_or_proxy": False,
        "final_scoring_performed": False,
        "sealed": True,
    }
    out = HERE / "xss-precision-final-freeze.json"
    if out.exists():
        raise FileExistsError(out)
    out.write_text(json.dumps(freeze, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"status": "PASS_FROZEN_BEFORE_FINAL_SCORING",
                      "freeze_sha256": sha256(out), "model_sha256": MODEL_SHA256,
                      "vectorizer_sha256": VECTORIZER_SHA256, "threshold": THRESHOLD,
                      "manifest_sha256": MANIFEST_SHA256, "fixture_sha256": FIXTURE_SHA256,
                      "final_scoring_performed": False, "raw_values_emitted": False,
                      "holdouts_opened": False}, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
