"""Verify grouped XSS split integrity from development rows and redacted final manifest."""

import hashlib
import importlib.util
import json
import os
from collections import Counter
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

ROOT = Path(__file__).resolve().parents[4]
HERE = Path(__file__).resolve().parent
TEMP = Path(os.environ["LOCALAPPDATA"]) / "Temp/phase5-xss-precision-20261124"
SPLITS = TEMP / "splits"
PREV_ROOT = ROOT / "evidence/original-workflow/ten-category-phase-5"
CURATOR_PATH = PREV_ROOT / "phase5-xss-controlled-20261123/curate_xss_benchmark.py"


def sha_file(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def main():
    spec = importlib.util.spec_from_file_location("xss_split_verify_curator", CURATOR_PATH)
    curator = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(curator)
    manifest_path = HERE / "xss-precision-split-manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest["final_manifest_raw_values"] is False
    assert manifest["final_scoring_performed"] is False
    assert manifest["original_capstone_holdouts_opened"] is False
    final_rows = manifest["final_rows"]
    assert len(final_rows) == 220 and len({row["record_id"] for row in final_rows}) == 220
    assert Counter(row["label"] for row in final_rows) == {"xss": 120, "benign": 100}
    assert all("value" not in row for row in final_rows)
    assert len({row["value_sha256"] for row in final_rows}) == 220

    prior_final_hashes, prior_template_ids = set(), set()
    for record in manifest["failed_final_exclusions"]:
        path = ROOT / Path(record["path"])
        assert sha_file(path) == record["sha256"]
        prior = json.loads(path.read_text(encoding="utf-8"))
        rows = prior["positive_rows"] + prior["benign_rows"]
        assert len(rows) == record["row_count"] and prior["raw_values_in_manifest"] is False
        prior_final_hashes.update(row["value_sha256"] for row in rows if row.get("value_sha256"))
        prior_template_ids.update(row["template_group"] for row in rows if row.get("template_group"))
    assert not ({row["value_sha256"] for row in final_rows} & prior_final_hashes)
    assert not ({row["template_group"] for row in final_rows} & prior_template_ids)

    split_names = ("fit", "calibration", "development_evaluation")
    records, groups, exact, lengths, near_limit_lengths = {}, {}, {}, {}, {}
    for name in split_names:
        path = SPLITS / f"{name}-rows.json"
        assert sha_file(path) == manifest["split_file_hashes"][name]
        rows = json.loads(path.read_text(encoding="utf-8"))["rows"]
        records[name] = rows
        groups[name] = {row["template_group"] for row in rows}
        exact[name] = {hashlib.sha256(curator.normalize(row["value"]).encode("utf-8")).hexdigest()
                       for row in rows}
        lengths[name] = [len(row["target"].encode("utf-8")) for row in rows]
        near_limit_lengths[name] = [len(row["target"].encode("utf-8")) for row in rows
                                    if row["input_group"] == "near_limit_prose"]
        assert all(row["input_profile"] == "xss_search" and row["method"] == "GET" and row["body"] == "" for row in rows)
        for row in rows:
            assert len(row["target"].encode("utf-8")) <= 2048
            parsed = urlsplit(row["target"])
            assert parsed.path == "/search"
            assert parse_qsl(parsed.query, keep_blank_values=True, strict_parsing=True, max_num_fields=1) == [("q", row["value"])]
    final_groups = {row["template_group"] for row in final_rows}
    final_exact = {row["value_sha256"] for row in final_rows}
    for left in (*split_names, "final"):
        current_groups = final_groups if left == "final" else groups[left]
        current_exact = final_exact if left == "final" else exact[left]
        for right in (*split_names, "final"):
            if left < right:
                other_groups = final_groups if right == "final" else groups[right]
                other_exact = final_exact if right == "final" else exact[right]
                assert not current_groups & other_groups
                assert not current_exact & other_exact

    fixture = TEMP / "xss-final-fixture.json"
    assert sha_file(fixture) == manifest["final_fixture_sha256"]
    assert manifest["final_fixture_path_outside_repo"] == str(fixture)
    assert manifest["final_allocation"]["technical_text_cohort"]["total"] == 36
    result = {"verification": "PASS_GROUPED_SPLIT_AND_FINAL_MANIFEST",
              "manifest_sha256": sha_file(manifest_path),
              "failed_finals_excluded": len(manifest["failed_final_exclusions"]),
              "fit_rows": len(records["fit"]), "calibration_rows": len(records["calibration"]),
              "development_evaluation_rows": len(records["development_evaluation"]),
              "final_rows": len(final_rows), "final_positive_groups": dict(Counter(
                  row["pattern_family"] for row in final_rows if row["label"] == "xss")),
              "final_benign_groups": dict(Counter(
                  row["input_group"] for row in final_rows if row["label"] == "benign")),
              "final_near_limit_target_bytes": {
                  "min": min(row["target_utf8_bytes"] for row in final_rows if row["input_group"] == "near_limit_prose"),
                  "max": max(row["target_utf8_bytes"] for row in final_rows if row["input_group"] == "near_limit_prose")},
              "technical_cohort": manifest["final_allocation"]["technical_text_cohort"],
              "near_limit_target_bytes": {name: {"min": min(lengths[name]), "max": max(lengths[name])}
                                           for name in split_names},
              "near_limit_group_target_bytes": {name: {"min": min(near_limit_lengths[name]),
                                                        "max": max(near_limit_lengths[name])}
                                                  for name in split_names},
              "final_fixture_hash_verified_without_reading_rows": True,
              "raw_values_emitted": False, "holdouts_opened": False}
    (HERE / "xss-precision-split-verification.json").write_text(
        json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
