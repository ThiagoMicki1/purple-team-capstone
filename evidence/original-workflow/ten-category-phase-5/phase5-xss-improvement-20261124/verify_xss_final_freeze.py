"""Verify the XSS final inputs and candidate freeze without scoring them."""

import hashlib
import importlib.util
import json
from collections import Counter
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit


HERE = Path(__file__).resolve().parent
ROOT = Path(__file__).resolve().parents[4]
MANIFEST = HERE / "xss-final-manifest.json"
FREEZE = HERE / "xss-final-freeze.json"
BUNDLE = HERE / "artifacts/xss-calibrated-baseline"
BASELINE = ROOT / "evidence/phase-3/default/shared"
PREVIOUS = ROOT / "evidence/original-workflow/ten-category-phase-5/phase5-xss-controlled-20261123"
DEV = Path(__import__("os").environ["LOCALAPPDATA"]) / "Temp/phase5-xss-improvement-20261124/development"


def sha_file(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def sha(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def import_curator():
    path = PREVIOUS / "curate_xss_benchmark.py"
    spec = importlib.util.spec_from_file_location("xss_final_verify_curator", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def main():
    curator = import_curator()
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    freeze = json.loads(FREEZE.read_text(encoding="utf-8"))
    contract_path = BUNDLE / "contract.json"
    contract = json.loads(contract_path.read_text(encoding="utf-8"))
    fixture_path = Path(manifest["raw_fixture_path_outside_repo"])
    rows = json.loads(fixture_path.read_text(encoding="utf-8"))["rows"]
    assert freeze["status"] == "FROZEN_BEFORE_SCORING" and freeze["scoring_performed"] is False
    assert manifest["final_scoring_performed"] is False
    assert sha_file(MANIFEST) == freeze["manifest_sha256"]
    assert sha_file(fixture_path) == freeze["raw_fixture_sha256"] == manifest["raw_fixture_sha256"]
    assert sha_file(contract_path) == freeze["contract_sha256"]
    assert sha_file(BUNDLE / "shared.joblib") == contract["files"]["shared.joblib"]
    assert sha_file(BUNDLE / "tfidf.joblib") == contract["files"]["tfidf.joblib"]
    assert sha_file(BUNDLE / "shared.joblib") == sha_file(BASELINE / "shared.joblib")
    assert sha_file(BUNDLE / "tfidf.joblib") == sha_file(BASELINE / "tfidf.joblib")
    assert contract["thresholds"]["xss"] == freeze["threshold"]
    assert freeze["threshold"] == 0.12230724995156012
    assert freeze["scoring_script_sha256"] == manifest["scoring_script_sha256"]
    assert freeze["curation_script_sha256"] == manifest["curation_script_sha256"]
    assert manifest["raw_values_in_manifest"] is False
    assert len(rows) == 220 and Counter(row["label"] for row in rows) == Counter({"xss": 120, "benign": 100})
    assert len({row["record_id"] for row in rows}) == 220

    dev_rows = []
    for name in ("fit-rows.json", "calibration-rows-v2.json"):
        dev_rows.extend(json.loads((DEV / name).read_text(encoding="utf-8"))["rows"])
    dev_values = {sha(curator.normalize(row["value"])) for row in dev_rows}
    dev_templates = {sha(curator.template(row["value"]))[:24] for row in dev_rows}
    prior = json.loads((PREVIOUS / "xss-final-manifest.json").read_text(encoding="utf-8"))
    prior_values = {row["value_sha256"] for row in prior["positive_rows"] + prior["benign_rows"]}
    prior_templates = {row["template_group"] for row in prior["positive_rows"]}
    prior_templates.update(sha(curator.template(value))[:24] for _, value in curator.synthetic_benign())
    seen_values, seen_templates = set(), set()
    for row in rows:
        target = row["target"]
        parsed = urlsplit(target)
        pairs = parse_qsl(parsed.query, keep_blank_values=True, strict_parsing=True, max_num_fields=2)
        assert row["input_profile"] == "xss_search" and row["method"] == "GET" and row["body"] == ""
        assert parsed.path == "/search" and len(pairs) == 1 and pairs[0] == ("q", row["value"])
        assert len(target.encode("utf-8")) <= 2048
        normalized_hash = sha(curator.normalize(row["value"]))
        template_id = sha(curator.template(row["value"]))[:24]
        assert normalized_hash not in seen_values and template_id not in seen_templates
        assert normalized_hash not in dev_values | prior_values
        assert template_id not in dev_templates | prior_templates
        seen_values.add(normalized_hash)
        seen_templates.add(template_id)
    group_counts = {"positive": dict(Counter(row["group"] for row in rows if row["label"] == "xss")),
                    "benign": dict(Counter(row["group"] for row in rows if row["label"] == "benign"))}
    assert group_counts == freeze["manifest_group_counts"]
    assert all(count >= 20 for count in group_counts["positive"].values())
    assert all(count >= 20 for count in group_counts["benign"].values())
    result = {"status": "PASS_FROZEN_XSS_FINAL_INPUTS_VERIFIED",
              "model_version": freeze["model_version"], "model_sha256": freeze["model_sha256"],
              "vectorizer_sha256": freeze["vectorizer_sha256"], "contract_sha256": freeze["contract_sha256"],
              "manifest_sha256": freeze["manifest_sha256"], "fixture_sha256": freeze["raw_fixture_sha256"],
              "threshold": freeze["threshold"], "counts": {"xss": 120, "benign": 100},
              "group_counts": group_counts, "exact_template_overlap": 0,
              "input_handoff_rows_verified": 220, "final_scoring_performed": False,
              "raw_values_emitted": False, "original_capstone_holdouts_opened": False}
    output = HERE / "xss-final-freeze-verification.json"
    output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
