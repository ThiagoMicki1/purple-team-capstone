"""Add the previously observed benign at-limit probe to a fresh calibration copy."""

import hashlib
import importlib.util
import json
import os
from pathlib import Path
from urllib.parse import quote


HERE = Path(__file__).resolve().parent
ROOT = Path(__file__).resolve().parents[4]
TEMP = Path(os.environ["LOCALAPPDATA"]) / "Temp/phase5-xss-improvement-20261124/development"
PREVIOUS = ROOT / "evidence/original-workflow/ten-category-phase-5/phase5-xss-controlled-20261123"
CALIBRATION_SHA256 = "9e954f7b6241b0540c927f6ec6ba84997f484ede35f4b317229a6ce62eaf6ade"
FIT_SHA256 = "a77fdcb09060e03d2a52cfe4ddeab728a2056f2d5e7c737883522fa8d373eea8"


def sha(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def load_curator():
    path = PREVIOUS / "curate_xss_benchmark.py"
    spec = importlib.util.spec_from_file_location("boundary_xss_curator", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def main():
    source = TEMP / "calibration-rows.json"
    source_bytes = source.read_bytes()
    if hashlib.sha256(source_bytes).hexdigest() != CALIBRATION_SHA256:
        raise ValueError("Step 1 calibration input changed")
    rows = json.loads(source_bytes)["rows"]
    fit_path = TEMP / "fit-rows.json"
    if hashlib.sha256(fit_path.read_bytes()).hexdigest() != FIT_SHA256:
        raise ValueError("Step 1 fit split changed")
    fit_rows = json.loads(fit_path.read_text(encoding="utf-8"))["rows"]
    value = "a" * 2038
    target = "/search?q=" + quote(value, safe="-_.!~*'()")
    assert len(target.encode("utf-8")) == 2048
    curator = load_curator()
    previous = json.loads((PREVIOUS / "xss-final-manifest.json").read_text(encoding="utf-8"))
    previous_values = {item["value_sha256"] for item in previous["positive_rows"] + previous["benign_rows"]}
    previous_templates = {item["template_group"] for item in previous["positive_rows"]}
    previous_templates.update(sha(curator.template(item))[:24] for _, item in curator.synthetic_benign())
    value_hash, content_template = sha(curator.normalize(value)), sha(curator.template(value))[:24]
    assert value_hash not in previous_values and content_template not in previous_templates
    assert all(sha(curator.normalize(row["value"])) != value_hash for row in rows)
    assert all(sha(curator.template(row["value"]))[:24] != content_template for row in rows)
    assert all(sha(curator.normalize(row["value"])) != value_hash for row in fit_rows)
    assert all(sha(curator.template(row["value"]))[:24] != content_template for row in fit_rows)
    group_key = "synthetic/boundary/repeated_ascii_exact_limit"
    family_id = sha(group_key)[:24]
    assert family_id not in {item["template_group"] for item in fit_rows + rows}
    row = {"record_id": sha("phase5-xss-boundary-cal-v1|" + value)[:24], "label": "benign",
           "value": value, "method": "GET", "target": target, "body": "",
           "source": "reused_benign_staging_boundary_probe", "group": "synthetic_boundary_repeat",
           "group_key": group_key, "template_group": family_id,
           "pattern_family": "synthetic_boundary_repeat", "input_profile": "projected_juice_shop_xss_search"}
    updated = rows + [row]
    out = TEMP / "calibration-rows-v2.json"
    out_bytes = json.dumps({"rows": updated}, ensure_ascii=False).encode("utf-8")
    out.write_bytes(out_bytes)
    report = {
        "status": "PASS_KNOWN_BOUNDARY_ADDED_TO_CALIBRATION",
        "input_calibration_sha256": CALIBRATION_SHA256,
        "calibration_v2_sha256": hashlib.sha256(out_bytes).hexdigest(),
        "rows": len(updated), "positives": sum(item["label"] == "xss" for item in updated),
        "benign": sum(item["label"] == "benign" for item in updated),
        "boundary_controls": 1, "boundary_target_utf8_bytes": 2048,
        "previous_failed_final_exact_and_template_overlap": 0,
        "fit_exact_and_template_overlap": 0,
        "raw_value_logged": False, "original_holdouts_opened": False,
    }
    path = HERE / "xss-boundary-calibration-readiness.json"
    path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({**report, "calibration_v2_path_outside_repo": str(out),
                      "readiness": str(path)}, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
