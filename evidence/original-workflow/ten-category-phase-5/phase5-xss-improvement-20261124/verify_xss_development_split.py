"""Independently verify grouped XSS development splits without printing values."""

import hashlib
import importlib.util
import json
import os
from collections import Counter
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit


HERE = Path(__file__).resolve().parent
ROOT = Path(__file__).resolve().parents[4]
TEMP = Path(os.environ["LOCALAPPDATA"]) / "Temp/phase5-xss-improvement-20261124/development"
PREVIOUS = ROOT / "evidence/original-workflow/ten-category-phase-5/phase5-xss-controlled-20261123"


def sha(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def load_curator():
    path = PREVIOUS / "curate_xss_benchmark.py"
    spec = importlib.util.spec_from_file_location("xss_curator_verify", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def main():
    curator = load_curator()
    previous = json.loads((PREVIOUS / "xss-final-manifest.json").read_text(encoding="utf-8"))
    old_values = {row["value_sha256"] for row in previous["positive_rows"] + previous["benign_rows"]}
    old_templates = {row["template_group"] for row in previous["positive_rows"]}
    old_templates.update(sha(curator.template(value))[:24] for _, value in curator.synthetic_benign())
    splits = {}
    values_by_split, templates_by_split = {}, {}
    totals = Counter()
    for split in ("fit", "calibration"):
        path = TEMP / f"{split}-rows.json"
        data = path.read_bytes()
        rows = json.loads(data)["rows"]
        values, templates = set(), set()
        labels, groups = Counter(), Counter()
        synthetic = Counter()
        for row in rows:
            value = row["value"]
            target = row["target"]
            pairs = parse_qsl(urlsplit(target).query, keep_blank_values=True, strict_parsing=True)
            q_values = [value_part for key, value_part in pairs if key == "q"]
            assert row["method"] == "GET" and row["body"] == ""
            assert len(q_values) == 1 and q_values[0] == value
            assert len(target.encode("utf-8")) <= 2048
            value_hash = sha(curator.normalize(value))
            content_template = sha(curator.template(value))[:24]
            assert value_hash not in old_values
            assert content_template not in old_templates
            values.add(value_hash)
            templates.add(row["template_group"])
            labels[row["label"]] += 1
            groups[row["group"]] += 1
            if row["source"] == "synthetic_benign_v1":
                synthetic[row["group"]] += 1
        splits[split] = {"sha256": hashlib.sha256(data).hexdigest(), "rows": len(rows),
                         "labels": dict(sorted(labels.items())), "groups": dict(sorted(groups.items())),
                         "synthetic_rows_by_group": dict(sorted(synthetic.items())),
                         "exact_values_unique": len(values) == len(rows),
                         "runtime_query_extraction_matches": True, "all_targets_within_2048_bytes": True}
        values_by_split[split], templates_by_split[split] = values, templates
        totals.update(labels)
    assert not (values_by_split["fit"] & values_by_split["calibration"])
    assert not (templates_by_split["fit"] & templates_by_split["calibration"])
    assert totals == Counter({"xss": 1351, "benign": 220})
    assert splits["fit"]["synthetic_rows_by_group"] and splits["calibration"]["synthetic_rows_by_group"]
    report = {"status": "PASS_GROUPED_DEV_CAL_VERIFIED", "protocol": "xss-dev-calibration/v1",
              "splits": splits, "fit_calibration_exact_and_template_overlap": 0,
              "previous_failed_final_exact_and_template_overlap": 0,
              "aggregate_labels": dict(sorted(totals.items())), "raw_values_emitted": False,
              "sealed_holdouts_opened": False}
    out = HERE / "xss-development-verification.json"
    out.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"status": report["status"], "aggregate_labels": report["aggregate_labels"],
                      "fit_calibration_overlap": 0, "previous_final_overlap": 0,
                      "verification": str(out), "raw_values_emitted": False}, indent=2))


if __name__ == "__main__":
    main()
