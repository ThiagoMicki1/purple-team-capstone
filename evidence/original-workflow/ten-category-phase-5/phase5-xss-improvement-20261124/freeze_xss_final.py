"""Create a fresh hash-only manifest and freeze the calibrated XSS candidate."""

import csv
import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
import sys
from collections import Counter, defaultdict
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit


HERE = Path(__file__).resolve().parent
ROOT = Path(__file__).resolve().parents[4]
TEMP = Path(os.environ["LOCALAPPDATA"]) / "Temp/phase5-xss-improvement-20261124"
DEV = TEMP / "development"
DATA_REPO = TEMP / "Cross-Site-Scripting-XSS"
DATA_FILE = DATA_REPO / "XSSDataSets/Payloads.csv"
PREVIOUS = ROOT / "evidence/original-workflow/ten-category-phase-5/phase5-xss-controlled-20261123"
SOURCE_AUDIT = HERE / "xss-public-source-audit.json"
SEED = "phase5-controlled-xss-final-fmereani-20261124-v1"
POSITIVE_ALLOCATION = {"encoded_or_obfuscated": 24, "event_handler": 24,
                       "javascript_uri": 24, "markup_or_script": 24,
                       "other_malicious": 24}
BENIGN_ALLOCATION = {"ordinary_text": 20, "apostrophe_text": 20,
                     "unicode_text": 20, "technical_text": 20,
                     "near_limit_prose": 20}
BASELINE = ROOT / "evidence/phase-3/default/shared"
BUNDLE = HERE / "artifacts/xss-calibrated-baseline"
CALIBRATED_THRESHOLD = 0.12230724995156012
MODEL_VERSION = "p5-xss-baseline-calibrated-20261124-v1"


def sha(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def sha_file(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def import_audit():
    path = HERE / "audit_xss_public_source.py"
    spec = importlib.util.spec_from_file_location("xss_public_audit", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def main():
    audit = import_audit()
    audit_report = json.loads(SOURCE_AUDIT.read_text(encoding="utf-8"))
    assert audit_report["status"] == "SOURCE_AUDIT_COMPLETE"
    assert audit_report["source"]["dataset_sha256"] == audit.DATA_SHA256
    assert subprocess.check_output(["git", "-C", str(DATA_REPO), "rev-parse", "HEAD"], text=True).strip() == audit.REVISION
    assert sha_file(DATA_REPO / "LICENSE") == audit.LICENSE_SHA256
    assert sha_file(DATA_FILE) == audit.DATA_SHA256
    curator = audit.load_curator()

    fit_rows = json.loads((DEV / "fit-rows.json").read_text(encoding="utf-8"))["rows"]
    cal_rows = json.loads((DEV / "calibration-rows-v2.json").read_text(encoding="utf-8"))["rows"]
    dev_values = {sha(curator.normalize(row["value"])) for row in fit_rows + cal_rows}
    dev_templates = {sha(curator.template(row["value"]))[:24] for row in fit_rows + cal_rows}
    prior_manifest = json.loads((PREVIOUS / "xss-final-manifest.json").read_text(encoding="utf-8"))
    prior_values = {row["value_sha256"] for row in prior_manifest["positive_rows"] + prior_manifest["benign_rows"]}
    prior_templates = {row["template_group"] for row in prior_manifest["positive_rows"]}
    prior_templates.update(sha(curator.template(value))[:24] for _, value in curator.synthetic_benign())

    labels_by_hash, labels_by_template, fresh = defaultdict(set), defaultdict(set), defaultdict(list)
    with DATA_FILE.open("r", encoding="cp1252", newline="") as source:
        for row_number, raw in enumerate(csv.DictReader(source), start=2):
            label = {"malicious": "xss", "benign": "benign"}.get(raw["Class"].strip().casefold())
            value = raw["Payloads"]
            if label is None or not isinstance(value, str) or not value.strip():
                continue
            if any(pattern.search(value) for pattern in audit.PRIVACY.values()):
                continue
            request_target = audit.target(value)
            if request_target is None:
                continue
            normalized_hash = sha(curator.normalize(value))
            template_id = sha(curator.template(value))[:24]
            labels_by_hash[normalized_hash].add(label)
            labels_by_template[template_id].add(label)
            if normalized_hash in prior_values or template_id in prior_templates:
                continue
            if normalized_hash in dev_values or template_id in dev_templates:
                continue
            group = audit.positive_family(value) if label == "xss" else audit.benign_family(value, request_target)
            fresh[label].append({"row_number": row_number, "value": value, "hash": normalized_hash,
                                 "template": template_id, "group": group, "target": request_target})

    conflicts = {value_hash for value_hash, labels in labels_by_hash.items() if len(labels) > 1}
    template_conflicts = {template_id for template_id, labels in labels_by_template.items() if len(labels) > 1}
    deduped, exact_seen, template_seen = defaultdict(list), defaultdict(set), defaultdict(set)
    for label in ("xss", "benign"):
        for row in fresh[label]:
            if (row["hash"] in conflicts or row["template"] in template_conflicts
                    or row["hash"] in exact_seen[label] or row["template"] in template_seen[label]):
                continue
            exact_seen[label].add(row["hash"])
            template_seen[label].add(row["template"])
            deduped[label].append(row)

    for label in ("xss", "benign"):
        assert dict(Counter(row["group"] for row in deduped[label])) == audit_report["fresh_pattern_families"][label]

    def select(label, allocation):
        selected = []
        for group, quota in allocation.items():
            rows = [row for row in deduped[label] if row["group"] == group]
            rows.sort(key=lambda row: sha(f"{SEED}|{label}|{group}|{row['hash']}"))
            assert len(rows) >= quota, f"Insufficient eligible rows for {label}/{group}"
            selected.extend(rows[:quota])
        return selected

    positives = select("xss", POSITIVE_ALLOCATION)
    benign = select("benign", BENIGN_ALLOCATION)
    chosen = positives + benign
    assert len(positives) == 120 and len(benign) == 100
    assert len({row["hash"] for row in chosen}) == 220
    assert len({row["template"] for row in chosen}) == 220
    assert not ({row["hash"] for row in chosen} & (dev_values | prior_values))
    assert not ({row["template"] for row in chosen} & (dev_templates | prior_templates))

    BUNDLE.mkdir(parents=True, exist_ok=True)
    base_contract = json.loads((BASELINE / "contract.json").read_text(encoding="utf-8"))
    for artifact in ("shared.joblib", "tfidf.joblib"):
        if sha_file(BASELINE / artifact) != base_contract["files"][artifact]:
            raise ValueError(f"Baseline artifact integrity failed: {artifact}")
        shutil.copy2(BASELINE / artifact, BUNDLE / artifact)
    contract = dict(base_contract)
    contract["model_version"] = MODEL_VERSION
    contract["thresholds"] = dict(base_contract["thresholds"], xss=CALIBRATED_THRESHOLD)
    (BUNDLE / "contract.json").write_text(json.dumps(contract, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    fixture_rows, positive_manifest, benign_manifest = [], [], []
    for label, selected_rows in (("xss", positives), ("benign", benign)):
        for row in selected_rows:
            record_id = sha(f"{SEED}|{row['group']}|{row['hash']}")[:24]
            fixture_rows.append({"record_id": record_id, "label": label, "group": row["group"],
                                 "pattern_family": row["group"], "value": row["value"],
                                 "method": "GET", "target": row["target"], "body": "",
                                 "input_profile": "xss_search"})
            meta = {"record_id": record_id, "group": row["group"], "pattern_family": row["group"],
                    "template_group": row["template"], "value_sha256": row["hash"],
                    "source_row_number": row["row_number"], "label_source": "FMereani-Payloads.csv"}
            (positive_manifest if label == "xss" else benign_manifest).append(meta)

    fixture_path = TEMP / "xss-final-fixture.json"
    fixture_path.write_text(json.dumps({"rows": fixture_rows}, ensure_ascii=False), encoding="utf-8")
    curation_sha = sha_file(Path(__file__))
    scorer = ROOT / "evidence/original-workflow/ten-category-phase-5/phase5-xss-controlled-20261123/score_xss_benchmark.py"
    preprocessor = ROOT / "scripts/offline_detector.py"
    manifest = {
        "protocol": "controlled-xss-final/v2",
        "curation_script_sha256": curation_sha,
        "scoring_script_sha256": sha_file(scorer),
        "raw_fixture_path_outside_repo": str(fixture_path),
        "raw_fixture_sha256": sha_file(fixture_path),
        "raw_values_in_manifest": False,
        "rows": 220,
        "labels": {"xss": 120, "benign": 100},
        "positive_rows": positive_manifest,
        "benign_rows": benign_manifest,
        "allocation": {"positive_groups": POSITIVE_ALLOCATION, "benign_groups": BENIGN_ALLOCATION,
                       "synthetic_benign_controls": 0},
        "source": audit_report["source"],
        "source_label_semantics": audit_report["label_semantics"],
        "input_profile": {"name": "xss_search", "method": "GET", "route": "/search", "parameter": "q",
                          "encoding": "encodeURIComponent-compatible UTF-8 percent encoding",
                          "model_features": ["method", "encoded target", "body"],
                          "body": "empty", "target_utf8_cap": 2048,
                          "projected_inputs": True, "app_attribution": False},
        "grouping": "Each positive group is a 24-row regex-derived structural family; each benign group is a 20-row ordinary-input family. Values within a source/template group are kept together.",
        "overlap_checks": {"development_exact_values": 0, "development_template_groups": 0,
                           "previous_failed_final_exact_values": 0,
                           "previous_failed_final_template_groups": 0,
                           "duplicates_removed_by_exact_and_template_hash": True,
                           "cross_label_exact_conflicts_excluded": len(conflicts)},
        "source_lineage_limits": [
            "The source has no app attribution; all values are projected to the verified Juice Shop query profile.",
            "The repository labels Malicious/Benign and cites manual labeling, but no per-row execution outcome is supplied.",
            "MIT rights are verified at the pinned repository; this does not independently verify upstream lineage or source-level rights for every copied payload.",
            "Exact and conservative normalized-template overlap with development and the previous failed final was checked; broader source lineage overlap with the frozen model's training data cannot be ruled out.",
            "The public CSV did not provide a qualifying Angular-expression group; this family has only one eligible unique template and is not claimed at n>=20.",
        ],
        "original_capstone_holdouts_opened": False,
        "final_scoring_performed": False,
    }
    manifest_path = HERE / "xss-final-manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    contract_path = BUNDLE / "contract.json"
    freeze = {
        "status": "FROZEN_BEFORE_SCORING",
        "scoring_performed": False,
        "model_version": MODEL_VERSION,
        "candidate_selection": "calibrated frozen request model; no model/vectorizer change",
        "model_sha256": contract["files"]["shared.joblib"],
        "vectorizer_sha256": contract["files"]["tfidf.joblib"],
        "contract_sha256": sha_file(contract_path),
        "manifest_sha256": sha_file(manifest_path),
        "raw_fixture_sha256": sha_file(fixture_path),
        "scoring_script_sha256": sha_file(scorer),
        "request_text_preprocessor_sha256": sha_file(preprocessor),
        "curation_script_sha256": curation_sha,
        "threshold": CALIBRATED_THRESHOLD,
        "threshold_policy": "Highest overall recall under 1% benign FPR with at least 80% recall in each predeclared source group, selected only on development/calibration data.",
        "decision": "flag xss when probability >= threshold",
        "input_profile": manifest["input_profile"],
        "fallback": "missing/non-string/over-target values no-score; empty q remains scoreable; no second model fallback",
        "acceptance_gates": {"detections_minimum": 114, "positives": 120,
                             "false_alerts_maximum": 1, "benign_controls": 100,
                             "positive_group_recall_minimum": 0.80, "qualifying_group_minimum": 20},
        "manifest_group_counts": {"positive": dict(Counter(row["group"] for row in positives)),
                                  "benign": dict(Counter(row["group"] for row in benign))},
    }
    freeze_path = HERE / "xss-final-freeze.json"
    freeze_path.write_text(json.dumps(freeze, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    # Self-check the frozen identities and all 220 projected request mappings before scoring.
    assert freeze["manifest_sha256"] == sha_file(manifest_path)
    assert freeze["raw_fixture_sha256"] == sha_file(fixture_path)
    assert freeze["contract_sha256"] == sha_file(contract_path)
    assert freeze["scoring_performed"] is False
    for row in fixture_rows:
        parsed = urlsplit(row["target"])
        q = parse_qsl(parsed.query, keep_blank_values=True, strict_parsing=True, max_num_fields=2)
        assert parsed.path == "/search" and len(q) == 1 and q[0] == ("q", row["value"])
        assert len(row["target"].encode("utf-8")) <= 2048
    report = {
        "status": "PASS_FINAL_SET_FROZEN_BEFORE_SCORING",
        "model_version": MODEL_VERSION,
        "model_sha256": contract["files"]["shared.joblib"],
        "vectorizer_sha256": contract["files"]["tfidf.joblib"],
        "threshold": CALIBRATED_THRESHOLD,
        "contract_sha256": sha_file(contract_path),
        "manifest_sha256": sha_file(manifest_path),
        "fixture_sha256": sha_file(fixture_path),
        "fixture_path_outside_repo": str(fixture_path),
        "group_counts": freeze["manifest_group_counts"],
        "rows": 220, "final_scoring_performed": False,
        "raw_values_emitted": False, "original_capstone_holdouts_opened": False,
    }
    verification = HERE / "xss-final-freeze-verification.json"
    verification.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
