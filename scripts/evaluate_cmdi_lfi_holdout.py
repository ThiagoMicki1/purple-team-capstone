"""Evaluate the frozen CMDi/path-traversal bundle on its authorized test export."""

import contextlib
import io
import json
import os
import platform
import sys
from pathlib import Path

import numpy as np
from threadpoolctl import threadpool_limits


PROJECT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT / "scripts"))

import freeze_cmdi_lfi
from offline_cmdi_lfi_detector import BOUNDS, FAMILIES, Detector, request_text, sha256
from train_cmdi_lfi import DRAWS, OTHER_ATTACK, benchmark, evaluate_family, evaluation_labels
from train_detectors import SEED, write_json


LOCAL = Path(os.environ["LOCALAPPDATA"]) / "CapstoneCmdiLfiExtension"
MANIFEST = LOCAL / "models" / "frozen-v2" / "freeze-manifest.json"
BUNDLE = LOCAL / "models" / "frozen-v2" / "separate"
TEST_EXPORT = LOCAL / "sealed-holdout" / "public-test-inputs.jsonl"
PROGRESS = PROJECT / "evidence" / "cmdi-lfi-extension" / "progress.md"
REPORT = PROJECT / "evidence" / "cmdi-lfi-extension" / "phase-4-final-evaluation.json"
EXPECTED_MANIFEST = "6091cd1a76a1f409ddfa728b889180b6dafd7f567f5927de9f9a43d31f6a8ef8"
EXPECTED_CONTRACT = "557dcd0417ab606f62ed2bc1584f97e62b5ca69ea97a9b072e5f91eea07f8749"
EXPECTED_TEST = "78bb3d4cbf43b805fbc3b8a7b76f6afbf070154ba3e1aa18ebafc0fd5311aa4f"
EXPECTED_MODEL = "cmdi-lfi-v2-b85d4c2e277d6ec3"
EXPECTED_THRESHOLDS = {
    "os_command_injection": 0.09768416422695433,
    "path_traversal": 0.2867923014352786,
}
EXPECTED_TEST_ROWS = 44920
EXPECTED_GROUPS = {"os_command_injection": 145, "path_traversal": 525, "benign": 2647}


def load_rows():
    rows = []
    with TEST_EXPORT.open(encoding="utf-8") as stream:
        for line in stream:
            row = json.loads(line)
            if (set(row) != {"method", "target", "body", "labels", "benign", "other_attack", "group"}
                    or not isinstance(row["labels"], list)
                    or not set(row["labels"]).issubset(FAMILIES)
                    or type(row["benign"]) is not bool
                    or type(row["other_attack"]) is not bool
                    or not isinstance(row["group"], str) or not row["group"]
                    or any(not isinstance(row[field], str)
                           or len(row[field].encode("utf-8")) > limit
                           for field, limit in BOUNDS.items())):
                raise ValueError("Invalid public-test row schema or input bounds")
            rows.append(row)
    if len(rows) != EXPECTED_TEST_ROWS:
        raise ValueError("Public-test row count differs from its sealed aggregate")
    return rows


def run():
    if REPORT.exists():
        raise FileExistsError(f"Preserving existing final result: {REPORT}")
    authorization = PROGRESS.read_text(encoding="utf-8")
    if "“continue” on 2026-12-03" not in authorization:
        raise ValueError("The specific Phase 4 release authorization is not recorded")

    captured = io.StringIO()
    with contextlib.redirect_stdout(captured):
        freeze_cmdi_lfi.verify_frozen()
    freeze_check = json.loads(captured.getvalue())
    if (not freeze_check["frozen_bundle_verified"]
            or freeze_check["fresh_test_opened"] is not False
            or sha256(MANIFEST) != EXPECTED_MANIFEST):
        raise ValueError("Frozen-model verification or recorded manifest digest failed")

    contract_path = BUNDLE / "contract.json"
    if sha256(contract_path) != EXPECTED_CONTRACT:
        raise ValueError("Frozen model contract differs from its Phase 3 digest")
    detector = Detector(BUNDLE)
    if (detector.contract["model_version"] != EXPECTED_MODEL
            or detector.contract["thresholds"] != EXPECTED_THRESHOLDS
            or detector.contract["organization"] != "separate"):
        raise ValueError("Frozen model identity or thresholds differ from Phase 3")

    if sha256(TEST_EXPORT) != EXPECTED_TEST:
        raise ValueError("Authorized extension test export digest mismatch")
    rows = load_rows()
    groups, group_ids = np.unique([row["group"] for row in rows], return_inverse=True)
    expected_count = {
        "os_command_injection": EXPECTED_GROUPS["os_command_injection"],
        "path_traversal": EXPECTED_GROUPS["path_traversal"],
        "benign": EXPECTED_GROUPS["benign"],
    }
    observed_count = {
        family: len(np.unique(group_ids[[family in row["labels"] for row in rows]]))
        for family in FAMILIES
    }
    observed_count["benign"] = len(np.unique(group_ids[[row["benign"] for row in rows]]))
    if observed_count != expected_count:
        raise ValueError("Public-test group support differs from the sealed Phase 2 aggregate")

    score_parts = []
    with threadpool_limits(limits=1):
        for start in range(0, len(rows), 256):
            texts = [request_text(row) for row in rows[start:start + 256]]
            score_parts.append(detector.probabilities(texts))
        scores = np.vstack(score_parts)
        draws = np.random.default_rng(SEED).integers(len(groups), size=(DRAWS, len(groups)))
        family_results = {}
        for index, family in enumerate(FAMILIES):
            labels = evaluation_labels(rows, family)
            result, _ = evaluate_family(
                scores[:, index], labels, rows, group_ids, draws, family,
                detector.contract["thresholds"][family],
            )
            result["gate_criteria_met_on_public_corpus"] = not result["quality_misses"]
            family_results[family] = result
        runtime = benchmark(detector, rows)

    bundle_bytes = sum((BUNDLE / name).stat().st_size
                       for name in ("contract.json", *detector.contract["files"]))
    runtime["bundle_bytes"] = bundle_bytes
    runtime["bundle_limit_bytes"] = 50 * 1024 * 1024
    runtime["runtime_limit_p95_ms"] = 20.0
    runtime["runtime_criteria_met"] = runtime["p95_ms"] <= 20.0 and bundle_bytes <= 50 * 1024 * 1024
    for result in family_results.values():
        result["runtime_criteria_met"] = runtime["runtime_criteria_met"]
        result["public_corpus_disposition"] = (
            "pilot criteria met" if result["gate_criteria_met_on_public_corpus"]
            and runtime["runtime_criteria_met"] else "offline/monitoring only"
        )

    report = {
        "schema_version": 1,
        "phase": 4,
        "evaluation_set": "fresh extension public test; aggregate only",
        "access_authorization": "owner replied continue to specific Phase 4 release question on 2026-12-03",
        "test_export_sha256": EXPECTED_TEST,
        "test_rows": len(rows),
        "test_groups": len(groups),
        "test_group_support": observed_count,
        "source": "SR-BH 2020 Harvard Dataverse v1.2; audited strict subset",
        "model_version": EXPECTED_MODEL,
        "manifest_sha256": EXPECTED_MANIFEST,
        "contract_sha256": EXPECTED_CONTRACT,
        "evaluator_sha256": sha256(Path(__file__)),
        "thresholds": detector.contract["thresholds"],
        "quality_targets": {"precision": 0.95, "recall": 0.70, "benign_fpr": 0.01},
        "runtime": runtime,
        "bootstrap": {"method": "grouped percentile", "draws": DRAWS, "seed": SEED,
                      "minimum_valid_fraction": 0.95},
        "groups_for_bootstrap": len(groups),
        "families": family_results,
        "ordinary_app_behavior": "not measured by this offline corpus run",
        "positive_app_metrics": "unmeasured; no eligible positive app evidence",
        "recorder_gate": "not activated; separate authorization required",
        "platform": platform.platform(),
        "python": sys.version,
    }
    write_json(REPORT, report)
    print(json.dumps({"report": str(REPORT), "model_version": EXPECTED_MODEL,
                      "test_rows": len(rows), "families": family_results,
                      "runtime": runtime}, indent=2, allow_nan=False))


if __name__ == "__main__":
    run()
