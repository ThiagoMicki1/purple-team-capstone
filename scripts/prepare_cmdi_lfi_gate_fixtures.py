"""Pin inert recorder examples from the named validation export before final scoring."""

import hashlib
import json
import os
import sys
from pathlib import Path


PROJECT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT / "scripts"))

import freeze_cmdi_lfi
from offline_cmdi_lfi_detector import FAMILIES, Detector, request_text, sha256
from train_cmdi_lfi import load_part
from train_detectors import write_json


LOCAL = Path(os.environ["LOCALAPPDATA"]) / "CapstoneCmdiLfiExtension"
BUNDLE = LOCAL / "models" / "frozen-v2" / "separate"
FIXTURE_DIR = LOCAL / "gate-fixtures" / "phase4-predeclared"
SELECTION = PROJECT / "evidence" / "cmdi-lfi-extension" / "phase-4-fixture-selection.json"
DECISIONS = PROJECT / "evidence" / "cmdi-lfi-extension" / "phase-4-fixture-decisions.json"


def digest(row):
    return hashlib.sha256(request_text(row).encode("utf-8")).hexdigest()


def main():
    if SELECTION.exists() or DECISIONS.exists() or FIXTURE_DIR.exists():
        raise FileExistsError("Preserving any existing Phase 4 fixture selection or decisions")
    freeze_cmdi_lfi.verify_frozen()
    rows = load_part("validation")
    candidates = {}
    for family in FAMILIES:
        other = next(name for name in FAMILIES if name != family)
        candidates[family] = min(
            (row for row in rows if family in row["labels"] and other not in row["labels"]),
            key=digest,
        )
    benign = min((row for row in rows if row["benign"]), key=digest)
    chosen = {**candidates, "benign": benign}
    FIXTURE_DIR.mkdir(parents=True)
    private_inputs = {
        key: {field: row[field] for field in ("method", "target", "body")}
        for key, row in chosen.items()
    }
    private_path = FIXTURE_DIR / "inputs.json"
    write_json(private_path, private_inputs)
    selection = {
        "source": "named validation export",
        "selection": "lowest SHA-256 of the model-visible request projection among family-only positives and benign rows",
        "model_version": "cmdi-lfi-v2-b85d4c2e277d6ec3",
        "fixtures": {key: {"input_sha256": digest(row),
                           "expected_family": key if key in FAMILIES else "benign"}
                     for key, row in chosen.items()},
        "private_fixture_file_sha256": sha256(private_path),
        "private_fixture_path": "CapstoneCmdiLfiExtension/gate-fixtures/phase4-predeclared/inputs.json",
    }
    write_json(SELECTION, selection)

    detector = Detector(BUNDLE)
    decisions = {}
    for key, request in private_inputs.items():
        scored = detector.score(request)
        decisions[key] = {
            "input_sha256": selection["fixtures"][key]["input_sha256"],
            "expected_family": selection["fixtures"][key]["expected_family"],
            "scores": scored["scores"],
            "flags": scored["flags"],
            "thresholds": detector.contract["thresholds"],
        }
    report = {
        "model_version": detector.contract["model_version"],
        "source": "predeclared validation fixtures; not public-test observations",
        "selection_sha256": sha256(SELECTION),
        "private_fixture_file_sha256": sha256(private_path),
        "decisions": decisions,
    }
    write_json(DECISIONS, report)
    print(json.dumps({"selection": str(SELECTION), "decisions": report}, indent=2))


if __name__ == "__main__":
    main()
