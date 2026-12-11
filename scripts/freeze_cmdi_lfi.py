"""Compare a clean rebuild, freeze the selected extension bundle, or verify its seal."""

import json
import os
import shutil
import stat
import sys
import tempfile
from pathlib import Path

from offline_cmdi_lfi_detector import sha256


ROOT = Path(os.environ["LOCALAPPDATA"]) / "CapstoneCmdiLfiExtension"
MODELS = ROOT / "models"
CANDIDATE = MODELS / "phase3-run-03"
REBUILD = MODELS / "phase3-rebuild-01"
FROZEN = MODELS / "frozen-v2"
MANIFEST = FROZEN / "freeze-manifest.json"
CODE_FILES = ("train_cmdi_lfi.py", "offline_cmdi_lfi_detector.py",
              "train_detectors.py", "offline_detector.py")
ORGANIZATIONS = ("baseline", "separate", "shared")


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True, allow_nan=False) + "\n",
                    encoding="utf-8")


def verify_bundle(bundle, expected_contract_hash=None):
    contract_path = bundle / "contract.json"
    contract_hash = sha256(contract_path)
    if expected_contract_hash is not None and contract_hash != expected_contract_hash:
        raise ValueError("Contract hash differs from validation report")
    contract = read_json(contract_path)
    files = {"contract.json": contract_hash}
    for name, expected in contract["files"].items():
        actual = sha256(bundle / name)
        if actual != expected:
            raise ValueError(f"Bundle artifact hash mismatch: {name}")
        files[name] = actual
    return contract, files


def verify_rebuild():
    candidate_report_path = CANDIDATE / "validation-report.json"
    rebuild_report_path = REBUILD / "validation-report.json"
    candidate = read_json(candidate_report_path)
    rebuilt = read_json(rebuild_report_path)
    for key in ("selected_organization", "input_sha256", "code_sha256",
                "validation_scores_sha256"):
        if candidate[key] != rebuilt[key]:
            raise ValueError(f"Clean rebuild differs in {key}")
    for root, report, name in (
        (CANDIDATE, candidate, "candidate"), (REBUILD, rebuilt, "rebuild"),
    ):
        if sha256(root / "validation-scores.json") != report["validation_scores_sha256"]:
            raise ValueError(f"{name} validation score file hash mismatch")
    for organization in ORGANIZATIONS:
        left = CANDIDATE / organization
        right = REBUILD / organization
        left_contract, left_files = verify_bundle(
            left, candidate["organizations"][organization]["contract_sha256"]
        )
        right_contract, right_files = verify_bundle(
            right, rebuilt["organizations"][organization]["contract_sha256"]
        )
        if left_files != right_files or left_contract != right_contract:
            raise ValueError(f"Clean rebuild differs in {organization} artifacts or contract")
    return candidate


def freeze():
    if FROZEN.exists():
        raise FileExistsError("Frozen extension directory already exists; preserving it")
    report = verify_rebuild()
    organization = report["selected_organization"]
    source_bundle = CANDIDATE / organization
    frozen_bundle = FROZEN / organization
    FROZEN.mkdir(parents=True)
    shutil.copytree(source_bundle, frozen_bundle)
    contract, files = verify_bundle(frozen_bundle,
                                    report["organizations"][organization]["contract_sha256"])
    manifest = {
        "schema_version": 1,
        "organization": organization,
        "model_version": contract["model_version"],
        "bundle_path": organization,
        "bundle_files_sha256": files,
        "configuration": contract["configuration"],
        "preprocessing": contract["preprocessing"],
        "thresholds": contract["thresholds"],
        "pilot_targets": contract["pilot_targets"],
        "runtime_versions": contract["runtime_versions"],
        "input_sha256": report["input_sha256"],
        "code_sha256": report["code_sha256"],
        "freeze_script_sha256": sha256(Path(__file__)),
        "validation_report_sha256": sha256(CANDIDATE / "validation-report.json"),
        "validation_scores_sha256": report["validation_scores_sha256"],
        "rebuild": {
            "run": REBUILD.name,
            "validation_scores_sha256": read_json(REBUILD / "validation-report.json")[
                "validation_scores_sha256"],
            "exact_artifact_and_contract_match": True,
        },
        "fresh_test_used": False,
    }
    write_json(MANIFEST, manifest)
    for path in frozen_bundle.iterdir():
        os.chmod(path, stat.S_IREAD)
    os.chmod(MANIFEST, stat.S_IREAD)
    print(json.dumps({"frozen": True, "model_version": contract["model_version"],
                      "manifest_sha256": sha256(MANIFEST),
                      "bundle_files": len(files)}, indent=2))


def verify_frozen():
    manifest = read_json(MANIFEST)
    bundle = FROZEN / manifest["bundle_path"]
    contract, files = verify_bundle(bundle)
    if files != manifest["bundle_files_sha256"]:
        raise ValueError("Frozen bundle files differ from the freeze manifest")
    if contract["model_version"] != manifest["model_version"]:
        raise ValueError("Frozen model version differs from the freeze manifest")
    for key in ("configuration", "preprocessing", "thresholds", "pilot_targets", "runtime_versions"):
        if contract[key] != manifest[key]:
            raise ValueError(f"Frozen {key} differs from the freeze manifest")
    for name, expected in manifest["code_sha256"].items():
        if sha256(Path(__file__).with_name(name)) != expected:
            raise ValueError(f"Frozen build code changed: {name}")
    if sha256(Path(__file__)) != manifest["freeze_script_sha256"]:
        raise ValueError("Freeze verification code changed")
    for part, expected in manifest["input_sha256"].items():
        path = ROOT / "development" / f"{part}-inputs.jsonl"
        if sha256(path) != expected:
            raise ValueError(f"Named {part} extension input changed")
    if manifest["fresh_test_used"]:
        raise ValueError("Fresh test data must not be used in Phase 3")
    print(json.dumps({"frozen_bundle_verified": True,
                      "model_version": contract["model_version"],
                      "files_verified": len(files),
                      "code_files_verified": len(manifest["code_sha256"]),
                      "development_exports_verified": len(manifest["input_sha256"]),
                      "fresh_test_opened": False}, indent=2))


def self_check():
    with tempfile.TemporaryDirectory() as temp:
        bundle = Path(temp)
        artifact = bundle / "artifact.bin"
        artifact.write_bytes(b"frozen-check")
        write_json(bundle / "contract.json", {"files": {artifact.name: sha256(artifact)}})
        _, files = verify_bundle(bundle)
        assert files == {"contract.json": sha256(bundle / "contract.json"),
                         "artifact.bin": sha256(artifact)}
    assert len(ORGANIZATIONS) == 3 and len(CODE_FILES) == 4


if __name__ == "__main__":
    self_check()
    if len(sys.argv) != 2 or sys.argv[1] not in {"freeze", "verify"}:
        raise SystemExit("usage: python -B scripts/freeze_cmdi_lfi.py {freeze|verify}")
    {"freeze": freeze, "verify": verify_frozen}[sys.argv[1]]()
