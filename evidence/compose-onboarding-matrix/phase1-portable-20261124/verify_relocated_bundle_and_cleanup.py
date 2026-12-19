"""Verify Phase 1 temporary cleanup and the user-relocated portable bundle."""

import hashlib
import json
import os
import subprocess
import tarfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[3]
EVIDENCE = Path(__file__).resolve().parent
MANIFEST_PATH = EVIDENCE / "artifact-manifest.json"
BUNDLE = Path(r"C:\Users\Thiago Micki\School\Purple Team Artifacts\purple-team-phase1-portable-20261124-bundle-final")
NAMES = [
    "purple-team-phase1-fresh-runner-20261124",
    "purple-team-phase1-fresh-runner2-20261124",
    "purple-team-phase1-fresh-runner3-20261124",
    "purple-team-phase1-portable-20261124-bundle-final",
    "purple-team-phase1-portable-20261124-bundle",
    "purple-team-phase1-portable-20261124-clean-bundle",
    "capstone-superviz26-sqli-monitor-fixture-20261121-v2.json",
]


def sha256_file(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def command(args):
    try:
        result = subprocess.run(args, capture_output=True, text=True, timeout=30)
        return {"command": " ".join(args), "exit_code": result.returncode,
                "stdout": result.stdout.strip(), "stderr": result.stderr.strip()}
    except (OSError, subprocess.TimeoutExpired) as error:
        return {"command": " ".join(args), "error": type(error).__name__}


manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
temp_root = Path(os.environ["TEMP"]).resolve()
remaining_temp = [str(temp_root / name) for name in NAMES if (temp_root / name).exists()]
image_tar = BUNDLE / "images.tar"
fixture = BUNDLE / "approved-sqli-fixture.json"
archive_hash = sha256_file(image_tar) if image_tar.is_file() else None
fixture_hash = sha256_file(fixture) if fixture.is_file() else None
actual_images = {}
archive_error = None
if image_tar.is_file():
    try:
        with tarfile.open(image_tar, "r:") as archive:
            docker_manifest = json.load(archive.extractfile("manifest.json"))
            for record in docker_manifest:
                image_config = archive.extractfile(record["Config"]).read()
                image_id = "sha256:" + hashlib.sha256(image_config).hexdigest()
                for tag in record.get("RepoTags") or []:
                    actual_images[tag] = image_id
    except (OSError, KeyError, tarfile.TarError, json.JSONDecodeError) as error:
        archive_error = type(error).__name__

expected_images = {item["reference"]: item["image_id"] for item in manifest["images"]}
image_mismatches = [
    {"reference": reference, "expected": expected, "actual": actual_images.get(reference)}
    for reference, expected in expected_images.items()
    if actual_images.get(reference) != expected
]
docker = {
    "context": command(["docker", "context", "show"]),
    "containers": command(["docker", "ps", "-a", "--filter", "name=purple-", "--format", "{{.Names}}"]),
    "volumes": command(["docker", "volume", "ls", "--filter", "name=purple-", "--format", "{{.Name}}"]),
    "networks": command(["docker", "network", "ls", "--filter", "name=purple-", "--format", "{{.Name}}"]),
}
record = {
    "temp_cleanup": {"expected_absent": NAMES, "remaining": remaining_temp,
                     "passed": not remaining_temp},
    "relocated_bundle": {
        "directory": str(BUNDLE),
        "archive_bytes": image_tar.stat().st_size if image_tar.is_file() else None,
        "archive_sha256_expected": manifest["image_bundle"]["sha256"],
        "archive_sha256_actual": archive_hash,
        "archive_hash_matches": archive_hash == manifest["image_bundle"]["sha256"],
        "fixture_sha256_expected": manifest["fixtures"]["approved_sqli"]["file_sha256"],
        "fixture_sha256_actual": fixture_hash,
        "fixture_hash_matches": fixture_hash == manifest["fixtures"]["approved_sqli"]["file_sha256"],
        "manifest_image_references": len(expected_images),
        "archive_image_references": len(actual_images),
        "matching_image_id_count": len(expected_images) - len(image_mismatches),
        "missing_image_reference_count": sum(actual_images.get(reference) is None for reference in expected_images),
        "image_ids_match": not image_mismatches and len(actual_images) == len(expected_images),
        "image_mismatches": image_mismatches,
        "archive_error": archive_error,
    },
    "docker": docker,
}
record["cleanup_passed"] = (record["temp_cleanup"]["passed"] and
                            all(item.get("exit_code") == 0 and not item.get("stdout")
                                for key, item in docker.items()
                                if key in ("containers", "volumes", "networks")))
record["phase1_artifact_passed"] = (record["relocated_bundle"]["archive_hash_matches"] and
                                    record["relocated_bundle"]["fixture_hash_matches"] and
                                    record["relocated_bundle"]["image_ids_match"])
record["phase1_verdict"] = "PASS" if record["cleanup_passed"] and record["phase1_artifact_passed"] else "BLOCKED"
(EVIDENCE / "relocated-bundle-cleanup-verification.json").write_text(
    json.dumps(record, indent=2) + "\n", encoding="utf-8")
print(json.dumps({key: record[key] for key in
                  ("cleanup_passed", "phase1_artifact_passed", "phase1_verdict", "relocated_bundle")}, indent=2))
