"""Verify a saved portable bundle against the manifest stored beside it."""

import argparse
import hashlib
import json
import tarfile
from pathlib import Path


def sha256_file(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def verify(bundle):
    manifest_path = bundle / "artifact-manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    archive_path = bundle / manifest["image_bundle"]["file"]
    fixture_path = bundle / manifest["fixtures"]["approved_sqli"]["file"]
    archive_references = set()
    with tarfile.open(archive_path, "r:") as archive:
        docker_manifest = json.load(archive.extractfile("manifest.json"))
        for item in docker_manifest:
            archive_references.update(item.get("RepoTags") or [])
    image_rows = []
    for expected in manifest["images"]:
        reference = expected["reference"]
        image_rows.append({"reference": reference, "expected_image_id": expected["image_id"],
                           "archive_reference_present": reference in archive_references})
    actual_archive_hash = sha256_file(archive_path)
    actual_fixture_hash = sha256_file(fixture_path)
    return {
        "bundle_directory": str(bundle),
        "manifest_path": str(manifest_path),
        "archive_path": str(archive_path),
        "archive_bytes_expected": manifest["image_bundle"]["bytes"],
        "archive_bytes_actual": archive_path.stat().st_size,
        "archive_sha256_expected": manifest["image_bundle"]["sha256"],
        "archive_sha256_actual": actual_archive_hash,
        "archive_hash_matches": actual_archive_hash == manifest["image_bundle"]["sha256"],
        "fixture_path": str(fixture_path),
        "fixture_sha256_expected": manifest["fixtures"]["approved_sqli"]["file_sha256"],
        "fixture_sha256_actual": actual_fixture_hash,
        "fixture_hash_matches": actual_fixture_hash == manifest["fixtures"]["approved_sqli"]["file_sha256"],
        "expected_image_count": len(manifest["images"]),
        "archive_image_reference_count": len(archive_references),
        "images": image_rows,
        "all_image_references_present": (len(archive_references) == len(manifest["images"])
                                         and all(row["archive_reference_present"] for row in image_rows)),
        "image_ids_verified_after_load": False,
    }


parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--bundle", type=Path, required=True)
parser.add_argument("--report", type=Path, required=True)
args = parser.parse_args()
record = verify(args.bundle.resolve(strict=True))
record["passed"] = all(record[key] for key in
                       ("archive_hash_matches", "fixture_hash_matches", "all_image_references_present"))
args.report.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
print(json.dumps({key: record[key] for key in
                  ("bundle_directory", "archive_bytes_actual", "archive_sha256_actual",
                   "fixture_hash_matches", "expected_image_count", "archive_image_reference_count",
                   "all_image_references_present", "passed")}, indent=2))
raise SystemExit(0 if record["passed"] else 1)
