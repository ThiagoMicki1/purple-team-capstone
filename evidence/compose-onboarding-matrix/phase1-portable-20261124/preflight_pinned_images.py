"""Check local source images and fixture before rebuilding a portable bundle."""

import hashlib
import json
import subprocess
from pathlib import Path


ROOT = Path(__file__).resolve().parents[3]
EVIDENCE = Path(__file__).resolve().parent
MANIFEST = json.loads((EVIDENCE / "artifact-manifest.json").read_text(encoding="utf-8"))
FIXTURE = Path(r"C:\Users\Thiago Micki\School\Purple Team Artifacts\purple-team-phase1-portable-20261124-bundle-final\approved-sqli-fixture.json")


def image_id(reference):
    result = subprocess.run(["docker", "image", "inspect", "--format", "{{.Id}}", reference],
                            capture_output=True, text=True, timeout=30)
    return result.stdout.strip() if result.returncode == 0 else None


rows = []
for item in MANIFEST["images"]:
    reference = item["reference"]
    source = item["source_reference"]
    rows.append({
        "reference": reference,
        "source_reference": source,
        "expected_image_id": item["image_id"],
        "source_image_id": image_id(source),
        "local_alias_preexisting": image_id(reference) is not None if source != reference else False,
    })

fixture_hash = hashlib.sha256(FIXTURE.read_bytes()).hexdigest() if FIXTURE.is_file() else None
expected_fixture_hash = MANIFEST["fixtures"]["approved_sqli"]["file_sha256"]
record = {
    "command": "python -B evidence/compose-onboarding-matrix/phase1-portable-20261124/preflight_pinned_images.py",
    "docker_context": subprocess.run(["docker", "context", "show"], capture_output=True,
                                       text=True, check=True).stdout.strip(),
    "images": rows,
    "all_source_image_ids_match": all(row["source_image_id"] == row["expected_image_id"] for row in rows),
    "no_alias_would_be_overwritten": all(not row["local_alias_preexisting"] for row in rows),
    "fixture_path": str(FIXTURE),
    "fixture_sha256_expected": expected_fixture_hash,
    "fixture_sha256_actual": fixture_hash,
    "fixture_matches": fixture_hash == expected_fixture_hash,
}
record["passed"] = (record["all_source_image_ids_match"] and record["no_alias_would_be_overwritten"]
                    and record["fixture_matches"])
(EVIDENCE / "rebuild-image-preflight.json").write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
print(json.dumps({key: record[key] for key in
                  ("docker_context", "all_source_image_ids_match", "no_alias_would_be_overwritten",
                   "fixture_matches", "passed")}, indent=2))
raise SystemExit(0 if record["passed"] else 1)
