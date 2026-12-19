"""Validate and hash the final Phase 1 Express/Django assessment reports."""

import hashlib
import json
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from scripts.assess_compose import APPS, ROOT, RULES, digest, snapshot, validate_report


HERE = Path(__file__).resolve().parent
NAMES = ("express", "django")
reports = {}
paths = {}
for name in NAMES:
    path = HERE / f"{name}-assessment-release.json"
    report = json.loads(path.read_text(encoding="utf-8"))
    validate_report(report)
    assert report["schema_version"] == "purple-team-assessment/v2"
    assert report["source_and_traffic_configuration_unchanged"] is True
    assert report["source_snapshot_sha256"] == snapshot(APPS[name])["snapshot_sha256"]
    assert report["assessment_tool_sha256"] == digest(ROOT / "scripts" / "assess_compose.py")
    assert report["rules_sha256"] == digest(RULES)
    assert report["installed_image"]["actual_id"] == APPS[name]["expected_image_id"]
    assert report["assessment_image"]["base_identity_matches"]
    assert report["assessment_image"]["source_files_match_workspace"]
    assert report["assessment_image"]["removed"] and report["assessment_image"]["build_context_removed"]
    assert sum(report["result_counts"].values()) == len(report["checks"])
    assert report["result_counts"]["confirmed_finding"] == 0
    assert all({"category", "severity", "affected_location", "evidence_source", "suggested_remediation"} <= row.keys()
               for row in report["checks"])
    assert all(row["source_revision"] == report["repository_revision"] and row["app"] == name
               for row in report["checks"])
    candidates = [row["id"] for row in report["checks"] if row["result"] == "scanner_candidate"]
    assert len(candidates) == len(set(candidates))
    assert all(report["redaction"][key] is False
               for key in ("raw_source_lines", "raw_secrets", "credentials", "request_values"))
    reports[name], paths[name] = report, path

assert len({tuple(sorted(report.keys())) for report in reports.values()}) == 1
images = subprocess.run(["docker", "images", "--format", "{{.Repository}}:{{.Tag}}"],
                        capture_output=True, text=True, check=True).stdout
containers = subprocess.run(["docker", "ps", "-a", "--format", "{{.Names}} {{.Image}}"],
                            capture_output=True, text=True, check=True).stdout
assert "purple-assessment/" not in images
assert "purple-assessment/" not in containers

manifest = {
    "result": "PASS",
    "schema_version": "purple-team-assessment/v2",
    "validator_sha256": digest(Path(__file__).resolve()),
    "root_key_sets_match": True,
    "temporary_assessment_resources_absent": True,
    "reports": {
        name: {
            "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
            "repository_revision": reports[name]["repository_revision"],
            "source_snapshot_sha256": reports[name]["source_snapshot_sha256"],
            "assessment_tool_sha256": reports[name]["assessment_tool_sha256"],
            "rules_sha256": reports[name]["rules_sha256"],
            "installed_image_id": reports[name]["installed_image"]["actual_id"],
            "assessment_image_id": reports[name]["assessment_image"]["id"],
            "assessment_image_removed": reports[name]["assessment_image"]["removed"],
            "build_context_removed": reports[name]["assessment_image"]["build_context_removed"],
            "result_counts": reports[name]["result_counts"],
            "tool_versions": reports[name]["tool_versions"],
            "advisory_data": reports[name]["advisory_data"],
            "tool_availability": reports[name]["tool_availability"],
        }
        for name, path in paths.items()
    },
}
out = HERE / "report-validation.json"
out.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
print(json.dumps({"validation": "PASS", "reports": {
    name: {"sha256": manifest["reports"][name]["sha256"],
           "counts": manifest["reports"][name]["result_counts"]}
    for name in NAMES}}, sort_keys=True))
