"""Validate final local bundle identity, clean-run results, and teardown evidence."""

import hashlib
import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[3]
EVIDENCE = ROOT / "evidence/compose-onboarding-matrix/phase5-portable-gate3-20261125"
BUNDLE = Path(r"C:\Users\Thiago Micki\School\Purple Team Artifacts\purple-team-phase5-gate3-portable-20261125")
OLD_BUNDLE = Path(r"C:\Users\Thiago Micki\School\Purple Team Artifacts\purple-team-phase1-portable-20261124-rebuilt")


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load(path: Path):
    text = path.read_text(encoding="utf-8")
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        # docker compose adds progress lines before the checker's one-line JSON.
        rows = [line for line in text.splitlines() if line.lstrip().startswith("{")]
        if not rows:
            raise
        return json.loads(rows[-1])


saved = load(EVIDENCE / "final-saved-bundle-verification.json")
loaded = load(EVIDENCE / "clean-engine/post-run-image-verification.json")
profiles = load(EVIDENCE / "profile-run-summary-redacted.json")
sqli_gate = load(EVIDENCE / "clean-engine/sqli-gate-incident-verification.json")
xss_gate = load(EVIDENCE / "clean-engine/xss-gate-incident-verification.json")
sqli_controls = load(EVIDENCE / "clean-engine/sqli-active-benign-controls.json")
xss_controls = load(EVIDENCE / "clean-engine/xss-active-benign-controls.json")
inner_cleanup = load(EVIDENCE / "clean-engine/resource-cleanup-verification.json")
host_cleanup = load(EVIDENCE / "host-cleanup-verification.json")

assert saved["passed"] and saved["all_image_references_present"]
assert loaded["passed"] and all(image["matches"] for image in loaded["images"])
assert len(loaded["images"]) == 10 and loaded["loaded_image_count"] == 10
assert saved["archive_sha256_actual"] == sha256(BUNDLE / "images.tar")
assert saved["fixture_sha256_actual"] == sha256(BUNDLE / "approved-sqli-fixture.json")
assert sha256(BUNDLE / "artifact-manifest.json") == sha256(EVIDENCE / "new-bundle-artifact-manifest.json")
assert sha256(OLD_BUNDLE / "images.tar") == "08761653cebce29514881a584ba29115a2d6f22838bfaf520b4949e9ee493b11"
assert all(profile["verdict"] == "PASS" and profile["check_cleanup"]["passed"] for profile in profiles.values())
assert profiles["juice-shop"]["detector_image_id"] == "sha256:0a780ec24886b1d1184c0b9705e7566b05cc2ed74c53116db1d5e9b6e3a28528"
assert profiles["juice-shop"]["real_fixture_alerts"]["sqli"]["disposition"] == "monitor_only"
assert profiles["juice-shop"]["real_fixture_alerts"]["xss"]["disposition"] == "monitor_only"
assert all(profiles[name]["real_fixture_alerts"]["model_decision"]["disposition"] == "monitor_only" for name in ("vampi", "wordpress"))
assert sqli_gate["passed"] and all(check["passed"] for check in sqli_gate["checks"])
assert xss_gate["passed"] and all(check["passed"] for check in xss_gate["checks"])
assert [check["http_status"] for check in sqli_gate["checks"]] == [403, 200]
assert [check["recorder_calls"] for check in sqli_gate["checks"]] == [0, 1]
assert [check["http_status"] for check in xss_gate["checks"]] == [403, 200]
assert [check["recorder_calls"] for check in xss_gate["checks"]] == [0, 1]
assert sqli_controls["status"] == xss_controls["status"] == "PASS"
assert len(sqli_controls["cases"]) == len(xss_controls["cases"]) == 15
assert inner_cleanup["passed"] and host_cleanup["passed"]

result = {
    "verdict": "PASS",
    "archive_at_final_path_matches_manifest": True,
    "archive_sha256": saved["archive_sha256_actual"],
    "archive_bytes": saved["archive_bytes_actual"],
    "fixture_sha256_matches": True,
    "bundle_manifest_copy_matches": True,
    "all_10_image_references_present": True,
    "all_10_image_ids_match_after_test": True,
    "installer_profiles": {name: "PASS" for name in profiles},
    "juice_shop_combined_image_id": profiles["juice-shop"]["detector_image_id"],
    "sqli_gate_checks": "PASS: 403/0 then 200/1, original offline_model event",
    "xss_gate_checks": "PASS: 403/0 then 200/1, original offline_model event; control is known benign false alert",
    "nested_and_host_cleanup": "PASS",
    "previous_bundle_hash_unchanged": True,
    "raw_fixture_values_in_this_report": False,
}
(EVIDENCE / "final-delivery-verification.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
print(json.dumps(result, sort_keys=True))
