import hashlib
import json
from pathlib import Path


ROOT = Path("evidence/original-workflow/ten-category-phase-5")


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


freeze_path = ROOT / "phase5-sqli-independent-public-audit-20261122/evaluation-freeze.json"
freeze = read_json(freeze_path)
identity = read_json(ROOT / "phase5-sqli-vampi-second-app-20261122/staging-identity.json")
stage = read_json(ROOT / "phase5-sqli-vampi-second-app-20261122/vampi-staging-report.json")
diagnostic = read_json(ROOT / "phase5-sqli-vampi-second-app-20261122/offline-comparison.json")
metadata = read_json(ROOT / "phase5-sqli-independent-public-audit-20261122/public-capture-metadata-audit.json")

assert hashlib.sha256(freeze_path.read_bytes()).hexdigest() == (
    "569ccd1b7053f52f876b4e4eb9df7a7760354119ac403f6a2ce214dd4936e881"
)
assert freeze["status"] == "FROZEN_BEFORE_PUBLIC_EVALUATION_ROWS_OPENED"
assert freeze["training_or_tuning_authorized"] is False
assert freeze["old_frozen"]["version"] == identity["old_model_version"]
assert freeze["old_frozen"]["threshold"] == identity["old_threshold"]
assert freeze["old_frozen"]["model_sha256"] == identity["old_model_sha256"]
assert freeze["superviz26_value_candidate"]["fingerprint"] == identity["superviz_fingerprint"]
assert freeze["superviz26_value_candidate"]["threshold"] == identity["superviz_threshold"]
assert stage["status"] == "PASS"
assert stage["app"]["source_revision"] == "f16052dce83f05847133ec98f01c5193a41de7d8"
assert identity["app_image_id"] == "sha256:02969bf9de186e73b80c882e716440c14039b8f8558b1c4834ab32c9605e6873"
assert identity["detector_image_id"] == "sha256:e0537cf92a25197c96456f4c6ffee0579889ed3ac67de670fd10dd544dffce83"
assert diagnostic["status"] == "DIAGNOSTIC_ONLY"
assert diagnostic["dataset"]["independent_app_holdout"] is False
assert (diagnostic["metrics"]["old_frozen"]["tp"], diagnostic["metrics"]["old_frozen"]["fp"]) == (120, 0)
assert (diagnostic["metrics"]["superviz"]["tp"], diagnostic["metrics"]["superviz"]["fp"]) == (120, 29)
assert metadata["manifest_summary"]["sqli_campaign_manifests_by_app"] == {"crapi": 0, "vampi": 4}
assert metadata["release_archive_downloaded_or_opened"] is False
assert metadata["captured_request_rows_scored"] is False
assert not (ROOT / "phase5-sqli-independent-public-audit-20261122/independent-final-results.json").exists()
print("PASS: frozen artifacts, prior VAmPI evidence, metadata-only audit, and no final score")
