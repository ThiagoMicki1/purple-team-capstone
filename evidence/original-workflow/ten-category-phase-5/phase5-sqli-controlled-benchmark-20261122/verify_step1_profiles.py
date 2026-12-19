"""Integrity checks for the reused and test-only SQLi input profiles."""
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]

def load(path):
    return json.loads(path.read_text(encoding="utf-8-sig"))

juice = load(ROOT / "evidence/original-workflow/ten-category-phase-5/phase5-sqli-superviz26-ids-staging-20261121/parameterized-search-ids-comparison.json")
assert juice["status"] == "PASS"
assert juice["source_revision"] == "57ffbd0982e2f8d7583bccbbe690446b1d2c911c"
assert juice["app_image_id"] == "sha256:e17045a4da7f5aea32e13d3671440e4f9ed966a27b6566273913e213ba0203b2"
assert juice["signed_input_events"] == 8 and juice["route_only_events"] == 9
assert juice["benign_alert_counts"] == {"old_frozen": 0, "input_only": 0, "either": 0}
juice_cases = {row["case"]: row for row in juice["cases"]}
assert len(juice_cases) == 9
assert all(juice_cases[name]["decoded_handoff_matches_expected"] and juice_cases[name]["http_status"] == 200 for name in ("plain", "apostrophe", "escaped_apostrophe", "unicode", "cpp_technical", "http_technical", "truncated_q"))
assert all(not juice_cases[name]["input_only_scored"] for name in ("empty_q", "missing_q"))

vampi = load(ROOT / "evidence/original-workflow/ten-category-phase-5/phase5-sqli-vampi-second-app-20261122/vampi-staging-report.json")
assert vampi["status"] == "PASS"
assert vampi["app"]["route"] == "/users/v1/{username}"
assert vampi["app"]["vulnerable_mode"] == 0 and vampi["app"]["debug_enabled"] is False
assert len(vampi["benign_cases"]) == 8
assert vampi["no_score_cases"] == {"either": 1, "old_frozen": 1, "superviz": 2}
assert vampi["benign_false_alerts_by_input_type"]["ordinary"]["superviz"] == 1
assert vampi["benign_false_alerts_by_input_type"]["percent-encoded"]["superviz"] == 1
assert vampi["benign_false_alerts_by_input_type"]["apostrophe"]["superviz"] == 1
assert vampi["labeled_records_sent_to_app"] is False
vampi_identity = load(ROOT / "evidence/original-workflow/ten-category-phase-5/phase5-sqli-vampi-second-app-20261122/staging-identity.json")
assert vampi_identity["cleanup_verified"] is True

wp = load(HERE / "wp-json-profile-http-report.json")
assert wp["status"] == "PASS" and wp["profile"] == "wordpress.posts.title.v1"
assert wp["source_revision"] == "952c5387e9099cab904034f4c64fffe1a9382c37"
assert len(wp["cases"]) == 2 and all(row["status"] == 201 and row["receipt_present"] for row in wp["cases"])
assert "PASS" in wp["cleanup"]
assert not wp["credentials_logged_or_saved"] and not wp["raw_title_logged_or_saved"] and not wp["raw_content_logged_or_saved"]
events = [json.loads(line) for line in (HERE / "scorer-events.log").read_text(encoding="utf-8").splitlines() if line.startswith("{")]
assert len(events) == 2 and all(row["event"] == "profile_handoff" for row in events)
assert all(row["app_id"] == "wordpress-catalog" and row["profile"] == "wordpress.posts.title.v1" and row["context_present"] for row in events)
assert sum(row["value_present"] for row in events) == 1
present = next(row for row in events if row["value_present"])
missing = next(row for row in events if not row["value_present"])
assert present["old_alert"] is False and present["value_alert"] is False and present["value_score"] < present["value_threshold"]
assert missing["old_alert"] is False and missing["value_no_score"] is True and missing["value_score"] is None
assert all(row["source_revision"] == wp["source_revision"] for row in events)
for name in ("compose-up.log", "wordpress-seed.log", "http-exercise.log", "scorer-events.log", "wpcli-cleanup.log", "wpcli-cleanup-verify.log"):
    text = (HERE / name).read_text(encoding="utf-8")
    assert "Catalog notes: C++ and café review" not in text
    assert "Ordinary catalog draft for a normal input-profile check." not in text

nginx = (ROOT / "lab/nginx.ids.conf").read_text(encoding="utf-8")
ids = (ROOT / "lab/protection/ids.py").read_text(encoding="utf-8")
assert "mirror_request_body off" in nginx and "proxy_pass_request_body off" in nginx
assert 'detector.score({"method": "GET", "target": route, "body": ""})' in ids

print("PASS: Juice Shop, VAmPI, and WordPress JSON profile evidence is internally consistent and redacted.")
