"""Verify one real-model SQLi alert is redacted in the isolated IDS incident store."""

import json
import sys
from pathlib import Path

FINGERPRINT = "b6a234a6bab4b2b10c99a1f814a91e92e014c594eec6a2d24bece5c497421804"
THRESHOLD = 0.35786529154200997


def main():
    correlation_id, fixture_path = sys.argv[1:]
    fixture = json.loads(Path(fixture_path).read_text(encoding="utf-8"))["value"]
    incidents = json.loads(Path("/state/ids-incidents.json").read_text(encoding="utf-8"))
    matches = [(key, row) for key, row in incidents.items()
               if row.get("evidence", {}).get("correlation_id") == correlation_id]
    assert len(matches) == 1, "Expected one incident for the offline scorer correlation ID"
    incident_id, incident = matches[0]
    evidence = incident["evidence"]
    comparison = evidence["comparison"]
    candidate = comparison["input_only"]
    serialized = json.dumps(evidence, ensure_ascii=False)
    assert incident["status"] == "open"
    assert evidence["event"] == "detector_alert" and evidence["categories"] == ["sqli"]
    assert evidence["source"] == "signed_app_input" and evidence["disposition"] == "monitor_only"
    assert evidence["signal_category"] == "sqli" and evidence["raw_target_recorded"] is False
    assert "target" not in evidence and "body" not in evidence and fixture not in serialized
    assert comparison["old_frozen"]["alert"] is False
    assert candidate["scored"] is True and candidate["alert"] is True
    assert candidate["model_fingerprint"] == FINGERPRINT and candidate["threshold"] == THRESHOLD
    assert comparison["overlap"] == "new_only" and comparison["either"]["alert"] is True
    print(json.dumps({
        "status": "PASS", "incident_id": incident_id, "correlation_id": correlation_id,
        "event": evidence["event"], "categories": evidence["categories"],
        "source": evidence["source"], "disposition": evidence["disposition"],
        "candidate_fingerprint": candidate["model_fingerprint"],
        "candidate_threshold": candidate["threshold"], "candidate_alert": candidate["alert"],
        "old_frozen_alert": comparison["old_frozen"]["alert"],
        "overlap": comparison["overlap"], "raw_fixture_in_incident": False,
        "raw_target_recorded": evidence["raw_target_recorded"],
    }, sort_keys=True))
    Path(fixture_path).unlink()


if __name__ == "__main__":
    main()
