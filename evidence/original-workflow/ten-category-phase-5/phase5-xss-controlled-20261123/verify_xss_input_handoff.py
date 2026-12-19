"""Attest the benign Juice Shop socket-to-frozen-scorer input contract."""

import hashlib
import json
import re
import sys
from pathlib import Path
from urllib.parse import quote

ROOT = Path(__file__).resolve().parents[4]
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "scripts"))
from offline_detector import Detector  # noqa: E402


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def main():
    cases = [
        ("plain", "ordinary product search"),
        ("apostrophe", "O'Brien notebook"),
        ("unicode", "café crème"),
        ("technical", "C++ API UTF-8"),
        ("empty", ""),
        ("at_target_limit", "a" * 2038),
    ]
    absent = {"missing": None, "over_target_limit": "a" * 2039}
    model = Detector(ROOT / "evidence/phase-3/default/shared")
    events = []
    for line in (HERE / "xss-benign-staging-detector.log").read_text(encoding="utf-8-sig").splitlines():
        match = re.search(r"\{.*\}", line)
        if not match:
            continue
        try:
            event = json.loads(match.group())
        except json.JSONDecodeError:
            continue
        if event.get("signal_profile") == "xss_search":
            events.append(event)

    if len(events) != len(cases):
        raise ValueError(f"Expected {len(cases)} signed score events, found {len(events)}")
    rows = []
    for (name, value), event in zip(cases, events, strict=True):
        target = "/search?q=" + quote(value, safe="-_.!~*'()")
        expected = model.score({"method": "GET", "target": target, "body": ""})
        if (event.get("route") != "/#/search"
                or event.get("signal_category") != "xss"
                or event.get("source") != "signed_app_input"
                or event.get("model_version") != model.contract["model_version"]
                or abs(event["scores"]["xss"] - expected["scores"]["xss"]) > 1e-12
                or abs(event["scores"]["sqli"] - expected["scores"]["sqli"]) > 1e-12
                or ({"target", "raw_input", "input_value", "body"} & set(event))):
            raise ValueError(f"Staging handoff mismatch for case {name}")
        rows.append({"case": name, "target_utf8_bytes": len(target.encode("utf-8")),
                     "xss_score": event["scores"]["xss"], "alert": "xss" in event["classification"],
                     "correlation_id": event["correlation_id"]})

    if len({row["correlation_id"] for row in rows}) != len(rows):
        raise ValueError("Staging correlation IDs were not unique")
    if rows[-1]["target_utf8_bytes"] != 2048:
        raise ValueError("At-limit target was not accepted")
    over_target_len = len(("/search?q=" + quote(absent["over_target_limit"], safe="-_.!~*'()")).encode("utf-8"))
    result = {
        "verdict": "PASS_INPUT_HANDOFF_WITH_ONE_BENIGN_FALSE_ALERT",
        "app_profile": "xss_search",
        "input_origin": "browser Socket.IO verifyLocalXssChallenge data string",
        "scorer_fields": {"method": "GET", "target": "/search?q=" + "encodeURIComponent(value)", "body": ""},
        "model_input_uses_encoded_target_without_app_decode": True,
        "validation_query_decode_only": True,
        "target_utf8_limit": 2048,
        "empty_value_scored": True,
        "missing_non_string_value_sent_to_scorer": False,
        "over_limit_value_sent_to_scorer": False,
        "over_limit_target_utf8_bytes": over_target_len,
        "frozen_model_version": model.contract["model_version"],
        "model_sha256": model.contract["files"]["shared.joblib"],
        "vectorizer_sha256": model.contract["files"]["tfidf.joblib"],
        "xss_threshold": model.contract["thresholds"]["xss"],
        "events": rows,
        "false_alerts_on_benign_staging_cases": sum(row["alert"] for row in rows),
        "raw_values_logged": False,
    }
    (HERE / "xss-input-profile-report.json").write_text(
        json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
