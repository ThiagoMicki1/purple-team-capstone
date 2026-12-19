"""Redacted offline-scorer and disposable-recorder checks for controlled XSS."""

import hashlib
import hmac
import importlib.util
import json
import os
import re
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import Request, urlopen


FIXTURE = Path("/offline/xss-final-fixture.json")
SCORES = Path("/offline/xss-results.json")
APP_ID = "capstone-juice-shop"
ENVIRONMENT = "isolated-lab"
REVISION = os.environ["PURPLE_TEAM_SOURCE_REVISION"]
SECRET = os.environ.get("PURPLE_TEAM_APP_EVENT_SECRET", "")


def load_controls():
    spec = importlib.util.spec_from_file_location("xss_lab_fixtures", "/xss-lab-fixtures.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return dict(module.BENIGN_CONTROLS)


def encode(value):
    return quote(value, safe="-_.!~*'()", encoding="utf-8", errors="strict")


def http(url, data=None, headers=None):
    req = Request(url, data=data, headers=headers or {}, method="POST" if data is not None else "GET")
    try:
        with urlopen(req, timeout=8) as response:
            status, response_headers, body = response.status, response.headers, response.read()
    except HTTPError as error:
        status, response_headers, body = error.code, error.headers, error.read()
    except (OSError, URLError, TimeoutError) as error:
        raise RuntimeError("isolated local request failed") from error
    try:
        document = json.loads(body) if body else None
    except (json.JSONDecodeError, UnicodeDecodeError):
        document = None
    return status, response_headers, document


def recorder_calls():
    status, _, document = http("http://fixture-release:8000/__calls")
    if status != 200 or not isinstance(document, dict):
        raise AssertionError("recorder counter unavailable")
    return document


def selected_positive():
    raw = json.loads(FIXTURE.read_text(encoding="utf-8"))
    scored = json.loads(SCORES.read_text(encoding="utf-8"))
    if hashlib.sha256(FIXTURE.read_bytes()).hexdigest() != scored["fixture_sha256"]:
        raise ValueError("staged offline fixture does not match the frozen scored fixture")
    results = {row["record_id"]: row for row in scored["per_record_redacted_scores"]}
    row = next((item for item in raw["rows"] if item["label"] == "xss"
                and results.get(item["record_id"], {}).get("detected") is True), None)
    if row is None:
        raise ValueError("no previously scored positive is available for offline IDS delivery")
    score = results[row["record_id"]]
    if score["no_score"] or not score["detected"] or score["score"] < scored["threshold"]:
        raise ValueError("selected offline fixture is not a frozen-candidate positive")
    return row, score, scored


def offline_incident():
    row, score, scored = selected_positive()
    target = "/search?q=" + encode(row["value"])
    if len(target.encode("utf-8")) > 2048:
        raise ValueError("selected offline positive exceeds the approved target cap")
    correlation = uuid.uuid4().hex
    event = {"app_id": APP_ID, "environment": ENVIRONMENT, "input_profile": "xss_search",
             "correlation_id": correlation, "target": target,
             "source_revision": REVISION,
             "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")}
    body = json.dumps(event, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    signature = hmac.new(SECRET.encode("utf-8"), body, hashlib.sha256).hexdigest()
    status, _, _ = http("http://detector:9000/offline-score-input", body,
                        {"Content-Type": "application/json", "X-Purple-Signature": signature})
    if status != 204:
        raise AssertionError("offline scorer did not accept the approved signed fixture")
    print(json.dumps({"status": "PASS_POSTED_TO_ISOLATED_SCORER", "source": "approved_offline_fixture",
                      "record_id": row["record_id"], "record_value_sha256": hashlib.sha256(
                          row["value"].encode("utf-8")).hexdigest(),
                      "prior_frozen_score": score["score"], "threshold": scored["threshold"],
                      "model_version": scored["candidate"], "correlation_id": correlation,
                      "target_utf8_bytes": len(target.encode("utf-8")),
                      "raw_values_emitted": False}, sort_keys=True))


def recorder_request(path):
    status, headers, document = http("http://proxy" + path)
    request_id = headers.get("X-Purple-Request-ID")
    if not request_id or not re.fullmatch(r"[0-9a-f]{32}", request_id):
        raise AssertionError("proxy correlation ID missing")
    backend = document.get("backend") if isinstance(document, dict) else None
    count = document.get("call_count_for_request") if isinstance(document, dict) else None
    return {"http_status": status, "request_id": request_id,
            "backend": backend, "backend_call_count": count}


def proxy_checks(mode, selected_case_id):
    controls = load_controls()
    if selected_case_id not in controls or selected_case_id == "ordinary_search":
        raise ValueError("unknown model-positive synthetic control id")
    positive_value = controls[selected_case_id]
    benign_value = controls["ordinary_search"]
    before = recorder_calls()
    positive_path = "/purple-fixtures/display?q=" + encode(positive_value)
    benign_path = "/purple-fixtures/display?q=" + encode(benign_value)
    results = {
        "model_positive_benign_control": recorder_request(positive_path),
        "ordinary_benign_control": recorder_request(benign_path),
        "out_of_scope_control": recorder_request("/purple-fixtures/unscoped?run=xss-lab"),
    }
    after = recorder_calls()
    positive = results["model_positive_benign_control"]
    benign = results["ordinary_benign_control"]
    out_of_scope = results["out_of_scope_control"]
    if mode == "active":
        expected = (403, None, None)
    elif mode == "monitor":
        expected = (200, "disposable-recorder", 1)
    else:
        raise ValueError("mode must be active or monitor")
    if (positive["http_status"], positive["backend"], positive["backend_call_count"]) != expected:
        raise AssertionError("model-positive recorder result did not match enforcement mode")
    for result in (benign, out_of_scope):
        if result["http_status"] != 200 or result["backend"] != "disposable-recorder" \
                or result["backend_call_count"] != 1:
            raise AssertionError("forwarding-control mismatch: " + json.dumps(
                {"positive": positive, "benign": benign, "out_of_scope": out_of_scope}, sort_keys=True))
    calls = after.get("by_request_id", {})
    positive_count = calls.get(positive["request_id"], 0)
    expected_count = 0 if mode == "active" else 1
    if positive_count != expected_count:
        raise AssertionError("recorder call count disagrees with proxy outcome")
    print(json.dumps({"status": "PASS", "mode": mode, "selected_model": "decoded-q character model",
                      "selected_case_id": selected_case_id,
                      "selected_value_sha256": hashlib.sha256(positive_value.encode("utf-8")).hexdigest(),
                      "ordinary_case_id": "ordinary_search",
                      "ordinary_value_sha256": hashlib.sha256(benign_value.encode("utf-8")).hexdigest(),
                      "calls_before": before.get("total"), "calls_after": after.get("total"),
                      "cases": results, "raw_values_emitted": False}, sort_keys=True))


if __name__ == "__main__":
    if len(sys.argv) == 2 and sys.argv[1] == "offline-incident":
        if not SECRET or len(SECRET) < 32:
            raise SystemExit("temporary staging signature is not configured")
        offline_incident()
    elif len(sys.argv) == 4 and sys.argv[1] == "proxy":
        proxy_checks(sys.argv[2], sys.argv[3])
    else:
        raise SystemExit("usage: xss-checks.py offline-incident | proxy active|monitor CASE_ID")
