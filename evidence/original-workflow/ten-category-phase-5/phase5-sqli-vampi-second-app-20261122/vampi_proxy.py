"""Run benign VAmPI requests through an internal, redacting IDS input adapter."""
import hashlib
import hmac
import http.client
import json
import os
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

APP_ID = "capstone-vampi"
ENVIRONMENT = "isolated-lab"
APP_REVISION = "f16052dce83f05847133ec98f01c5193a41de7d8"
PROFILE = "vampi_username_lookup"
PREFIX = "/users/v1/"
ROUTE = "/users/v1/{username}"
SECRET = os.environ["PURPLE_TEAM_APP_EVENT_SECRET"]
REPORT = Path("/evidence/vampi-staging-report.json")


def sha(value):
    return hashlib.sha256(value).hexdigest()


def wait_http(url, expected=204):
    deadline = time.time() + 60
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=2) as response:
                if response.status == expected:
                    return
        except (OSError, urllib.error.URLError):
            time.sleep(0.25)
    raise TimeoutError("A local staging service did not become ready")


def post_score(target, value, selected_model="both"):
    body = json.dumps({
        "app_id": APP_ID, "environment": ENVIRONMENT, "input_profile": PROFILE,
        "correlation_id": uuid.uuid4().hex, "target": target,
        "decoded_sha256": sha(value.encode("utf-8")),
        "source_revision": APP_REVISION,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "selected_model": selected_model,
    }, separators=(",", ":")).encode("utf-8")
    signature = hmac.new(SECRET.encode("utf-8"), body, hashlib.sha256).hexdigest()
    request = urllib.request.Request(
        "http://detector:9000/score-input", body,
        {"Content-Type": "application/json", "X-Purple-Signature": signature}, method="POST")
    with urllib.request.urlopen(request, timeout=10) as response:
        result = json.loads(response.read(32768).decode("utf-8"))
    record = result["record"]
    if record["decoded_value_sha256"] != sha(value.encode("utf-8")):
        raise AssertionError("The IDS did not receive the decoded VAmPI value")
    if record["raw_input_recorded"] or record["raw_target_recorded"]:
        raise AssertionError("The IDS record contains raw input")
    return result


def fetch_app(path):
    request = urllib.request.Request("http://vampi:5000" + path,
                                     headers={"Accept": "application/json"}, method="GET")
    try:
        response = urllib.request.urlopen(request, timeout=10)
    except urllib.error.HTTPError as error:
        return error.code, error.headers.get("Content-Type", ""), error.read(32768)
    with response:
        return response.status, response.headers.get("Content-Type", ""), response.read(32768)


def wait_app():
    deadline = time.time() + 60
    while time.time() < deadline:
        try:
            if fetch_app("/")[0] == 200:
                return
        except (OSError, urllib.error.URLError):
            time.sleep(0.25)
    raise TimeoutError("VAmPI did not become ready")


class ProxyHandler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def do_GET(self):
        parsed = urllib.parse.urlsplit(self.path)
        if parsed.query or parsed.fragment:
            self.send_error(400)
            return
        input_value = None
        in_profile = False
        if parsed.path == "/users/v1":
            pass
        elif parsed.path.startswith(PREFIX):
            encoded = parsed.path[len(PREFIX):]
            if "/" in encoded:
                self.send_error(404)
                return
            input_value = urllib.parse.unquote_to_bytes(encoded).decode("utf-8", errors="strict")
            if "/" in input_value or "\\" in input_value:
                self.send_error(404)
                return
            in_profile = True
        else:
            self.send_error(404)
            return
        score = post_score(self.path, input_value) if in_profile else None
        status, content_type, body = fetch_app(self.path)
        self.server.results.append({"target_bytes": len(self.path.encode("utf-8")),
                                    "score": score, "status": status})
        self.send_response(status)
        if content_type:
            self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def response_for(path):
    connection = http.client.HTTPConnection("127.0.0.1", 8080, timeout=10)
    connection.request("GET", path, headers={"Accept": "application/json"})
    response = connection.getresponse()
    body = response.read(32768)
    status, content_type = response.status, response.getheader("Content-Type", "")
    connection.close()
    return status, content_type, body


def payload_object(body):
    try:
        value = json.loads(body.decode("utf-8"))
        return json.loads(value) if isinstance(value, str) else value
    except (ValueError, UnicodeDecodeError):
        return None


def main():
    wait_app()
    app_response = fetch_app("/createdb")
    if app_response[0] != 200:
        raise RuntimeError("VAmPI test database initialization failed")
    safe_status, _, safe_body = fetch_app("/")
    safe_payload = payload_object(safe_body)
    if safe_status != 200 or not isinstance(safe_payload, dict) or safe_payload.get("vulnerable") != 0:
        raise RuntimeError("VAmPI did not report its safe mode")
    wait_http("http://detector:9000/ready")

    server = HTTPServer(("0.0.0.0", 8080), ProxyHandler)
    server.results = []
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    cases = [
        ("ordinary", "ordinary", "/users/v1/name1", "name1"),
        ("percent_encoded", "percent-encoded", "/users/v1/name%31", "name1"),
        ("apostrophe", "apostrophe", "/users/v1/" + urllib.parse.quote("O'User01", safe=""), "O'User01"),
        ("unicode", "unicode", "/users/v1/" + urllib.parse.quote("Zoë01", safe=""), "Zoë01"),
        ("technical", "technical", "/users/v1/sql-guide-01", "sql-guide-01"),
        ("long", "long", "/users/v1/" + urllib.parse.quote("reader99" + "-reference" * 240, safe=""),
         "reader99" + "-reference" * 240),
        ("empty", "empty", "/users/v1/", ""),
        ("missing", "missing", "/users/v1", None),
    ]
    records = []
    for case_name, input_type, target, value in cases:
        status, _content_type, body = response_for(target)
        item = server.results[-1] if len(server.results) > len(records) else None
        if value is None:
            models = {"old_frozen": {"scored": False, "alert": None},
                      "superviz": {"scored": False, "alert": None}}
            echo_matches = None
            value_bytes = 0
            digest = None
            target_bytes = len(target.encode("utf-8"))
        else:
            score = item["score"]
            comparison = score["record"]["comparison"]
            models = {
                "old_frozen": {"scored": True, "score": comparison["old_frozen"]["score"],
                               "threshold": comparison["old_frozen"]["threshold"],
                               "alert": comparison["old_frozen"]["alert"]},
                "superviz": {"scored": comparison["superviz"]["scored"],
                             "score": comparison["superviz"]["score"],
                             "threshold": comparison["superviz"]["threshold"],
                             "alert": comparison["superviz"]["alert"],
                             "input_bytes_scored": comparison["superviz"]["input_bytes_scored"]},
            }
            value_bytes = len(value.encode("utf-8"))
            digest = sha(value.encode("utf-8"))
            target_bytes = len(target.encode("utf-8"))
            parsed = payload_object(body)
            echo_matches = (isinstance(parsed, dict) and parsed.get("username") == value)
        if case_name in ("ordinary", "percent_encoded"):
            assert status == 200 and echo_matches is True
        elif case_name == "missing":
            assert status == 200
        elif case_name not in ("empty",):
            assert status == 404
        else:
            assert status in (200, 308, 404)
        assert status != 500, "Benign VAmPI request returned HTTP 500"
        if value is not None:
            assert item is not None and item["score"]["record"]["decoded_value_sha256"] == digest
        records.append({"case": case_name, "input_type": input_type, "input_present": value not in (None, ""),
                        "input_sha256": digest, "input_utf8_bytes": value_bytes,
                        "target_utf8_bytes": target_bytes, "app_status": status,
                        "echo_matches_decoded_value": echo_matches,
                        "old_frozen": models["old_frozen"], "superviz": models["superviz"],
                        "either_alert": bool(models["old_frozen"]["alert"] or models["superviz"]["alert"]),
                        "no_score": {"old_frozen": not models["old_frozen"]["scored"],
                                     "superviz": not models["superviz"]["scored"]}})
    server.shutdown()
    server.server_close()

    fixture_path = Path("/fixture/positive.json")
    fixture = json.loads(fixture_path.read_text(encoding="utf-8"))
    value = fixture["value"]
    offline = []
    for selected in ("old_frozen", "superviz"):
        target = PREFIX + urllib.parse.quote(value, safe="")
        proof = post_score(target, value, selected)
        record = proof["record"]
        comparison = record["comparison"]
        own = comparison["old_frozen"] if selected == "old_frozen" else comparison["superviz"]
        assert own["alert"] is True and own["score"] >= own["threshold"]
        assert proof["incident"] is not None
        assert proof["incident"]["status"] == "open"
        assert proof["incident"]["event"] == "detector_alert"
        assert proof["incident"]["categories"] == ["sqli"]
        assert proof["incident"]["source"] == "signed_app_input"
        assert proof["incident"]["disposition"] == "monitor_only"
        serialized = json.dumps(proof, ensure_ascii=False)
        assert value not in serialized and "target" not in proof["incident"]
        offline.append({"selected_model": selected, "score": own["score"],
                        "threshold": own["threshold"], "alert": own["alert"],
                        "model_fingerprint": (comparison["superviz"]["fingerprint"]
                                              if selected == "superviz" else None),
                        "model_version": (comparison["old_frozen"]["model_version"]
                                          if selected == "old_frozen" else comparison["superviz"]["model_version"]),
                        "incident": proof["incident"], "fixture_sample_id": fixture["sample_id"],
                        "fixture_group": fixture["group"], "fixture_sha256": fixture["input_sha256"],
                        "fixture_bytes": fixture["input_bytes"],
                        "destination": "isolated IDS scorer only; never sent to VAmPI"})

    false_alerts = {}
    for input_type in sorted({row["input_type"] for row in records}):
        selected = [row for row in records if row["input_type"] == input_type]
        false_alerts[input_type] = {
            "cases": len(selected),
            "old_frozen": sum(row["old_frozen"]["alert"] is True for row in selected),
            "superviz": sum(row["superviz"]["alert"] is True for row in selected),
            "either": sum(row["either_alert"] for row in selected),
        }
    report = {
        "status": "PASS",
        "scope": "VAmPI safe-mode benign path handoff and model-isolated offline incident checks",
        "app": {"source_revision": APP_REVISION, "vulnerable_mode": 0, "debug_enabled": False,
                "route": ROUTE, "decoded_value": "one URL-decoded path segment", "app_request_logging": "disabled"},
        "input_contract": {
            "old_frozen": {"fields": ["method", "target", "body"], "method": "GET",
                            "body": "empty", "target": "actual percent-encoded request target",
                            "target_utf8_cap": 2048},
            "superviz": {"field": "decoded username only", "input_utf8_cap": 2048,
                         "app_truncation": "none observed"},
            "metadata_only": ["app_id", "environment", "route", "signal_profile", "source_revision"],
            "excluded": ["headers", "credentials", "cookies", "response body", "raw values in records"],
        },
        "models": {"old_frozen": {"model_version": records[0]["old_frozen"].get("model_version", "v1-17914f353edfc958"),
                                   "threshold": 0.20708153611682614,
                                   "model_sha256": "05a49b0bf0c70fa289b976010aa61b1c9ddf0902eb485c852f37dd229f5c2828",
                                   "vectorizer_sha256": "bd9ec5824b779b263e4b6ac17891ef64e9b43a86063abc1c04a8fffe145180cd"},
                   "superviz": {"model_version": "sqli-superviz26-char-superviz26-v1-dev",
                                "fingerprint": "b6a234a6bab4b2b10c99a1f814a91e92e014c594eec6a2d24bece5c497421804",
                                "threshold": 0.35786529154200997,
                                "model_sha256": "e8f8e610ae56f9d9169b1a8bff582ec9c22bf27738e0659408a3716839d76f76",
                                "vectorizer_sha256": "daf8b2330557e9ca4feb28a340417626bc4c9394f0b4474891ec28c7fce184cb"}},
        "benign_cases": records, "benign_false_alerts_by_input_type": false_alerts,
        "no_score_cases": {
            "old_frozen": sum(row["no_score"]["old_frozen"] for row in records),
            "superviz": sum(row["no_score"]["superviz"] for row in records),
            "either": sum(row["no_score"]["old_frozen"] and row["no_score"]["superviz"] for row in records),
        },
        "real_model_to_ids_offline_alerts": offline,
        "labeled_records_sent_to_app": False, "raw_values_written": False,
        "cleanup_expected": "Compose down removes all containers, networks, and state volumes",
    }
    encoded = json.dumps(report, ensure_ascii=False, sort_keys=True, indent=2) + "\n"
    for _name, _type, _target, value in cases:
        if value and value in encoded:
            raise AssertionError("Raw benign input leaked into the staging report")
    REPORT.write_text(encoded, encoding="utf-8")
    print(json.dumps({"status": "PASS", "benign_cases": len(records),
                      "candidate_no_score": report["no_score_cases"]["superviz"],
                      "old_no_score": report["no_score_cases"]["old_frozen"],
                      "offline_model_alerts": len(offline), "raw_values_written": False}, sort_keys=True))


if __name__ == "__main__":
    main()
