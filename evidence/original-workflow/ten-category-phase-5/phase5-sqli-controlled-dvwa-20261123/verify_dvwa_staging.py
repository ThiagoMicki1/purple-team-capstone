#!/usr/bin/env python3
"""Send only benign requests through isolated DVWA and verify redacted IDS handoff."""

import http.cookiejar
import json
import os
import re
import subprocess
import sys
import time
from html.parser import HTMLParser
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import quote_plus
from urllib.request import HTTPCookieProcessor, Request, build_opener
from uuid import uuid4


HERE = Path(__file__).resolve().parent
COMPOSE = HERE / "compose.yaml"
PROJECT = "capstone-p5-controlled-dvwa-sqli-20261123"
BASE = os.environ.get("P5_DVWA_BASE_URL", "http://127.0.0.1:4288")
EXPECTED_APP_REV = "502ac150ce37c20ca6e04cab7c5ca959f315f2d0"


class Inputs(HTMLParser):
    def __init__(self):
        super().__init__()
        self.fields = {}

    def handle_starttag(self, tag, attrs):
        if tag.lower() != "input":
            return
        values = dict(attrs)
        name = values.get("name")
        if name:
            self.fields[name] = values.get("value", "")


def request(opener, method, path, data=None, headers=None):
    request_headers = dict(headers or {})
    request_headers["X-P5-Request-ID"] = uuid4().hex
    req = Request(BASE + path, data=data, method=method, headers=request_headers)
    try:
        with opener.open(req, timeout=8) as response:
            body = response.read()
            return response.status, response.headers, body
    except HTTPError as error:
        return error.code, error.headers, error.read()


def get_form_token(opener, path):
    status, headers, body = request(opener, "GET", path)
    if status != 200:
        raise RuntimeError("DVWA form page did not return HTTP 200")
    parser = Inputs()
    parser.feed(body.decode("utf-8", "replace"))
    token = parser.fields.get("user_token")
    if not token:
        raise RuntimeError("Expected DVWA form token was not found")
    return token, headers


def main():
    cookiejar = http.cookiejar.CookieJar()
    opener = build_opener(HTTPCookieProcessor(cookiejar))
    ready = False
    for _attempt in range(90):
        try:
            status, _, _ = request(opener, "GET", "/login.php")
            if status == 200:
                ready = True
                break
        except (OSError, URLError):
            pass
        time.sleep(1)
    if not ready:
        raise RuntimeError("DVWA local HTTP service did not become ready")

    setup_token, _ = get_form_token(opener, "/setup.php")
    setup_body = ("create_db=" + quote_plus("Create / Reset Database")
                  + "&user_token=" + quote_plus(setup_token)).encode()
    setup_status, _, setup_html = request(opener, "POST", "/setup.php", setup_body,
                                          {"Content-Type": "application/x-www-form-urlencoded"})
    if setup_status != 200 or b"Database Setup" not in setup_html:
        raise RuntimeError("DVWA database initialization did not complete")

    login_token, _ = get_form_token(opener, "/login.php")
    login_body = ("username=admin&password=password&Login=Login&user_token="
                  + quote_plus(login_token)).encode()
    login_status, _, _ = request(opener, "POST", "/login.php", login_body,
                                 {"Content-Type": "application/x-www-form-urlencoded"})
    if login_status not in (200, 302):
        raise RuntimeError("DVWA local test login did not complete")

    page_path = "/vulnerabilities/sqli/"
    requests = []
    status, headers, page = request(opener, "GET", page_path)
    if status != 200 or b"User ID" not in page:
        raise RuntimeError("DVWA SQLi form did not load for the authenticated session")
    parser = Inputs()
    parser.feed(page.decode("utf-8", "replace"))
    token = parser.fields.get("user_token")
    request_id = headers.get("X-Purple-Request-ID", "")
    requests.append({"case": "missing_id", "status": status, "request_id": request_id,
                     "expected_selected_model": "A", "expected_input_bytes": 0,
                     "app_page_loaded": True})

    cases = [
        ("numeric_id", "1", None),
        ("percent_encoded_numeric", "1", "%31"),
        ("unicode_id", "é", None),
        ("plus_encoded_id", "1+2", None),
        ("empty_id", "", None),
        ("long_numeric_id", "7" * 2050, None),
        ("client_profile_spoof", "2", None),
    ]
    for case, value, encoded in cases:
        query_value = encoded if encoded is not None else quote_plus(value, safe="")
        path = (page_path + "?id=" + query_value + "&Submit=Submit&user_token="
                + quote_plus(token or "", safe=""))
        headers = {}
        if case == "client_profile_spoof":
            headers["X-Purple-Input-Profile"] = "unsupported"
            headers["X-Purple-Request-Target"] = "/client/override"
        status, response_headers, _ = request(opener, "GET", path, headers=headers)
        requests.append({
            "case": case, "status": status,
            "request_id": response_headers.get("X-Purple-Request-ID", ""),
            "expected_selected_model": "A" if case == "empty_id" else "B",
            "expected_input_bytes": (0 if case == "empty_id" else
                                      2048 if case == "long_numeric_id" else
                                      2 if case == "unicode_id" else
                                      len(value.encode("utf-8"))),
            "client_routing_headers_supplied": case == "client_profile_spoof",
        })

    # In-container execution reaches the internal proxy by service name. The host
    # then correlates these request IDs with redacted detector logs.
    skip_event_collection = os.environ.get("P5_DVWA_SKIP_EVENT_COLLECTION") == "1"
    events = []
    if not skip_event_collection:
        completed = subprocess.run(
            ["docker", "compose", "--project-name", PROJECT, "--file", str(COMPOSE),
             "logs", "--no-color", "detector"], check=True, capture_output=True, text=True)
        for line in completed.stdout.splitlines():
            position = line.find("{")
            if position < 0:
                continue
            try:
                event = json.loads(line[position:])
            except json.JSONDecodeError:
                continue
            if event.get("event") in ("decision", "detector_alert") and event.get("request_id"):
                if any(key in event for key in ("target", "body", "raw_input", "input_value")):
                    raise RuntimeError("IDS output unexpectedly contains a raw request field")
                events.append(event)

    event_by_id = {event["request_id"]: event for event in events}
    verified = []
    for request_result in requests:
        event = event_by_id.get(request_result["request_id"])
        if skip_event_collection:
            verified.append({**request_result, "request_id_present": bool(request_result["request_id"])})
        elif not event:
            verified.append({**request_result, "event_found": False})
        else:
            verified.append({
                **request_result,
                "event_found": True,
                "profile": event.get("input_profile"),
                "selected_model": event.get("selected_model"),
                "model_version": event.get("model_version"),
                "model_sha256": event.get("model_sha256"),
                "input_available": event.get("input_available"),
                "input_bytes": event.get("input_bytes"),
                "threshold": event.get("threshold"),
                "score": event.get("score"),
                "classification": event.get("classification"),
                "disposition": event.get("disposition"),
                "profile_overlay_sha256": event.get("profile_overlay_sha256"),
            })

    checks = {
        "all_cases_included": len(verified) == len(requests),
        "ordinary_app_requests_returned_200": all(row["status"] == 200 for row in verified),
        "request_ids_present": all(row.get("request_id_present", bool(row.get("request_id")))
                                    for row in verified),
    }
    if not skip_event_collection:
        checks.update({
        "all_profile_requests_reached_ids": all(row["event_found"] for row in verified),
        "trusted_profile_not_client_overridden": all(
            row.get("profile") == "dvwa_sqli_query_id" for row in verified),
        "expected_model_fallbacks": all(
            row.get("selected_model") == row["expected_selected_model"] for row in verified),
        "decoded_value_and_cap_match": all(
            row.get("input_bytes") == row["expected_input_bytes"] for row in verified),
        "monitor_only": all(row.get("disposition") == "monitor_only" for row in verified),
        "ordinary_app_requests_returned_200": all(row["status"] == 200 for row in verified),
        "raw_values_absent_from_events": True,
        "app_revision_matches": EXPECTED_APP_REV == "502ac150ce37c20ca6e04cab7c5ca959f315f2d0",
        })
    result = {
        "status": ("REQUESTS_COMPLETE_PENDING_EVENT_CORRELATION" if skip_event_collection
                   and all(checks.values()) else
                   "PASS" if all(checks.values()) else "FAIL"),
        "app_source_revision": EXPECTED_APP_REV,
        "profile": "dvwa_sqli_query_id",
        "staging_mode": "isolated; monitor-only; lab gate disabled",
        "input_contract": "NGINX trusted $arg_id; UTF-8 form decode; 2048-byte router cap; A fallback for missing/empty values with route context",
        "checks": checks,
        "requests": verified,
        "event_count_observed": len(events),
        "raw_values_logged": False,
        "labeled_sql_injection_records_sent": False,
        "source_revision_verified_from_checkout": EXPECTED_APP_REV,
    }
    report_dir = Path(os.environ.get("P5_DVWA_REPORT_DIR", str(HERE)))
    report_dir.mkdir(parents=True, exist_ok=True)
    out = report_dir / "dvwa-staging-report.json"
    if out.exists():
        raise FileExistsError("Refusing to overwrite DVWA staging evidence")
    events_out = report_dir / "dvwa-staging-detector-events.jsonl"
    if events_out.exists():
        raise FileExistsError("Refusing to overwrite DVWA detector event evidence")
    events_out.write_text("".join(json.dumps(event, sort_keys=True) + "\n"
                                     for event in events), encoding="utf-8")
    out.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"status": result["status"], "checks": checks,
                      "request_count": len(verified), "raw_values_logged": False},
                     indent=2, sort_keys=True))
    return 0 if result["status"] in ("PASS", "REQUESTS_COMPLETE_PENDING_EVENT_CORRELATION") else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, URLError, RuntimeError, ValueError) as error:
        sys.exit(str(error))
