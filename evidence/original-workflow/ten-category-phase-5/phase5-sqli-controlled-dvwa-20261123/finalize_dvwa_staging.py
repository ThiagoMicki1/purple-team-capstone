#!/usr/bin/env python3
"""Correlate benign DVWA requests with route-only proxy and IDS events."""

import json
import re
from pathlib import Path


HERE = Path(__file__).resolve().parent
REQUESTS = HERE / "dvwa-staging-requests-final.json"
PROXY_LOG = HERE / "dvwa-proxy-route-only-final.log"
DETECTOR_LOG = HERE / "dvwa-detector-redacted-final.log"
REPORT = HERE / "dvwa-staging-report.json"
EVENTS = HERE / "dvwa-staging-detector-events.jsonl"
EXPECTED_OVERLAY = "87fe9b402fac88a30fd598b6583b4ae002fbf3c2084eb490a5a575bb6ee28e2d"
MODEL_HASHES = {
    "A": "05a49b0bf0c70fa289b976010aa61b1c9ddf0902eb485c852f37dd229f5c2828",
    "B": "e8f8e610ae56f9d9169b1a8bff582ec9c22bf27738e0659408a3716839d76f76",
}


def load_json_events(path):
    result = []
    for line in path.read_text(encoding="utf-8-sig").splitlines():
        position = line.find("{")
        if position < 0:
            continue
        try:
            event = json.loads(line[position:])
        except json.JSONDecodeError:
            continue
        if isinstance(event, dict):
            result.append(event)
    return result


def main():
    if REPORT.exists() or EVENTS.exists():
        raise FileExistsError("Refusing to overwrite finalized DVWA staging evidence")
    requests_report = json.loads(REQUESTS.read_text(encoding="utf-8"))
    requests = requests_report["requests"]
    request_ids = {row["request_id"] for row in requests}
    detector_events = [event for event in load_json_events(DETECTOR_LOG)
                       if event.get("event") in ("decision", "detector_alert")
                       and event.get("request_id") in request_ids]
    event_by_id = {event["request_id"]: event for event in detector_events}

    proxy_lines = PROXY_LOG.read_text(encoding="utf-8-sig").splitlines()
    route_rows = []
    route_pattern = re.compile(r"(?P<id>[0-9a-f]{32}) (?P<method>[A-Z]+) (?P<path>\S+) (?P<route>\S*) (?P<status>\d+)$")
    for line in proxy_lines:
        position = line.find("| ")
        if position < 0:
            continue
        match = route_pattern.search(line[position + 2:].strip())
        if match and match.group("id") in request_ids:
            route_rows.append({
                "request_id": match.group("id"),
                "method": match.group("method"),
                "path": match.group("path"),
                "route": match.group("route"),
                "status": int(match.group("status")),
            })
    proxy_by_id = {}
    for row in route_rows:
        proxy_by_id.setdefault(row["request_id"], []).append(row)

    verified = []
    for row in requests:
        event = event_by_id.get(row["request_id"])
        proxy = proxy_by_id.get(row["request_id"], [])
        if event is None:
            verified.append({**row, "event_found": False, "proxy_rows": proxy})
            continue
        verified.append({
            **row,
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
            "proxy_rows": proxy,
        })

    checks = {
        "all_eight_benign_requests_returned_200": len(verified) == 8 and all(
            row["status"] == 200 for row in verified),
        "correlation_ids_match_proxy_and_detector": all(
            row["event_found"]
            and sum(entry["path"] == "/__purple_dvwa_score"
                    and entry["route"] == "/vulnerabilities/sqli/"
                    and entry["status"] == 204 for entry in row["proxy_rows"]) == 1
            and any(entry["path"] == "/vulnerabilities/sqli/"
                    and entry["route"] == "/vulnerabilities/sqli/"
                    for entry in row["proxy_rows"])
            and all(entry["route"] in ("", "/vulnerabilities/sqli/")
                    for entry in row["proxy_rows"])
            and all(entry["status"] == 204 for entry in row["proxy_rows"]
                    if entry["path"] == "/__purple_dvwa_score")
            for row in verified),
        "trusted_profile_not_client_overridden": all(
            row.get("profile") == "dvwa_sqli_query_id" for row in verified),
        "frozen_model_branch_and_fallback_match": all(
            row.get("selected_model") == row["expected_selected_model"]
            and row.get("model_sha256") == MODEL_HASHES[row["expected_selected_model"]]
            for row in verified),
        "decoded_value_bytes_and_2048_byte_cap_match": all(
            row.get("input_bytes") == row["expected_input_bytes"] for row in verified),
        "one_model_scored_each_request": all(
            next((event.get("models_scored") for event in detector_events
                  if event.get("request_id") == row["request_id"]), None) == 1
            for row in verified),
        "monitor_only_and_overlay_hash_match": all(
            row.get("disposition") == "monitor_only"
            and row.get("profile_overlay_sha256") == EXPECTED_OVERLAY
            for row in verified),
        "raw_values_absent_from_events_and_proxy_request_lines": all(
            not any(key in event for key in ("target", "body", "raw_input", "input_value"))
            for event in detector_events)
            and all("?" not in line for line in proxy_lines
                    if route_pattern.search(line.split("| ", 1)[-1].strip())),
    }
    result = {
        "status": "PASS" if all(checks.values()) else "FAIL",
        "scoring_performed": False,
        "app_source_revision": requests_report["app_source_revision"],
        "profile": "dvwa_sqli_query_id",
        "staging_mode": "isolated; monitor-only; lab gate disabled",
        "input_contract": requests_report["input_contract"],
        "checks": checks,
        "requests": verified,
        "event_count_observed": len(detector_events),
        "proxy_route_log_rows_for_test_requests": len(route_rows),
        "raw_values_logged": False,
        "labeled_sql_injection_records_sent": False,
        "source_revision_verified_from_checkout": requests_report["source_revision_verified_from_checkout"],
    }
    REPORT.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    EVENTS.write_text("".join(json.dumps(event, sort_keys=True) + "\n"
                                      for event in detector_events), encoding="utf-8")
    print(json.dumps({"status": result["status"], "checks": checks,
                      "request_count": len(verified), "raw_values_logged": False},
                     indent=2, sort_keys=True))
    return 0 if result["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
