"""Run redacted proxy/profile checks against the disposable local recorder."""

import json
import hashlib
import sys
import time
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode
from urllib.request import Request, urlopen

from phase5_sqli_search_regression import CASES


PROXY = "http://purple-proxy"
RECORDER = "http://fixture-release:8000"
FIXTURE = "/tmp/approved-sqli-fixture.json"


def request(method, path, data=None, headers=None):
    request_headers = dict(headers or {})
    if data is not None:
        request_headers.setdefault("Content-Type", "application/json")
    req = Request(PROXY + path, data=data, headers=request_headers, method=method)
    try:
        with urlopen(req, timeout=10) as response:
            status, response_headers, body = response.status, response.headers, response.read()
    except HTTPError as error:
        status, response_headers, body = error.code, error.headers, error.read()
    except (OSError, URLError, TimeoutError) as error:
        raise RuntimeError("local proxy request failed") from error
    try:
        response_json = json.loads(body) if body else None
    except (json.JSONDecodeError, UnicodeDecodeError):
        response_json = None
    backend = response_json.get("backend") if isinstance(response_json, dict) else None
    if status == 200 and response_json is not None and backend is None:
        backend = "juice-shop"
    request_id = response_headers.get("X-Purple-Request-ID")
    if not request_id:
        raise AssertionError("proxy correlation ID missing")
    return {"http_status": status,
            "request_id": request_id,
            "backend": backend,
            "backend_call_count": (response_json.get("call_count_for_request")
                                   if isinstance(response_json, dict) else None)}


def recorder_calls():
    with urlopen(RECORDER + "/__calls", timeout=5) as response:
        return json.loads(response.read())


def fixture():
    record = json.loads(open(FIXTURE, encoding="utf-8").read())
    if not isinstance(record.get("value"), str):
        raise ValueError("approved fixture is invalid")
    return record


def profiles():
    values = {name: value for name, value, _include_q in CASES}
    before = recorder_calls()
    results = []

    def add(case, method, path, data=None, expected_profile=None, expected_bytes=None,
            headers=None, backend="disposable-recorder"):
        result = request(method, path, data, headers)
        if result["http_status"] != 200 or result["backend"] != backend:
            raise AssertionError(f"{case} did not reach its expected backend")
        result.update({"case": case, "expected_profile": expected_profile,
                       "expected_input_bytes": expected_bytes})
        results.append(result)
        time.sleep(0.12)

    add("juice_shop_query_plain", "GET",
        "/purple-fixtures/inventory?" + urlencode({"q": values["plain"]}),
        expected_profile="juice_shop_query",
        expected_bytes=len(values["plain"].encode("utf-8")))
    add("juice_shop_query_unicode", "GET",
        "/purple-fixtures/inventory?" + urlencode({"q": values["unicode"]}),
        expected_profile="juice_shop_query",
        expected_bytes=len(values["unicode"].encode("utf-8")))
    add("juice_shop_query_truncated", "GET",
        "/purple-fixtures/inventory?" + urlencode({"q": values["truncated_q"]}),
        expected_profile="juice_shop_query", expected_bytes=200)
    add("juice_shop_query_empty", "GET", "/purple-fixtures/inventory?q=",
        expected_profile="juice_shop_query", expected_bytes=0)
    add("juice_shop_query_missing", "GET", "/purple-fixtures/inventory",
        expected_profile="juice_shop_query", expected_bytes=0)
    add("vampi_path_plain", "GET", "/purple-fixtures/inventory/path/" + quote(values["plain"], safe=""),
        expected_profile="vampi_username_path", expected_bytes=len(values["plain"].encode("utf-8")))
    add("vampi_path_unicode", "GET", "/purple-fixtures/inventory/path/" + quote(values["unicode"], safe=""),
        expected_profile="vampi_username_path", expected_bytes=len(values["unicode"].encode("utf-8")))
    add("vampi_path_missing", "GET", "/purple-fixtures/inventory/path/",
        expected_profile="vampi_username_path", expected_bytes=0)
    add("wordpress_json_title", "POST", "/purple-fixtures/inventory/wordpress",
        json.dumps({"title": values["plain"]}).encode("utf-8"),
        "wordpress_json_title", len(values["plain"].encode("utf-8")))
    add("wordpress_json_unicode", "POST", "/purple-fixtures/inventory/wordpress",
        json.dumps({"title": values["unicode"]}, ensure_ascii=False).encode("utf-8"),
        "wordpress_json_title", len(values["unicode"].encode("utf-8")))
    add("wordpress_json_missing_title", "POST", "/purple-fixtures/inventory/wordpress",
        b"{}", "wordpress_json_title", 0)
    add("unsupported_profile", "GET", "/purple-fixtures/inventory/unsupported/value",
        expected_profile="unsupported", expected_bytes=0)
    add("client_profile_spoof", "GET",
        "/purple-fixtures/inventory?" + urlencode({"q": values["plain"]}),
        expected_profile="juice_shop_query", expected_bytes=len(values["plain"].encode("utf-8")),
        headers={"X-Purple-Input-Profile": "vampi_username_path",
                 "X-Purple-Input-Value": "client-supplied"})
    add("out_of_scope_recorder", "GET", "/purple-fixtures/unscoped",
        expected_profile=None, expected_bytes=None)

    app_result = request("GET", "/rest/products/search?" + urlencode({"q": values["plain"]}))
    if app_result["http_status"] != 200 or app_result["backend"] != "juice-shop":
        raise AssertionError("ordinary Juice Shop search did not reach Juice Shop")
    app_result.update({"case": "ordinary_juice_shop_search",
                       "expected_profile": "juice_shop_query",
                       "expected_input_bytes": len(values["plain"].encode("utf-8"))})
    results.append(app_result)

    after = recorder_calls()
    for result in results:
        if result["backend"] == "disposable-recorder" and result["backend_call_count"] != 1:
            raise AssertionError("expected one recorder call for a forwarded request")
    return {"status": "PASS", "scope": "benign profile, fallback, spoof, and backend checks",
            "recorder_calls_before": before["total"], "recorder_calls_after": after["total"],
            "cases": results, "raw_values_written": False}


def positives(mode):
    record = fixture()
    value = record["value"]
    encoded_query = urlencode({"q": value})
    encoded_path = quote(value, safe="")
    before = recorder_calls()
    results = []
    for case, path, expected_model in (
        ("sqli_branch_b", "/purple-fixtures/inventory?" + encoded_query, "B"),
        ("sqli_branch_a", "/purple-fixtures/inventory/path/" + encoded_path, "A"),
    ):
        result = request("GET", path)
        if mode == "active" and result["http_status"] != 403:
            raise AssertionError(f"{case} did not block through the proxy")
        if mode == "monitor" and (result["http_status"] != 200
                                   or result["backend"] != "disposable-recorder"):
            raise AssertionError(f"{case} did not forward in monitor mode")
        result.update({"case": case, "expected_model": expected_model,
                       "fixture_value_sha256": hashlib.sha256(
                           record["value"].encode("utf-8")).hexdigest(),
                       "fixture_bytes": len(record["value"].encode("utf-8"))})
        results.append(result)
        time.sleep(0.15)
    after = recorder_calls()
    for result in results:
        count = after["by_request_id"].get(result["request_id"], 0)
        expected = 0 if mode == "active" else 1
        if count != expected:
            raise AssertionError("recorder count did not match the gate outcome")
        result["recorder_calls"] = count
    return {"status": "PASS", "mode": mode,
            "fixture_value_sha256": hashlib.sha256(record["value"].encode("utf-8")).hexdigest(),
            "fixture_bytes": len(record["value"].encode("utf-8")),
            "recorder_total_before": before["total"],
            "recorder_total_after": after["total"], "branches": results,
            "raw_values_written": False}


if __name__ == "__main__":
    command = sys.argv[1]
    result = profiles() if command == "profiles" else positives(command)
    print(json.dumps(result, sort_keys=True))
