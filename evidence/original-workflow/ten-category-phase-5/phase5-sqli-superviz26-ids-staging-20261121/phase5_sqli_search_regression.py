"""Benign Juice Shop search regression for the parameterized SQLi patch."""

import json
import os
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import urlopen


CASES = (
    ("plain", "Notebook", True),
    ("apostrophe", "O'Brien", True),
    ("escaped_apostrophe", "O''Brien", True),
    ("unicode", "café", True),
    ("cpp_technical", "C++ compiler", True),
    ("http_technical", "HTTP 204 API", True),
    ("truncated_q", "A" * 200 + "tail", True),
    ("empty_q", "", True),
    ("missing_q", None, False),
)


def request(path):
    try:
        with urlopen("http://proxy" + path, timeout=12) as response:
            return response.status, response.read()
    except HTTPError as error:
        return error.code, error.read()


def main():
    for _ in range(180):
        try:
            if request("/")[0] == 200:
                break
        except (OSError, URLError, TimeoutError):
            pass
        time.sleep(0.5)
    else:
        raise AssertionError("Juice Shop readiness timeout")

    status, revision_body = request("/__purple_revision")
    if status != 200:
        raise AssertionError(f"Revision endpoint returned {status}")
    revision = json.loads(revision_body)
    expected_revision = os.environ["PURPLE_TEAM_SOURCE_REVISION"]
    expected_image_id = os.environ["PURPLE_TEAM_APP_IMAGE_ID"]
    if revision.get("source_revision") != expected_revision or revision.get("image_id") != expected_image_id:
        raise AssertionError("Juice Shop revision/image attestation mismatch")

    results = []
    for name, value, include_q in CASES:
        suffix = "?" + urlencode({"q": value}) if include_q else ""
        status, body = request("/rest/products/search" + suffix)
        valid_json = False
        if status == 200:
            try:
                json.loads(body)
                valid_json = True
            except json.JSONDecodeError:
                pass
        results.append({"case": name, "http_status": status,
                        "response_bytes": len(body), "json_response": valid_json,
                        "value_forwarded_by_app": bool(value),
                        "input_chars_sent": len(value) if value is not None else None,
                        "app_value_chars_after_limit": min(len(value), 200) if value is not None else None})
        time.sleep(0.2)

    if any(item["http_status"] != 200 or not item["json_response"] for item in results):
        raise AssertionError("One or more benign product searches failed")
    print(json.dumps({"status": "PASS", "source_revision": expected_revision,
                      "image_id": expected_image_id, "cases": results}, sort_keys=True))


if __name__ == "__main__":
    main()
