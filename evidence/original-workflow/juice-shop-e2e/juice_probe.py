"""Probe ordinary Juice Shop routes through the isolated proxy."""

import hashlib
import http.client
import json
import sys
import time
from contextlib import closing


def fetch(path):
    with closing(http.client.HTTPConnection("proxy", 80, timeout=5)) as connection:
        connection.request("GET", path)
        response = connection.getresponse()
        body = response.read()
        return {"status": response.status, "media_type": response.headers.get_content_type(),
                "response_sha256": hashlib.sha256(body).hexdigest()}


def main(stage, model_expected=None):
    deadline = time.monotonic() + 60
    while True:
        try:
            if fetch("/")["status"] == 200:
                break
        except (OSError, http.client.HTTPException):
            pass
        if time.monotonic() >= deadline:
            raise RuntimeError("Juice Shop did not become ready through the proxy")
        time.sleep(1)
    result = {"storefront": fetch("/"), "catalog": fetch("/api/Products"),
              "search": fetch("/rest/products/search?q=apple")}
    expected = {"baseline": (200, 200, 200), "wrong-image": (200, 200, 200),
                "model-forwarded": (200, 200, 200), "sqli-gated": (200, 403, 200),
                "both-gated": (200, 403, 403),
                "sql-retired": (200, 200, 403), "ids-failure": (200, 200, 503),
                "rollback": (200, 403, 403), "rollback-benign": (200, 200, 200)}.get(stage)
    if stage == "model-decision":
        if not model_expected:
            raise ValueError("model-decision requires comma-separated expected statuses")
        expected = tuple(map(int, model_expected.split(",")))
    if expected is None:
        raise ValueError(f"Unknown or incomplete probe stage: {stage}")
    actual = tuple(result[name]["status"] for name in ("storefront", "catalog", "search"))
    if actual != expected:
        raise AssertionError(json.dumps({"stage": stage, "expected": expected, "actual": actual}))
    print(json.dumps({"stage": stage, "expected_statuses": expected, "actual": result}, indent=2))


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else None)
