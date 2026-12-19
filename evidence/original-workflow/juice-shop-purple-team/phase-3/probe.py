"""Make one inert request through the isolated in-network proxy client."""

import http.client
import json
import sys
import time
from urllib.parse import urlencode


SCENARIOS = {
    "root": ("GET", "/", None, 200),
    "login-gate": ("POST", "/rest/user/login", {"email": "phase3-invalid@example.invalid",
                                                  "password": "not-a-real-password"}, 403),
    "login-ids": ("POST", "/rest/user/login", {"email": "phase3-invalid@example.invalid",
                                                 "password": "not-a-real-password"}, 401),
    "search-gate": ("GET", "/rest/products/search?" + urlencode({"q": "orange"}), None, 403),
    "search-open": ("GET", "/rest/products/search?" + urlencode({"q": "orange"}), None, 200),
}


def main(scenario):
    method, path, value, expected = SCENARIOS[scenario]
    body = json.dumps(value).encode() if value is not None else None
    headers = {"Content-Type": "application/json"} if body is not None else {}
    status = None
    for attempt in range(20):
        connection = http.client.HTTPConnection("purple-proxy", 80, timeout=3)
        try:
            connection.request(method, path, body=body, headers=headers)
            response = connection.getresponse()
            status = response.status
            response.read()
            if status not in (502, 503, 504):
                break
        except (OSError, http.client.HTTPException):
            status = None
        finally:
            connection.close()
        time.sleep(1)
    result = {"scenario": scenario, "method": method, "path": path,
              "expected_http": expected, "actual_http": status, "passed": status == expected}
    print(json.dumps(result, sort_keys=True))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    if len(sys.argv) != 2 or sys.argv[1] not in SCENARIOS:
        sys.exit("Use root, login-gate, login-ids, search-gate, or search-open")
    sys.exit(main(sys.argv[1]))
