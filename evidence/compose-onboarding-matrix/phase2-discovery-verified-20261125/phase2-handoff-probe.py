"""One benign input for the isolated Phase 2 outage and size-boundary checks."""

import http.client
import json
import os
import time
from urllib.parse import urlencode


mode = os.environ["PHASE2_PROBE_MODE"]
expected_http = int(os.environ["PHASE2_EXPECTED_HTTP"])
expected_scorer = os.environ["PHASE2_EXPECTED_SCORER"]
expected_correlation = os.environ["PHASE2_EXPECTED_CORRELATION"] == "true"
body = (urlencode({"q": "x" * 8200}).encode() if mode == "body"
        else urlencode({"q": "ordinary recovery control"}).encode())

result = None
for _ in range(40):
    try:
        connection = http.client.HTTPConnection("purple-proxy", 80, timeout=5)
        connection.request("POST", "/lookup", body,
                           {"Content-Type": "application/x-www-form-urlencoded"})
        response = connection.getresponse()
        response.read()
        result = {
            "mode": mode,
            "http_status": response.status,
            "scorer_status": response.getheader("X-Purple-IDS-Status"),
            "correlated": bool(response.getheader("X-Purple-Correlation-ID")),
            "request_body_bytes": len(body),
            "raw_values_written": False,
        }
        if response.status < 500:
            break
    except OSError:
        pass
    time.sleep(0.25)

assert result is not None, "Proxy did not respond"
print(json.dumps(result, sort_keys=True))
assert result["http_status"] == expected_http
assert result["scorer_status"] == (None if expected_scorer == "none" else expected_scorer)
assert result["correlated"] == expected_correlation
