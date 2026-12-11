"""Drive ordinary lab traffic from the checks container without retaining bodies."""

import hashlib
import json
import math
import sys
import time
from contextlib import closing
from http.client import HTTPConnection, HTTPException


ROUTES = ("/", "/api/Products", "/rest/products/search?q=apple",
          "/api/Products/1", "/rest/products/1/reviews")


def request(path, method="GET", body=None, headers=None):
    start = time.perf_counter_ns()
    with closing(HTTPConnection("proxy", 80, timeout=3)) as connection:
        connection.request(method, path, body, headers or {})
        response = connection.getresponse()
        data = response.read()
    elapsed = (time.perf_counter_ns() - start) / 1_000_000
    media = response.headers.get_content_type()
    return elapsed, {
        "status": response.status,
        "media_type": media,
        "nosniff": response.headers.get("X-Content-Type-Options") == "nosniff",
        "response_sha256": hashlib.sha256(data).hexdigest(),
    }


def benchmark():
    deadline = time.monotonic() + 30
    readiness_requests = 0
    while True:
        try:
            readiness_requests += 1
            if request("/")[1]["status"] == 200:
                break
        except (OSError, HTTPException):
            pass
        if time.monotonic() >= deadline:
            raise RuntimeError("Reference app did not become ready")
        time.sleep(.5)
    responses, timings = {}, []
    for index in range(220):
        path = ROUTES[index % len(ROUTES)]
        elapsed, result = request(path)
        if result["status"] != 200 or result != responses.setdefault(path.split("?")[0], result):
            raise AssertionError("Ordinary route responses varied")
        if index >= 20:
            timings.append(elapsed)
    timings.sort()
    return {"readiness_requests": readiness_requests, "warmup": 20, "sample_count": len(timings),
            "p50_ms": timings[math.ceil(.50 * len(timings)) - 1],
            "p95_ms": timings[math.ceil(.95 * len(timings)) - 1],
            "responses": responses}


if __name__ == "__main__":
    mode = sys.argv[1]
    if mode == "benchmark":
        result = benchmark()
    elif mode == "search":
        result = request(ROUTES[2])[1]
    elif mode == "privacy":
        result = request(
            ROUTES[2] + "&purple_canary=QUERY_LAB_MARKER", body="BODY_LAB_MARKER",
            headers={"Authorization": "Bearer AUTH_LAB_MARKER", "Cookie": "lab=COOKIE_LAB_MARKER",
                     "X-Purple-Route": "/api/Products"},
        )[1]
    elif mode == "outside":
        result = {"head": request("/", method="HEAD")[1], "static": request("/favicon.ico")[1],
                  "internal": request("/__purple_ids_score")[1]}
    elif mode == "gate":
        paths = {"inventory": "/purple-fixtures/inventory", "display": "/purple-fixtures/display",
                 "ordinary": "/"}
        result = {name: request(paths[name])[1] for name in sys.argv[2:]}
    else:
        raise ValueError("Unknown verification mode")
    print(json.dumps(result, indent=2))
