"""Forward one approved SQLi fixture while the finding is monitor-only."""

import hashlib
import json
import sys
from urllib.parse import urlencode

sys.path.insert(0, "/staging")
from run_proxy_checks import fixture, recorder_calls, request

record = fixture()
before = recorder_calls()
result = request(
    "GET",
    "/purple-fixtures/inventory?" + urlencode({"q": record["value"]}),
)
after = recorder_calls()
backend_calls = after["by_request_id"].get(result["request_id"], 0)
passed = (result["http_status"] == 200
          and result["backend"] == "disposable-recorder"
          and backend_calls == 1)
print(json.dumps({
    "status": "PASS" if passed else "FAIL",
    "profile": "juice_shop_query",
    "route": "/purple-fixtures/inventory",
    "model_branch": "B",
    "request_id": result["request_id"],
    "http_status": result["http_status"],
    "backend": result["backend"],
    "recorder_calls": backend_calls,
    "fixture_bytes": len(record["value"].encode("utf-8")),
    "fixture_value_sha256": hashlib.sha256(record["value"].encode("utf-8")).hexdigest(),
    "recorder_total_before": before["total"],
    "recorder_total_after": after["total"],
    "raw_value_written": False,
}, sort_keys=True))
if not passed:
    raise SystemExit(1)
