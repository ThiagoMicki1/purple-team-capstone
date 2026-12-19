import hashlib, json, runpy, sys, time
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import urlopen

MODE = sys.argv[1]
if MODE not in ("active", "monitor"):
    raise SystemExit("usage: run_xss_gate_checks.py active|monitor")
namespace = runpy.run_path("/staging/xss-lab-fixtures.py", run_name="purple_xss_fixture_import")
controls = dict(namespace["BENIGN_CONTROLS"])
value = controls["escaped_script_code_example"]
value_bytes = value.encode("utf-8")
value_hash = hashlib.sha256(value_bytes).hexdigest()
if value_hash != "53306dd13d129d9ec5f5a9bde9b53eceffa37ca2161d33c55fdd24c837cb0099":
    raise SystemExit("selected harmless fixture identity mismatch")

def calls():
    with urlopen("http://fixture-release:8000/__calls", timeout=5) as response:
        return json.loads(response.read())

before = calls()
url = "http://purple-proxy/purple-fixtures/display?" + urlencode({"q": value})
try:
    with urlopen(url, timeout=10) as response:
        status, headers, body = response.status, response.headers, response.read()
except HTTPError as error:
    status, headers, body = error.code, error.headers, error.read()
except (OSError, URLError, TimeoutError) as error:
    raise SystemExit("local XSS lab proxy request failed") from error
request_id = headers.get("X-Purple-Request-ID")
if not request_id:
    raise SystemExit("proxy correlation ID missing")
try:
    result = json.loads(body) if body else None
except (json.JSONDecodeError, UnicodeDecodeError):
    result = None
backend = result.get("backend") if isinstance(result, dict) else None
if status == 200 and backend is None and result is not None:
    backend = "juice-shop"
after = calls()
count = after["by_request_id"].get(request_id, 0)
if MODE == "active":
    passed = status == 403 and count == 0
else:
    passed = status == 200 and backend == "disposable-recorder" and count == 1
record = {"status": "PASS" if passed else "FAIL", "mode": MODE,
          "fixture_label": "harmless escaped-script technical-text control (known false alert)",
          "fixture_value_sha256": value_hash, "fixture_bytes": len(value_bytes),
          "request_id": request_id, "http_status": status, "backend": backend,
          "recorder_calls": count, "recorder_total_before": before["total"],
          "recorder_total_after": after["total"], "raw_value_written": False,
          "model_version": "p5-xss-decoded-q-char-v1-20261124",
          "model_fingerprint": "86664e7f60734b0d4e4bb1084ad9b7c8242bacc68c995f684febb399c3bedff5",
          "threshold": 0.7574261506846934}
print(json.dumps(record, sort_keys=True))
if not passed: raise SystemExit(1)
