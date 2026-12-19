import json
import time
import urllib.error
import urllib.request


for attempt in range(1, 61):
    try:
        with urllib.request.urlopen("http://proxy/", timeout=2) as response:
            if response.status == 200:
                break
    except (urllib.error.URLError, TimeoutError):
        pass
    time.sleep(0.5)
else:
    raise SystemExit("Juice Shop readiness timeout")

url = "http://proxy/rest/products/search?q=Notebook"
request = urllib.request.Request(url, headers={"User-Agent": "phase5-inert-check"})
try:
    with urllib.request.urlopen(request, timeout=8) as response:
        status = response.status
        body_bytes = len(response.read())
except urllib.error.HTTPError as error:
    status = error.code
    body_bytes = len(error.read())
time.sleep(0.5)
if status != 200:
    raise SystemExit(f"ordinary request failed with status {status}")
print(json.dumps({"case": "ordinary_search_with_inert_detector", "http_status": status,
                  "response_bytes": body_bytes, "readiness_attempts": attempt}))
