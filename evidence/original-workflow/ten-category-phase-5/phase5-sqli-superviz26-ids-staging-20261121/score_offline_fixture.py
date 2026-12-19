"""Send an approved offline SQLi value only to the isolated IDS scorer."""

import hashlib
import hmac
import json
import os
import sys
import urllib.request
import uuid
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlencode


def main():
    fixture_path = Path(sys.argv[1])
    value = json.loads(fixture_path.read_text(encoding="utf-8"))["value"]
    target = "/rest/products/search?" + urlencode({"q": value})
    body = json.dumps({
        "app_id": "capstone-juice-shop",
        "environment": "isolated-lab",
        "input_profile": "sqli_search",
        "correlation_id": uuid.uuid4().hex,
        "target": target,
        "source_revision": os.environ["PURPLE_TEAM_SOURCE_REVISION"],
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }, separators=(",", ":")).encode("utf-8")
    secret = os.environ["PURPLE_TEAM_APP_EVENT_SECRET"].encode("utf-8")
    if len(target.encode("utf-8")) > 2048 or len(body) > 4096 or len(secret) < 32:
        raise ValueError("Fixture does not fit the approved scorer input contract")
    signature = hmac.new(secret, body, hashlib.sha256).hexdigest()
    request = urllib.request.Request(
        "http://127.0.0.1:9000/score-input", body,
        {"X-Purple-Signature": signature}, method="POST")
    with urllib.request.urlopen(request, timeout=10) as response:
        if response.status != 204:
            raise RuntimeError(f"IDS scorer returned HTTP {response.status}")
    print(json.dumps({
        "status": "PASS", "correlation_id": json.loads(body)["correlation_id"],
        "fixture_sha256": hashlib.sha256(value.encode("utf-8")).hexdigest(),
        "fixture_bytes": len(value.encode("utf-8")), "target_bytes": len(target.encode("utf-8")),
        "destination": "isolated IDS scorer only; not Juice Shop",
    }, sort_keys=True))


if __name__ == "__main__":
    main()
