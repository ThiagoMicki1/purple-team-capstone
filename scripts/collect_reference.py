"""Capture eligible ordinary localhost requests without storing responses."""

import hashlib
import http.client
import json
import secrets
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlencode


def get(session, target, content_type):
    session.request("GET", target)
    res = session.getresponse()
    if res.status != 200 or not res.getheader("Content-Type", "").startswith(content_type):
        raise RuntimeError(f"Unexpected reference response: HTTP {res.status}")
    return res.read()


def collect(output):
    seed = secrets.SystemRandom()
    rows = []
    counts = Counter()
    for _ in range(24):
        session_id = secrets.token_hex(16)
        session = http.client.HTTPConnection("127.0.0.1", 8080, timeout=10)
        try:
            get(session, "/", "text/html")
            catalog = json.loads(get(session, "/api/Products", "application/json"))["data"]
            product_id = int(seed.choice(catalog)["id"])
            query = urlencode({"q": seed.choice(("apple", "juice", "orange", "lemon"))})
            checks = {
                "storefront": "/",
                "catalog": "/api/Products",
                "search": f"/rest/products/search?{query}",
                "product_detail": f"/api/Products/{product_id}",
                "product_reviews": f"/rest/products/{product_id}/reviews",
            }
            for flow, target in checks.items():
                if flow not in ("storefront", "catalog"):
                    get(session, target, "application/json")
                counts[flow] += 1
                rows.append({
                    "group": session_id, "flow": flow, "method": "GET",
                    "target": target, "body": "", "label": "benign",
                })
        finally:
            session.close()
    groups = len({row["group"] for row in rows})
    assert len(rows) >= 100 and len(counts) >= 5 and groups == 24
    result = {
        "captured_utc": datetime.now(timezone.utc).isoformat(),
        "revision": "36870cbbdfe7864698e1adf644c7bf772f67ebb7",
        "image": "sha256:547bd3fef4a6d7e25e131da68f454e6dc4a59d281f8793df6853e6796c9bbf58",
        "rows": rows,
    }
    data = (json.dumps(result, sort_keys=True) + "\n").encode()
    with output.open("xb") as f:
        f.write(data)
    print(json.dumps({
        "count": len(rows), "groups": groups, "flows": counts,
        "captured_utc": result["captured_utc"], "image": result["image"],
        "revision": result["revision"], "sha256": hashlib.sha256(data).hexdigest(),
        "custody": "staged",
    }, indent=2))


if __name__ == "__main__":
    collect(Path(sys.argv[1]))
