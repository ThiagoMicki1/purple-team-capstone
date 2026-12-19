"""Score only existing inert fixtures and fixed Juice Shop read routes."""

import json
import sys

sys.path.insert(0, "/protection")
from runtime import load_detector


FIXTURES = {
    "ordinary_read": {"method": "GET", "target": "/products?q=orange", "body": ""},
    "ordinary_note": {"method": "POST", "target": "/notes", "body": "Pear & Plum"},
    "juice_catalog": {"method": "GET", "target": "/api/Products", "body": ""},
    "juice_search": {"method": "GET", "target": "/rest/products/search", "body": ""},
}


detector, frozen = load_detector()
print(json.dumps({
    "model_version": detector.contract["model_version"],
    "thresholds": detector.contract["thresholds"],
    "frozen_manifest_sha256": frozen["contract_sha256"],
    "fixtures": {
        name: {"input": request, "decision": detector.score(request)}
        for name, request in FIXTURES.items()
    },
}, sort_keys=True))
