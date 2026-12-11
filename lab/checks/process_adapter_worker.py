"""Fixed worker for the isolated Phase 3 process-adapter check."""

import json
import sys

CATALOG = {
    "sku-001": {"sku": "sku-001", "available": True},
    "sku-002": {"sku": "sku-002", "available": True},
}

if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] != "lookup" or sys.argv[2] not in CATALOG:
        raise SystemExit(2)
    print(json.dumps(CATALOG[sys.argv[2]], separators=(",", ":")))
