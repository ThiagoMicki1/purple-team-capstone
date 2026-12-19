"""Independent integrity check for the frozen Phase 5 evaluation set."""
from collections import Counter
import hashlib
import json
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

ROOT = Path(__file__).parent
DATA = ROOT / "evaluation" / "phase5-sqli-xss-eval-v1.jsonl"
PROVENANCE = ROOT / "evaluation" / "phase5-sqli-xss-eval-v1-provenance.json"
EXPECTED_SHA256 = "486c9ee761ecb171401ead8a07eda5a191e42e585407315bacd28aaea2267c1d"

provenance = json.loads(PROVENANCE.read_text(encoding="utf-8"))
rows = [json.loads(line) for line in DATA.read_text(encoding="utf-8").splitlines()]
assert len(rows) == 440
digest = hashlib.sha256(DATA.read_bytes()).hexdigest()
assert digest == EXPECTED_SHA256 == provenance["evaluation_jsonl_sha256"]

counts = Counter((row["category"], row["label"]) for row in rows)
assert counts == Counter({
    ("sqli", 1): 120, ("sqli", 0): 100,
    ("xss", 1): 120, ("xss", 0): 100,
})
assert all(row["split"] == "eval_only" for row in rows)
assert len({
    (row["category"], row["label"], row["input"]["target"])
    for row in rows
}) == len(rows)

for row in rows:
    request = row["input"]
    target = urlsplit(request["target"])
    expected_route = "/rest/products/search" if row["category"] == "sqli" else "/search"
    assert request["method"] == "GET" and request["body"] == ""
    assert target.path == expected_route
    assert len(request["target"].encode("utf-8")) <= 2048
    query = parse_qs(target.query, keep_blank_values=True).get("q")
    assert query and len(query) == 1
    if row["category"] == "sqli":
        assert len(query[0].encode("utf-16-le")) // 2 <= 200

assert provenance["evaluation_inputs_only"] is True
assert provenance["training_or_threshold_tuning"] is False
assert provenance["application_requests_or_payload_execution"] is False
assert provenance["source_revision"] == "e03a4f6dabc7a30ebd8c52c97d28a154f590a48f"
print(json.dumps({
    "records": len(rows),
    "counts": {f"{category}_label_{label}": count
               for (category, label), count in sorted(counts.items())},
    "unique_inputs": True,
    "routes_methods_bodies_and_bounds": "PASS",
    "eval_only": True,
    "sha256": digest,
    "training_or_tuning": False,
    "requests_or_payload_execution": False,
}, sort_keys=True))