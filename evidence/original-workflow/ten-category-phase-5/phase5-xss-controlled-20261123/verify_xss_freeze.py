"""Check frozen XSS fixture identity and input shape without scoring it."""

import hashlib
import json
import re
import subprocess
import unicodedata
from collections import Counter
from html import unescape
from pathlib import Path
from urllib.parse import parse_qsl, unquote, urlsplit

ROOT = Path(__file__).resolve().parents[4]
HERE = Path(__file__).resolve().parent
DATA = Path(__import__("os").environ["LOCALAPPDATA"]) / "Temp/phase5-xss-controlled-20261123/xss-final-fixture.json"
SOURCE = DATA.parent / "PayloadsAllTheThings"


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def normalize(value):
    for _ in range(3):
        decoded = unquote(value)
        if decoded == value:
            break
        value = decoded
    return unicodedata.normalize("NFKC", unescape(value)).casefold()


def main():
    manifest_path, freeze_path = HERE / "xss-final-manifest.json", HERE / "xss-final-freeze.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    freeze = json.loads(freeze_path.read_text(encoding="utf-8"))
    audit = json.loads((HERE / "xss-source-audit.json").read_text(encoding="utf-8"))
    raw = json.loads(DATA.read_text(encoding="utf-8"))["rows"]
    revision = subprocess.run(["git", "-C", str(SOURCE), "rev-parse", "HEAD"],
                              check=True, capture_output=True, text=True).stdout.strip()
    contract = json.loads((ROOT / "evidence/phase-3/default/shared/contract.json").read_text(encoding="utf-8"))
    positive_meta = {row["record_id"]: row for row in manifest["positive_rows"]}
    benign_meta = {row["record_id"]: row for row in manifest["benign_rows"]}
    normalized = []
    for row in raw:
        if (row["input_profile"] != "xss_search" or row["method"] != "GET" or row["body"] != ""
                or len(row["target"].encode("utf-8")) > 2048):
            raise ValueError("Frozen input row violates the verified XSS profile")
        parsed = urlsplit(row["target"])
        query = parse_qsl(parsed.query, keep_blank_values=True, strict_parsing=True, max_num_fields=1)
        if parsed.path != "/search" or len(query) != 1 or query[0][0] != "q":
            raise ValueError("Frozen target does not match the verified xss_search route")
        value_hash = hashlib.sha256(normalize(query[0][1]).encode()).hexdigest()
        metadata = positive_meta.get(row["record_id"]) if row["label"] == "xss" else benign_meta.get(row["record_id"])
        if not metadata or metadata["value_sha256"] != value_hash:
            raise ValueError("Manifest does not attest the frozen row")
        normalized.append(normalize(query[0][1]))
    groups = dict(sorted(Counter(row["group"] for row in raw if row["label"] == "xss").items()))
    expected = {
        "source_revision": "08ea40e77db3f42ef8f20c65196f3936a19b6c86",
        "positive_count": 120, "benign_count": 100,
        "positive_groups": {"XSS Injection/1 - XSS Filter Bypass.md": 60,
                            "XSS Injection/2 - XSS Polyglot.md": 20,
                            "XSS Injection/5 - XSS in Angular.md": 40},
        "model_version": contract["model_version"],
        "model_sha256": contract["files"]["shared.joblib"],
        "vectorizer_sha256": contract["files"]["tfidf.joblib"],
        "threshold": contract["thresholds"]["xss"],
    }
    checks = {
        "source_revision_pinned": revision == expected["source_revision"],
        "source_license_hash_matches_audit": sha(SOURCE / "LICENSE") == manifest["license_sha256"],
        "class_counts": Counter(row["label"] for row in raw) == {"xss": 120, "benign": 100},
        "positive_group_counts": groups == expected["positive_groups"],
        "all_rows_attested_and_profile_compatible": len(raw) == 220 and len(set(normalized)) == 220,
        "model_and_threshold_frozen": all(freeze.get(k) == expected[k] for k in
                                            ("model_version", "model_sha256", "vectorizer_sha256", "threshold")),
        "manifest_hash_matches_freeze": freeze["manifest_sha256"] == sha(manifest_path),
        "raw_fixture_hash_matches_freeze": freeze["raw_fixture_sha256"] == sha(DATA),
        "raw_fixture_outside_repository": ROOT not in DATA.resolve().parents,
        "final_scoring_not_started": freeze["scoring_performed"] is False,
        "original_holdouts_and_private_rows_not_opened": freeze["holdouts_or_private_split_rows_opened"] is False,
    }
    result = {"verdict": "PASS_FROZEN_BEFORE_SCORING" if all(checks.values()) else "FAIL",
              "checks": checks, "class_counts": dict(Counter(row["label"] for row in raw)),
              "positive_group_counts": groups, "manifest_sha256": sha(manifest_path),
              "freeze_sha256": sha(freeze_path), "raw_fixture_sha256": sha(DATA),
              "source_audit_privacy_flagged_lines_excluded": audit["audit_counters"].get("privacy_flagged_lines", 0),
              "raw_values_emitted": False, "detector_scoring_performed": False}
    (HERE / "xss-freeze-verification.json").write_text(
        json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2, sort_keys=True))
    if not all(checks.values()):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
