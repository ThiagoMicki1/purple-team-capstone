"""Audit a pinned open SQLi payload source without writing raw records."""
import collections
import hashlib
import importlib.util
import json
import os
import re
import subprocess
import sys
import unicodedata
from pathlib import Path

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
TEMP_REPO = Path(os.environ["TEMP"]) / "capstone-owasp-hunting-v1.0.2"
COMMIT = "584cde3844d341e73cb7387e0eba73275d15d6d1"
DATA_PATH = "SQL-Injection/sql-injection-payloads.txt"
OUTPUT = HERE / "owasp-hunting-audit.json"
EXCLUDE_SECTIONS = {
    "NoSQL injection", "LDAP + SQL combined", "JSON-based SQL injection",
    "XML-based SQL injection", "Cookie-based SQL injection", "HTTP Header injection",
    "Out-of-band exploitation", "Privilege escalation attempts", "File operations",
    "Mass assignment attacks via SQL",
}
EMAIL = re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.I)
PHONE = re.compile(r"\b(?:\+?\d[\d\s().-]{7,}\d)\b")
IP = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
SECRET = re.compile(r"(?i)\b(password|passwd|secret|token|api[_-]?key)\s*[:=]")


def blob(path):
    return subprocess.check_output(["git", "-C", str(TEMP_REPO), "show", f"{COMMIT}:{path}"])


def normalize(value):
    value = unicodedata.normalize("NFKC", value).casefold().strip()
    return re.sub(r"[^a-z0-9]+", "", value)


def source_rows(raw):
    section = "unsectioned"
    rows = []
    for line in raw.decode("utf-8").splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith("#"):
            heading = stripped.lstrip("#").strip()
            if heading:
                section = heading
            continue
        rows.append({"source_index": len(rows), "section": section,
                     "value": stripped, "privacy_hit": bool(
                         EMAIL.search(stripped) or PHONE.search(stripped) or IP.search(stripped) or
                         SECRET.search(stripped))})
    return rows


def overlap_audit(rows):
    path = ROOT / "evidence/original-workflow/ten-category-phase-5/phase5-sqli-open-synthetic-vampi-20261122/evaluate_synthetic_reserve.py"
    spec = importlib.util.spec_from_file_location("previous_reserve_auditor", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    compare_rows = [{"sample_id": f"owasp-{i:04d}", "value": row["value"]}
                    for i, row in enumerate(rows)]
    counts, conflicts = module.overlap_audit(compare_rows)
    return counts, sorted(conflicts)


def run():
    if OUTPUT.exists():
        raise RuntimeError("Refusing to overwrite the existing source audit")
    if not TEMP_REPO.is_dir() or subprocess.check_output(
            ["git", "-C", str(TEMP_REPO), "rev-parse", "HEAD"], text=True).strip() != COMMIT:
        raise RuntimeError("Pinned OWASP Hunting checkout missing or revision mismatch")
    license_bytes = blob("LICENSE")
    data_bytes = blob(DATA_PATH)
    license_text = license_bytes.decode("utf-8", errors="replace")
    if "MIT License" not in license_text:
        raise RuntimeError("Pinned source license does not declare MIT")
    rows = source_rows(data_bytes)
    privacy_hits = [row for row in rows if row["privacy_hit"]]
    accepted = [row for row in rows if row["section"] not in EXCLUDE_SECTIONS and not row["privacy_hit"]]
    exact_counts = collections.Counter(row["value"] for row in accepted)
    near_counts = collections.Counter(normalize(row["value"]) for row in accepted)
    sections = collections.Counter(row["section"] for row in rows)
    accepted_sections = collections.Counter(row["section"] for row in accepted)
    overlap, conflicts = overlap_audit(accepted)
    report = {
        "source": {
            "repository": "OWASP/OWASP-Hunting",
            "release": "v1.0.2",
            "commit": COMMIT,
            "file": DATA_PATH,
            "license": "MIT",
            "license_sha256": hashlib.sha256(license_bytes).hexdigest(),
            "file_sha256": hashlib.sha256(data_bytes).hexdigest(),
        },
        "labels": {
            "meaning": "payload list section membership indicates SQLi test intent; it is not an observed app outcome",
            "rows_total": len(rows),
            "rows_after_context_and_privacy_exclusions": len(accepted),
            "privacy_pattern_hits_excluded": len(privacy_hits),
            "excluded_context_sections": sorted(EXCLUDE_SECTIONS),
            "rows_by_section": dict(sorted(sections.items())),
            "eligible_rows_by_section": dict(sorted(accepted_sections.items())),
        },
        "duplicates": {
            "exact_duplicate_groups": sum(count > 1 for count in exact_counts.values()),
            "exact_duplicate_extra_rows": sum(count-1 for count in exact_counts.values() if count > 1),
            "normalized_duplicate_groups": sum(count > 1 for count in near_counts.values()),
            "normalized_duplicate_extra_rows": sum(count-1 for count in near_counts.values() if count > 1),
            "normalized_unique_rows": len(near_counts),
        },
        "overlap_with_known_development_sources": overlap,
        "overlap_conflict_payload_count": len(conflicts),
        "profile": {
            "app": "VAmPI synthetic input profile",
            "input": "decoded username path value from GET /users/v1/{username}",
            "app_commit": "f16052dce83f05847133ec98f01c5193a41de7d8",
            "runtime_adapter_verified": False,
            "privacy": "Public payload reference list; no personal input values; local privacy-pattern screen applied.",
        },
        "limitations": [
            "Rows are curated payloads, not captured requests or app-attributed outcomes.",
            "Database-specific and context-specific sections were excluded; remaining syntax is not confirmed to exploit VAmPI's SQLite-backed route.",
            "No benign controls are provided by this source; candidate reserve controls must be separately synthesized and grouped.",
            "The held-out app profile is a synthetic mapping; no VAmPI-to-IDS adapter is installed or verified.",
            "Original capstone holdouts were not opened.",
        ],
        "raw_values_persisted": False,
        "original_capstone_holdouts_opened": False,
    }
    OUTPUT.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"audit_saved": True, "total": len(rows), "eligible": len(accepted),
                      "privacy_hits": len(privacy_hits), "overlap_conflicts": len(conflicts),
                      "audit_sha256": hashlib.sha256(OUTPUT.read_bytes()).hexdigest()}, sort_keys=True))


if __name__ == "__main__":
    run()
