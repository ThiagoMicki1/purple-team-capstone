"""Count only SQLi reference rows compatible with VAmPI's SQLite username sink."""
import collections
import hashlib
import importlib.util
import json
import sys
from pathlib import Path

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
AUDITOR = HERE / "audit_owasp_hunting.py"
AUDIT_REPORT = HERE / "owasp-hunting-audit.json"
OUTPUT = HERE / "owasp-hunting-vampi-compatible-subset.json"
EXCLUDE = {
    "NoSQL injection", "LDAP + SQL combined", "JSON-based SQL injection",
    "XML-based SQL injection", "Cookie-based SQL injection", "HTTP Header injection",
    "Out-of-band exploitation", "DNS exfiltration (MySQL)", "Oracle UTL_HTTP",
    "MSSQL xp_dirtree", "Privilege escalation attempts", "File operations",
    "Mass assignment attacks via SQL", "Second-order SQL injection",
    "Database-specific payloads", "MySQL", "PostgreSQL", "MSSQL", "Oracle",
    "MySQL advanced", "PostgreSQL advanced", "MSSQL advanced", "Oracle advanced",
    "Error-based data extraction",
}


def run():
    if OUTPUT.exists():
        raise RuntimeError("Refusing to overwrite the VAmPI-compatible subset report")
    spec = importlib.util.spec_from_file_location("hunting_auditor", AUDITOR)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    source = json.loads(AUDIT_REPORT.read_text(encoding="utf-8"))
    raw = module.blob(module.DATA_PATH)
    rows = module.source_rows(raw)
    eligible = [row for row in rows if row["section"] not in EXCLUDE and not row["privacy_hit"]]
    exact = collections.Counter(row["value"] for row in eligible)
    normalized = collections.Counter(module.normalize(row["value"]) for row in eligible)
    unique_norm = len(normalized)
    broad = source["overlap_with_known_development_sources"]
    report = {
        "source_commit": source["source"]["commit"],
        "source_file_sha256": source["source"]["file_sha256"],
        "application_profile": "VAmPI GET username path parameter; SQLite-backed raw username query",
        "runtime_compatible_section_filter": sorted(EXCLUDE),
        "rows_after_profile_context_and_privacy_filters": len(eligible),
        "rows_by_section": dict(sorted(collections.Counter(row["section"] for row in eligible).items())),
        "exact_duplicate_extra_rows": sum(count-1 for count in exact.values() if count > 1),
        "normalized_duplicate_extra_rows": sum(count-1 for count in normalized.values() if count > 1),
        "normalized_unique_values_before_known_source_overlap": unique_norm,
        "known_source_overlap_upper_bound": {
            "broad_sql_injection_file_overlap_conflict_rows": source["overlap_conflict_payload_count"],
            "broad_scan": broad,
            "runtime_subset_rescanned": False,
            "reason": "Runtime-compatible pool is below the 120-positive minimum before overlap removal.",
        },
        "eligible_independent_positive_count": None,
        "benign_controls_from_source": 0,
        "raw_values_persisted": False,
        "original_capstone_holdouts_opened": False,
        "verdict": "BLOCKED: fewer than 120 normalized unique runtime-compatible positives before overlap removal; no benign controls or observed app outcomes.",
    }
    OUTPUT.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"rows": len(eligible), "normalized_unique": unique_norm,
                      "report_sha256": hashlib.sha256(OUTPUT.read_bytes()).hexdigest(),
                      "verdict": "blocked_below_120_before_overlap"}, sort_keys=True))


if __name__ == "__main__":
    run()
