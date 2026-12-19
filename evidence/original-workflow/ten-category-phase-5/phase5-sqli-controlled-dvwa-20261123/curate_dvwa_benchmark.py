#!/usr/bin/env python3
"""Curate a redacted, deterministic DVWA SQLi benchmark from public logs.

Raw SQLi values are written only to a caller-selected LocalAppData Temp file
for offline scoring. Reports and manifests contain hashes and review metadata.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import os
import re
import sys
import unicodedata
import zipfile
from collections import Counter, defaultdict
from pathlib import Path
from urllib.parse import quote_plus


ROOT = Path(__file__).resolve().parents[4]
EVIDENCE = Path(__file__).resolve().parent
AUDIT_DIR = ROOT / "evidence/original-workflow/ten-category-phase-5/phase5-sqli-independent-evaluation-20261123"
AUDIT_SCRIPT_DIR = AUDIT_DIR
VALUE_DEV = ROOT / "evidence/original-workflow/ten-category-phase-5/phase5-sqli-value-dev-20261120"
SYNTH_DEV = ROOT / "evidence/original-workflow/ten-category-phase-5/phase5-sqli-synthetic-dev-20261121"
SUPER_VIZ_DOMAINS = {
    "superviz26-full/OurAirports.csv",
    "superviz26-full/sakila.csv",
    "superviz26-full/OHR.csv",
}
SUPER_VIZ_SHA256 = "9f19d1bb675a81d3baacc66f7d783c00f626cd5ad2297b049cfefe93ce2a6cc5"
SUPER_VIZ_MD5 = "9fd0668bd5c229b1e63771d9d50972bd"
SUPER_VIZ_SIZE = 2378510564
SEED = "phase5-controlled-dvwa-sqli-v1"
FAMILY = {"B": "boolean_blind", "E": "error_based", "Q": "inline_query",
          "T": "time_blind", "U": "union_query"}
TARGET_FAMILIES = ("boolean_blind", "error_based", "inline_query", "union_query")
PER_FAMILY = 30
PRIVACY = (
    re.compile(r"(?i)[\w.+-]+@[\w.-]+\.[a-z]{2,}"),
    re.compile(r"\b[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"(?i)(?:password|passwd|token|authorization|sessionid)="),
)


def sha_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def sha_text(value: str) -> str:
    return sha_bytes(value.encode("utf-8", "replace"))


def file_hash(path: Path, algorithm: str = "sha256") -> str:
    digest = hashlib.new(algorithm)
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def cap_utf8(value: str, limit: int = 2048) -> str:
    return value.encode("utf-8", "replace")[:limit].decode("utf-8", "ignore")


def js_200(value: str) -> str:
    return value.encode("utf-16-le", "surrogatepass")[:400].decode(
        "utf-16-le", "surrogatepass")


def near_key(value: str) -> str:
    normalized = unicodedata.normalize("NFKC", value).casefold()
    normalized = re.sub(r"[^a-z0-9]+", "", normalized)
    return normalized or "\0" + value


def template_key(value: str) -> str:
    normalized = value.casefold()
    normalized = re.sub(r"'(?:''|[^'])*'|\"(?:\"\"|[^\"])*\"", "<literal>", normalized)
    normalized = re.sub(r"\b\d+\b", "<number>", normalized)
    return re.sub(r"\s+", " ", normalized).strip()


def review_rule(family: str, value: str) -> str | None:
    """Accept only values with recognizable SQLi syntax, not campaign label alone."""
    text = value.casefold()
    if family == "union_query" and re.search(r"\bunion\b\s+(?:all\s+)?\bselect\b", text):
        return "union-plus-select"
    if family == "time_blind" and re.search(
            r"\b(?:sleep|benchmark|pg_sleep|waitfor|dbms_pipe\.)\b\s*\(?", text):
        return "time-delay-function"
    if family == "error_based" and re.search(
            r"\b(?:extractvalue|updatexml|floor|geometrycollection|multipoint|exp)\s*\(", text):
        return "database-error-function"
    if family == "inline_query" and (
            re.search(r"\b(?:select|insert|update|delete)\b", text)
            or re.search(r"\b(?:and|or|xor)\b\s*\(?\s*\d+\s*(?:=|<|>)", text)):
        return "inline-sql-expression"
    if family == "boolean_blind" and (
            re.search(r"\b(?:and|or|xor)\b", text)
            and re.search(r"(?:=|<|>)|\b(?:ascii|substr|substring|mid|length|if|case)\s*\(", text)):
        return "boolean-condition"
    return None


def privacy_flag(value: str) -> bool:
    return any(pattern.search(value) for pattern in PRIVACY)


def superviz_development_overlap(archive: Path, candidate_values: list[str]) -> dict:
    if archive.stat().st_size != SUPER_VIZ_SIZE or file_hash(archive, "md5") != SUPER_VIZ_MD5:
        raise ValueError("Pinned public Superviz archive size or MD5 mismatch")
    if file_hash(archive) != SUPER_VIZ_SHA256:
        raise ValueError("Pinned public Superviz archive SHA-256 mismatch")

    exact = {sha_text(value): set() for value in candidate_values}
    near = {near_key(value): set() for value in candidate_values}
    rows_scanned = 0
    with zipfile.ZipFile(archive) as source:
        for member in sorted(SUPER_VIZ_DOMAINS):
            with source.open(member) as raw:
                text = io.TextIOWrapper(raw, encoding="utf-8", newline="")
                reader = csv.DictReader(text)
                if not reader.fieldnames or not {"label", "user_inputs"}.issubset(reader.fieldnames):
                    raise ValueError("Public Superviz training member schema mismatch")
                for row_number, row in enumerate(reader, 2):
                    rows_scanned += 1
                    raw_value = row.get("user_inputs", "")
                    if not raw_value:
                        continue
                    dev_value = cap_utf8(js_200(raw_value))
                    exact_key_value = sha_text(dev_value)
                    near_key_value = near_key(dev_value)
                    if exact_key_value in exact:
                        exact[exact_key_value].add(member)
                    if near_key_value in near:
                        near[near_key_value].add(member)
    return {
        "archive_sha256": SUPER_VIZ_SHA256,
        "archive_md5": SUPER_VIZ_MD5,
        "training_and_calibration_domain_members_scanned": sorted(SUPER_VIZ_DOMAINS),
        "held_out_AdventureWorks_member_opened": False,
        "rows_scanned": rows_scanned,
        "matched_exact_value_hashes": sorted(key for key, members in exact.items() if members),
        "matched_near_value_keys": sorted(key for key, members in near.items() if members),
        "exact_match_count": sum(bool(members) for members in exact.values()),
        "near_match_count": sum(bool(members) for members in near.values()),
        "raw_values_serialized": False,
    }


def load_development_values() -> tuple[set[str], dict]:
    sys.path.insert(0, str(VALUE_DEV))
    sys.path.insert(0, str(SYNTH_DEV))
    import run_sqli_synthetic_comparison as synthetic  # noqa: PLC0415

    dev = synthetic.load_development()  # only named train/validation exports
    values = {cap_utf8(value) for value in dev["base_x"] if value}
    for row, value in dev["train_pairs"] + dev["validation_pairs"]:
        if value:
            values.add(cap_utf8(value))
    for split in ("train", "calibration", "evaluation"):
        values.update(cap_utf8(row["value"]) for row in dev["synthetic"][split] if row["value"])
    summary = {
        "named_train_export_sha256": dev["train_hash"],
        "named_validation_export_sha256": dev["validation_hash"],
        "distinct_exact_input_values": len({sha_text(value) for value in values}),
        "original_capstone_holdouts_opened": False,
        "private_split_artifacts_opened": False,
    }
    return values, summary


def candidates_from_archive(archive: Path) -> tuple[list[dict], dict]:
    sys.path.insert(0, str(AUDIT_SCRIPT_DIR))
    import audit_dvwa_public_dataset as audit  # noqa: PLC0415

    items: list[dict] = []
    counts = Counter()
    member_counts = Counter()
    wrong_route_by_family = Counter()
    with zipfile.ZipFile(archive) as outer:
        members = [item for item in outer.infolist() if item.filename.lower().endswith(".zip")]
        for member in sorted(members, key=lambda item: item.filename):
            code_match = re.search(r"_(?:blind|dump)_([BEQSTU])\.zip$", member.filename, re.I)
            code = code_match.group(1).upper() if code_match else ""
            family = FAMILY.get(code)
            if not family:
                continue
            nested_blob = outer.read(member)
            with zipfile.ZipFile(io.BytesIO(nested_blob)) as nested:
                access_name = next((item.filename for item in nested.infolist()
                                    if Path(item.filename).name == "access.log"), None)
                if not access_name:
                    raise ValueError("SQLMap campaign archive has no access log")
                with nested.open(access_name) as log:
                    for line_number, line in enumerate(log, 1):
                        parsed = audit.parse_access_line(line)
                        if not parsed:
                            counts["unparseable_log_lines"] += 1
                            continue
                        _host, method, target, path, status, values, keys, _pairs = parsed
                        counts["campaign_rows"] += 1
                        if not path.casefold().rstrip("/").endswith("/vulnerabilities/sqli"):
                            counts["excluded_wrong_route"] += 1
                            wrong_route_by_family[family] += 1
                            continue
                        if method != "GET":
                            counts["excluded_non_get"] += 1
                            continue
                        if keys.count("id") != 1 or len(values) != 1:
                            counts["excluded_missing_or_ambiguous_id"] += 1
                            continue
                        value = cap_utf8(values[0])
                        if not value:
                            counts["excluded_empty_id"] += 1
                            continue
                        if len(values[0].encode("utf-8", "replace")) > 2048:
                            counts["excluded_over_cap"] += 1
                            continue
                        if privacy_flag(value):
                            counts["excluded_privacy_pattern"] += 1
                            continue
                        rule = review_rule(family, value)
                        if not rule:
                            counts["excluded_campaign_only_or_ambiguous_label"] += 1
                            continue
                        counts["individually_reviewed_sqli_syntax"] += 1
                        member_counts[member.filename] += 1
                        items.append({
                            "value": value,
                            "family": family,
                            "rule": rule,
                            "source_member": Path(member.filename).name,
                            "line_number": line_number,
                            "http_status": status,
                            "value_sha256": sha_text(value),
                            "template_group_sha256": sha_text(template_key(value)),
                            "near_key": near_key(value),
                        })
    return items, {
        "campaign_row_counts": dict(sorted(counts.items())),
        "reviewed_candidate_counts_by_archive_member": dict(sorted(member_counts.items())),
        "excluded_wrong_route_rows_by_technique_family": dict(sorted(wrong_route_by_family.items())),
    }


def self_test() -> None:
    assert review_rule("boolean_blind", "1 OR 2=2") == "boolean-condition"
    assert review_rule("union_query", "1 UNION SELECT 2") == "union-plus-select"
    assert review_rule("time_blind", "1 AND SLEEP(1)") == "time-delay-function"
    assert review_rule("error_based", "EXTRACTVALUE(1,2)") == "database-error-function"
    assert review_rule("inline_query", "1; SELECT 1") == "inline-sql-expression"
    assert review_rule("boolean_blind", "42") is None
    assert review_rule("boolean_blind", "ordinary product id") is None
    assert cap_utf8("é" * 1100).encode("utf-8") == ("é" * 1100).encode("utf-8")[:2048].decode(
        "utf-8", "ignore").encode("utf-8")
    assert template_key("SELECT 'a' WHERE id=12") == template_key("select 'b' where id=19")


def curate(archive_dir: Path, raw_out: Path, manifest_out: Path, audit_out: Path) -> dict:
    archive_dir = archive_dir.resolve()
    sqlmap_path = archive_dir / "sqlmap.zip"
    audit_path = AUDIT_DIR / "dvwa-public-source-audit.json"
    if not sqlmap_path.is_file() or not audit_path.is_file():
        raise FileNotFoundError("Expected audited public SQLMap archive and source audit")
    for output in (raw_out, manifest_out, audit_out):
        if output.exists():
            raise FileExistsError(f"Refusing to overwrite existing output: {output.name}")

    audit = json.loads(audit_path.read_text(encoding="utf-8"))
    source = audit["source"]
    if file_hash(sqlmap_path) != source["sqlmap_archive_sha256"]:
        raise ValueError("Audited public SQLMap archive checksum mismatch")

    dev_values, dev_summary = load_development_values()
    dev_exact = {sha_text(value) for value in dev_values}
    dev_near = {near_key(value) for value in dev_values}
    candidates, candidate_summary = candidates_from_archive(sqlmap_path)
    candidate_values = sorted({item["value"] for item in candidates})
    superviz_path = Path(os.environ["LOCALAPPDATA"]) / "Temp" / "capstone-superviz26-v2-21068333.zip"
    superviz = superviz_development_overlap(superviz_path, candidate_values)
    superviz_exact = set(superviz["matched_exact_value_hashes"])
    superviz_near = set(superviz["matched_near_value_keys"])

    overlap_excluded = Counter()
    eligible = []
    for item in candidates:
        if item["value_sha256"] in dev_exact:
            overlap_excluded["mendeley_or_synthetic_dev_exact"] += 1
            continue
        if item["near_key"] in dev_near:
            overlap_excluded["mendeley_or_synthetic_dev_near"] += 1
            continue
        if item["value_sha256"] in superviz_exact:
            overlap_excluded["superviz_training_source_exact"] += 1
            continue
        if item["near_key"] in superviz_near:
            overlap_excluded["superviz_training_source_near"] += 1
            continue
        eligible.append(item)

    chosen: list[dict] = []
    used_exact: set[str] = set()
    used_template_counts: Counter[str] = Counter()
    availability = Counter(item["family"] for item in eligible)
    selected_by_family = Counter()
    for family in TARGET_FAMILIES:
        rows = [item for item in eligible if item["family"] == family]
        rows.sort(key=lambda item: sha_text(
            f"{SEED}|{family}|{item['source_member']}|{item['line_number']}|{item['value_sha256']}"))
        family_rows = 0
        for item in rows:
            if item["value_sha256"] in used_exact:
                overlap_excluded["within_benchmark_exact_duplicate"] += 1
                continue
            if used_template_counts[item["template_group_sha256"]] >= 5:
                overlap_excluded["within_benchmark_template_cap"] += 1
                continue
            chosen.append(item)
            used_exact.add(item["value_sha256"])
            used_template_counts[item["template_group_sha256"]] += 1
            family_rows += 1
            selected_by_family[family] += 1
            if family_rows == PER_FAMILY:
                break
        if family_rows != PER_FAMILY:
            diagnostic_path = EVIDENCE / f"dvwa-curation-diagnostic-{family}.json"
            if diagnostic_path.exists():
                raise FileExistsError("Curator diagnostic already exists; refusing overwrite")
            diagnostic = {
                "status": "BLOCKED_BEFORE_SCORING",
                "failure": f"Insufficient distinct reviewed rows for {family}: {family_rows}/{PER_FAMILY}",
                "candidate_counts_by_family": dict(sorted(Counter(item["family"] for item in candidates).items())),
                "eligible_counts_after_overlap_exclusions": dict(sorted(availability.items())),
                "selected_counts_at_failure": dict(sorted(selected_by_family.items())),
                "overlap_exclusions": dict(sorted(overlap_excluded.items())),
                "source_archive_sha256": source["sqlmap_archive_sha256"],
                "superviz_development_overlap_audit": {
                    key: value for key, value in superviz.items()
                    if key not in ("matched_exact_value_hashes", "matched_near_value_keys")
                },
                "raw_values_serialized": False,
                "scoring_performed": False,
            }
            diagnostic_path.write_text(json.dumps(diagnostic, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            raise ValueError(diagnostic["failure"])

    if len(chosen) != 120:
        raise AssertionError("Controlled positive allocation did not produce 120 rows")

    raw_rows = []
    manifest_rows = []
    for index, item in enumerate(sorted(chosen, key=lambda row: (row["family"], row["value_sha256"])), 1):
        record_id = f"P{index:03d}"
        target = "/vulnerabilities/sqli/"
        raw_rows.append({"record_id": record_id, "label": "sqli", "group": item["family"],
                         "input_profile": "dvwa_sqli_query_id", "method": "GET", "target": target,
                         "body": "", "raw_input": quote_plus(item["value"], safe="")})
        manifest_rows.append({
            "record_id": record_id, "label": "sqli", "group": item["family"],
            "source_member": item["source_member"], "source_line_number": item["line_number"],
            "http_status_in_source_log": item["http_status"],
            "input_profile": "dvwa_sqli_query_id", "field": "query.id",
            "decoded_value_sha256": item["value_sha256"],
            "decoded_value_utf8_bytes": len(item["value"].encode("utf-8")),
            "review_rule": item["rule"], "template_group_sha256": item["template_group_sha256"],
            "individual_review": "accepted: campaign technique plus matching SQL syntax; attack intent only, not exploit success",
            "privacy_pattern_screen": "no flagged pattern in selected id value",
        })

    benign_records = []
    for number in range(1, 101):
        record_id = f"N{number:03d}"
        value = str(number)
        target = "/vulnerabilities/sqli/"
        benign_records.append({"record_id": record_id, "label": "benign", "group": "synthetic_numeric_id",
                              "input_profile": "dvwa_sqli_query_id", "method": "GET", "target": target,
                              "body": "", "raw_input": quote_plus(value, safe="")})
        manifest_rows.append({"record_id": record_id, "label": "benign", "group": "synthetic_numeric_id",
                              "input_profile": "dvwa_sqli_query_id", "field": "query.id",
                              "decoded_value_sha256": sha_text(value), "decoded_value_utf8_bytes": len(value),
                              "template_group_sha256": sha_text("<numeric-id>"),
                              "control_description": "synthetic distinct positive integer IDs 1 through 100; ordinary form input, not observed traffic"})

    raw_payload = json.dumps({"rows": raw_rows + benign_records}, sort_keys=True,
                             separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    raw_out.parent.mkdir(parents=True, exist_ok=True)
    raw_out.write_bytes(raw_payload)
    manifest = {
        "manifest_version": "controlled-dvwa-sqli-benchmark/v1",
        "status": "FROZEN_BEFORE_SCORING",
        "scoring_performed": False,
        "source": {
            "record": source["record"], "record_url": source["record_url"],
            "license": source["license"], "methodology_url": source["methodology_url"],
            "sqlmap_archive_sha256": source["sqlmap_archive_sha256"],
            "normal_archive_sha256": source["normal_archive_sha256"],
            "normal_archive_used": False,
            "label_scope": "SQLi attack intent; source route/status does not establish successful exploitation",
            "source_lineage_limit": "SQLMap-generated lineage overlaps Superviz26 development at tool/source level; exact and conservative near-value overlaps with audited development examples were filtered, but shared generator lineage remains.",
            "independent_final_evaluation": False,
        },
        "allocation": {"positive": 120, "benign": 100,
                       "positives_by_technique_group": {family: PER_FAMILY for family in TARGET_FAMILIES},
                       "benign_controls": "100 independently numbered synthetic integer IDs representing the DVWA text field's normal numeric input; synthetic and not app-observed"},
        "review": {
            "review_rule_version": "dvwa-sqli-attempt-syntax-v1",
            "row_level_review": "Each selected row required a mapped SQLMap technique archive, exact DVWA SQLi route, GET method, exactly one decoded nonempty id, <=2048 UTF-8 bytes, no selected-value privacy flag, no development exact/near overlap, no exact duplicate, no normalized-template duplicate, and a technique-specific SQL syntax match.",
            "source_setup_traffic_filter": "Rows without technique-specific SQL syntax are excluded even if included in SQLMap campaign logs.",
            "selected_status_counts": dict(sorted(Counter(row["http_status_in_source_log"] for row in manifest_rows if row["label"] == "sqli").items())),
            "selected_positive_rows": len(raw_rows),
            "raw_values_serialized_to_manifest": False,
        },
        "development_overlap": {
            "approved_named_mendeley_train_validation": dev_summary,
            "superviz26_public_development_source": {
                key: value for key, value in superviz.items()
                if key not in ("matched_exact_value_hashes", "matched_near_value_keys")
            },
            "overlap_exclusions": dict(sorted(overlap_excluded.items())),
            "remaining_exact_or_near_value_overlap": 0,
            "source_lineage_overlap_unresolved": True,
        },
        "selection": {"seed": SEED, "rule": "Within each technique group, deterministic SHA-256 ordering; select 30 distinct values after development-overlap exclusions, with at most five rows per normalized template group. Related rows are tagged by template group and remain together in this single final set; no split is performed."},
        "selected_template_group_counts": dict(sorted(Counter(row["template_group_sha256"] for row in manifest_rows if row["label"] == "sqli").items())),
        "metrics_group_definition": "Positive groups are SQLMap technique families on the ordinary sqli route; each has 30 positive inputs. Time-based SQLi rows from the separate sqli_blind route are excluded as a different input profile. Per-template groups are separately preserved in the manifest; the group gate is reported by technique family because the source has no publisher template IDs.",
        "raw_fixture": {"path_outside_repository": str(raw_out.resolve()), "sha256": sha_bytes(raw_payload),
                        "row_count": len(raw_rows) + len(benign_records),
                        "contains_labeled_values": True, "used_only_for_offline_scoring": True},
        "rows": manifest_rows,
        "audit_counts": candidate_summary,
        "eligible_candidates_by_group_before_sampling": dict(sorted(availability.items())),
        "original_capstone_holdouts_opened": False,
        "private_split_artifacts_opened": False,
        "previous_failed_evaluation_opened_or_changed": False,
    }
    manifest_bytes = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")
    manifest_out.parent.mkdir(parents=True, exist_ok=True)
    manifest_out.write_bytes(manifest_bytes)
    audit_report = {
        "status": "PASS",
        "positive_count": len(raw_rows), "benign_count": len(benign_records),
        "positive_groups": manifest["allocation"]["positives_by_technique_group"],
        "selected_source_status_counts": manifest["review"]["selected_status_counts"],
        "development_overlap_exclusions": manifest["development_overlap"]["overlap_exclusions"],
        "remaining_exact_or_near_value_overlap": 0,
        "source_lineage_overlap_unresolved": True,
        "raw_values_serialized": False,
        "manifest_sha256": sha_bytes(manifest_bytes),
        "raw_fixture_sha256": sha_bytes(raw_payload),
        "scoring_performed": False,
    }
    audit_out.parent.mkdir(parents=True, exist_ok=True)
    audit_out.write_text(json.dumps(audit_report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return audit_report


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--archive-dir", type=Path, required=True)
    parser.add_argument("--raw-out", type=Path, required=True)
    parser.add_argument("--manifest-out", type=Path, default=EVIDENCE / "dvwa-benchmark-manifest.json")
    parser.add_argument("--audit-out", type=Path, default=EVIDENCE / "dvwa-curation-audit.json")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    self_test()
    if args.self_test:
        print(json.dumps({"self_test": "PASS", "raw_values_emitted": False}))
        return
    result = curate(args.archive_dir, args.raw_out, args.manifest_out, args.audit_out)
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
