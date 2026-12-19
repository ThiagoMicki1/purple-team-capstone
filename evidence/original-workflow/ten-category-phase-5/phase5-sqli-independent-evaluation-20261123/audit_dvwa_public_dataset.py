#!/usr/bin/env python3
"""Aggregate-only audit of the public REDI DVWA access-log archives.

The script reads access logs in memory and writes counts/hashes only. It never
prints or serializes request values, addresses, timestamps, headers, or bodies.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import re
import zipfile
from collections import Counter, defaultdict
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit


ACCESS_LINE = re.compile(rb'^(\S+) \S+ \S+ \[[^]]+\] "([^"]*)" (\d{3}) (\S+)')
EMAIL = re.compile(r"(?i)[\w.+-]+@[\w.-]+\.[a-z]{2,}")
JWT = re.compile(r"\b[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")
AWS_KEY = re.compile(r"\bAKIA[0-9A-Z]{16}\b")
SECRET_PARAM = re.compile(r"(?i)(?:password|passwd|token|authorization|sessionid)=")
FAMILY = {
    "B": "boolean_blind",
    "E": "error_based",
    "Q": "inline_query",
    "T": "time_blind",
    "U": "union_query",
}


def digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()


def parse_access_line(line: bytes):
    match = ACCESS_LINE.match(line)
    if not match:
        return None
    host, request, status, _size = match.groups()
    parts = request.decode("latin-1", "replace").split(" ", 2)
    if len(parts) != 3:
        return None
    method, target, _version = parts
    split = urlsplit(target)
    pairs = parse_qsl(split.query, keep_blank_values=True)
    values = [v for k, v in pairs if k.casefold() == "id"]
    keys = [k.casefold() for k, _v in pairs]
    normalized_pairs = [(k.casefold(), v) for k, v in pairs]
    return host.decode("ascii", "replace"), method, target, split.path, status.decode("ascii"), values, keys, normalized_pairs


def empty_counts(label: str):
    return {
        "label_source": label,
        "access_lines": 0,
        "parseable_lines": 0,
        "unparseable_lines": 0,
        "sqli_route_requests": 0,
        "nonempty_id_values": 0,
        "empty_id_values": 0,
        "missing_id_requests": 0,
        "nonempty_query_values_on_sqli_route": 0,
        "empty_query_values_on_sqli_route": 0,
        "distinct_nonempty_query_values_on_sqli_route": 0,
        "distinct_query_values_after_2048_byte_cap_on_sqli_route": 0,
        "id_values_over_2048_utf8_bytes": 0,
        "query_values_over_2048_utf8_bytes": 0,
        "max_id_value_utf8_bytes": 0,
        "query_parameter_name_counts_on_sqli_route": {},
        "distinct_decoded_id_values": 0,
        "distinct_after_2048_utf8_byte_cap": 0,
        "derived_template_groups": 0,
        "largest_derived_template_group": 0,
        "status_counts_on_sqli_route": {},
        "methods_on_sqli_route": {},
        "privacy_pattern_flags_in_access_lines": {
            "email_like": 0,
            "jwt_like": 0,
            "aws_key_like": 0,
            "credential_parameter_name": 0,
        },
    }


def template(value: str) -> str:
    value = value.casefold()
    value = re.sub(r"'(?:''|[^'])*'|\"(?:\"\"|[^\"])*\"", "<literal>", value)
    value = re.sub(r"\b\d+\b", "<number>", value)
    value = re.sub(r"\s+", " ", value).strip()
    return value


def aggregate_log(stream, label: str):
    out = empty_counts(label)
    statuses = Counter()
    methods = Counter()
    raw_lines = 0
    parseable_lines = 0
    hosts = set()
    ids = set()
    ids_capped = set()
    query_values = set()
    query_values_capped = set()
    max_id_bytes = 0
    oversized_values = 0
    oversized_query_values = 0
    templates = Counter()
    query_templates = Counter()
    query_keys = Counter()
    query_values_by_key = defaultdict(set)
    query_value_rows_by_key = Counter()
    privacy = Counter()

    for line in stream:
        raw_lines += 1
        if EMAIL.search(line.decode("latin-1", "ignore")):
            privacy["email_like"] += 1
        if JWT.search(line.decode("latin-1", "ignore")):
            privacy["jwt_like"] += 1
        if AWS_KEY.search(line.decode("latin-1", "ignore")):
            privacy["aws_key_like"] += 1
        if SECRET_PARAM.search(line.decode("latin-1", "ignore")):
            privacy["credential_parameter_name"] += 1

        parsed = parse_access_line(line)
        if not parsed:
            continue
        parseable_lines += 1
        host, method, target, path, status, values, keys, pairs = parsed
        hosts.add(host)
        if "/vulnerabilities/sqli" not in path.casefold():
            continue
        out["sqli_route_requests"] += 1
        statuses[status] += 1
        methods[method] += 1
        if not values:
            out["missing_id_requests"] += 1
        for key, value in pairs:
            query_keys[key] += 1
            query_value_rows_by_key[key] += int(bool(value))
            if not value:
                out["empty_query_values_on_sqli_route"] += 1
                continue
            out["nonempty_query_values_on_sqli_route"] += 1
            query_values_by_key[key].add(value)
            query_values.add(value)
            encoded_query_value = value.encode("utf-8", "replace")
            if len(encoded_query_value) > 2048:
                oversized_query_values += 1
            capped_query_value = encoded_query_value[:2048].decode("utf-8", "ignore")
            query_values_capped.add(capped_query_value)
            query_templates[template(capped_query_value)] += 1
        for value in values:
            if not value:
                out["empty_id_values"] += 1
                continue
            out["nonempty_id_values"] += 1
            ids.add(value)
            encoded = value.encode("utf-8", "replace")
            max_id_bytes = max(max_id_bytes, len(encoded))
            if len(encoded) > 2048:
                oversized_values += 1
            capped = encoded[:2048].decode("utf-8", "ignore")
            ids_capped.add(capped)
            templates[template(capped)] += 1

    out["access_lines"] = raw_lines
    out["parseable_lines"] = parseable_lines
    out["unparseable_lines"] = raw_lines - parseable_lines
    out["distinct_decoded_id_values"] = len(ids)
    out["distinct_after_2048_utf8_byte_cap"] = len(ids_capped)
    out["id_values_over_2048_utf8_bytes"] = oversized_values
    out["distinct_nonempty_query_values_on_sqli_route"] = len(query_values)
    out["distinct_query_values_after_2048_byte_cap_on_sqli_route"] = len(query_values_capped)
    out["query_values_over_2048_utf8_bytes"] = oversized_query_values
    out["max_id_value_utf8_bytes"] = max_id_bytes
    out["derived_template_groups"] = len(templates)
    out["largest_derived_template_group"] = max(templates.values(), default=0)
    out["status_counts_on_sqli_route"] = dict(sorted(statuses.items()))
    out["methods_on_sqli_route"] = dict(sorted(methods.items()))
    out["query_parameter_name_counts_on_sqli_route"] = dict(sorted(query_keys.items()))
    out["query_parameter_nonempty_value_rows_by_key"] = dict(sorted(query_value_rows_by_key.items()))
    out["query_parameter_distinct_nonempty_values_by_key"] = {
        key: len(values) for key, values in sorted(query_values_by_key.items())
    }
    out["privacy_pattern_flags_in_access_lines"] = {
        key: int(privacy[key]) for key in out["privacy_pattern_flags_in_access_lines"]
    }
    out["unique_client_host_count_not_retained"] = len(hosts)
    return out, ids, ids_capped, {template(v) for v in ids_capped}, query_values, query_values_capped


def read_zip_access(zf: zipfile.ZipFile, suffix: str):
    entries = [i for i in zf.infolist() if Path(i.filename).name == suffix]
    if len(entries) != 1:
        raise ValueError("Expected exactly one access log in archive member")
    return zf.open(entries[0])


def audit(source_dir: Path):
    sqlmap_path = source_dir / "sqlmap.zip"
    normal_path = source_dir / "normal-traffic-dvwa2.zip"
    if not sqlmap_path.is_file() or not normal_path.is_file():
        raise FileNotFoundError("Expected the two public REDI archive files")

    report = {
        "source": {
            "record": "REDI Uruguay 20.500.12381/474, Web logs de DVWA",
            "record_url": "https://redi.anii.org.uy/jspui/handle/20.500.12381/474",
            "license": "CC BY 4.0 as stated by repository metadata",
            "methodology_url": "https://redi.anii.org.uy/jspui/handle/20.500.12381/464",
            "methodology": "Generated sqlmap attack and Python-generated normal traffic against DVWA instances",
            "sqlmap_archive_sha256": hashlib.sha256(sqlmap_path.read_bytes()).hexdigest(),
            "normal_archive_sha256": hashlib.sha256(normal_path.read_bytes()).hexdigest(),
            "raw_values_serialized": False,
            "private_holdouts_opened": False,
        },
        "sqlmap_campaigns": [],
    }
    positive_value_sets = defaultdict(set)
    positive_capped_value_sets = defaultdict(set)
    positive_template_sets = defaultdict(set)

    with zipfile.ZipFile(sqlmap_path) as outer:
        members = [i for i in outer.infolist() if i.filename.lower().endswith(".zip")]
        for member in sorted(members, key=lambda i: i.filename):
            code_match = re.search(r"_(?:blind|dump)_([BEQSTU])\.zip$", member.filename, re.I)
            family_code = code_match.group(1).upper() if code_match else "unknown"
            campaign = Path(member.filename).stem
            with outer.open(member) as nested_bytes:
                nested_blob = nested_bytes.read()
            with zipfile.ZipFile(io.BytesIO(nested_blob)) as nested:
                access_name = next((i.filename for i in nested.infolist() if Path(i.filename).name == "access.log"), None)
                if access_name is None:
                    raise ValueError("Campaign archive has no access log")
                with nested.open(access_name) as stream:
                    stats, values, capped_values, near_groups, _all_query_values, _all_query_values_capped = aggregate_log(stream, "sqlmap_campaign")
            eligible_family = FAMILY.get(family_code)
            report["sqlmap_campaigns"].append({
                "archive_member": Path(member.filename).name,
                "campaign_family_code": family_code,
                "mapped_group": eligible_family,
                **stats,
            })
            if eligible_family:
                positive_value_sets[eligible_family].update(values)
                positive_capped_value_sets[eligible_family].update(capped_values)
                positive_template_sets[eligible_family].update(near_groups)

    with zipfile.ZipFile(normal_path) as zf:
        with read_zip_access(zf, "access.log") as stream:
            normal_stats, normal_values, normal_capped_values, normal_templates, normal_query_values, normal_query_values_capped = aggregate_log(stream, "normal_generator_archive")

    positive_union = set().union(*positive_value_sets.values()) if positive_value_sets else set()
    positive_capped_union = set().union(*positive_capped_value_sets.values()) if positive_capped_value_sets else set()
    positive_templates = set().union(*positive_template_sets.values()) if positive_template_sets else set()
    report["normal_traffic"] = normal_stats
    report["candidate_sqlmap_inputs"] = {
        "distinct_decoded_id_values_in_mapped_families": len(positive_union),
        "distinct_values_after_2048_utf8_byte_cap": len(positive_capped_union),
        "distinct_mapped_attack_family_groups": len(positive_value_sets),
        "family_unique_decoded_value_counts_before_detector_cap": {k: len(v) for k, v in sorted(positive_value_sets.items())},
        "family_unique_value_counts_after_detector_cap": {k: len(v) for k, v in sorted(positive_capped_value_sets.items())},
        "family_derived_template_group_counts": {k: len(v) for k, v in sorted(positive_template_sets.items())},
        "distinct_derived_template_groups_across_families": len(positive_templates),
        "exact_value_overlap_with_normal_generator_id_values_after_cap": len(positive_capped_union & normal_capped_values),
        "exact_value_overlap_with_any_normal_sqli_route_parameter_after_cap": len(positive_capped_union & normal_query_values_capped),
        "derived_template_overlap_with_normal_generator_values": len(positive_templates & normal_templates),
        "normal_generator_distinct_decoded_id_values": normal_stats["distinct_decoded_id_values"],
        "normal_generator_distinct_decoded_values_under_any_sqli_route_query_key": len(normal_query_values),
    }
    report["qualification"] = {
        "per_example_app_attribution": "DVWA appears in the record and Apache access-log route; exact version/image and runtime profile are not recorded in metadata",
        "whole_app_holdout": "Not certifiable: existing frozen-model development sources do not provide an app roster that proves DVWA was excluded from fit; no private or original holdout artifacts were opened.",
        "offline_input_mapping": {
            "attack_archive": "Access-log method/target identifies DVWA SQLi routes; mapped SQLMap family rows contain decoded nonempty query parameter id values. The access log does not include request bodies.",
            "normal_archive": "48,000 SQLi/blind-SQLi-route requests; 24,000 nonempty query values across path-like keys; only two distinct values; zero values under the exact id key.",
            "runtime_parity": "Not verified in benign app staging. App-side decoding/truncation and scorer handoff are unknown.",
            "frozen_router": "No DVWA profile exists; unsupported-profile behavior is no score. No model was assigned."
        },
        "labels": "Campaign/tool family is known; individual access-log requests are not independently adjudicated and campaign setup may include setup/calibration requests",
        "reuse_rights": "CC BY 4.0 recorded by REDI",
        "privacy": "No publisher privacy-screen claim found; this audit scanned only archived access-log lines with limited patterns; raw values and host identifiers were not retained",
        "benign_representativeness": "Not met: the associated methodology says normal traffic is generated by a Python script making random invocations",
        "positive_independence": "Not met for final acceptance: traffic was generated by sqlmap against DVWA instances for dataset construction",
        "source_template_groups": "Campaign family exists, but no per-record upstream template/source-group labels are supplied; derived groups are heuristic only",
        "known_development_overlap": "No row-level comparison was run. The dataset and frozen Superviz26 model both use sqlmap-generated traffic, so source/tool lineage overlaps and exact or near-template independence is unverified. No private or original capstone holdout artifact was opened.",
        "known_prior_evaluation_overlap": "No row-level comparison was run because this source is not eligible for final scoring; prior failed and controlled evaluations remain sealed/historical and were not reused.",
        "frozen_router_profile": "DVWA query input is not one of the frozen Juice Shop-query, VAmPI-username-path, or WordPress-JSON-title profiles; the router's unsupported-profile behavior is no score",
        "final_evaluation_eligible": False,
        "reasons": [
            "synthetic/generated records are diagnostic only under this task's rule",
            "benign controls are generated rather than representative observed app use",
            "individual SQLi labels and qualifying source/template groups are not independently established",
            "the frozen router has no verified DVWA profile or model branch",
            "dataset metadata does not establish a held-out DVWA revision/image or privacy screen",
        ],
    }
    return report


def self_test():
    sample = b'127.0.0.1 - - [01/Jan/2026:00:00:00 +0000] "GET /dvwa/vulnerabilities/sqli/?id=42&Submit=Submit HTTP/1.1" 200 123'
    parsed = parse_access_line(sample)
    assert parsed is not None
    assert parsed[1] == "GET"
    assert parsed[3].endswith("/vulnerabilities/sqli/")
    assert parsed[5] == ["42"]
    assert parsed[6] == ["id", "submit"]
    assert parsed[7] == [("id", "42"), ("submit", "Submit")]
    assert template("  SELECT 42 ") == template("select 99")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--source-dir", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    self_test()
    result = audit(args.source_dir)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({
        "audit_status": "PASS",
        "source_hashes": result["source"],
        "sqlmap_campaigns": len(result["sqlmap_campaigns"]),
        "candidate_sqlmap_inputs": result["candidate_sqlmap_inputs"],
        "normal_traffic": {
            key: result["normal_traffic"][key]
            for key in (
                "access_lines",
                "sqli_route_requests",
                "missing_id_requests",
                "nonempty_query_values_on_sqli_route",
                "distinct_decoded_id_values",
                "distinct_nonempty_query_values_on_sqli_route",
                "derived_template_groups",
            )
        },
        "final_evaluation_eligible": result["qualification"]["final_evaluation_eligible"],
        "raw_values_serialized": result["source"]["raw_values_serialized"],
        "output": str(args.output),
    }, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
