"""Audit Mendeley v2 request fields against the deployed Juice Shop q profiles."""

import csv
from collections import Counter, defaultdict
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
from urllib.parse import parse_qsl, quote, urlsplit


HERE = Path(__file__).resolve().parent
BASE_PATH = HERE / "audit_candidate_data.py"
spec = importlib.util.spec_from_file_location("phase5_candidate_audit", BASE_PATH)
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)

DATASET_ID = "zhzd5j9ffy"
DATASET_VERSION = 2
DATASET_SHA256 = "d3b3509555924de6e1d37522806f2debd97ea6659e8254a95ad98d19c28a24d6"
MAPPING = {"1": "xss", "2": "sqli"}
PRIVACY_PATTERNS = {
    "email_like": re.compile(r"(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b"),
    "jwt_like": re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
    "private_key_marker": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    "aws_access_key_like": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
}


def digest_file(path):
    return hashlib.file_digest(path.open("rb"), "sha256").hexdigest()


def privacy_markers(value):
    return [name for name, pattern in PRIVACY_PATTERNS.items() if pattern.search(value)]


assert privacy_markers("contact@example.test") == ["email_like"]
assert privacy_markers("ordinary search text") == []


def scan_seclists_privacy(source_files):
    result = {family: {"rows_scanned": 0, "flagged_rows": 0, "markers": Counter(), "files": {}}
              for family in source_files}
    for family, paths in source_files.items():
        for path in paths:
            file_counts = Counter()
            rows_scanned = flagged_rows = 0
            for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
                value = line.strip().lstrip("\ufeff")
                if not value or value.startswith("#"):
                    continue
                rows_scanned += 1
                markers = privacy_markers(value)
                if markers:
                    flagged_rows += 1
                    file_counts.update(markers)
            result[family]["rows_scanned"] += rows_scanned
            result[family]["flagged_rows"] += flagged_rows
            result[family]["markers"].update(file_counts)
            if rows_scanned:
                result[family]["files"][path.name] = {
                    "rows_scanned": rows_scanned,
                    "flagged_rows": flagged_rows,
                    "markers": dict(sorted(file_counts.items())),
                }
    for family in result:
        result[family]["markers"] = dict(sorted(result[family]["markers"].items()))
        result[family]["flagged_rows_excluded"] = 0
    return {
        "method": "limited pattern scan for email-like text, JWT-like tokens, PEM private-key markers, and AWS access-key-like strings",
        "patterns": list(PRIVACY_PATTERNS),
        "raw_values_printed": False,
        "results": result,
        "limitations": "This is a conservative indicator scan, not a guarantee that payload lists contain no personal or secret material; flagged rows were not silently excluded.",
    }


def main():
    local = Path(os.environ["LOCALAPPDATA"])
    dataset_root = local / "CapstonePhase5DataAudit" / "Mendeley-zhzd5j9ffy-v2"
    source_path = dataset_root / "baseline_dataset.csv"
    description_path = dataset_root / "dataset_description.txt"
    assert digest_file(source_path) == DATASET_SHA256

    stage = local / "CapstonePhase2Staging"
    dev_values, dev_exports = base.read_development_values(stage)
    base.dev_templates = {
        base.digest_bytes(base.template(value, family).encode("utf-8"))[:24]
        for value in dev_values for family in ("sqli", "xss")
    }
    source_files = base.candidate_files(local / "CapstonePhase5DataAudit" / "SecLists")
    raw_attack_rows, _ = base.read_attack_rows(source_files, local / "CapstonePhase5DataAudit" / "SecLists")
    seclists, _, _ = base.dedupe_and_overlap(raw_attack_rows, dev_values)
    sec_exact = {family: {row["normalized_key"] for row in rows} for family, rows in seclists.items()}
    sec_templates = {family: {base.digest_bytes(base.template(row["value"], family).encode("utf-8"))[:24]
                              for row in rows} for family, rows in seclists.items()}

    counts = Counter()
    exact_profile = {family: Counter({"positive_rows": 0, "benign_rows": 0})
                     for family in ("sqli", "xss")}
    projectable = {family: [] for family in ("sqli", "xss")}
    benign_projectable = []
    conflicts = defaultdict(set)
    header = None
    with source_path.open("r", encoding="utf-8-sig", newline="") as stream:
        reader = csv.DictReader(stream)
        header = reader.fieldnames
        assert {"method", "url", "payload", "label"} <= set(header or [])
        for row in reader:
            label = str(row.get("label", "")).strip()
            counts[f"label_{label}"] += 1
            method = str(row.get("method", "")).strip().upper()
            counts[f"method_{method or 'empty'}"] += 1
            body = str(row.get("payload", ""))
            if method == "GET" and not body.strip():
                counts["get_empty_body"] += 1
            try:
                parsed = urlsplit(str(row.get("url", "")))
                parameters = parse_qsl(parsed.query, keep_blank_values=True, strict_parsing=True,
                                       max_num_fields=2)
            except (ValueError, UnicodeError):
                counts["malformed_or_over_two_query_parameters"] += 1
                continue
            family = MAPPING.get(label)
            if (family and method == "GET" and not body.strip() and parsed.path == base.ROUTES[family]
                    and len(parameters) == 1 and parameters[0][0] == "q" and parameters[0][1]):
                exact_profile[family]["positive_rows"] += 1
            if (label == "0" and method == "GET" and not body.strip() and len(parameters) == 1
                    and parameters[0][1]):
                if parsed.path in base.ROUTES.values():
                    family_for_route = "sqli" if parsed.path == base.ROUTES["sqli"] else "xss"
                    if parameters[0][0] == "q":
                        exact_profile[family_for_route]["benign_rows"] += 1
            if method != "GET" or body.strip() or len(parameters) != 1 or not parameters[0][1]:
                continue
            value = parameters[0][1]
            if family:
                target = base.profile_target(base.ROUTES[family], value, family)
                if target is None:
                    counts[f"{family}_projection_excluded_by_runtime_limit"] += 1
                    continue
                normalized = base.unquote_all(base.project_app_value(family, value))
                projectable[family].append({"value": base.project_app_value(family, value), "target": target})
                conflicts[normalized].add(family)
                counts[f"{family}_single_query_get_empty_body_rows"] += 1
            elif label == "0":
                targets = {profile: base.profile_target(base.ROUTES[profile], value, profile)
                           for profile in ("sqli", "xss")}
                if any(target is None for target in targets.values()):
                    counts["benign_projection_excluded_by_runtime_limit"] += 1
                    continue
                benign_projectable.append({"value": value})
                conflicts[base.unquote_all(value)].add("benign")
                counts["benign_single_query_get_empty_body_rows"] += 1

    cross_label_conflicts = {value for value, labels in conflicts.items() if len(labels) > 1}
    overlap = {}
    for family in ("sqli", "xss"):
        values = {base.unquote_all(row["value"]) for row in projectable[family]}
        exact_dev = values & dev_values
        template_dev = {
            value for value in values
            if base.digest_bytes(base.template(value, family).encode("utf-8"))[:24] in base.dev_templates
        }
        exact_sec = values & sec_exact[family]
        template_sec = {
            value for value in values
            if base.digest_bytes(base.template(value, family).encode("utf-8"))[:24] in sec_templates[family]
        }
        clean_values = values - exact_dev - template_dev - exact_sec - template_sec - cross_label_conflicts
        clean_templates = Counter(base.template(value, family) for value in clean_values)
        overlap[family] = {
            "unique_projected_values": len(values),
            "exact_overlap_with_approved_development": len(exact_dev),
            "template_overlap_with_approved_development": len(template_dev),
            "exact_overlap_with_projected_SecLists": len(exact_sec),
            "template_overlap_with_projected_SecLists": len(template_sec),
            "cross_label_conflict_values_excluded": len(values & cross_label_conflicts),
            "unique_values_after_all_reported_overlap_removal": len(clean_values),
            "template_group_count": len({
                base.digest_bytes(base.template(value, family).encode("utf-8"))[:24] for value in values
            }),
            "template_groups_with_at_least_20": sum(
                count >= 20 for count in Counter(base.template(value, family) for value in values).values()
            ),
            "template_groups_after_overlap_removal": len(clean_templates),
            "template_groups_with_at_least_20_after_overlap_removal": sum(
                count >= 20 for count in clean_templates.values()
            ),
        }
    benign_values = {base.unquote_all(row["value"]) for row in benign_projectable}
    benign_conflicts = benign_values & cross_label_conflicts
    benign_clean = benign_values - (benign_values & dev_values) - (benign_values & (sec_exact["sqli"] | sec_exact["xss"])) - benign_conflicts
    benign_stats = {
        "unique_projected_query_values": len(benign_values),
        "exact_overlap_with_approved_development": len(benign_values & dev_values),
        "exact_overlap_with_projected_SecLists": len(benign_values & (sec_exact["sqli"] | sec_exact["xss"])),
        "cross_label_conflict_values_excluded": len(benign_conflicts),
        "unique_values_after_exact_overlap_and_conflict_removal": len(benign_clean),
        "template_group_count": len({
            base.digest_bytes(base.template(value, "ordinary-query").encode("utf-8"))[:24]
            for value in benign_values
        }),
        "query_values_not_confirmed_as_search_traffic": True,
    }
    privacy = scan_seclists_privacy(source_files)
    result = {
        "audit_only": True,
        "training_performed": False,
        "evaluation_scored": False,
        "applications_contacted": False,
        "dataset": {
            "name": "Multi-Class Web Attack Dataset with Iterative LLM-Generated Adversarial Payloads",
            "id": DATASET_ID,
            "version": DATASET_VERSION,
            "doi": "10.17632/zhzd5j9ffy.2",
            "official_url": "https://data.mendeley.com/datasets/zhzd5j9ffy/2",
            "license": "CC BY 4.0 per Mendeley dataset page",
            "file": "baseline_dataset.csv",
            "file_sha256": digest_file(source_path),
            "file_bytes": source_path.stat().st_size,
            "description_sha256": digest_file(description_path),
            "rows": sum(count for key, count in counts.items() if key.startswith("label_")),
            "raw_class_counts": {key.removeprefix("label_"): value for key, value in sorted(counts.items())
                                 if key.startswith("label_")},
            "method_counts": {key.removeprefix("method_"): value for key, value in sorted(counts.items())
                              if key.startswith("method_")},
            "get_empty_body_rows": counts["get_empty_body"],
            "field_contract": ["method", "url", "payload", "label"],
            "retained_fields": ["method", "URL path/query only", "payload as body"],
            "excluded_fields": [name for name in header or []
                               if name not in {"method", "url", "payload", "label"}],
            "collection_description": "Authors describe attack payloads collected from OpenBugBounty, SecLists, PayloadsAllTheThings, PortSwigger, and Kaggle sources, with benign URLs merged to reduce domain bias.",
            "known_source_overlap": "SecLists is explicitly one of the attack sources; row-level source provenance is absent, so independent-origin rows cannot be identified.",
            "label_semantics": "Dataset class label for Normal/XSS/SQLi request; no per-row exploit outcome or independent label audit is supplied in the description.",
        },
        "exact_deployed_profile_rows": {family: dict(stats) for family, stats in exact_profile.items()},
        "seclists_limited_privacy_screen": privacy,
        "single_query_value_projection": {
            "mapping": "For offline audit only: GET with empty payload and exactly one nonempty URL query parameter maps that decoded value to the category's fixed route?q=<encodeURIComponent(value)>; Normal rows map to both fixed routes. This changes path and may change parameter name, so owner review is required before using it.",
            "positives": overlap,
            "benign": benign_stats,
            "raw_class_counts_after_projectability": {
                "sqli": counts["sqli_single_query_get_empty_body_rows"],
                "xss": counts["xss_single_query_get_empty_body_rows"],
                "benign": counts["benign_single_query_get_empty_body_rows"],
            },
            "exact_cross_label_conflict_values": len(cross_label_conflicts),
        },
        "approved_development_exports": dev_exports,
        "holdouts_opened": False,
        "historical_CRS_evaluation_opened": False,
        "raw_values_printed": False,
        "known_limits": [
            "Exact deployed route/q profile support may be absent even though the schema has method, URL, and body.",
            "Projecting an arbitrary single query parameter to the app's fixed q route changes the original path and can change attack context.",
            "The dataset explicitly includes SecLists among its source collections and lacks row-level origin IDs; duplicate filtering cannot prove source independence.",
            "Benign query values come from URLs but are not labeled as ordinary product-search behavior.",
            "Dataset description provides class labels and derived features but no manual per-row label validation or exploit outcomes.",
        ],
    }
    assert result["dataset"]["rows"] == 25736
    assert result["dataset"]["file_sha256"] == DATASET_SHA256
    print(json.dumps(result, sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
