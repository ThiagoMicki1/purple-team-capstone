"""Hash-only audit of the pinned public XSS corpus for a fresh controlled set."""

import csv
import hashlib
import importlib.util
import json
import os
import re
import subprocess
from collections import Counter, defaultdict
from pathlib import Path
from urllib.parse import quote


HERE = Path(__file__).resolve().parent
ROOT = Path(__file__).resolve().parents[4]
TEMP_ROOT = Path(os.environ["LOCALAPPDATA"]) / "Temp/phase5-xss-improvement-20261124"
DATA_REPO = TEMP_ROOT / "Cross-Site-Scripting-XSS"
DATA_FILE = DATA_REPO / "XSSDataSets/Payloads.csv"
PREVIOUS = ROOT / "evidence/original-workflow/ten-category-phase-5/phase5-xss-controlled-20261123"
DEV = TEMP_ROOT / "development"
REVISION = "17241cafedba2833d8206934c06fcaa0184289e5"
LICENSE_SHA256 = "d25f0796d0e5586618091edd9e29e61a5f65f4dc9b68424211a5065992ad00b1"
DATA_SHA256 = "e2066cf19015c5169330487bd86f0803042b3fe0da287ac39798852d52fab5cb"
TARGET_LIMIT = 2048

PRIVACY = {
    "email_like": re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.I),
    "jwt_like": re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
    "private_key": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----", re.I),
    "aws_key": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "long_digit_run": re.compile(r"\b\d{14,}\b"),
    "ipv4": re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"),
}


def sha(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def sha_file(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def load_curator():
    path = PREVIOUS / "curate_xss_benchmark.py"
    spec = importlib.util.spec_from_file_location("public_xss_curator", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def target(value):
    result = "/search?q=" + quote(value, safe="-_.!~*'()", encoding="utf-8", errors="strict")
    return result if len(result.encode("utf-8")) <= TARGET_LIMIT else None


def positive_family(value):
    text = value.casefold()
    if re.search(r"\{\{.*?\}\}|\bng-[a-z-]+\s*=", text):
        return "angular_expression"
    if re.search(r"\bon[a-z]{2,}\s*=", text):
        return "event_handler"
    if re.search(r"(?:javascript|data\s*:\s*text/html)\s*:", text):
        return "javascript_uri"
    if re.search(r"<\s*/?\s*(?:script|svg|img|iframe|body|video|audio|object|embed)\b", text):
        return "markup_or_script"
    if re.search(r"(?:%[0-9a-f]{2}|&#x?[0-9a-f]+;|\\u[0-9a-f]{4}|\\x[0-9a-f]{2}|fromcharcode|atob)", text):
        return "encoded_or_obfuscated"
    return "other_malicious"


def benign_family(value, target_value):
    if len(target_value.encode("utf-8")) >= 1750:
        return "near_limit_prose"
    if not value.isascii():
        return "unicode_text"
    if "'" in value or "’" in value:
        return "apostrophe_text"
    if re.search(r"\b(?:api|json|utf-8|tls|http|sql|python|unicode|javascript|css|xml|html)\b", value, re.I):
        return "technical_text"
    return "ordinary_text"


def main():
    commit = subprocess.check_output(["git", "-C", str(DATA_REPO), "rev-parse", "HEAD"], text=True).strip()
    if commit != REVISION or sha_file(DATA_REPO / "LICENSE") != LICENSE_SHA256 or sha_file(DATA_FILE) != DATA_SHA256:
        raise ValueError("Pinned public source revision or checksum mismatch")
    curator = load_curator()
    dev_rows = []
    for name in ("fit-rows.json", "calibration-rows-v2.json"):
        dev_rows.extend(json.loads((DEV / name).read_text(encoding="utf-8"))["rows"])
    dev_values = {sha(curator.normalize(row["value"])) for row in dev_rows}
    dev_templates = {sha(curator.template(row["value"]))[:24] for row in dev_rows}
    old_manifest = json.loads((PREVIOUS / "xss-final-manifest.json").read_text(encoding="utf-8"))
    old_values = {row["value_sha256"] for row in old_manifest["positive_rows"] + old_manifest["benign_rows"]}
    old_templates = {row["template_group"] for row in old_manifest["positive_rows"]}
    old_templates.update(sha(curator.template(value))[:24] for _, value in curator.synthetic_benign())

    counters = Counter()
    label_counts = Counter()
    family_counts = defaultdict(Counter)
    exact = defaultdict(set)
    eligible_template_counts = defaultdict(set)
    labels_by_exact = defaultdict(set)
    labels_by_template = defaultdict(set)
    fresh_before_dedup = []
    with DATA_FILE.open("r", encoding="cp1252", newline="") as source:
        reader = csv.DictReader(source)
        if reader.fieldnames != ["Payloads", "Class"]:
            raise ValueError("Unexpected public corpus columns")
        for row_number, row in enumerate(reader, start=2):
            counters["rows"] += 1
            label = {"malicious": "xss", "benign": "benign"}.get(row["Class"].strip().casefold())
            if label is None or not isinstance(row["Payloads"], str) or not row["Payloads"].strip():
                counters["unknown_or_empty_rows"] += 1
                continue
            value = row["Payloads"]
            label_counts[label] += 1
            privacy_hits = [name for name, pattern in PRIVACY.items() if pattern.search(value)]
            if privacy_hits:
                counters["privacy_excluded_rows"] += 1
                for name in privacy_hits:
                    counters[f"privacy_{name}"] += 1
                continue
            route = target(value)
            if route is None:
                counters["over_target_limit_rows"] += 1
                continue
            normalized_hash = sha(curator.normalize(value))
            template_id = sha(curator.template(value))[:24]
            labels_by_exact[normalized_hash].add(label)
            labels_by_template[template_id].add(label)
            exact[label].add(normalized_hash)
            eligible_template_counts[label].add(template_id)
            if normalized_hash in old_values:
                counters["previous_failed_final_exact_overlap_excluded"] += 1
                continue
            if template_id in old_templates:
                counters["previous_failed_final_template_overlap_excluded"] += 1
                continue
            if normalized_hash in dev_values:
                counters["development_exact_overlap_excluded"] += 1
                continue
            if template_id in dev_templates:
                counters["development_template_overlap_excluded"] += 1
                continue
            family = positive_family(value) if label == "xss" else benign_family(value, route)
            fresh_before_dedup.append({"row_number": row_number, "label": label, "value": value,
                                       "normalized_hash": normalized_hash,
                                       "template_id": template_id, "family": family,
                                       "target": route})

    cross_label_hashes = {value for value, labels in labels_by_exact.items() if len(labels) > 1}
    cross_label_templates = {value for value, labels in labels_by_template.items() if len(labels) > 1}
    candidates_by_label = defaultdict(list)
    seen_exact, seen_templates = defaultdict(set), defaultdict(set)
    for row in fresh_before_dedup:
        label = row["label"]
        if row["normalized_hash"] in cross_label_hashes:
            counters["cross_label_exact_conflicts_excluded"] += 1
            continue
        if row["template_id"] in cross_label_templates:
            counters["cross_label_template_conflicts_excluded"] += 1
            continue
        if row["normalized_hash"] in seen_exact[label]:
            counters["exact_duplicate_rows_excluded"] += 1
            continue
        seen_exact[label].add(row["normalized_hash"])
        if row["template_id"] in seen_templates[label]:
            counters["related_template_rows_excluded"] += 1
            continue
        seen_templates[label].add(row["template_id"])
        family_counts[label][row["family"]] += 1
        candidates_by_label[label].append(row)

    summary = {
        "status": "SOURCE_AUDIT_COMPLETE",
        "source": {"repo": "fmereani/Cross-Site-Scripting-XSS", "revision": commit,
                   "license": "MIT", "license_sha256": sha_file(DATA_REPO / "LICENSE"),
                   "dataset": "XSSDataSets/Payloads.csv", "dataset_sha256": sha_file(DATA_FILE),
                   "bytes": DATA_FILE.stat().st_size, "encoding": "cp1252"},
        "counts": {"source_label_counts": dict(sorted(label_counts.items())),
                   "rows": counters["rows"], "privacy_and_input_exclusions": dict(sorted(counters.items())),
                   "eligible_exact_unique_by_label": {k: len(v) for k, v in exact.items()},
                   "eligible_template_groups_by_label": {k: len(v) for k, v in eligible_template_counts.items()},
                   "fresh_candidates_by_label": {k: len(v) for k, v in candidates_by_label.items()}},
        "fresh_pattern_families": {k: dict(sorted(v.items())) for k, v in family_counts.items()},
        "fresh_candidates_have_no_known_exact_or_template_overlap": True,
        "fresh_candidates_deduplicated_by_exact_value_and_template_group": True,
        "cross_label_exact_conflict_hashes_excluded": len(cross_label_hashes),
        "cross_label_template_conflicts_excluded": len(cross_label_templates),
        "source_has_per_row_app_attribution": False,
        "label_semantics": "repository labels Malicious/Benign; cited paper describes manual labels, but no row-level execution outcome or app attribution is supplied",
        "privacy_scan": "conservative regex screen for email, JWT, private-key, AWS-key, long digit run, and IPv4 patterns; flagged records excluded",
        "runtime_profile": "projected Juice Shop GET /search?q=<encodeURIComponent(value)>; same quote-safe set and 2,048 UTF-8 byte target cap",
        "original_holdouts_opened": False,
        "raw_values_written_to_audit": False,
        "source_lineage_limit": "Public repo provenance does not prove independence from other published corpora; exact and conservative normalized-template overlap with available development and prior failed final were checked.",
    }
    out = HERE / "xss-public-source-audit.json"
    out.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"status": summary["status"], "source": summary["source"],
                      "counts": summary["counts"], "fresh_pattern_families": summary["fresh_pattern_families"],
                      "audit": str(out), "raw_values_emitted": False}, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
