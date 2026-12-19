"""Audit a public XSS source and seal a projected, offline-only benchmark."""

import argparse
import hashlib
import html
import json
import os
import re
import subprocess
import unicodedata
from collections import Counter, defaultdict
from pathlib import Path
from urllib.parse import parse_qsl, quote, unquote, urlsplit


ROOT = Path(__file__).resolve().parents[4]
HERE = Path(__file__).resolve().parent
DATA_ROOT = Path(os.environ["LOCALAPPDATA"]) / "Temp/phase5-xss-controlled-20261123"
SOURCE_ROOT = DATA_ROOT / "PayloadsAllTheThings"
DEV_ROOT = Path(os.environ["LOCALAPPDATA"]) / "CapstonePhase2Staging"
APP_CONFIG = ROOT / "evidence/original-workflow/ten-category-phase-5/phase5-runtime-build-context/app/config/default.yml"
SEED = "phase5-controlled-xss-payloadsallthethings-20261123-v1"
SOURCE_REVISION = "08ea40e77db3f42ef8f20c65196f3936a19b6c86"
LICENSE_SHA256 = "a1c631e8d42f463b2275167321bb8c9ea1d40ee5f6f797c9f2e3cd5768263247"
DEV_SHA256 = {
    "train-inputs.jsonl": "34ecdde8fc9153419e1414377bce6408f0c124b7433feba8d317c5c14acdc88b",
    "validation-inputs.jsonl": "94b734e18cf9dd608cf9defbc117f5180e369bbcb57ba5e097383c68fc565bfc",
}
ROUTE = "/search"
TARGET_LIMIT = 2048
QUOTAS = {
    "XSS Injection/1 - XSS Filter Bypass.md": 60,
    "XSS Injection/5 - XSS in Angular.md": 40,
    "XSS Injection/2 - XSS Polyglot.md": 20,
}
MARKER = re.compile(r"(?is)(<[^>]{1,400}>|javascript\s*:|data\s*:\s*text/html|\{\{[^}]{1,200}\}\}|\bon[a-z]{3,}\s*=)")
PRIVACY = re.compile(r"(?i)([\w.+-]+@[\w.-]+\.[a-z]{2,}|-----BEGIN [A-Z ]*PRIVATE KEY-----|AKIA[0-9A-Z]{16}|\beyJ[a-zA-Z0-9_-]{12,}\.[a-zA-Z0-9_-]{12,}\.[a-zA-Z0-9_-]{8,}\b|\b\d{14,}\b)")


def sha_bytes(data):
    return hashlib.sha256(data).hexdigest()


def sha_file(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def normalize(value):
    for _ in range(3):
        decoded = unquote(value)
        if decoded == value:
            break
        value = decoded
    return unicodedata.normalize("NFKC", html.unescape(value)).casefold()


def template(value):
    value = normalize(value)
    value = re.sub(r"(['\"])[^'\"]*\1", "'STR'", value)
    value = re.sub(r"\b(?:alert|prompt|confirm)\b", "CALL", value)
    value = re.sub(r"\b\d+\b", "N", value)
    return re.sub(r"\s+", " ", value).strip()


def target(value):
    encoded = quote(value, safe="-_.!~*'()", errors="strict")
    result = f"{ROUTE}?q={encoded}"
    return result if len(result.encode("utf-8")) <= TARGET_LIMIT else None


def development_values():
    values = set()
    for name, expected in DEV_SHA256.items():
        data = (DEV_ROOT / name).read_bytes()
        if sha_bytes(data) != expected:
            raise ValueError(f"Approved development export changed: {name}")
        for line in data.decode("utf-8").splitlines():
            row = json.loads(line)
            if row.get("group") is None or any(not isinstance(row.get(field), str)
                                                for field in ("method", "target", "body")):
                raise ValueError("Development row schema mismatch")
            for field in ("method", "target", "body"):
                value = row[field]
                if value:
                    values.add(normalize(value))
            try:
                values.update(normalize(value) for _, value in parse_qsl(
                    row["target"], keep_blank_values=True, max_num_fields=100) if value)
            except ValueError:
                pass
    return values, {name: sha_file(DEV_ROOT / name) for name in DEV_SHA256}


def product_names():
    names = []
    in_products = False
    for line in APP_CONFIG.read_text(encoding="utf-8").splitlines():
        if line.strip() == "products:":
            in_products = True
            continue
        if not in_products:
            continue
        if line and not line[0].isspace():
            break
        match = re.match(r"\s{4}name:\s*(.+?)\s*$", line)
        if match:
            value = match.group(1)
            if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
                value = value[1:-1]
            names.append(value)
    return names


def synthetic_benign():
    product_items = [
        "orange juice", "sparkling water", "coffee filter", "black tea", "notebook cover",
        "bike light", "travel mug", "hand cream", "wireless headphones", "laptop sleeve",
        "gift card", "glass bottle", "tea infuser", "phone case", "citrus candy",
        "running shoes", "waterproof bag", "USB cable", "desk lamp", "garden gloves",
    ]
    names = ["O'Brien", "D'Arcy", "D'Angelo", "L'Enfant", "M'Baye", "N'Dour", "O'Keefe", "D'Amico", "D'Souza", "O'Rourke"]
    apostrophe = [f"{name} {item}" for name in names for item in ("order status", "notebook guide")]
    unicode_pairs = [
        ("café crème", "menu"), ("naïve bayes", "primer"), ("piñata", "gift ideas"),
        ("résumé", "editor"), ("smörgåsbord", "recipe"), ("açaí", "smoothie"),
        ("façade", "design notes"), ("jalapeño", "seeds"), ("São Paulo", "travel guide"),
        ("東京", "travel guide"),
    ]
    unicode_queries = [f"{left} {right} {tail}" for left, right in unicode_pairs
                       for tail in ("examples", "near me")]
    technical_terms = [
        "C++ API", "UTF-8 parser", "JSON schema", "TLS certificate", "Unicode normalization",
        "SQL query plan", "HTTP status code", "Python type hints", "Linux package manager", "WebSocket client",
    ]
    technical = [f"{term} {tail}" for term in technical_terms for tail in ("reference", "examples")]
    long_queries = [
        f"Please show the product guide and delivery information for {item} number {index:02d}"
        for index, item in enumerate(product_items, 1)
    ]
    rows = []
    for group, values in (("synthetic_product", [f"find {item}" for item in product_items]),
                          ("synthetic_apostrophe", apostrophe),
                          ("synthetic_unicode", unicode_queries),
                          ("synthetic_technical", technical),
                          ("synthetic_long", long_queries)):
        for value in values:
            rows.append((group, value))
    return rows


def collect():
    revision = subprocess.run(["git", "-C", str(SOURCE_ROOT), "rev-parse", "HEAD"],
                              check=True, capture_output=True, text=True).stdout.strip()
    if revision != SOURCE_REVISION or sha_file(SOURCE_ROOT / "LICENSE") != LICENSE_SHA256:
        raise ValueError("Pinned public-source revision or MIT license hash mismatch")
    dev_values, dev_hashes = development_values()
    dev_templates = {template(value) for value in dev_values}
    files = {name: SOURCE_ROOT / name for name in QUOTAS}
    source_hashes = {name: sha_file(path) for name, path in files.items()}
    candidates = []
    stats = Counter()
    seen_exact = set()
    for name, path in files.items():
        in_code = False
        heading = ""
        for line_number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            stripped = line.strip()
            if stripped.startswith("#") and not in_code:
                heading = stripped.lstrip("# ")
            if stripped.startswith("```"):
                in_code = not in_code
                continue
            if not in_code or not stripped or stripped.startswith(("//", "<!--", "* ")):
                continue
            stats["code_lines"] += 1
            if MARKER.search(stripped):
                stats["explicit_xss_marker_lines"] += 1
            else:
                stats["other_documented_xss_code_lines"] += 1
            if stripped.startswith(("#", "//", "/*", "*", "<!--")):
                stats["comment_lines_removed"] += 1
                continue
            if PRIVACY.search(stripped):
                stats["privacy_flagged_lines"] += 1
                continue
            normalized = normalize(stripped)
            if normalized in seen_exact:
                stats["exact_duplicates_removed"] += 1
                continue
            seen_exact.add(normalized)
            if normalized in dev_values:
                stats["exact_development_overlap_removed"] += 1
                continue
            group_template = template(stripped)
            if group_template in dev_templates:
                stats["template_development_overlap_removed"] += 1
                continue
            encoded_target = target(stripped)
            if encoded_target is None:
                stats["target_over_limit_removed"] += 1
                continue
            family = ("polyglot" if "polyglot" in name.casefold() else
                      "angular_expression" if "{{" in stripped else
                      "event_handler" if re.search(r"(?i)\bon[a-z]{3,}\s*=", stripped) else
                      "javascript_uri" if re.search(r"(?i)(?:javascript:|data:text/html)", stripped) else
                      "markup_or_script" if "<" in stripped else
                      "javascript_action" if re.search(r"(?i)\b(?:alert|prompt|confirm|document|window|location)\b", stripped) else
                      "documented_xss_code_example")
            item_id = sha_bytes(f"{name}|{line_number}|{normalized}".encode())[:24]
            candidates.append({"id": item_id, "source": name, "line": line_number,
                               "heading": heading, "value": stripped, "target": encoded_target,
                               "template_group": sha_bytes(group_template.encode())[:24],
                               "pattern_family": family})
    by_source = defaultdict(list)
    for row in candidates:
        by_source[row["source"]].append(row)
    audit = {
        "source_revision": revision,
        "license_sha256": LICENSE_SHA256,
        "development_export_sha256": dev_hashes,
        "development_unique_normalized_values": len(dev_values),
        "source_file_sha256": source_hashes,
        "candidate_counts_after_known_dev_overlap": dict(sorted(Counter(
            row["source"] for row in candidates).items())),
        "pattern_family_counts": dict(sorted(Counter(row["pattern_family"] for row in candidates).items())),
        "positive_candidate_count": len(candidates),
        "positive_template_group_count": len({row["template_group"] for row in candidates}),
        "audit_counters": dict(sorted(stats.items())),
        "source_label_semantics": "Code-fenced examples from XSS Injection filter-bypass, polyglot, and Angular sections indicate XSS-testing intent; no app execution outcome is asserted.",
        "input_profile": "projected to verified Juice Shop xss_search GET /search?q=<encodeURIComponent(value)>; empty body",
        "raw_values_emitted": False,
    }
    return audit, candidates, dev_values, dev_templates


def freeze(output_manifest):
    audit, candidates, dev_values, dev_templates = collect()
    grouped = defaultdict(list)
    for row in candidates:
        grouped[row["source"]].append(row)
    selected = []
    for source, quota in QUOTAS.items():
        rows = grouped[source]
        if len(rows) < quota:
            raise ValueError(f"Insufficient reviewed examples in source group: {source}")
        rows = sorted(rows, key=lambda row: sha_bytes(f"{SEED}|{row['id']}".encode()))
        selected.extend(rows[:quota])

    positives = []
    for row in selected:
        positives.append({"record_id": "xss-" + row["id"], "label": "xss",
                          "group": row["source"], "pattern_family": row["pattern_family"],
                          "input_profile": "xss_search", "method": "GET", "target": row["target"],
                          "body": "", "source": "PayloadsAllTheThings/" + row["source"],
                          "source_line": row["line"], "template_group": row["template_group"],
                          "value_sha256": sha_bytes(normalize(row["value"]).encode())})

    benign_candidates = []
    seen_benign = set()
    attack_templates = {row["template_group"] for row in selected}
    for group, value in synthetic_benign():
        normalized = normalize(value)
        template_key = sha_bytes(template(value).encode())[:24]
        if normalized in seen_benign or normalized in dev_values or template(value) in dev_templates:
            continue
        if template_key in attack_templates or MARKER.search(value):
            continue
        encoded_target = target(value)
        if encoded_target is not None:
            seen_benign.add(normalized)
            benign_candidates.append({"record_id": "benign-" + sha_bytes(
                f"{group}|{normalized}".encode())[:24], "label": "benign", "group": group,
                "pattern_family": group, "input_profile": "xss_search", "method": "GET",
                "target": encoded_target, "body": "", "source": "synthetic control generator",
                "value_sha256": sha_bytes(normalized.encode())})
    if len(positives) != 120 or len(benign_candidates) < 100:
        raise ValueError(f"Benchmark support is short: positives={len(positives)}, benign={len(benign_candidates)}")
    benign = benign_candidates[:100]
    rows = sorted(positives + benign, key=lambda row: (row["label"], row["record_id"]))
    if len({row["record_id"] for row in rows}) != 220:
        raise ValueError("Benchmark record IDs are not unique")
    if any(len(row["target"].encode("utf-8")) > TARGET_LIMIT or row["method"] != "GET" or row["body"] != ""
           for row in rows):
        raise ValueError("A benchmark row does not match the verified runtime bounds")

    raw_path = DATA_ROOT / "xss-final-fixture.json"
    if raw_path.exists() or output_manifest.exists() or (HERE / "xss-final-freeze.json").exists():
        raise FileExistsError("Refusing to overwrite a sealed XSS benchmark artifact")
    raw_bytes = (json.dumps({"rows": rows}, ensure_ascii=False, sort_keys=True,
                            separators=(",", ":")) + "\n").encode()
    raw_path.write_bytes(raw_bytes)
    groups = dict(sorted(Counter(row["group"] for row in positives).items()))
    manifest = {
        "dataset_version": "controlled-xss-payloadsallthethings-v1",
        "seed": SEED,
        "source_repository": "https://github.com/swisskyrepo/PayloadsAllTheThings",
        "source_revision_url": f"https://github.com/swisskyrepo/PayloadsAllTheThings/tree/{SOURCE_REVISION}/XSS%20Injection",
        "source_license": "MIT",
        "source_license_url": f"https://github.com/swisskyrepo/PayloadsAllTheThings/blob/{SOURCE_REVISION}/LICENSE",
        "source_revision": SOURCE_REVISION,
        "license_sha256": LICENSE_SHA256,
        "source_file_sha256": audit["source_file_sha256"],
        "development_export_sha256": audit["development_export_sha256"],
        "development_exact_and_template_overlap_removed": True,
        "development_overlap_removals": {
            "exact": audit["audit_counters"].get("exact_development_overlap_removed", 0),
            "template": audit["audit_counters"].get("template_development_overlap_removed", 0),
        },
        "curation_script_sha256": sha_file(HERE / "curate_xss_benchmark.py"),
        "scoring_script_sha256": sha_file(HERE / "score_xss_benchmark.py"),
        "known_model_training_source_overlap": "Cannot be ruled out for the frozen Mendeley-derived model; this controlled result is not independent acceptance.",
        "historical_failed_evaluation_or_original_holdout_opened": False,
        "input_profile": "xss_search",
        "input_fields": ["method", "target", "body"],
        "projection": "GET /search?q=<encodeURIComponent(value)>; empty body; raw value encoded into the query target; no app truncation; encoded target UTF-8 cap 2,048 bytes.",
        "labels": {"xss": "public XSS documentation code-example attack intent; not verified app execution",
                   "benign": "synthetic ordinary-search controls; not observed user traffic"},
        "positive_count": len(positives),
        "benign_count": len(benign),
        "positive_source_group_counts": groups,
        "positive_pattern_family_counts": dict(sorted(Counter(row["pattern_family"] for row in positives).items())),
        "benign_template_group_counts": dict(sorted(Counter(row["group"] for row in benign).items())),
        "positive_rows": [{key: row[key] for key in (
            "record_id", "group", "pattern_family", "source_line", "template_group", "value_sha256")}
            for row in positives],
        "benign_rows": [{key: row[key] for key in ("record_id", "group", "value_sha256")}
                        for row in benign],
        "raw_fixture_sha256": sha_file(raw_path),
        "raw_fixture_path_outside_repository": str(raw_path),
        "raw_values_in_manifest": False,
        "privacy_check": {"regex_screened_examples": audit["audit_counters"].get("code_lines", 0),
                          "flagged_and_excluded": audit["audit_counters"].get("privacy_flagged_lines", 0),
                          "limitations": "Pattern-based screen only; no guarantee against unrecognized personal or secret material."},
    }
    output_manifest.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    contract = json.loads((ROOT / "evidence/phase-3/default/shared/contract.json").read_text(encoding="utf-8"))
    freeze = {
        "protocol_version": "controlled-xss-final/v1",
        "status": "FROZEN_BEFORE_SCORING",
        "frozen_before_final_scoring": True,
        "scoring_performed": False,
        "candidate": "existing frozen shared XSS detector; no new model fit or threshold selection",
        "model_version": contract["model_version"],
        "model_sha256": contract["files"]["shared.joblib"],
        "vectorizer_sha256": contract["files"]["tfidf.joblib"],
        "contract_sha256": sha_file(ROOT / "evidence/phase-3/default/shared/contract.json"),
        "detector_image_id": "sha256:e0537cf92a25197c96456f4c6ffee0579889ed3ac67de670fd10dd544dffce83",
        "app_revision": "57ffbd0982e2f8d7583bccbbe690446b1d2c911c",
        "app_image_id": "sha256:f34f94e810c61d6b96330832101795174c038093123617c49aae81be3a208daf",
        "input_profile_report_sha256": sha_file(HERE / "xss-input-profile-report.json"),
        "input_preprocessing": "existing Detector.request_text(method,target,body), BOUNDS method=32,target=2048,body=8192 UTF-8 bytes; target from encoded socket string, body empty",
        "curation_script_sha256": sha_file(HERE / "curate_xss_benchmark.py"),
        "scoring_script_sha256": sha_file(HERE / "score_xss_benchmark.py"),
        "request_text_preprocessor_sha256": sha_file(ROOT / "scripts/offline_detector.py"),
        "threshold": contract["thresholds"]["xss"],
        "acceptance": {"positives": 120, "minimum_detections": 114, "benign": 100,
                       "maximum_false_alerts": 1, "qualifying_group_minimum": 20,
                       "minimum_group_recall": 0.8, "no_score_positives_count_as_misses": True},
        "manifest_sha256": sha_file(output_manifest),
        "raw_fixture_sha256": sha_file(raw_path),
        "holdouts_or_private_split_rows_opened": False,
    }
    (HERE / "xss-final-freeze.json").write_text(json.dumps(freeze, indent=2, sort_keys=True) + "\n",
                                                   encoding="utf-8")
    audit["frozen_benchmark"] = {
        "manifest_sha256": sha_file(output_manifest), "raw_fixture_sha256": sha_file(raw_path),
        "positive_counts_by_source_group": groups, "benign_count": len(benign),
    }
    (HERE / "xss-source-audit.json").write_text(json.dumps(audit, indent=2, sort_keys=True) + "\n",
                                                  encoding="utf-8")
    return {"status": "FROZEN_BEFORE_SCORING", "manifest_sha256": sha_file(output_manifest),
            "raw_fixture_sha256": sha_file(raw_path), "positives": len(positives),
            "benign": len(benign), "positive_groups": groups,
            "freeze_sha256": sha_file(HERE / "xss-final-freeze.json"),
            "scoring_performed": False, "raw_values_emitted": False}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--audit-only", action="store_true")
    parser.add_argument("--freeze", action="store_true")
    args = parser.parse_args()
    if args.audit_only == args.freeze:
        parser.error("choose exactly one of --audit-only or --freeze")
    if args.audit_only:
        audit, _candidates, _dev_values, _dev_templates = collect()
        print(json.dumps(audit, indent=2, sort_keys=True))
        return
    print(json.dumps(freeze(HERE / "xss-final-manifest.json"), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
