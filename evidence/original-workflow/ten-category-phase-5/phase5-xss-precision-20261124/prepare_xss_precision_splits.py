"""Prepare grouped XSS development and untouched final data without logging values."""

import csv
import hashlib
import importlib.util
import json
import os
import re
import subprocess
from collections import Counter, defaultdict
from pathlib import Path
from urllib.parse import parse_qsl, quote, urlsplit

ROOT = Path(__file__).resolve().parents[4]
HERE = Path(__file__).resolve().parent
TEMP = Path(os.environ["LOCALAPPDATA"]) / "Temp/phase5-xss-precision-20261124"
DATA_REPO = Path(os.environ["LOCALAPPDATA"]) / "Temp/phase5-xss-improvement-20261124/Cross-Site-Scripting-XSS"
DATA_FILE = DATA_REPO / "XSSDataSets/Payloads.csv"
PREV_ROOT = ROOT / "evidence/original-workflow/ten-category-phase-5"
OLD_FAIL = PREV_ROOT / "phase5-xss-controlled-20261123/xss-final-manifest.json"
NEW_FAIL = PREV_ROOT / "phase5-xss-improvement-20261124/xss-final-manifest.json"
OLD_CURATOR = PREV_ROOT / "phase5-xss-controlled-20261123/curate_xss_benchmark.py"
OLD_DEV_ROOT = Path(os.environ["LOCALAPPDATA"]) / "Temp/phase5-xss-improvement-20261124/development"
AUDIT_SCRIPT = PREV_ROOT / "phase5-xss-improvement-20261124/audit_xss_public_source.py"
DATA_REVISION = "17241cafedba2833d8206934c06fcaa0184289e5"
DATA_SHA = "e2066cf19015c5169330487bd86f0803042b3fe0da287ac39798852d52fab5cb"
LICENSE_SHA = "d25f0796d0e5586618091edd9e29e61a5f65f4dc9b68424211a5065992ad00b1"
PREVIOUS_DEV_HASHES = {
    "fit-rows.json": "a77fdcb09060e03d2a52cfe4ddeab728a2056f2d5e7c737883522fa8d373eea8",
    "calibration-rows-v2.json": "fdca532b3d3bbfc8a4a2c1198bc5e262031c5479d954d6a74329d6fafb5905d5",
}
SEED = "phase5-xss-precision-splits-20261124-v1"
TARGET_LIMIT = 2048
SPLIT_CUTS = (60, 75, 90)
PRIVACY = {
    "email_like": re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.I),
    "jwt_like": re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
    "private_key": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----", re.I),
    "aws_key": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "long_digit_run": re.compile(r"\b\d{14,}\b"),
    "ipv4": re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"),
}
AMBIGUOUS_BENIGN = re.compile(
    r"(?is)(<\s*/?\s*(?:script|svg|img|iframe|body|video|audio|object|embed|input|form)\b"
    r"|\bon[a-z]{2,}\s*=|javascript\s*:|data\s*:\s*text/html|\{\{.*?\}\}"
    r"|&#(?:x[0-9a-f]+|[0-9]+);|%3c|document\s*\.\s*write|(?:alert|prompt|confirm)\s*\()"
)


def sha_bytes(value):
    return hashlib.sha256(value).hexdigest()


def sha_text(value):
    return sha_bytes(value.encode("utf-8"))


def sha_file(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def import_module(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def target_for(value):
    target = "/search?q=" + quote(value, safe="-_.!~*'()", encoding="utf-8", errors="strict")
    return target if len(target.encode("utf-8")) <= TARGET_LIMIT else None


def validate_mapping(row):
    if row["method"] != "GET" or row["body"] != "" or len(row["target"].encode("utf-8")) > TARGET_LIMIT:
        return False
    parsed = urlsplit(row["target"])
    pairs = parse_qsl(parsed.query, keep_blank_values=True, strict_parsing=True, max_num_fields=1)
    return parsed.path == "/search" and pairs == [("q", row["value"])]


def split_for(group_id):
    slot = int(sha_text(f"{SEED}|{group_id}")[:8], 16) % 100
    return "fit" if slot < SPLIT_CUTS[0] else (
        "calibration" if slot < SPLIT_CUTS[1] else (
            "development_evaluation" if slot < SPLIT_CUTS[2] else "final"))


def request_record(record_id, value, label, source_type, input_group, pattern_family,
                   template_group, source_row_number=None):
    target = target_for(value)
    if target is None:
        raise ValueError("Selected value exceeds the verified target cap")
    record = {"record_id": record_id, "label": label, "value": value, "method": "GET",
              "target": target, "body": "", "input_profile": "xss_search",
              "source_type": source_type, "input_group": input_group,
              "group": input_group, "pattern_family": pattern_family,
              "template_group": template_group, "source_row_number": source_row_number}
    if not validate_mapping(record):
        raise ValueError("Input does not round-trip through the verified Juice Shop query mapping")
    return record


def load_exclusions(curator):
    exact, templates = set(), set()
    manifests = []
    for path in (OLD_FAIL, NEW_FAIL):
        manifest = json.loads(path.read_text(encoding="utf-8"))
        if manifest.get("raw_values_in_manifest") is not False:
            raise ValueError("A failed-final manifest is not redacted")
        rows = manifest["positive_rows"] + manifest["benign_rows"]
        exact.update(row["value_sha256"] for row in rows if row.get("value_sha256"))
        templates.update(row["template_group"] for row in rows if row.get("template_group"))
        manifests.append({"path": str(path.relative_to(ROOT)).replace("\\", "/"),
                          "sha256": sha_file(path), "row_count": len(rows)})
    # The older failed final's synthetic benign templates are regenerated from its checked-in curator.
    old_module = import_module(OLD_CURATOR, "old_xss_curator_precision")
    for _, value in old_module.synthetic_benign():
        exact.add(sha_text(old_module.normalize(value)))
        templates.add(sha_text(old_module.template(value))[:24])

    # Remove previously consumed approved development rows as well as both failed finals.
    old_dev_exact, old_dev_templates = set(), set()
    for filename, expected in PREVIOUS_DEV_HASHES.items():
        path = OLD_DEV_ROOT / filename
        if sha_file(path) != expected:
            raise ValueError(f"Previous development split changed: {filename}")
        rows = json.loads(path.read_text(encoding="utf-8"))["rows"]
        for row in rows:
            value = row.get("value")
            if isinstance(value, str):
                old_dev_exact.add(sha_text(curator.normalize(value)))
                old_dev_templates.add(sha_text(curator.template(value))[:24])
    exact.update(old_dev_exact)
    templates.update(old_dev_templates)
    return exact, templates, manifests, {"rows": sum(1 for _ in old_dev_exact),
                                         "exact_hashes": len(old_dev_exact),
                                         "template_groups": len(old_dev_templates)}


def synthetic_controls(curator, excluded_exact, excluded_templates):
    terms = ["API", "UTF-8 parser", "JSON schema", "TLS certificate", "SQL query plan",
             "HTTP status code", "Python type hints", "JavaScript guide", "HTML encoding",
             "Unicode normalization", "CSS reference", "WebSocket client", "CSP header",
             "XML namespace", "URL encoding", "database index", "package manager", "browser cache"]
    products = ["travel mug", "bike light", "notebook cover", "tea infuser", "glass bottle",
                "desk lamp", "wireless headphones", "garden gloves", "phone case", "coffee filter",
                "running shoes", "waterproof bag", "hand cream", "USB cable", "citrus candy"]
    names = ["O'Brien", "D'Arcy", "L'Enfant", "M'Baye", "N'Dour", "O'Keefe", "D'Amico", "D'Souza"]
    unicode_terms = ["café crème", "naïve bayes", "piñata", "résumé", "smörgåsbord", "açaí",
                     "façade", "jalapeño", "São Paulo", "東京"]
    docs = [
        "The reference guide describes {term} and lists the sections that explain its behavior.",
        "This documentation explains {term} using plain language and a short table of contents.",
        "The manual summarizes {term}, supported formats, and common troubleshooting steps.",
        "A help article about {term} links to setup instructions and notes for readers.",
        "The specification overview for {term} describes fields, defaults, and compatibility.",
        "The tutorial index for {term} points to examples and explains the expected output.",
        "A glossary entry defines {term} and refers readers to the related background section.",
        "The course notes introduce {term} and compare the documented options for beginners.",
    ]
    values = []
    for category, vocab in (("ordinary_search", products), ("apostrophe_text", names),
                            ("unicode_text", unicode_terms), ("technical_terms", terms)):
        for family in range(100):
            stem = vocab[family % len(vocab)]
            second = products[(family * 7 + 3) % len(products)]
            for variant in range(2):
                if category == "ordinary_search":
                    value = f"{stem} product details and delivery options for collection {chr(65 + family % 26)}{variant}"
                elif category == "apostrophe_text":
                    value = f"{stem} order history and shipping estimate for {second} edition {family % 17 + variant}"
                elif category == "unicode_text":
                    value = f"{stem} {second} travel notes and product information edition {family % 19 + variant}"
                else:
                    value = f"{stem} documentation reference and compatibility notes for {second} revision {family % 23 + variant}"
                values.append((category, family, variant, value))

    for family in range(100):
        term = terms[family % len(terms)]
        for variant in range(2):
            value = docs[(family + variant * 3) % len(docs)].format(term=term)
            value += f" Section {chr(65 + family % 26)} covers setup, supported options, and explanatory notes."
            values.append(("documentation_snippet", family, variant, value))

    for family in range(100):
        item = products[family % len(products)]
        term = terms[(family * 5 + 2) % len(terms)]
        for variant in range(2):
            sentences = [
                f"The product guide for {item} explains {term} in the customer information section.",
                f"Readers can review delivery details, care notes, and the {term} reference for {item}.",
                f"The help page lists ordinary options for {item} and describes {term} for beginners.",
                f"The catalog entry for {item} includes materials, availability, and a note about {term}.",
            ]
            phrase = " ".join(sentences[(family + variant + offset) % len(sentences)]
                              for offset in range(1 + family % 3))
            prefix = f"Please show the product guide and documentation for {item}. "
            value = prefix + phrase
            while len(("/search?q=" + quote(value, safe="-_.!~*'()", encoding="utf-8")).encode("utf-8")) < 1900:
                value += " " + sentences[(family + variant + len(value)) % len(sentences)]
            values.append(("near_limit_prose", family, variant, value))

    rows, seen_exact = [], set()
    for category, family, variant, value in values:
        normalized_hash = sha_text(curator.normalize(value))
        template_id = sha_text(curator.template(value))[:24]
        if normalized_hash in seen_exact or normalized_hash in excluded_exact or template_id in excluded_templates:
            continue
        if AMBIGUOUS_BENIGN.search(value) or any(pattern.search(value) for pattern in PRIVACY.values()):
            continue
        if target_for(value) is None:
            continue
        seen_exact.add(normalized_hash)
        group_id = "synthetic:" + template_id
        rows.append(request_record(
            f"synthetic-{sha_text(f'{SEED}|{category}|{family}|{variant}|{normalized_hash}')[:24]}",
            value, "benign", "synthetic", category, category, group_id))
    if not rows:
        raise ValueError("Synthetic controls were all excluded")
    return rows


def choose_by_group(rows, group_key, count, salt, one_per_group=False):
    by_group = defaultdict(list)
    for row in rows:
        by_group[row[group_key]].append(row)
    chosen = []
    for key in sorted(by_group, key=lambda item: sha_text(f"{SEED}|{salt}|{item}")):
        values = sorted(by_group[key], key=lambda row: row["record_id"])
        if one_per_group:
            chosen.append(values[0])
            if len(chosen) == count:
                break
            continue
        if len(chosen) + len(values) <= count:
            chosen.extend(values)
        else:
            chosen.extend(values[:count - len(chosen)])
        if len(chosen) == count:
            break
    if len(chosen) != count:
        raise ValueError(f"Insufficient distinct grouped rows for {salt}: got {len(chosen)}, need {count}")
    return chosen


def redacted_row(row):
    return {"record_id": row["record_id"], "label": row["label"], "source_type": row["source_type"],
            "input_group": row["input_group"], "pattern_family": row["pattern_family"],
            "template_group": row["template_group"], "source_row_number": row.get("source_row_number"),
            "value_sha256": sha_text(curator_for_hash.normalize(row["value"])),
            "target_utf8_bytes": len(row["target"].encode("utf-8"))}


def summary(rows):
    return {
        "rows": len(rows),
        "classes": dict(sorted(Counter(row["label"] for row in rows).items())),
        "source_types": dict(sorted(Counter(row["source_type"] for row in rows).items())),
        "input_groups": dict(sorted(Counter(row["input_group"] for row in rows).items())),
        "positive_pattern_groups": dict(sorted(Counter(row["pattern_family"] for row in rows if row["label"] == "xss").items())),
        "template_groups": len({row["template_group"] for row in rows}),
        "all_mappings_valid": all(validate_mapping(row) for row in rows),
    }


def main():
    global curator_for_hash
    repo_revision = subprocess.check_output(["git", "-C", str(DATA_REPO), "rev-parse", "HEAD"], text=True).strip()
    if repo_revision != DATA_REVISION or sha_file(DATA_FILE) != DATA_SHA or sha_file(DATA_REPO / "LICENSE") != LICENSE_SHA:
        raise ValueError("Pinned public source revision, data, or MIT license checksum changed")
    curator_for_hash = import_module(OLD_CURATOR, "xss_curator_precision_splits")
    audit = import_module(AUDIT_SCRIPT, "xss_source_audit_precision_splits")
    excluded_exact, excluded_templates, failed_manifests, old_dev = load_exclusions(curator_for_hash)
    source_rows, counters = [], Counter()
    label_by_template = defaultdict(set)
    with DATA_FILE.open("r", encoding="cp1252", newline="") as source:
        reader = csv.DictReader(source)
        if reader.fieldnames != ["Payloads", "Class"]:
            raise ValueError("Unexpected public XSS dataset columns")
        for row_number, row in enumerate(reader, start=2):
            label = {"malicious": "xss", "benign": "benign"}.get(row["Class"].strip().casefold())
            value = row.get("Payloads")
            if label is None or not isinstance(value, str) or not value.strip():
                counters["empty_or_unknown"] += 1
                continue
            privacy_hits = [name for name, pattern in PRIVACY.items() if pattern.search(value)]
            if privacy_hits:
                counters["privacy_excluded"] += 1
                continue
            target = target_for(value)
            if target is None:
                counters["over_target_limit"] += 1
                continue
            norm_hash = sha_text(curator_for_hash.normalize(value))
            template_id = sha_text(curator_for_hash.template(value))[:24]
            if norm_hash in excluded_exact:
                counters["failed_final_or_prior_dev_exact_overlap"] += 1
                continue
            if template_id in excluded_templates:
                counters["failed_final_or_prior_dev_template_overlap"] += 1
                continue
            if label == "benign":
                if AMBIGUOUS_BENIGN.search(value):
                    counters["ambiguous_source_benign_excluded"] += 1
                    continue
                family = audit.benign_family(value, target)
                if re.search(r"\b(?:documentation|manual|guide|reference|specification|tutorial|glossary)\b", value, re.I):
                    family = "documentation_snippet"
            else:
                family = audit.positive_family(value)
                if family == "angular_expression":
                    counters["single_example_angular_family_excluded"] += 1
                    continue
            label_by_template[template_id].add(label)
            source_rows.append({"row_number": row_number, "value": value, "label": label,
                                "pattern_family": family, "template_group": template_id,
                                "value_hash": norm_hash, "source_type": "public_source",
                                "input_group": family})

    conflict_templates = {key for key, labels in label_by_template.items() if len(labels) > 1}
    counters["cross_label_template_groups_excluded"] = len(conflict_templates)
    source_rows = [row for row in source_rows if row["template_group"] not in conflict_templates]
    unique = {}
    original_source_rows = len(source_rows)
    for row in source_rows:
        unique.setdefault(row["value_hash"], row)
    source_rows = list(unique.values())
    counters["exact_duplicates_removed"] = original_source_rows - len(unique)

    split_rows = {name: [] for name in ("fit", "calibration", "development_evaluation", "final")}
    for row in source_rows:
        split = split_for("source:" + row["template_group"])
        split_rows[split].append(request_record(
            "public-" + sha_text(f"{SEED}|{row['row_number']}|{row['value_hash']}")[:24],
            row["value"], row["label"], "public_source", row["input_group"], row["pattern_family"],
            "source:" + row["template_group"], row["row_number"]))
    synthetic = synthetic_controls(curator_for_hash, excluded_exact, excluded_templates)
    for row in synthetic:
        split_rows[split_for(row["template_group"])].append(row)

    groups_by_split = {name: {row["template_group"] for row in rows} for name, rows in split_rows.items()}
    for left, left_groups in groups_by_split.items():
        for right, right_groups in groups_by_split.items():
            if left < right and left_groups & right_groups:
                raise ValueError(f"Template leakage across {left} and {right}")
    exact_by_split = {name: {sha_text(curator_for_hash.normalize(row["value"])) for row in rows}
                      for name, rows in split_rows.items()}
    for left, left_values in exact_by_split.items():
        for right, right_values in exact_by_split.items():
            if left < right and left_values & right_values:
                raise ValueError(f"Exact-value leakage across {left} and {right}")

    positives_final = split_rows["final"]
    positives_final = [row for row in positives_final if row["label"] == "xss"]
    positive_groups = ("encoded_or_obfuscated", "event_handler", "javascript_uri", "markup_or_script", "other_malicious")
    final_rows = []
    for family in positive_groups:
        matches = [row for row in positives_final if row["pattern_family"] == family]
        # One example per related template group; final group labels remain predeclared attack families.
        final_rows.extend(choose_by_group(matches, "template_group", 24, "final-positive-" + family,
                                           one_per_group=True))

    source_benign = [row for row in split_rows["final"] if row["label"] == "benign" and row["source_type"] == "public_source"]
    synthetic_benign = [row for row in split_rows["final"] if row["label"] == "benign" and row["source_type"] == "synthetic"]
    benign_quotas = {"ordinary_text": 8, "apostrophe_text": 8, "unicode_text": 8,
                     "technical_text": 18, "near_limit_prose": 8}
    source_selected, synthetic_selected = [], []
    for family, count in benign_quotas.items():
        source_matches = [row for row in source_benign if row["input_group"] == family]
        source_selected.extend(choose_by_group(source_matches, "template_group", count, "final-source-" + family,
                                               one_per_group=True))
        if family == "technical_text":
            tech_terms = [row for row in synthetic_benign if row["input_group"] == "technical_terms"]
            docs = [row for row in synthetic_benign if row["input_group"] == "documentation_snippet"]
            synthetic_selected.extend(choose_by_group(tech_terms, "template_group", 10, "final-synth-technical-terms"))
            synthetic_selected.extend(choose_by_group(docs, "template_group", 8, "final-synth-documentation"))
        else:
            synthetic_family = {"ordinary_text": "ordinary_search"}.get(family, family)
            synthetic_matches = [row for row in synthetic_benign if row["input_group"] == synthetic_family]
            synthetic_selected.extend(choose_by_group(synthetic_matches, "template_group", count, "final-synth-" + family))
    final_rows.extend(source_selected)
    final_rows.extend(synthetic_selected)
    if Counter(row["label"] for row in final_rows) != {"xss": 120, "benign": 100}:
        raise ValueError("Final set class allocation mismatch")
    if len({row["record_id"] for row in final_rows}) != 220:
        raise ValueError("Final record IDs are not unique")
    if any(not validate_mapping(row) for row in final_rows):
        raise ValueError("Final row violates the verified query mapping")

    # Make a stable audit order; never put raw values in the repository manifest.
    final_rows = sorted(final_rows, key=lambda row: row["record_id"])
    final_manifest_rows = []
    for row in final_rows:
        final_manifest_rows.append({"record_id": row["record_id"], "label": row["label"],
                                    "source_type": row["source_type"], "input_group": row["input_group"],
                                    "pattern_family": row["pattern_family"],
                                    "template_group": row["template_group"],
                                    "source_row_number": row.get("source_row_number"),
                                    "value_sha256": sha_text(curator_for_hash.normalize(row["value"])),
                                    "target_utf8_bytes": len(row["target"].encode("utf-8"))})
    TEMP.mkdir(parents=True, exist_ok=True)
    raw_dir = TEMP / "splits"
    raw_dir.mkdir(parents=True, exist_ok=True)
    for split in ("fit", "calibration", "development_evaluation"):
        path = raw_dir / f"{split}-rows.json"
        path.write_text(json.dumps({"rows": split_rows[split]}, ensure_ascii=False), encoding="utf-8")
    fixture_path = TEMP / "xss-final-fixture.json"
    fixture_path.write_text(json.dumps({"rows": final_rows}, ensure_ascii=False), encoding="utf-8")

    def metrics_rowset(rows):
        return summary(rows)

    manifest = {
        "protocol": "xss-precision-controlled/v1",
        "source": {"repo": "fmereani/Cross-Site-Scripting-XSS", "revision": repo_revision,
                   "dataset": "XSSDataSets/Payloads.csv", "dataset_sha256": sha_file(DATA_FILE),
                   "license": "MIT", "license_sha256": sha_file(DATA_REPO / "LICENSE"),
                   "source_label_semantics": "repository Malicious/Benign labels; cited methodology says manually labeled; no row-level app result"},
        "failed_final_exclusions": failed_manifests,
        "prior_development_exclusion": old_dev,
        "exclusion_counts": dict(sorted(counters.items())),
        "group_split": {"algorithm": "SHA-256(seed|template-group) modulo 100; fit<60, calibration<75, development_evaluation<90, final>=90",
                         "seed": SEED, "template_groups_disjoint": True, "exact_values_disjoint": True,
                         "calibration_does_not_see_development_evaluation_groups": True},
        "splits": {name: metrics_rowset(rows) for name, rows in split_rows.items()},
        "split_file_hashes": {split: sha_file(raw_dir / f"{split}-rows.json")
                              for split in ("fit", "calibration", "development_evaluation")},
        "final_allocation": {"positive_pattern_families": {family: 24 for family in positive_groups},
                             "benign_source_derived": benign_quotas,
                             "benign_synthetic": {"ordinary_text": 8, "apostrophe_text": 8,
                                                   "unicode_text": 8, "technical_terms": 10,
                                                   "documentation_snippet": 8, "near_limit_prose": 8},
                             "technical_text_cohort": {"source_derived": 18, "synthetic_terms": 10,
                                                        "synthetic_documentation": 8, "total": 36}},
        "final_rows": final_manifest_rows,
        "final_manifest_raw_values": False,
        "final_fixture_path_outside_repo": str(fixture_path),
        "final_fixture_sha256": sha_file(fixture_path),
        "final_scoring_performed": False,
        "input_contract": {"profile": "xss_search", "method": "GET", "route": "/search",
                           "parameter": "q", "encoding": "encodeURIComponent-compatible UTF-8 percent encoding",
                           "app_decodes_once": True, "detector_feature_for_context_model": "method, encoded target, body",
                           "detector_feature_for_value_model": "decoded q only after round-trip contract validation",
                           "body": "empty", "target_utf8_cap": TARGET_LIMIT,
                           "empty_scored": True, "missing_nonstring_overlimit_no_score": True},
        "raw_values_written_to_repository": False,
        "original_capstone_holdouts_opened": False,
        "limits": ["No per-row app attribution or observed execution outcome in public source.",
                   "Synthetic benign controls are locally authored and are not observed-user traffic.",
                   "Public corpus lineage independence beyond known exact/template exclusions is unverified."],
    }
    (HERE / "xss-precision-split-manifest.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"status": "SPLITS_PREPARED_NO_FITTING_OR_FINAL_SCORING",
                      "source_revision": repo_revision, "exclusions": manifest["exclusion_counts"],
                      "splits": manifest["splits"], "final_allocation": manifest["final_allocation"],
                      "final_fixture_sha256": manifest["final_fixture_sha256"],
                      "manifest": str(HERE / "xss-precision-split-manifest.json"),
                      "raw_values_emitted": False, "original_holdouts_opened": False}, indent=2))


if __name__ == "__main__":
    main()
