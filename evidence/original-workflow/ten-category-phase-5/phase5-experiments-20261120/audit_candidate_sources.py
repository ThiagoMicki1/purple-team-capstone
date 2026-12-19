"""Offline aggregate audit of two public Phase 5 candidate sources.

No request values are printed or written to the report. The published sources are
only projected into the approved method/target/body shape for compatibility counts.
"""

import csv
import hashlib
import json
import os
import re
import unicodedata
import zipfile
from collections import Counter, defaultdict
from pathlib import Path
from urllib.parse import parse_qsl, quote, unquote_plus, urlsplit


STAGE = Path(os.environ["LOCALAPPDATA"]) / "CapstonePhase2Staging"
SOURCE = Path(os.environ["LOCALAPPDATA"]) / "CapstonePhase5NewSourceAudit-20261120"
EXPECTED = {
    "train-inputs.jsonl": "34ecdde8fc9153419e1414377bce6408f0c124b7433feba8d317c5c14acdc88b",
    "validation-inputs.jsonl": "94b734e18cf9dd608cf9defbc117f5180e369bbcb57ba5e097383c68fc565bfc",
}
OUTPUT = Path(__file__).with_name("candidate-source-audit.json")

PII = {
    "email_like": re.compile(r"(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b"),
    "jwt_like": re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
    "aws_key_like": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "pem_private_key": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    "ipv4_like": re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"),
    "long_digit_run": re.compile(r"\b\d{13,19}\b"),
}


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def normalize(value):
    value = unicodedata.normalize("NFKC", unquote_plus(value)).casefold()
    value = re.sub(r"\s+", " ", value).strip()
    return value


def template(value):
    value = normalize(value)
    value = re.sub(r"0x[0-9a-f]+", "<hex>", value)
    value = re.sub(r"\b\d+\b", "<num>", value)
    value = re.sub(r"(?s)(?:'[^']*'|\"[^\"]*\")", "<str>", value)
    return value


def privacy_counts(values):
    return {name: sum(bool(pattern.search(value)) for value in values)
            for name, pattern in PII.items()}


def read_exports():
    result, hashes = {}, {}
    for name, expected in EXPECTED.items():
        path = STAGE / name
        actual = digest(path)
        if actual != expected:
            raise ValueError(f"Authorized export digest mismatch: {name}")
        rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
        if any(row.get("label") not in {"benign", "sqli", "xss"}
               or not row.get("group")
               or any(not isinstance(row.get(field), str) for field in ("method", "target", "body"))
               for row in rows):
            raise ValueError(f"Unexpected row in authorized export: {name}")
        result[name] = rows
        hashes[name] = actual
    train_groups = {row["group"] for row in result["train-inputs.jsonl"]}
    validation_groups = {row["group"] for row in result["validation-inputs.jsonl"]}
    if train_groups & validation_groups:
        raise ValueError("Authorized development group split overlaps")
    return result, hashes


def projected_values(rows):
    values = set()
    for row in rows:
        try:
            values.update(normalize(value) for _, value in
                          parse_qsl(urlsplit(row["target"]).query, keep_blank_values=True))
        except ValueError:
            continue
    return values


def audit_httpparams(dev_values):
    path = SOURCE / "payload_full.csv"
    with path.open(encoding="utf-8-sig", newline="") as source:
        rows = list(csv.DictReader(source))
    required = {"payload", "attack_type", "label"}
    if not rows or not required <= set(rows[0]):
        raise ValueError("Unexpected HttpParamsDataset schema")
    payloads = [row["payload"] for row in rows]
    labels = Counter(row["label"].strip().casefold() for row in rows)
    families = Counter(row["attack_type"].strip().casefold() for row in rows)
    label_by_value = defaultdict(set)
    for row in rows:
        label_by_value[normalize(row["payload"])].add(row["attack_type"].strip().casefold())
    exact_groups = defaultdict(set)
    template_groups = defaultdict(set)
    for row in rows:
        family = row["attack_type"].strip().casefold()
        exact_groups[family].add(normalize(row["payload"]))
        template_groups[family].add(template(row["payload"]))
    grouped_counts = Counter(template(row["payload"]) for row in rows)
    groups_by_family = {
        family: Counter(template(row["payload"]) for row in rows
                        if row["attack_type"].strip().casefold() == family)
        for family in set(families)
    }
    overlap = Counter()
    for row in rows:
        family = row["attack_type"].strip().casefold()
        value = normalize(row["payload"])
        if value in dev_values["train-inputs.jsonl"]:
            overlap[f"{family}:train_exact"] += 1
        if value in dev_values["validation-inputs.jsonl"]:
            overlap[f"{family}:validation_exact"] += 1
    family_groups = {
        family: {
            "distinct_exact_values": len(exact_groups[family]),
            "near_duplicate_template_groups": len(template_groups[family]),
            "largest_template_group": max(groups_by_family[family].values(), default=0),
            "template_groups_at_least_20": sum(v >= 20 for v in groups_by_family[family].values()),
        }
        for family in sorted(exact_groups)
    }
    split_rows = {}
    for part in ("payload_train.csv", "payload_test.csv", "payload_test_lexical.csv"):
        file = SOURCE / part
        with file.open(encoding="utf-8-sig", newline="") as source:
            part_rows = list(csv.DictReader(source))
        split_rows[part] = {
            "sha256": digest(file),
            "rows": len(part_rows),
            "label_counts": dict(sorted(Counter(r["label"].strip().casefold()
                                                  for r in part_rows).items())),
            "distinct_exact_payloads": len({normalize(r["payload"]) for r in part_rows}),
            "near_duplicate_template_groups": len({template(r["payload"]) for r in part_rows}),
        }
    train_path = SOURCE / "payload_train.csv"
    test_path = SOURCE / "payload_test.csv"
    with train_path.open(encoding="utf-8-sig", newline="") as source:
        train_values = {normalize(r["payload"]) for r in csv.DictReader(source)}
    with test_path.open(encoding="utf-8-sig", newline="") as source:
        test_values = {normalize(r["payload"]) for r in csv.DictReader(source)}
    source_purity = {
        "repository_claimed_license": "MIT",
        "component_provenance": ["CSIC2010", "sqlmap", "xssya", "Vega Scanner", "FuzzDB"],
        "component_file_rights_verified": False,
        "source_train_test_exact_overlap": len(train_values & test_values),
        "source_train_test_template_overlap": len(
            {template(x) for x in train_values} & {template(x) for x in test_values}),
        "cross_label_exact_conflict_values": sum(len(v) > 1 for v in label_by_value.values()),
        "pii_screen_matches": privacy_counts(payloads),
        "projected_exact_overlap_with_authorized_development_exports": dict(sorted(overlap.items())),
        "families": family_groups,
        "published_files": split_rows,
        "raw_values_printed": False,
    }
    return source_purity


def collect_strings(value, found):
    if isinstance(value, str):
        found.append(value)
    elif isinstance(value, list):
        for item in value:
            collect_strings(item, found)
    elif isinstance(value, dict):
        for key, item in value.items():
            if isinstance(key, str):
                found.append(key)
            collect_strings(item, found)


def audit_wcp(dev_values):
    archive = SOURCE / "wcp-malicious.zip"
    entries, strings, category_summary = [], [], {}
    with zipfile.ZipFile(archive) as source:
        for name in sorted(source.namelist()):
            if name.endswith("/"):
                continue
            entries.append(name)
            payload = json.loads(source.read(name))
            values = []
            collect_strings(payload, values)
            strings.extend(values)
            family = Path(name).stem.casefold()
            category_summary[family] = {
                "string_leaves_including_metadata": len(values),
                "distinct_normalized_strings": len({normalize(value) for value in values}),
                "template_groups": len({template(value) for value in values}),
                "pii_screen_matches": privacy_counts(values),
            }
    projected_overlap = Counter()
    for name in entries:
        family = Path(name).stem.casefold()
        with zipfile.ZipFile(archive) as source:
            values = []
            collect_strings(json.loads(source.read(name)), values)
        for value in values:
            normalized = normalize(value)
            if normalized in dev_values["train-inputs.jsonl"]:
                projected_overlap[f"{family}:train_exact"] += 1
            if normalized in dev_values["validation-inputs.jsonl"]:
                projected_overlap[f"{family}:validation_exact"] += 1
    return {
        "archive_sha256": digest(archive),
        "archive_bytes": archive.stat().st_size,
        "entries": entries,
        "per_file": category_summary,
        "source_claim": "Mixed upstream copyrights, mostly MIT; source list includes SecLists and other repositories.",
        "per_payload_provenance_or_license": False,
        "mendeley_parent_source_overlap_possible": True,
        "projected_exact_overlap_with_authorized_development_exports": dict(sorted(projected_overlap.items())),
        "raw_values_printed": False,
    }


def main():
    exports, hashes = read_exports()
    dev_values = {name: projected_values(rows) for name, rows in exports.items()}
    train_counts = Counter(row["label"] for row in exports["train-inputs.jsonl"])
    val_counts = Counter(row["label"] for row in exports["validation-inputs.jsonl"])
    result = {
        "scope": "offline aggregate source audit; no training or final evaluation",
        "authorized_development_exports": {
            "sha256": hashes,
            "train_rows": len(exports["train-inputs.jsonl"]),
            "train_labels": dict(sorted(train_counts.items())),
            "validation_rows": len(exports["validation-inputs.jsonl"]),
            "validation_labels": dict(sorted(val_counts.items())),
            "group_overlap": False,
            "app_ids_present": any("app_id" in row for rows in exports.values() for row in rows),
            "runtime_input_fields": ["method", "target", "body"],
        },
        "httpparams": audit_httpparams(dev_values),
        "wcp_malicious": audit_wcp(dev_values),
        "wcp_legitimate": {
            "official_project_claim": "1,040,242 requests from 185 sites; Apache-2.0",
            "archive_downloaded_or_inspected": False,
            "reason": "1.2 GB archive; no route-specific input/app-label compatibility is established by metadata.",
        },
        "training_performed": False,
        "final_set_scored": False,
        "original_holdouts_opened": False,
        "crs_historical_evaluation_opened": False,
        "raw_values_printed": False,
    }
    OUTPUT.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({
        "output": str(OUTPUT),
        "httpparams": result["httpparams"],
        "wcp_malicious": result["wcp_malicious"],
        "training_performed": False,
        "final_set_scored": False,
        "raw_values_printed": False,
    }, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
