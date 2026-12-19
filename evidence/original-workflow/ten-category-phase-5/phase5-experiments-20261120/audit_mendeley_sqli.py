import csv
import hashlib
import json
import os
import re
import unicodedata
from collections import Counter, defaultdict
from pathlib import Path
from urllib.parse import parse_qsl, quote_plus, unquote_plus, urlsplit


SOURCE_SHA256 = "0cbe84d443ae3c9b0cbf364c796ab255a72b7ca7137688e79c9a751be092bb95"
TRAIN_SHA256 = "34ecdde8fc9153419e1414377bce6408f0c124b7433feba8d317c5c14acdc88b"
VALIDATION_SHA256 = "94b734e18cf9dd608cf9defbc117f5180e369bbcb57ba5e097383c68fc565bfc"


def sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def canonical(value):
    return unquote_plus(unicodedata.normalize("NFKC", value or "")).strip().casefold()


def template(value):
    value = canonical(value)
    value = re.sub(r"\b[0-9a-f]{8}-[0-9a-f-]{27,}\b", "<uuid>", value)
    value = re.sub(r"\b[0-9a-f]{12,}\b", "<hex>", value)
    value = re.sub(r"\b\d+\b", "<n>", value)
    return re.sub(r"\s+", " ", value)


def read_approved_dev(path, expected_hash):
    if sha256(path) != expected_hash:
        raise ValueError(f"approved development export hash mismatch: {Path(path).name}")
    inputs = set()
    with open(path, encoding="utf-8") as stream:
        for line in stream:
            row = json.loads(line)
            target = row.get("target", "")
            for _, value in parse_qsl(urlsplit(target).query, keep_blank_values=True):
                inputs.add(canonical(value))
            body = row.get("body", "")
            if body:
                inputs.add(canonical(body))
                inputs.update(canonical(value) for _, value in parse_qsl(body, keep_blank_values=True))
    return inputs


def main():
    root = Path(os.environ["LOCALAPPDATA"]) / "CapstonePhase5NewSourceAudit-20261120"
    source = root / "mendeley-sqli-v1.csv"
    if sha256(source) != SOURCE_SHA256:
        raise ValueError("Mendeley source hash mismatch")
    train_path = Path(os.environ["LOCALAPPDATA"]) / "CapstonePhase2Staging" / "train-inputs.jsonl"
    validation_path = Path(os.environ["LOCALAPPDATA"]) / "CapstonePhase2Staging" / "validation-inputs.jsonl"
    dev_inputs = read_approved_dev(train_path, TRAIN_SHA256)
    dev_inputs.update(read_approved_dev(validation_path, VALIDATION_SHA256))

    labels = Counter()
    route_fit = Counter()
    privacy = Counter()
    source_queries = []
    rows = 0
    with open(source, encoding="utf-8-sig", newline="") as stream:
        reader = csv.DictReader(stream)
        columns = reader.fieldnames or []
        for row in reader:
            rows += 1
            label = (row.get("Type Attack") or "").strip().casefold()
            query = row.get("Query") or ""
            labels[label] += 1
            key = canonical(query)
            source_queries.append((key, label, template(query)))
            encoded = quote_plus(query, safe="")
            target_bytes = len(("/rest/products/search?q=" + encoded).encode("utf-8"))
            route_fit["fits_2048_target"] += target_bytes <= 2048
            route_fit["over_2048_target"] += target_bytes > 2048
            privacy["email_like"] += bool(re.search(r"[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}", query, re.I))
            privacy["jwt_like"] += bool(re.search(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}", query))
            privacy["long_digit_run"] += bool(re.search(r"\d{10,}", query))

    labels_by_key = defaultdict(set)
    templates_by_key = defaultdict(set)
    for key, label, signature in source_queries:
        labels_by_key[key].add(label)
        templates_by_key[signature].add(label)
    cross_label_exact_keys = sum(len(v) > 1 for v in labels_by_key.values())
    cross_label_template_keys = sum(len(v) > 1 for v in templates_by_key.values())
    exact_duplicate_rows = rows - len(labels_by_key)
    template_rows = rows - len(templates_by_key)
    if rows != 64172 or set(labels) != {"normal", "malicious"}:
        raise AssertionError("source row/label self-check failed")
    if route_fit["fits_2048_target"] + route_fit["over_2048_target"] != rows:
        raise AssertionError("runtime target-length accounting failed")
    if cross_label_exact_keys != 3 or route_fit["over_2048_target"] != 4:
        raise AssertionError("duplicate/profile self-check failed")
    positives_by_label = {}
    for label, count in sorted(labels.items()):
        groups = Counter(signature for _, row_label, signature in source_queries if row_label == label)
        positives_by_label[label] = {
            "rows": count,
            "template_groups": len(groups),
            "groups_at_least_20": sum(n >= 20 for n in groups.values()),
            "largest_template_group": max(groups.values(), default=0),
        }

    overlap_by_label = Counter()
    for key, label, _ in source_queries:
        if key and key in dev_inputs:
            overlap_by_label[label] += 1

    result = {
        "source": "Mendeley Data 10.17632/sx84kj3xfz.1, file Normal &Malicious SQLi.csv",
        "source_sha256": SOURCE_SHA256,
        "rows": rows,
        "columns": columns,
        "labels": dict(sorted(labels.items())),
        "by_label": positives_by_label,
        "duplicate_audit": {
            "exact_unique_inputs": len(labels_by_key),
            "exact_duplicate_rows": exact_duplicate_rows,
            "exact_cross_label_keys": cross_label_exact_keys,
            "near_template_groups": len(templates_by_key),
            "rows_collapsed_by_template": template_rows,
            "near_template_cross_label_groups": cross_label_template_keys,
        },
        "juice_shop_sqli_profile_projection": {
            "mapping": "GET /rest/products/search?q=<percent-encoded Query>, empty body; audit only",
            "target_under_2048_bytes": route_fit["fits_2048_target"],
            "target_over_2048_bytes": route_fit["over_2048_target"],
        },
        "privacy_screen_counts": dict(privacy),
        "approved_development_exact_overlap_counts": dict(overlap_by_label),
        "approved_development_exports": {
            "train_sha256": TRAIN_SHA256,
            "validation_sha256": VALIDATION_SHA256,
            "read_only": True,
        },
        "raw_values_written_or_printed": False,
        "training_or_final_scoring_performed": False,
        "holdouts_opened": False,
    }
    output = Path(__file__).with_name("mendeley-sqli-audit.json")
    output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({k: result[k] for k in ("rows", "labels", "by_label", "duplicate_audit", "juice_shop_sqli_profile_projection", "privacy_screen_counts", "approved_development_exact_overlap_counts", "raw_values_written_or_printed", "training_or_final_scoring_performed", "holdouts_opened")}, indent=2))


if __name__ == "__main__":
    main()
