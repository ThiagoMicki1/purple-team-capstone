"""Offline, privacy-suppressed audit of neuroX3/MicroData parquet partitions."""

import base64
import hashlib
import json
import os
import re
import unicodedata
from collections import Counter, defaultdict
from pathlib import Path
from urllib.parse import parse_qsl, unquote_plus, urlsplit

import pyarrow.parquet as parquet


ROOT = Path(os.environ["LOCALAPPDATA"]) / "CapstonePhase5NewSourceAudit-20261120" / "microdata"
OUT = Path(__file__).with_name("microdata-audit.json")
BOUNDS = {"method": 32, "target": 2048, "body": 8192}
SPLITS = ("train", "validation", "test")
METHODS = {"GET", "HEAD", "POST", "PUT", "DELETE", "OPTIONS", "PATCH", "CONNECT", "TRACE"}
EMAIL = re.compile(r"(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b")
JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
AWS = re.compile(r"\bAKIA[0-9A-Z]{16}\b")
PEM = re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")
LONG_DIGITS = re.compile(r"\b\d{13,19}\b")
SQLI_CUES = re.compile(
    r"(?i)\bunion\s+(?:all\s+)?select\b|\b(?:or|and)\s+['\"]?\d+['\"]?\s*=|"
    r"\b(?:sleep|benchmark|pg_sleep)\s*\(|\bwaitfor\s+delay\b|;\s*(?:select|drop|update|delete)\b")
XSS_CUES = re.compile(r"(?i)<\s*script\b|\bon[a-z]{2,}\s*=|\bjavascript\s*:|<\s*(?:svg|iframe|object|embed)\b")


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def canon(value):
    value = unicodedata.normalize("NFKC", unquote_plus(value)).casefold()
    value = re.sub(r"\s+", " ", value).strip()
    value = re.sub(r"0x[0-9a-f]+", "<hex>", value)
    value = re.sub(r"\b\d+\b", "<num>", value)
    value = re.sub(r"(?s)(?:'[^']*'|\"[^\"]*\")", "<str>", value)
    return value


def parse_request(raw):
    header, sep, body = raw.partition(b"\r\n\r\n")
    if not sep:
        header, sep, body = raw.partition(b"\n\n")
    lines = header.splitlines()
    if not lines:
        return None
    start = lines[0].decode("latin-1", errors="replace")
    first, space, remainder = start.partition(" ")
    if not space:
        return None
    target, space, _version = remainder.rpartition(" ")
    if not space:
        target = remainder
    method = first
    try:
        method.encode("utf-8")
        target.encode("utf-8")
        body_text = body.decode("utf-8", errors="replace")
    except UnicodeError:
        return None
    host = ""
    header_text = ""
    header_lines = []
    for line in lines[1:]:
        header_lines.append(line.decode("latin-1", errors="replace"))
        name, colon, value = line.partition(b":")
        if colon and name.strip().lower() == b"host":
            host = value.strip().decode("latin-1", errors="replace").casefold()
    header_text = "\n".join(header_lines)
    return method, target, body_text, host, header_text


def bounded(value, limit):
    return value.encode("utf-8")[:limit].decode("utf-8", errors="ignore")


def request_template(method, target, body):
    parts = urlsplit(target)
    try:
        pairs = parse_qsl(parts.query, keep_blank_values=True, max_num_fields=512)
    except ValueError:
        pairs = []
    values = "&".join(canon(value) for _, value in pairs)
    body_part = canon(body)
    return "|".join((method.casefold(), values, body_part))


def main():
    files = sorted(ROOT.glob("data/*/*.parquet"))
    if len(files) != 10:
        raise ValueError("Unexpected MicroData parquet file roster")
    file_manifest = [{"path": str(path.relative_to(ROOT)).replace("\\", "/"),
                      "bytes": path.stat().st_size, "sha256": sha(path)} for path in files]
    splits = {split: {
        "rows": 0, "labels": Counter(), "families": Counter(), "sources": Counter(),
        "source_family": Counter(), "methods": Counter(), "parse_failures": 0,
        "other_method_rows": 0,
        "truncated_fields": Counter(), "pii": Counter(), "family_cues": Counter(),
        "host_total": 0, "host_unique": set(), "placeholder_hosts": 0,
        "host_family": defaultdict(Counter),
        "exact_hashes": set(), "template_hashes": set(), "route_family": defaultdict(Counter),
        "q_profile": Counter(), "q_profile_route": Counter(),
    } for split in SPLITS}
    all_by_hash = {"exact": defaultdict(set), "template": defaultdict(set)}
    all_by_source = {"exact": defaultdict(set), "template": defaultdict(set)}
    cross_family_exact = defaultdict(set)

    for path in files:
        split = path.parent.name
        if split not in splits:
            raise ValueError("Unexpected split directory")
        pf = parquet.ParquetFile(path)
        if not {"raw_bytes_b64", "label", "family", "source", "obfuscation_level"} <= set(pf.schema.names):
            raise ValueError("Unexpected MicroData schema")
        state = splits[split]
        for batch in pf.iter_batches(batch_size=8192):
            columns = batch.to_pydict()
            for encoded, label, family, source, obfuscation in zip(
                columns["raw_bytes_b64"], columns["label"], columns["family"],
                columns["source"], columns["obfuscation_level"], strict=True,
            ):
                state["rows"] += 1
                label = int(label)
                family = str(family).casefold()
                source = str(source).casefold()
                state["labels"][str(label)] += 1
                state["families"][family] += 1
                state["sources"][source] += 1
                state["source_family"][(source, family)] += 1
                if (label == 0) != (family == "benign"):
                    cross_family_exact[(str(label), family)].add("mismatch")
                try:
                    raw = base64.b64decode(encoded, validate=True)
                    parsed = parse_request(raw)
                except Exception:
                    parsed = None
                if parsed is None:
                    state["parse_failures"] += 1
                    continue
                method, target, body, host, headers = parsed
                method = method.upper()
                if method not in METHODS:
                    state["other_method_rows"] += 1
                    method = "OTHER"
                method = bounded(method, BOUNDS["method"])
                target = bounded(target, BOUNDS["target"])
                body = bounded(body, BOUNDS["body"])
                state["methods"][method.upper()] += 1
                if host:
                    state["host_total"] += 1
                    host_id = hashlib.sha256(host.encode()).digest()[:8]
                    state["host_unique"].add(host_id)
                    state["host_family"][host_id][family] += 1
                    if any(x in host for x in ("example", ".test", ".invalid", "localhost")):
                        state["placeholder_hosts"] += 1
                text = target + "\n" + body
                header_text = headers
                if EMAIL.search(text):
                    state["pii"]["email_like"] += 1
                if JWT.search(text):
                    state["pii"]["jwt_like"] += 1
                if AWS.search(text):
                    state["pii"]["aws_key_like"] += 1
                if PEM.search(text):
                    state["pii"]["pem_private_key"] += 1
                if LONG_DIGITS.search(text):
                    state["pii"]["long_digit_run"] += 1
                if EMAIL.search(header_text):
                    state["pii"]["header_email_like"] += 1
                if JWT.search(header_text):
                    state["pii"]["header_jwt_like"] += 1
                if AWS.search(header_text):
                    state["pii"]["header_aws_key_like"] += 1
                if PEM.search(header_text):
                    state["pii"]["header_pem_private_key"] += 1
                if LONG_DIGITS.search(header_text):
                    state["pii"]["header_long_digit_run"] += 1
                feature_text = target + "\n" + body
                if family == "sqli" and not SQLI_CUES.search(unquote_plus(feature_text)) and SQLI_CUES.search(header_text):
                    state["family_cues"]["sqli_header_only_cue"] += 1
                if family == "xss" and not XSS_CUES.search(unquote_plus(feature_text)) and XSS_CUES.search(header_text):
                    state["family_cues"]["xss_header_only_cue"] += 1
                if family == "sqli" and SQLI_CUES.search(unquote_plus(feature_text)):
                    state["family_cues"]["sqli_expected_cue"] += 1
                if family == "xss" and XSS_CUES.search(unquote_plus(feature_text)):
                    state["family_cues"]["xss_expected_cue"] += 1
                if family == "benign" and SQLI_CUES.search(unquote_plus(feature_text)):
                    state["family_cues"]["benign_sqli_cue"] += 1
                if family == "benign" and XSS_CUES.search(unquote_plus(feature_text)):
                    state["family_cues"]["benign_xss_cue"] += 1
                path_only = urlsplit(target).path or "/"
                state["route_family"][path_only][family] += 1
                try:
                    query = parse_qsl(urlsplit(target).query, keep_blank_values=True, max_num_fields=512)
                except ValueError:
                    query = []
                if method.upper() == "GET" and not body and len(query) == 1 and query[0][0] == "q" and query[0][1]:
                    state["q_profile"][family] += 1
                    if urlsplit(target).path in {"/search", "/rest/products/search"}:
                        state["q_profile_route"][f"{family}|{urlsplit(target).path}"] += 1
                exact = hashlib.sha256("|".join((method.upper(), target, body)).encode()).digest()[:16]
                template = hashlib.sha256(request_template(method, target, body).encode()).digest()[:16]
                state["exact_hashes"].add(exact)
                state["template_hashes"].add(template)
                all_by_hash["exact"][exact].add(split)
                all_by_hash["template"][template].add(split)
                all_by_source["exact"][exact].add(source)
                all_by_source["template"][template].add(source)

    result_splits = {}
    for split, state in splits.items():
        single_label_paths = sum(1 for counts in state["route_family"].values() if len(counts) == 1)
        result_splits[split] = {
            "rows": state["rows"],
            "labels": dict(sorted(state["labels"].items())),
            "families": dict(sorted(state["families"].items())),
            "sources": dict(sorted(state["sources"].items())),
            "source_family_counts": {f"{source}|{family}": count
                                     for (source, family), count in sorted(state["source_family"].items())},
            "methods": dict(sorted(state["methods"].items())),
            "other_method_rows": state["other_method_rows"],
            "parse_failures": state["parse_failures"],
            "unique_host_header_count_hashed": len(state["host_unique"]),
            "host_groups_with_at_least_20_positive_rows": {
                family: sum(counts[family] >= 20 for counts in state["host_family"].values())
                for family in ("sqli", "xss")
            },
            "largest_host_group_by_family": {
                family: max((counts[family] for counts in state["host_family"].values()), default=0)
                for family in ("sqli", "xss")
            },
            "host_headers_present": state["host_total"],
            "placeholder_or_reserved_host_count": state["placeholder_hosts"],
            "q_profile_counts_by_family": dict(sorted(state["q_profile"].items())),
            "exact_juice_shop_q_profile_counts": dict(sorted(state["q_profile_route"].items())),
            "route_count": len(state["route_family"]),
            "single_label_route_rows": single_label_paths,
            "single_label_route_row_share": single_label_paths / max(state["rows"], 1),
            "expected_family_cue_counts": dict(sorted(state["family_cues"].items())),
            "privacy_screen_counts_on_target_body_only": dict(sorted(state["pii"].items())),
            "distinct_exact_runtime_inputs": len(state["exact_hashes"]),
            "near_duplicate_template_groups": len(state["template_hashes"]),
            "positive_template_groups_at_least_20": {
                family: sum(1 for t in state["template_hashes"]
                            if family in ()) for family in ("sqli", "xss")
            },
        }
    cross = {}
    for kind, groups in all_by_hash.items():
        cross[kind] = {f"{a}_vs_{b}_shared_groups": sum({a, b} <= owners and a in owners and b in owners
                                                         for owners in groups.values())
                       for i, a in enumerate(SPLITS) for b in SPLITS[i + 1:]}
    source_names = sorted({source for owners in all_by_source["exact"].values() for source in owners})
    source_overlap = {}
    for kind, groups in all_by_source.items():
        source_overlap[kind] = {
            f"{a}_vs_{b}_shared_groups": sum(a in owners and b in owners for owners in groups.values())
            for i, a in enumerate(source_names) for b in source_names[i + 1:]
        }
    # Recount families by target-free template within each split for group-size eligibility.
    # A group may contain multiple labels, so conflicting-family group totals are reported.
    group_census = {split: defaultdict(Counter) for split in SPLITS}
    for path in files:
        split = path.parent.name
        for batch in parquet.ParquetFile(path).iter_batches(batch_size=8192):
            columns = batch.to_pydict()
            for encoded, family in zip(columns["raw_bytes_b64"], columns["family"], strict=True):
                try:
                    parsed = parse_request(base64.b64decode(encoded, validate=True))
                except Exception:
                    parsed = None
                if parsed is None:
                    continue
                method, target, body, _host, _headers = parsed
                group = hashlib.sha256(request_template(method, target, body).encode()).digest()[:16]
                group_census[split][group][str(family).casefold()] += 1
    for split in SPLITS:
        for family in ("sqli", "xss"):
            sizes = [counts[family] for counts in group_census[split].values() if counts[family]]
            result_splits[split]["positive_template_groups_at_least_20"][family] = sum(n >= 20 for n in sizes)
            result_splits[split].setdefault("positive_group_summary", {})[family] = {
                "groups": len(sizes), "largest_group": max(sizes, default=0),
                "groups_at_least_20": sum(n >= 20 for n in sizes),
            }
    result = {
        "dataset": "neuroX3/MicroData",
        "revision": (ROOT / "revision.txt").read_text(encoding="ascii").strip(),
        "download_manifest": json.loads((ROOT / "download-manifest.json").read_text(encoding="utf-8")),
        "license_claim": "MIT on dataset card; record-level upstream rights still require review.",
        "source_lineage_claim": ["CSIC 2010-derived", "PayloadsAllTheThings", "notesbymuneeb/ai-waf-dataset", "synthetic"],
        "app_ids_present": False,
        "source_ids_present": True,
        "source_app_attribution_established": False,
        "feature_contract": {"fields": ["method", "target", "body"], "bounds_utf8_bytes": BOUNDS,
                             "headers_dropped": True, "host_used_as_model_feature": False},
        "split_results": result_splits,
        "cross_split_overlap": cross,
        "cross_source_overlap": source_overlap,
        "label_consistency_mismatches": sum(len(v) for v in cross_family_exact.values()),
        "source_split_and_route_shortcut_note": "Counts are aggregate only; no request values are included.",
        "raw_values_printed_or_written": False,
        "training_performed": False,
        "final_model_scores_computed": False,
        "holdouts_opened": False,
    }
    OUT.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({
        "report": str(OUT), "dataset": result["dataset"], "revision": result["revision"],
        "split_results": result_splits, "cross_split_overlap": cross,
        "app_ids_present": False, "training_performed": False,
        "raw_values_printed_or_written": False,
    }, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
