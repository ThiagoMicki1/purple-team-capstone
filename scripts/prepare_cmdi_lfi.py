"""Audit and split the fresh SR-BH source as inert CMDi/path-traversal text."""

import csv
import hashlib
import ipaddress
import json
import os
import random
import re
import sqlite3
import sys
from collections import Counter, defaultdict
from pathlib import Path
from urllib.parse import unquote, urlsplit

from audit_wamm import IDENTIFIER, digest
from group_wamm import grams as request_grams, group as group_templates, near as near_jaccard
import split_manifest


ROOT = Path(os.environ["LOCALAPPDATA"]) / "CapstoneCmdiLfiExtension"
RUN_ID = os.environ.get("CAPSTONE_CMDI_LFI_RUN", "phase2-run-01")
RUN_DIR = ROOT / "audit" / RUN_ID
SOURCE = ROOT / "source" / "sr-bh-v1.2" / "data_capec_multilabel.csv"
DB = RUN_DIR / "clean.sqlite"
REVIEW = RUN_DIR / "review-sample.json"
AUDIT_REPORT = RUN_DIR / "audit-summary.json"
GROUPS = RUN_DIR / "groups.json"
GROUP_REPORT = RUN_DIR / "group-summary.json"
SPLIT_REPORT = RUN_DIR / "split-summary.json"
DIAGNOSTIC_REPORT = RUN_DIR / "diagnostics.json"
CROSS_SPLIT_REPORT = RUN_DIR / "cross-split-neighbor-summary.json"
CROSS_SPLIT_DETAILS = RUN_DIR / "cross-split-neighbors.private.json"
DEVELOPMENT = ROOT / "development"
HOLDOUT = ROOT / "sealed-holdout"

SOURCE_BYTES = 436_437_661
SOURCE_MD5 = "173ec515308bdce5aec19cfd5b792596"
SOURCE_SHA256 = "9c73c90ce6564ae48b14f7179cd864d037a6a130ef69c68c1626ec5d7ce4a910"
BOUNDS = (32, 2048, 8192)
TARGETS = {
    "os_command_injection": "88 - OS Command Injection",
    "path_traversal": "126 - Path Traversal",
}
LABELS = {
    "000 - Normal",
    "272 - Protocol Manipulation",
    "242 - Code Injection",
    "88 - OS Command Injection",
    "126 - Path Traversal",
    "66 - SQL Injection",
    "16 - Dictionary-based Password Attack",
    "310 - Scanning for Vulnerable Software",
    "153 - Input Data Manipulation",
    "248 - Command Injection",
    "274 - HTTP Verb Tampering",
    "194 - Fake the Source of Data",
    "34 - HTTP Response Splitting",
    "33 - HTTP Request Smuggling",
}
COMMAND_WORD = re.compile(
    r"\b(?:id|uname|whoami|cat|ls|sleep|ping|wget|curl|nc|sh|bash|cmd(?:\.exe)?|powershell|dir|type)\b",
    re.IGNORECASE,
)
SHELL_META = re.compile(r"(?:\|\||&&|[;|`]|\$\()")
SHELL_PATH = re.compile(r"/(?:usr/)?bin/(?:ba)?sh\b|\bcmd(?:\.exe)?\s+/(?:c|k)\b", re.IGNORECASE)
CMDI_PAIR = re.compile(
    r"(?:&&|\|\||[;|])\s*(?:/[^\s;&|`]+/)?"
    r"(?:id|uname|whoami|cat|ls|sleep|ping|wget|curl|nc|sh|bash|cmd(?:\.exe)?|powershell|dir|type)\b",
    re.IGNORECASE,
)
SUBSHELL_COMMAND = re.compile(
    r"(?:\$\(|`)(?:[^)`]{0,80})"
    r"(?:id|uname|whoami|cat|ls|sleep|ping|wget|curl|nc|sh|bash|cmd(?:\.exe)?|powershell|dir|type)\b",
    re.IGNORECASE,
)
SHELLSHOCK = re.compile(r"\(\)\s*\{\s*:\s*;\s*\}\s*;", re.IGNORECASE)
TRAVERSAL = re.compile(r"(?:\.\.(?:/|\\)|%2e%2e(?:%2f|%5c|/|\\))", re.IGNORECASE)
FILE_PATH = re.compile(r"/(?:etc|proc|windows|boot)/|\b[A-Z]:[/\\]", re.IGNORECASE)
EMAIL = re.compile(r"[\w.+-]+@[\w.-]+\.[a-z]{2,}", re.IGNORECASE)
CREDENTIAL = re.compile(
    r"\b(?:password|passwd|pwd|api[_-]?key|access[_-]?token|secret|sessionid|authorization)"
    r"[\"']?\s*[:=]\s*[\"']?[^&\"'\s}],?", re.IGNORECASE,
)
PRIVATE_KEY = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----", re.IGNORECASE)
CARD = re.compile(r"\b(?:\d[ -]?){13,19}\b")
SSN = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
JWT = re.compile(r"\beyJ[\w-]+\.[\w-]+\.[\w-]+\b")
IPV4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
IPV6 = re.compile(r"(?<![0-9a-f:])(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}(?![0-9a-f:])", re.IGNORECASE)
RESERVED_EMAIL_DOMAINS = {"example.com", "example.org", "example.net", "test", "invalid", "localhost"}


def bounded(value, limit):
    return value.encode("utf-8")[:limit].decode("utf-8", errors="ignore")


def cue_flags(target, body):
    values = (target, body)
    decoded = tuple(unquote(unquote(value)) for value in values)
    all_text = "\n".join(decoded)
    return {
        "cmdi_meta": bool(SHELL_META.search(all_text)),
        "cmdi_word": bool(COMMAND_WORD.search(all_text)),
        "cmdi_shell_path": bool(SHELL_PATH.search(all_text)),
        "cmdi_signature": bool(CMDI_PAIR.search(all_text) or SUBSHELL_COMMAND.search(all_text)
                                or SHELL_PATH.search(all_text) or SHELLSHOCK.search(all_text)),
        "path_traversal": bool(TRAVERSAL.search(all_text)),
        "file_path": bool(FILE_PATH.search(all_text)),
        "target_has_cmdi_cue": bool(SHELL_META.search(decoded[0]) or SHELL_PATH.search(decoded[0])),
        "body_has_cmdi_cue": bool(SHELL_META.search(decoded[1]) or SHELL_PATH.search(decoded[1])),
        "target_has_path_cue": bool(TRAVERSAL.search(decoded[0]) or FILE_PATH.search(decoded[0])),
        "body_has_path_cue": bool(TRAVERSAL.search(decoded[1]) or FILE_PATH.search(decoded[1])),
    }


def strict_label_match(flags, cues):
    return (
        flags["os_command_injection"] == cues["cmdi_signature"]
        and flags["path_traversal"] == (cues["path_traversal"] or cues["file_path"])
    )


def luhn_valid(value):
    digits = [int(char) for char in value if char.isdigit()]
    if not 13 <= len(digits) <= 19:
        return False
    checksum = 0
    for index, digit in enumerate(reversed(digits)):
        if index % 2:
            digit *= 2
            if digit > 9:
                digit -= 9
        checksum += digit
    return checksum % 10 == 0


def reserved_email(domain):
    domain = domain.lower().rstrip(".")
    return (domain in RESERVED_EMAIL_DOMAINS or
            any(domain.endswith("." + suffix) for suffix in ("test", "invalid", "example")))


def sensitive_reason(value):
    decoded = unquote(unquote(value))
    for pattern in (IPV4, IPV6):
        for match in pattern.finditer(decoded):
            try:
                ipaddress.ip_address(match.group())
            except ValueError:
                continue
            return "ip_address"
    if any(not reserved_email(match.rsplit("@", 1)[1]) for match in EMAIL.findall(decoded)):
        return "email"
    if CREDENTIAL.search(decoded):
        return "credential"
    if PRIVATE_KEY.search(decoded):
        return "private_key"
    if SSN.search(decoded):
        return "ssn"
    if JWT.search(decoded):
        return "jwt"
    if any(luhn_valid(match.group()) for match in CARD.finditer(decoded)):
        return "luhn_valid_card_number"
    return None


def parse_labels(row):
    flags = {name: row[column] == "1" for name, column in TARGETS.items()}
    normal = row["000 - Normal"] == "1"
    any_attack = any(row[column] == "1" for column in LABELS - {"000 - Normal"})
    other_attack = any(
        row[column] == "1"
        for column in LABELS - {"000 - Normal", *TARGETS.values()}
    )
    invalid = any(row[column] not in ("0", "1") for column in LABELS)
    return flags, normal, any_attack, other_attack, invalid


def project(row):
    method = row.get("request_http_method") or ""
    target = row.get("request_http_request") or ""
    body = row.get("request_body") or ""
    if not method or not target or not isinstance(body, str):
        raise ValueError("missing_projection_field")
    try:
        parsed = urlsplit(target)
    except ValueError as error:
        raise ValueError("invalid_target") from error
    if (parsed.scheme or parsed.netloc or parsed.fragment or not parsed.path.startswith("/")):
        raise ValueError("unsupported_target")
    privacy = sensitive_reason(target) or sensitive_reason(body)
    if privacy:
        raise ValueError("privacy_" + privacy)
    full = (method, target, body)
    values = tuple(bounded(value, limit) for value, limit in zip(full, BOUNDS, strict=True))
    if not values[0] or not values[1]:
        raise ValueError("empty_projection_field")
    clipped = full != values
    return values, clipped


def self_check():
    assert bounded("GET", 32) == "GET"
    assert bounded("x" * 31 + "é", 32) == "x" * 31
    flags, normal, any_attack, other, invalid = parse_labels({
        **{label: "0" for label in LABELS},
        "000 - Normal": "0",
        TARGETS["os_command_injection"]: "1",
        TARGETS["path_traversal"]: "1",
    })
    assert flags == {"os_command_injection": True, "path_traversal": True}
    assert not normal and any_attack and not other and not invalid
    assert cue_flags("/?q=%2e%2e%2fetc%2fpasswd", "")["path_traversal"]
    assert cue_flags("/?q=%26id", "")["cmdi_word"]
    assert not cue_flags("/?q=%26id", "")["cmdi_signature"]
    assert cue_flags("/?q=%26%26id", "")["cmdi_signature"]
    assert sensitive_reason("email=user@example.com") is None
    assert sensitive_reason("ip=192.0.2.1") == "ip_address"
    assert sensitive_reason("ip=2001:db8::1") == "ip_address"
    assert sensitive_reason("card=4111 1111 1111 1111") == "luhn_valid_card_number"
    assert deterministic_sample([3, 1, 2], 2) == deterministic_sample([3, 1, 2], 2)
    assert project({"request_http_method": "GET", "request_http_request": "/x?q=1",
                    "request_body": ""})[0] == ("GET", "/x?q=1", "")
    try:
        project({"request_http_method": "GET", "request_http_request": "https://outside.test/",
                 "request_body": ""})
    except ValueError as error:
        assert str(error) == "unsupported_target"
    else:
        raise AssertionError("absolute targets must not enter the model projection")


def source_check():
    if not SOURCE.is_file():
        raise FileNotFoundError("Expected fresh SR-BH source file is unavailable")
    stat = SOURCE.stat()
    if stat.st_size != SOURCE_BYTES:
        raise ValueError("Source byte count differs from the publisher record")
    md5, sha256 = hashlib.md5(), hashlib.sha256()
    with SOURCE.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            md5.update(chunk)
            sha256.update(chunk)
    if md5.hexdigest() != SOURCE_MD5 or sha256.hexdigest() != SOURCE_SHA256:
        raise ValueError("Source digest differs from the recorded Phase 2 download")
    return {"bytes": stat.st_size, "md5": md5.hexdigest(), "sha256": sha256.hexdigest()}


def audit():
    if DB.exists() or REVIEW.exists() or AUDIT_REPORT.exists():
        raise FileExistsError("Phase 2 audit outputs already exist; preserving them")
    RUN_DIR.mkdir(parents=True, exist_ok=False)
    digests = source_check()
    counters = Counter()
    raw_labels = Counter()
    with SOURCE.open(encoding="utf-8-sig", newline="") as source, sqlite3.connect(DB) as cleaned:
        csv.field_size_limit(64 * 1024 * 1024)
        reader = csv.DictReader(source)
        required = {"request_http_method", "request_http_request", "request_body", *LABELS}
        if reader.fieldnames is None or not required <= set(reader.fieldnames):
            raise ValueError("Dataset header does not match the approved public schema")
        cleaned.execute(
            "CREATE TABLE rows (id TEXT PRIMARY KEY, exact TEXT UNIQUE, template TEXT NOT NULL, "
            "label TEXT NOT NULL, method TEXT NOT NULL, target TEXT NOT NULL, body TEXT NOT NULL, "
            "cmdi INTEGER NOT NULL, path_traversal INTEGER NOT NULL, benign INTEGER NOT NULL, "
            "other_attack INTEGER NOT NULL, conflict INTEGER NOT NULL DEFAULT 0, "
            "strict_eligible INTEGER NOT NULL DEFAULT 0)"
        )
        for row in reader:
            counters["source_rows"] += 1
            flags, normal, any_attack, other, invalid = parse_labels(row)
            if invalid:
                counters["invalid_label_rows"] += 1
                continue
            for name, column in TARGETS.items():
                if row[column] == "1":
                    raw_labels[name] += 1
            if normal:
                raw_labels["benign"] += 1
            if not normal and not any_attack:
                counters["unlabeled_rows"] += 1
                continue
            if normal and any_attack:
                counters["source_label_conflicts"] += 1
                continue
            try:
                values, clipped = project(row)
            except ValueError as error:
                counters[str(error)] += 1
                continue
            if clipped:
                counters["clipped_rows"] += 1
            method, target, body = values
            exact = digest(values)
            template = digest(tuple(IDENTIFIER.sub("#", value.lower()) for value in values))
            cmdi = int(flags["os_command_injection"])
            path = int(flags["path_traversal"])
            benign = int(normal and not any_attack)
            exact_id = exact
            existing = cleaned.execute(
                "SELECT cmdi,path_traversal,benign,other_attack,conflict FROM rows WHERE exact=?",
                (exact,),
            ).fetchone()
            if existing is None:
                cleaned.execute(
                    "INSERT INTO rows VALUES (?,?,?,?,?,?,?,?,?,?,?,0,0)",
                    (exact_id, exact, template, "row", method, target, body,
                     cmdi, path, benign, int(other)),
                )
                counters["retained_unique_inputs"] += 1
                continue
            counters["exact_duplicate_rows"] += 1
            old_cmdi, old_path, old_benign, old_other, old_conflict = existing
            old_attack = bool(old_cmdi or old_path or old_other)
            new_attack = bool(cmdi or path or other)
            conflict = bool(old_conflict or (old_benign and new_attack) or (benign and old_attack))
            cleaned.execute(
                "UPDATE rows SET cmdi=?,path_traversal=?,benign=?,other_attack=?,conflict=? WHERE exact=?",
                (int(old_cmdi or cmdi), int(old_path or path), int(old_benign or benign),
                 int(old_other or other), int(conflict), exact),
            )
        cleaned.commit()
        conflicts = cleaned.execute("SELECT COUNT(*) FROM rows WHERE conflict=1").fetchone()[0]
        cleaned.execute("DELETE FROM rows WHERE conflict=1")
        counters["conflicting_exact_inputs_removed"] = conflicts
        projected_rows = cleaned.execute(
            "SELECT id,target,body,cmdi,path_traversal FROM rows ORDER BY exact"
        ).fetchall()
        for ident, target, body, cmdi, path in projected_rows:
            cues = cue_flags(target, body)
            flags = {"os_command_injection": bool(cmdi), "path_traversal": bool(path)}
            cmdi_cue = cues["cmdi_signature"]
            path_cue = cues["path_traversal"] or cues["file_path"]
            if bool(cmdi) != cmdi_cue:
                counters["cmdi_label_signature_mismatch_rows"] += 1
            if bool(path) != path_cue:
                counters["path_label_signature_mismatch_rows"] += 1
            if strict_label_match(flags, cues):
                cleaned.execute(
                    "UPDATE rows SET strict_eligible=1 WHERE id=?", (ident,)
                )
        strict_removed = cleaned.execute(
            "SELECT COUNT(*) FROM rows WHERE strict_eligible=0"
        ).fetchone()[0]
        cleaned.execute("DELETE FROM rows WHERE strict_eligible=0")
        counters["strict_label_mismatch_inputs_removed"] = strict_removed
        counters["strict_retained_unique_inputs"] = cleaned.execute(
            "SELECT COUNT(*) FROM rows"
        ).fetchone()[0]
        for label, flag in (("cmdi", "cmdi"), ("path_traversal", "path_traversal"),
                            ("benign", "benign"), ("other_attack", "other_attack")):
            rows, groups = cleaned.execute(
                f"SELECT COUNT(*),COUNT(DISTINCT template) FROM rows WHERE {flag}=1"
            ).fetchone()
            counters[f"retained_{label}_rows"] = rows
            counters[f"retained_{label}_templates"] = groups
        rng = __import__("random").Random(1729)
        sampled = {}
        for label, predicate in (("cmdi", "cmdi=1"), ("path_traversal", "path_traversal=1"),
                                 ("benign", "benign=1")):
            ids = [row[0] for row in cleaned.execute(
                f"SELECT id FROM rows WHERE {predicate} ORDER BY id"
            )]
            sampled[label] = rng.sample(ids, min(30, len(ids)))
        review = Counter()
        details = []
        for label, ids in sampled.items():
            for ident in ids:
                row = cleaned.execute(
                    "SELECT cmdi,path_traversal,benign,other_attack,target,body FROM rows WHERE id=?",
                    (ident,),
                ).fetchone()
                cmdi, path, benign, other, target, body = row
                cues = cue_flags(target, body)
                review[f"{label}_sampled"] += 1
                if cues["cmdi_signature"]:
                    review[f"{label}_sample_cmdi_signal"] += 1
                if cues["path_traversal"] or cues["file_path"]:
                    review[f"{label}_sample_path_signal"] += 1
                if label == "cmdi" and not cues["cmdi_signature"]:
                    review["cmdi_sample_needs_redacted_review"] += 1
                if label == "path_traversal" and not (cues["path_traversal"] or cues["file_path"]):
                    review["path_sample_needs_redacted_review"] += 1
                details.append({"sample_class": label, "source_flags": [bool(cmdi), bool(path), bool(benign), bool(other)],
                                "cue_flags": cues, "target_bytes": len(target.encode()),
                                "body_bytes": len(body.encode())})
        REVIEW.write_text(json.dumps({"seed": 1729, "counts_only_fields": details},
                                     sort_keys=True, separators=(",", ":")), encoding="utf-8")
    result = {
        "source": digests,
        "source_rows": counters["source_rows"],
        "published_selected_label_counts": dict(raw_labels),
        "audit_counts": dict(counters),
        "sample_review_counts": dict(review),
        "sample_sizes": {name: len(ids) for name, ids in sampled.items()},
        "sample_review_file": "private local redacted cue summary; no request text or source row IDs",
    }
    AUDIT_REPORT.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2, sort_keys=True))


def group():
    if GROUPS.exists() or GROUP_REPORT.exists():
        raise FileExistsError("Grouping outputs already exist; preserving them")
    membership, _, summary = group_templates(DB)
    counts = defaultdict(Counter)
    with sqlite3.connect(DB.resolve().as_uri() + "?mode=ro", uri=True) as source:
        for template, cmdi, path, benign, other, size in source.execute(
            "SELECT template,SUM(cmdi),SUM(path_traversal),SUM(benign),SUM(other_attack),COUNT(*) "
            "FROM rows GROUP BY template ORDER BY template"
        ):
            key = membership[template]
            counts[key]["rows"] += size
            for name, value in (("cmdi", cmdi), ("path_traversal", path),
                                ("benign", benign), ("other_attack", other)):
                if value:
                    counts[key][name] += value
    value = {"membership": membership, "counts": {key: dict(counter) for key, counter in counts.items()}}
    GROUPS.write_text(json.dumps(value, sort_keys=True, separators=(",", ":")), encoding="utf-8")
    summary["groups_with_cmdi"] = sum("cmdi" in row for row in counts.values())
    summary["groups_with_path_traversal"] = sum("path_traversal" in row for row in counts.values())
    summary["groups_with_benign"] = sum("benign" in row for row in counts.values())
    GROUP_REPORT.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2, sort_keys=True))


def split():
    if SPLIT_REPORT.exists():
        raise FileExistsError("Split summary already exists; preserving it")
    for path in (DEVELOPMENT / "train-inputs.jsonl", DEVELOPMENT / "validation-inputs.jsonl",
                 HOLDOUT / "public-test-inputs.jsonl"):
        if path.exists():
            raise FileExistsError("A named extension export already exists; preserving it")
    grouping = json.loads(GROUPS.read_text(encoding="utf-8"))
    split_manifest.MINIMA = {"benign": 100, "cmdi": 20, "path_traversal": 20}
    assignments, row_counts, support = split_manifest.assign(grouping["counts"])
    paths = {
        "train": DEVELOPMENT / "train-inputs.jsonl",
        "validation": DEVELOPMENT / "validation-inputs.jsonl",
        "public_test": HOLDOUT / "public-test-inputs.jsonl",
    }
    handles = {part: path.open("xb") for part, path in paths.items()}
    digests = {part: hashlib.sha256() for part in paths}
    actual_rows = Counter()
    seen_template, seen_group, seen_exact = {}, {}, {}
    try:
        with sqlite3.connect(DB.resolve().as_uri() + "?mode=ro", uri=True) as source:
            for ident, exact, template, method, target, body, cmdi, path, benign, other in source.execute(
                "SELECT id,exact,template,method,target,body,cmdi,path_traversal,benign,other_attack "
                "FROM rows ORDER BY exact"
            ):
                group_id = grouping["membership"][template]
                part = assignments[group_id]
                assert seen_exact.setdefault(exact, part) == part
                assert seen_template.setdefault(template, part) == part
                assert seen_group.setdefault(group_id, part) == part
                data = {
                    "method": method,
                    "target": target,
                    "body": body,
                    "labels": [name for name, flag in (("os_command_injection", cmdi),
                                                         ("path_traversal", path)) if flag],
                    "benign": bool(benign),
                    "other_attack": bool(other),
                    "group": group_id,
                }
                content = (json.dumps(data, ensure_ascii=False, sort_keys=True,
                                      separators=(",", ":")) + "\n").encode("utf-8")
                handles[part].write(content)
                digests[part].update(content)
                actual_rows[part] += 1
    finally:
        for file in handles.values():
            file.close()
    if any(actual_rows[part] != row_counts[part]["rows"] for part in paths):
        raise AssertionError("Export row totals differ from group allocator totals")
    result = {
        "seed": 1729,
        "allocation": "70/15/15 group-stratified",
        "splits": {
            part: {"rows": actual_rows[part], "groups": dict(support[part]),
                   "sha256": digests[part].hexdigest(), "path": str(paths[part])}
            for part in paths
        },
        "exact_overlap": 0,
        "template_overlap": 0,
        "group_overlap": 0,
        "fresh_test_opened_for_model_development": False,
    }
    SPLIT_REPORT.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2, sort_keys=True))


def deterministic_sample(values, size, seed=1729):
    ordered = sorted(values)
    return random.Random(seed).sample(ordered, min(size, len(ordered)))


def cross_split_neighbors():
    if CROSS_SPLIT_REPORT.exists() or CROSS_SPLIT_DETAILS.exists():
        raise FileExistsError("Cross-split neighbor outputs already exist; preserving them")
    grouping = json.loads(GROUPS.read_text(encoding="utf-8"))
    split_manifest.MINIMA = {"benign": 100, "cmdi": 20, "path_traversal": 20}
    assignments, _, _ = split_manifest.assign(grouping["counts"])
    by_split = {part: [] for part in split_manifest.PARTS}
    with sqlite3.connect(DB.resolve().as_uri() + "?mode=ro", uri=True) as source:
        for template, method, target, body in source.execute(
            "SELECT template,method,target,body FROM rows GROUP BY template ORDER BY template"
        ):
            group = grouping["membership"][template]
            by_split[assignments[group]].append((template, group, method, target, body))
    samples = {part: deterministic_sample(rows, 300) for part, rows in by_split.items()}
    grams = {
        part: [(template, group, request_grams((method, target, body)))
               for template, group, method, target, body in rows]
        for part, rows in samples.items()
    }
    matches = []
    pair_checks = 0
    parts = list(split_manifest.PARTS)
    for left_index, left_part in enumerate(parts):
        for right_part in parts[left_index + 1:]:
            for left_template, left_group, left_grams in grams[left_part]:
                for right_template, right_group, right_grams in grams[right_part]:
                    pair_checks += 1
                    if left_group == right_group:
                        raise AssertionError("A group was assigned to more than one split")
                    if near_jaccard(left_grams, right_grams):
                        matches.append({
                            "left_template": left_template,
                            "left_group": left_group,
                            "right_template": right_template,
                            "right_group": right_group,
                            "left_split": left_part,
                            "right_split": right_part,
                        })
    result = {
        "seed": 1729,
        "sample_templates_per_split": {part: len(rows) for part, rows in grams.items()},
        "jaccard_5gram_minimum": 0.85,
        "pair_checks": pair_checks,
        "cross_split_near_pairs": len(matches),
        "test_export_opened": False,
        "passed": not matches,
    }
    if matches:
        CROSS_SPLIT_DETAILS.write_text(json.dumps(matches, separators=(",", ":")), encoding="utf-8")
        result["private_details"] = str(CROSS_SPLIT_DETAILS)
    CROSS_SPLIT_REPORT.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2, sort_keys=True))
    if matches:
        raise AssertionError("Sampled cross-split near neighbors require resolution")


def diagnose():
    """Summarize privacy triggers and sampled label cues without exposing values."""
    if DIAGNOSTIC_REPORT.exists():
        raise FileExistsError("Diagnostic summary already exists; preserving it")
    source_check()
    privacy = Counter()
    rows = 0
    with SOURCE.open(encoding="utf-8-sig", newline="") as source:
        csv.field_size_limit(64 * 1024 * 1024)
        reader = csv.DictReader(source)
        for row in reader:
            rows += 1
            row_hits = set()
            for field in ("request_http_request", "request_body"):
                value = unquote(unquote(row.get(field) or ""))
                reason = sensitive_reason(row.get(field) or "")
                if reason:
                    row_hits.add(reason)
                    privacy[f"{field}_{reason}_rows"] += 1
                for name, pattern in (("credential_marker", CREDENTIAL),
                                      ("private_key_marker", PRIVATE_KEY),
                                      ("card_like_number", CARD), ("ssn_like_number", SSN),
                                      ("jwt_like_token", JWT)):
                    if pattern.search(value) and (name != "card_like_number" or
                                                  any(luhn_valid(match.group()) for match in pattern.finditer(value))):
                        row_hits.add(name)
                        privacy[f"{field}_{name}_rows"] += 1
            if row_hits:
                privacy["rows_triggering_screen"] += 1
                privacy.update(row_hits)
    reviews = json.loads(REVIEW.read_text(encoding="utf-8"))
    sample_summary = {}
    for sample_class in ("cmdi", "path_traversal", "benign"):
        examples = [row for row in reviews["counts_only_fields"] if row["sample_class"] == sample_class]
        summary = Counter()
        for row in examples:
            cues = row["cue_flags"]
            if cues.get("cmdi_signature", False) or cues["cmdi_shell_path"] or (
                    cues["cmdi_meta"] and cues["cmdi_word"]):
                summary["cmdi_strong_cue"] += 1
            if cues["path_traversal"] or cues["file_path"]:
                summary["path_strong_cue"] += 1
            if cues["cmdi_meta"]:
                summary["cmdi_metacharacter"] += 1
            if cues["cmdi_word"]:
                summary["cmdi_command_word"] += 1
            if cues["cmdi_shell_path"]:
                summary["cmdi_shell_path"] += 1
            if cues["path_traversal"]:
                summary["path_traversal_syntax"] += 1
            if cues["file_path"]:
                summary["sensitive_file_path_syntax"] += 1
            flags = row["source_flags"]
            if flags[0] and flags[1]:
                summary["both_target_labels"] += 1
            if flags[3]:
                summary["other_attack_label"] += 1
        sample_summary[sample_class] = {"n": len(examples), "cue_counts": dict(summary)}
    result = {"source_rows": rows, "privacy_screen": dict(privacy),
              "sample_label_cues": sample_summary,
              "interpretation": "cue counts are redacted triage only, not corrected labels"}
    DIAGNOSTIC_REPORT.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2, sort_keys=True))


def main():
    self_check()
    if len(sys.argv) != 2 or sys.argv[1] not in {"audit", "diagnose", "group", "split", "cross-split"}:
        raise SystemExit("usage: python -B scripts/prepare_cmdi_lfi.py {audit|diagnose|group|split|cross-split}")
    if not ROOT.is_dir():
        raise FileNotFoundError("Expected new extension data root is unavailable")
    {"audit": audit, "diagnose": diagnose, "group": group, "split": split,
     "cross-split": cross_split_neighbors}[sys.argv[1]]()


if __name__ == "__main__":
    main()
