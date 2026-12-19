import collections, csv, hashlib, json, pathlib, re, sys, unicodedata

path = pathlib.Path(sys.argv[1])
digest = hashlib.sha256(path.read_bytes()).hexdigest()
counts = collections.Counter()
binary = collections.Counter()
duplicates = collections.Counter()
labels_by_value = collections.defaultdict(set)
empty = malformed = 0
max_bytes = 0
sensitive = collections.Counter()
patterns = {
    "email_like": re.compile(r"[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}", re.I),
    "bearer_like": re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~-]{16,}"),
    "aws_key_like": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "private_ipv4": re.compile(r"\b(?:10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.)\d{1,3}\.\d{1,3}\b"),
}
with path.open("r", encoding="utf-8-sig", newline="") as f:
    reader = csv.DictReader(f)
    fields = reader.fieldnames or []
    assert {"payload", "attack_type", "label"} <= set(fields), fields
    for row in reader:
        if None in row or any(value is None for value in row.values()):
            malformed += 1
            continue
        value = row["payload"] or ""
        attack_type = row["attack_type"] or ""
        binary[row["label"] or ""] += 1
        counts[attack_type] += 1
        if not value.strip():
            empty += 1
        max_bytes = max(max_bytes, len(value.encode("utf-8")))
        key = unicodedata.normalize("NFKC", value).casefold().strip()
        duplicates[key] += 1
        labels_by_value[key].add(attack_type)
        for name, pattern in patterns.items():
            if pattern.search(value):
                sensitive[name] += 1
assert counts == {"norm": 19304, "sqli": 10852, "xss": 532, "cmdi": 89, "path-traversal": 290}, counts
assert binary == {"norm": 19304, "anom": 11763}, binary
assert malformed == 0, malformed
summary = {
    "file": path.name,
    "sha256": digest,
    "fields": fields,
    "rows_by_attack_type": dict(sorted(counts.items())),
    "rows_by_binary_label": dict(sorted(binary.items())),
    "malformed_rows": malformed,
    "empty_payload_rows": empty,
    "max_payload_bytes": max_bytes,
    "exact_normalized_duplicate_rows_over_first": sum(n - 1 for n in duplicates.values() if n > 1),
    "normalized_keys_with_conflicting_attack_types": sum(1 for key, n in duplicates.items() if n > 1 and len(labels_by_value[key]) > 1),
    "privacy_pattern_matches": dict(sensitive),
    "privacy_scan_patterns": list(patterns),
}
print(json.dumps(summary, sort_keys=True, indent=2))
