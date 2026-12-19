"""Audit request-profile-matched Phase 5 candidates; never trains or prints inputs."""

from collections import Counter, defaultdict
import hashlib
import html
import json
import os
from pathlib import Path
import re
import unicodedata
from urllib.parse import parse_qsl, quote, unquote, urlsplit


SECLISTS_REVISION = "1a89b46c204032247592a1626e29f841cb0fe2a5"
TRAIN_SHA256 = "34ecdde8fc9153419e1414377bce6408f0c124b7433feba8d317c5c14acdc88b"
VALIDATION_SHA256 = "94b734e18cf9dd608cf9defbc117f5180e369bbcb57ba5e097383c68fc565bfc"
APP_REVISION = "57ffbd0982e2f8d7583bccbbe690446b1d2c911c"
APP_IMAGE_ID = "sha256:f34f94e810c61d6b96330832101795174c038093123617c49aae81be3a208daf"
DETECTOR_REVISION = "244fafd667a43063be9a981ea3bfb7aa1a973a68"
DETECTOR_IMAGE_ID = "sha256:e0537cf92a25197c96456f4c6ffee0579889ed3ac67de670fd10dd544dffce83"
FROZEN_MODEL_VERSION = "v1-17914f353edfc958"
FROZEN_THRESHOLDS = {"sqli": 0.20708153611682614, "xss": 0.23780463217514838}
ROUTES = {"sqli": "/rest/products/search", "xss": "/search"}
BOUNDS = {"method": 32, "target": 2048, "body": 8192}
SEED = "phase5-q-profile-group-split-20261120-v4"
POSITIVE_TEST_GROUPS = 6
POSITIVE_TEST_PER_GROUP = 20
BENIGN_TEST_PER_CATEGORY = 100
VALIDATION_FRACTION = 0.2


def digest_bytes(data):
    return hashlib.sha256(data).hexdigest()


def unquote_all(value):
    for _ in range(3):
        decoded = unquote(value)
        if decoded == value:
            break
        value = decoded
    return unicodedata.normalize("NFKC", html.unescape(value)).casefold()


def template(value, family):
    value = unquote_all(value)
    value = re.sub(r"(['\"])[^'\"]*\1", "'STR'", value)
    value = re.sub(r"\b(?:alert|prompt|confirm)\b", "CALL", value)
    value = re.sub(r"0x[0-9a-f]+", "HEX", value)
    value = re.sub(r"\b\d+\b", "N", value)
    value = re.sub(r"\s+", " ", value).strip()
    return family + ":" + value


def project_app_value(family, value):
    if family != "sqli":
        return value
    units = value.encode("utf-16-le", errors="strict")
    if len(units) <= 400:
        return value
    prefix = units[:400].decode("utf-16-le", errors="surrogatepass")
    if prefix and 0xD800 <= ord(prefix[-1]) <= 0xDBFF:
        return None  # encodeURIComponent rejects a lone surrogate after route truncation.
    return prefix


def profile_target(route, value, family):
    value = project_app_value(family, value)
    if value is None:
        return None
    try:
        encoded = quote(value, safe="-_.!~*'()", errors="strict")
    except UnicodeEncodeError:
        return None
    target = f"{route}?q={encoded}"
    if len(target.encode("utf-8")) > BOUNDS["target"]:
        return None
    return target


def read_development_values(stage):
    values = set()
    exports = {}
    for name, expected in (
        ("train-inputs.jsonl", TRAIN_SHA256),
        ("validation-inputs.jsonl", VALIDATION_SHA256),
    ):
        path = stage / name
        raw = path.read_bytes()
        actual = digest_bytes(raw)
        assert actual == expected, f"authorized development export digest changed: {name}"
        rows = [json.loads(line) for line in raw.decode("utf-8").splitlines()]
        assert rows and all(row.get("group") for row in rows)
        field_values = set()
        query_values = set()
        for row in rows:
            assert all(isinstance(row.get(field), str) for field in BOUNDS)
            field_values.update((row["target"], row["body"]))
            try:
                query_values.update(value for _, value in parse_qsl(row["target"], keep_blank_values=True))
            except ValueError:
                pass
        values.update(unquote_all(value) for value in field_values | query_values if value)
        exports[name] = {"sha256": actual, "rows": len(rows)}
    return values, exports


def product_names(config_path):
    lines = config_path.read_text(encoding="utf-8").splitlines()
    in_products = False
    names = []
    for line in lines:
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


def benign_queries(names):
    rows = {}
    for product_index, name in enumerate(names):
        words = re.findall(r"[^\W_]+(?:[-'][^\W_]+)*", name, flags=re.UNICODE)
        spans = {name.strip()}
        for width in (1, 2, 3):
            spans.update(" ".join(words[i:i + width]) for i in range(max(0, len(words) - width + 1)))
        group = digest_bytes(f"product:{product_index}:{unquote_all(name)}".encode())[:24]
        for value in spans:
            if len(value.strip()) < 2:
                continue
            value = value.strip()
            key = unquote_all(value)
            rows.setdefault(key, {"value": value, "groups": set()})["groups"].add(group)
    return rows


def candidate_files(root):
    sqli = sorted(
        path for path in (root / "Fuzzing" / "Databases" / "SQLi").rglob("*.txt")
        if path.name.casefold() != "nosql.txt"
    )
    xss = sorted((root / "Fuzzing" / "XSS" / "robot-friendly").rglob("*.txt"))
    xss += sorted((root / "Fuzzing" / "XSS" / "Polyglots").rglob("*.txt"))
    return {"sqli": sqli, "xss": sorted(xss)}


def read_attack_rows(files, root):
    rows = {"sqli": [], "xss": []}
    file_stats = {}
    for family, paths in files.items():
        for path in paths:
            relative = path.relative_to(root).as_posix()
            raw = path.read_bytes()
            file_stats[relative] = {"sha256": digest_bytes(raw), "bytes": len(raw)}
            values = []
            over_bound = 0
            nonempty = 0
            projection_skips = 0
            for line_number, line in enumerate(raw.decode("utf-8", errors="replace").splitlines(), 1):
                value = line.strip().lstrip("\ufeff")
                if not value or value.startswith("#"):
                    continue
                nonempty += 1
                projected = project_app_value(family, value)
                target = profile_target(ROUTES[family], value, family)
                if projected is None:
                    projection_skips += 1
                    continue
                if target is None:
                    over_bound += 1
                    continue
                exact_key = unicodedata.normalize("NFKC", projected)
                group_key = template(projected, family)
                rows[family].append({
                    "value": projected,
                    "target": target,
                    "exact_key": exact_key,
                    "group": digest_bytes(group_key.encode("utf-8"))[:24],
                    "source": relative,
                    "line": line_number,
                    "id": digest_bytes(f"{family}|{relative}|{line_number}|{exact_key}".encode())[:24],
                })
                values.append(projected)
            file_stats[relative]["source_nonempty_lines"] = nonempty
            file_stats[relative]["not_reported_after_app_projection"] = projection_skips
            file_stats[relative]["candidate_rows"] = len(values)
            file_stats[relative]["unique_values"] = len(set(values))
            file_stats[relative]["over_runtime_target_bound"] = over_bound
    return rows, file_stats


def dedupe_and_overlap(rows, dev_values):
    report = {}
    cleaned = {"sqli": [], "xss": []}
    cross_label = defaultdict(set)
    for family, items in rows.items():
        seen = set()
        duplicate_count = 0
        exact_dev = 0
        template_dev = 0
        overlapped_groups = set()
        for item in items:
            if item["exact_key"] in seen:
                duplicate_count += 1
                continue
            seen.add(item["exact_key"])
            normalized = unquote_all(item["value"])
            if normalized in dev_values:
                exact_dev += 1
            group_template = digest_bytes(template(item["value"], family).encode("utf-8"))[:24]
            if group_template in dev_templates:
                template_dev += 1
                overlapped_groups.add(item["group"])
            cross_label[normalized].add(family)
            item["normalized_key"] = normalized
            cleaned[family].append(item)
        report[family] = {
            "source_lines_within_bound": len(items),
            "within_family_exact_duplicates_removed": duplicate_count,
            "unique_before_dev_overlap_exclusion": len(seen),
            "exact_value_overlap_with_approved_dev_fields": exact_dev,
            "template_overlap_rows_with_approved_dev_fields": template_dev,
            "template_overlap_groups_with_approved_dev_fields": len(overlapped_groups),
            "template_groups_before_dev_overlap_exclusion": len({row["group"] for row in cleaned[family]}),
            "template_groups_excluded_for_dev_overlap": len(overlapped_groups),
        }
    conflicted = {value for value, labels in cross_label.items() if len(labels) > 1}
    for family in cleaned:
        excluded_groups = {
            row["group"] for row in cleaned[family]
            if digest_bytes(template(row["value"], family).encode("utf-8"))[:24] in dev_templates
        }
        cleaned[family] = [row for row in cleaned[family]
                           if row["normalized_key"] not in conflicted and row["group"] not in excluded_groups]
        source_by_template = defaultdict(set)
        for row in cleaned[family]:
            source_by_template[row["group"]].add(row["source"])
        canonical_source = {group: min(sources) for group, sources in source_by_template.items()}
        before = len(cleaned[family])
        cleaned[family] = [row for row in cleaned[family]
                           if row["source"] == canonical_source[row["group"]]]
        report[family]["cross_file_near_duplicate_rows_removed"] = before - len(cleaned[family])
        report[family]["source_group_counts_after_overlap_exclusion"] = dict(sorted(
            Counter(row["source"] for row in cleaned[family]).items()
        ))
    return cleaned, report, len(conflicted)


def stable_order(kind, key):
    return digest_bytes(f"{SEED}|{kind}|{key}".encode("utf-8"))


def validation_groups(groups, kind, minimum_rows=1, minimum_groups=1, maximum_groups=None):
    total = sum(len(rows) for rows in groups.values())
    target = max(minimum_rows, int(total * VALIDATION_FRACTION + 0.999999))
    ordered = sorted(groups, key=lambda group: (-len(groups[group]), stable_order(kind, group)))
    training_anchor = ordered[0]
    selected = set()
    selected_rows = 0
    for group in ordered[1:]:
        if selected_rows >= target and len(selected) >= minimum_groups:
            break
        if maximum_groups is not None and len(selected) >= maximum_groups:
            break
        selected.add(group)
        selected_rows += len(groups[group])
    assert selected and training_anchor not in selected and len(selected) < len(groups)
    return selected


def build_positive_splits(cleaned):
    split_rows = {name: {"sqli": [], "xss": []} for name in ("train", "validation", "test")}
    summaries = {}
    for family, rows in cleaned.items():
        by_source = defaultdict(list)
        for row in rows:
            by_source[row["source"]].append(row)
        eligible = [source for source, members in by_source.items()
                    if len(members) >= POSITIVE_TEST_PER_GROUP]
        test_sources = sorted(
            eligible, key=lambda source: (len(by_source[source]), stable_order(f"test-{family}", source))
        )[:POSITIVE_TEST_GROUPS]
        assert len(test_sources) == POSITIVE_TEST_GROUPS
        dev_groups = {source: members for source, members in by_source.items() if source not in test_sources}
        validation_sources = validation_groups(
            dev_groups, f"validation-{family}", minimum_groups=3,
            maximum_groups=max(3, (len(dev_groups) + 3) // 4),
        )
        train_sources = set(dev_groups) - validation_sources
        assert train_sources and validation_sources and not (train_sources & validation_sources)
        selected_test = []
        for source in test_sources:
            members = sorted(by_source[source], key=lambda row: stable_order(f"test-row-{family}", row["id"]))
            selected_test.extend(members[:POSITIVE_TEST_PER_GROUP])
        assignments = {
            "train": train_sources,
            "validation": validation_sources,
            "test": set(test_sources),
        }
        for split, sources in assignments.items():
            if split == "test":
                members = selected_test
            else:
                members = [row for source in sorted(sources) for row in by_source[source]]
            split_rows[split][family] = [{
                "id": row["id"], "group": f"{family}:{row['source']}", "category": family,
                "label": family, "method": "GET", "target": row["target"], "body": "",
            } for row in members]
        summaries[family] = {
            "candidate_positive_rows": len(rows),
            "candidate_provenance_groups": len(by_source),
            "test_groups": {source: len(by_source[source]) for source in sorted(test_sources)},
            "test_positive_rows": len(split_rows["test"][family]),
            "test_rows_reserved_but_not_sampled": sum(len(by_source[source]) for source in test_sources)
                - len(split_rows["test"][family]),
            "validation_groups": {source: len(dev_groups[source]) for source in sorted(validation_sources)},
            "train_groups": {source: len(dev_groups[source]) for source in sorted(train_sources)},
            "train_positive_rows": len(split_rows["train"][family]),
            "validation_positive_rows": len(split_rows["validation"][family]),
        }
    return split_rows, summaries


def benign_candidates(normal_queries, dev_values, cleaned):
    attack_values = {family: {row["normalized_key"] for row in rows}
                     for family, rows in cleaned.items()}
    attack_templates = {family: {digest_bytes(template(row["value"], family).encode("utf-8"))[:24]
                                 for row in rows}
                        for family, rows in cleaned.items()}
    report = {"exact_dev_overlap_removed": 0, "template_dev_overlap_removed": 0,
              "positive_exact_or_template_conflicts_removed": 0}
    kept = []
    seen = set()
    for key, row in sorted(normal_queries.items()):
        if key in seen:
            continue
        seen.add(key)
        value = row["value"]
        if key in dev_values:
            report["exact_dev_overlap_removed"] += 1
            continue
        if any(digest_bytes(template(value, family).encode("utf-8"))[:24] in dev_templates
               for family in ROUTES):
            report["template_dev_overlap_removed"] += 1
            continue
        if any(key in attack_values[family]
               or digest_bytes(template(value, family).encode("utf-8"))[:24] in attack_templates[family]
               for family in ROUTES):
            report["positive_exact_or_template_conflicts_removed"] += 1
            continue
        group = digest_bytes(template(value, "ordinary-query").encode("utf-8"))[:24]
        target_profiles = {}
        for family in ROUTES:
            target = profile_target(ROUTES[family], value, family)
            if target is not None:
                target_profiles[family] = target
        if set(target_profiles) != set(ROUTES):
            continue
        kept.append({"id": digest_bytes(f"benign|{key}".encode("utf-8"))[:24],
                     "value": value, "group": group, "targets": target_profiles})
    return kept, report


def build_benign_splits(candidates):
    groups = defaultdict(list)
    for row in candidates:
        groups[row["group"]].append(row)
    ordered = sorted(groups, key=lambda group: stable_order("benign-test", group))
    test_groups = set()
    available = 0
    for group in ordered:
        if available >= BENIGN_TEST_PER_CATEGORY:
            break
        test_groups.add(group)
        available += len(groups[group])
    assert available >= BENIGN_TEST_PER_CATEGORY
    dev_groups = {group: rows for group, rows in groups.items() if group not in test_groups}
    validation = validation_groups(dev_groups, "validation-benign", minimum_rows=100)
    train = set(dev_groups) - validation
    assert train and validation
    test_rows = []
    for group in sorted(test_groups):
        test_rows.extend(groups[group])
    test_rows = sorted(test_rows, key=lambda row: stable_order("benign-test-row", row["id"]))[:BENIGN_TEST_PER_CATEGORY]
    assignments = {"train": train, "validation": validation, "test": test_groups}
    results = {name: {"sqli": [], "xss": []} for name in ("train", "validation", "test")}
    for split, selected_groups in assignments.items():
        rows = test_rows if split == "test" else [row for group in sorted(selected_groups) for row in groups[group]]
        for family in ROUTES:
            results[split][family] = [{
                "id": row["id"], "group": f"benign:{row['group']}", "category": family,
                "label": "benign", "method": "GET", "target": row["targets"][family], "body": "",
            } for row in rows]
    summary = {
        "candidate_unique_query_values": len(candidates),
        "candidate_template_groups": len(groups),
        "test_template_groups": len(test_groups),
        "test_benign_per_category": {family: len(results["test"][family]) for family in ROUTES},
        "validation_template_groups": len(validation),
        "train_template_groups": len(train),
        "train_benign_per_category": {family: len(results["train"][family]) for family in ROUTES},
        "validation_benign_per_category": {family: len(results["validation"][family]) for family in ROUTES},
    }
    return results, summary


def merge_split_rows(positive, benign):
    merged = {}
    for split in ("train", "validation", "test"):
        merged[split] = []
        for family in ROUTES:
            merged[split].extend(positive[split][family])
            merged[split].extend(benign[split][family])
        merged[split].sort(key=lambda row: (row["category"], row["label"], row["id"]))
    return merged


def freeze_splits(local, splits, positive_summary, benign_summary):
    root = local / "CapstonePhase5DataAudit" / "proposed-splits-20261120-v4"
    manifest = {
        "dataset_version": "phase5-q-profile-group-split-20261120-v4",
        "seed": SEED,
        "training_performed": False,
        "evaluation_scored": False,
        "input_fields": ["method", "target", "body"],
        "input_profile": "GET + fixed category route + one q parameter + empty body",
        "runtime_projection": "SQLi value truncated to 200 JavaScript UTF-16 code units before encodeURIComponent; XSS value encoded without that truncate; target UTF-8 <= 2048; Detector request_text fields remain method,target,body with runtime byte bounds.",
        "grouping": "Malicious positives grouped by SecLists source file after exact/template overlap exclusions; benign controls grouped by normalized query template. Groups never cross train/validation/test. The largest remaining group anchors training; positive validation takes the next-largest whole source groups until its 20% row target and at least three groups, capped at one quarter of development groups; benign validation reserves at least 100 control rows.",
        "positive_groups": positive_summary,
        "benign_groups": benign_summary,
        "acceptance_limits": {
            "positives_per_category": 120,
            "minimum_detections_per_category": 114,
            "benign_controls_per_category": 100,
            "maximum_false_alerts_per_category": 1,
            "positive_group_minimum_size": 20,
            "minimum_recall_for_groups_at_least_minimum_size": 0.8,
        },
        "splits": {},
    }
    bytes_by_split = {}
    for name, rows in splits.items():
        data = "".join(json.dumps(row, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n"
                       for row in rows).encode("utf-8")
        bytes_by_split[name] = data
        manifest["splits"][f"{name}.jsonl"] = {
            "sha256": digest_bytes(data), "rows": len(rows),
            "category_counts": {family: {
                "positives": sum(row["category"] == family and row["label"] == family for row in rows),
                "benign": sum(row["category"] == family and row["label"] == "benign" for row in rows),
            } for family in ROUTES},
            "groups": len({row["group"] for row in rows}),
        }
    manifest["acceptance_test_counts"] = {
        family: {"positives": manifest["splits"]["test.jsonl"]["category_counts"][family]["positives"],
                 "benign": manifest["splits"]["test.jsonl"]["category_counts"][family]["benign"],
                 "positive_group_sizes": sorted(Counter(
                     row["group"] for row in splits["test"]
                     if row["category"] == family and row["label"] == family
                 ).values())}
        for family in ROUTES
    }
    for family in ROUTES:
        assert manifest["acceptance_test_counts"][family]["positives"] == 120
        assert manifest["acceptance_test_counts"][family]["benign"] == 100
        assert manifest["acceptance_test_counts"][family]["positive_group_sizes"] == [20] * 6
    assert all(row["method"] == "GET" and row["body"] == ""
               for rows in splits.values() for row in rows)
    assert all(len(row["target"].encode("utf-8")) <= BOUNDS["target"]
               for rows in splits.values() for row in rows)
    split_ids = {name: {row["id"] for row in rows} for name, rows in splits.items()}
    split_groups = {name: {row["group"] for row in rows} for name, rows in splits.items()}
    split_inputs = {name: {(row["method"], row["target"], row["body"]) for row in rows}
                    for name, rows in splits.items()}
    assert all(len(split_inputs[name]) == len(splits[name]) for name in splits)
    assert not (split_ids["train"] & split_ids["validation"] or split_ids["train"] & split_ids["test"]
                or split_ids["validation"] & split_ids["test"])
    assert not (split_groups["train"] & split_groups["validation"] or split_groups["train"] & split_groups["test"]
                or split_groups["validation"] & split_groups["test"])
    assert not (split_inputs["train"] & split_inputs["validation"]
                or split_inputs["train"] & split_inputs["test"]
                or split_inputs["validation"] & split_inputs["test"])
    manifest["exact_input_overlap_across_splits"] = 0
    manifest["group_overlap_across_splits"] = 0
    manifest["original_holdouts_opened"] = False
    if root.exists():
        existing = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
        assert existing == manifest, "existing frozen split manifest differs; refusing overwrite"
        for name, data in bytes_by_split.items():
            assert (root / f"{name}.jsonl").read_bytes() == data, "existing split differs; refusing overwrite"
    else:
        root.mkdir(parents=True)
        for name, data in bytes_by_split.items():
            (root / f"{name}.jsonl").write_bytes(data)
        (root / "manifest.json").write_text(json.dumps(manifest, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    assert json.loads((root / "manifest.json").read_text(encoding="utf-8")) == manifest
    loaded = {}
    for name, expected in manifest["splits"].items():
        raw = (root / name).read_bytes()
        assert digest_bytes(raw) == expected["sha256"]
        loaded[name.removesuffix(".jsonl")] = [json.loads(line) for line in raw.decode("utf-8").splitlines()]
        assert len(loaded[name.removesuffix(".jsonl")]) == expected["rows"]
        assert all(row["method"] == "GET" and row["body"] == "" for row in loaded[name.removesuffix(".jsonl")])
        for row in loaded[name.removesuffix(".jsonl")]:
            assert len(row["method"].encode("utf-8")) <= BOUNDS["method"]
            assert len(row["target"].encode("utf-8")) <= BOUNDS["target"]
            assert len(row["body"].encode("utf-8")) <= BOUNDS["body"]
            parsed = urlsplit(row["target"])
            params = parse_qsl(parsed.query, keep_blank_values=True, strict_parsing=True, max_num_fields=1)
            expected_route = ROUTES[row["category"]]
            assert not parsed.scheme and not parsed.netloc and not parsed.fragment and parsed.path == expected_route
            assert len(params) == 1 and params[0][0] == "q"
    read_inputs = {name: {(row["method"], row["target"], row["body"]) for row in rows}
                   for name, rows in loaded.items()}
    read_groups = {name: {row["group"] for row in rows} for name, rows in loaded.items()}
    assert all(len(read_inputs[name]) == len(loaded[name]) for name in loaded)
    assert not (read_inputs["train"] & read_inputs["validation"] or read_inputs["train"] & read_inputs["test"]
                or read_inputs["validation"] & read_inputs["test"])
    assert not (read_groups["train"] & read_groups["validation"] or read_groups["train"] & read_groups["test"]
                or read_groups["validation"] & read_groups["test"])
    return root, manifest


def main():
    assert profile_target(ROUTES["sqli"], "plain query", "sqli") == "/rest/products/search?q=plain%20query"
    assert template("<svg onload=alert(1)>", "xss") == template("<svg onload=confirm(2)>", "xss")
    assert len(project_app_value("sqli", "a" * 201)) == 200
    assert len(project_app_value("xss", "a" * 201)) == 201
    assert project_app_value("sqli", "a" * 199 + "😀") is None
    local = Path(os.environ["LOCALAPPDATA"])
    data_root = local / "CapstonePhase5DataAudit" / "SecLists"
    app_root = Path(r"C:\p5s20261120\js")
    stage = local / "CapstonePhase2Staging"
    assert (data_root / ".git").exists()
    assert (app_root / ".git").exists()
    assert __import__("subprocess").check_output(
        ["git", "-C", str(data_root), "rev-parse", "HEAD"], text=True
    ).strip() == SECLISTS_REVISION
    assert __import__("subprocess").check_output(
        ["git", "-C", str(app_root), "rev-parse", "HEAD"], text=True
    ).strip() == APP_REVISION

    dev_values, dev_exports = read_development_values(stage)
    global dev_templates
    dev_templates = set()
    for value in dev_values:
        for family in ("sqli", "xss"):
            dev_templates.add(digest_bytes(template(value, family).encode("utf-8"))[:24])

    source_files = candidate_files(data_root)
    raw_rows, file_stats = read_attack_rows(source_files, data_root)
    cleaned, family_report, cross_label_conflicts = dedupe_and_overlap(raw_rows, dev_values)

    config = app_root / "config" / "default.yml"
    names = product_names(config)
    normal_queries = benign_queries(names)
    benign_exact_overlap = sum(key in dev_values for key in normal_queries)
    benign_rows, benign_exclusions = benign_candidates(normal_queries, dev_values, cleaned)
    positive_splits, positive_split_summary = build_positive_splits(cleaned)
    benign_splits, benign_split_summary = build_benign_splits(benign_rows)
    splits = merge_split_rows(positive_splits, benign_splits)
    split_root, split_manifest = freeze_splits(local, splits, positive_split_summary, benign_split_summary)
    benign_targets = {
        family: sum(profile_target(ROUTES[family], row["value"], family) is not None for row in benign_rows)
        for family in ROUTES
    }

    template_groups = {}
    for family, items in cleaned.items():
        counts = Counter(row["group"] for row in items)
        provenance_counts = Counter(row["source"] for row in items)
        templates_by_source = defaultdict(set)
        for row in items:
            templates_by_source[row["group"]].add(row["source"])
        template_groups[family] = {
            "unique_rows_after_exact_dedupe_and_cross_label_conflicts": len(items),
            "template_groups": len(counts),
            "groups_with_at_least_20_positives": sum(count >= 20 for count in counts.values()),
            "largest_template_group": max(counts.values(), default=0),
            "smallest_nonempty_group": min(counts.values(), default=0),
            "provenance_file_groups": len(provenance_counts),
            "provenance_file_groups_with_at_least_20_positives": sum(
                count >= 20 for count in provenance_counts.values()
            ),
            "largest_provenance_file_group": max(provenance_counts.values(), default=0),
            "template_fingerprints_spanning_multiple_files": sum(
                len(sources) > 1 for sources in templates_by_source.values()
            ),
            "near_duplicate_rows_in_files_beyond_canonical_file": sum(
                len(sources) - 1 for sources in templates_by_source.values() if len(sources) > 1
            ),
            "provenance_group_counts": dict(sorted(provenance_counts.items())),
        }

    report = {
        "audit_only": True,
        "training_performed": False,
        "evaluation_scored": False,
        "original_holdouts_opened": False,
        "historical_crs_eval_opened_or_modified": False,
        "inputs_printed": False,
        "seclists": {
            "revision": SECLISTS_REVISION,
            "repository_url": f"https://github.com/danielmiessler/SecLists/tree/{SECLISTS_REVISION}",
            "collection_method": "shallow sparse Git checkout pinned to this commit; only Fuzzing/Databases/SQLi, Fuzzing/XSS/robot-friendly, and Fuzzing/XSS/Polyglots were materialized",
            "license_path": "LICENSE",
            "license_url": f"https://github.com/danielmiessler/SecLists/blob/{SECLISTS_REVISION}/LICENSE",
            "license_sha256": digest_bytes((data_root / "LICENSE").read_bytes()),
            "license_type": "MIT per repository LICENSE",
            "rights_limit": "Repository-level MIT terms verified; per-file upstream author rights and attribution were not independently re-established for this aggregated collection.",
            "label_semantics": "SQLi/XSS test-payload intent from category directory; exploitability not asserted",
            "label_quality_limit": "The official XSS list README says some vectors need page interaction/context and must be understood/customized; no target-app execution was performed.",
            "xss_readme_url": f"https://github.com/danielmiessler/SecLists/blob/{SECLISTS_REVISION}/Fuzzing/XSS/robot-friendly/README.md",
            "source_file_count_by_family": {family: len(paths) for family, paths in source_files.items()},
            "source_file_manifest": file_stats,
            "family_counts": family_report,
            "cross_label_exact_conflicting_values": cross_label_conflicts,
            "template_groups_after_overlap_checks": template_groups,
        },
        "ordinary_search_controls": {
            "source": "Juice Shop default product catalog",
            "app_revision": APP_REVISION,
            "repository_url": f"https://github.com/juice-shop/juice-shop/tree/{APP_REVISION}",
            "license_path": "LICENSE",
            "license_url": f"https://github.com/juice-shop/juice-shop/blob/{APP_REVISION}/LICENSE",
            "license_sha256": digest_bytes((app_root / "LICENSE").read_bytes()),
            "catalog_path": "config/default.yml",
            "catalog_sha256": digest_bytes(config.read_bytes()),
            "product_title_count": len(names),
            "unique_full_title_and_token_query_values": len(normal_queries),
            "exact_overlap_with_approved_dev_fields": benign_exact_overlap,
            "exclusions": benign_exclusions,
            "values_available_after_all_overlap_removal": len(benign_rows),
            "profile_targets_within_2048_bytes": benign_targets,
            "label_semantics": "synthetic ordinary catalog-derived query terms; not observed user traffic",
        },
        "deployed_input_contract": {
            "app_source_revision": APP_REVISION,
            "app_image_id": APP_IMAGE_ID,
            "detector_source_revision": DETECTOR_REVISION,
            "detector_image_id": DETECTOR_IMAGE_ID,
            "frozen_model_version": FROZEN_MODEL_VERSION,
            "frozen_thresholds": FROZEN_THRESHOLDS,
            "runtime_profile_was_executed_during_this_audit": False,
            "fields": ["method", "target", "body"],
            "method": "GET",
            "target_profiles": {family: f"{route}?q=<encodeURIComponent(value)>" for family, route in ROUTES.items()},
            "body": "",
            "target_utf8_limit": BOUNDS["target"],
            "runtime_sources": {
                "event_target_builder": "lib/purpleTeamEvents.ts::reportScoredInput",
                "sqli_caller_and_200_utf16_unit_truncation": "routes/search.ts::searchProducts",
                "xss_caller": "lib/startup/registerWebsocketEvents.ts::verifyLocalXssChallenge",
                "signed_event_to_detector_fields": "phase5-owner-approved-rerun-20261120/detector-build-context/ids.py::ScoringHandler",
                "detector_input_serializer": "scripts/offline_detector.py::request_text",
            },
            "transformation": "App profile is reconstructed as GET, encoded fixed route?q=value, empty body; deployed scorer then JSON-serializes [method,target,body] using existing byte-bounded Detector request_text. No added fields are used.",
        },
        "approved_development_exports": dev_exports,
        "duplicate_method": "project inputs through the app's runtime truncation/encoding rules, then exact and URL-decoded template-fingerprint overlap against only the named approved train and validation exports; remove cross-file duplicate template rows and split by source file/template group",
        "proposed_fresh_grouped_split": {
            "approval_required_before_training": True,
            "offline_data_directory": str(split_root),
            "manifest_sha256": digest_bytes((split_root / "manifest.json").read_bytes()),
            "manifest": split_manifest,
            "dataset_independence_limit": "Group-disjoint held-out source files within this pinned SecLists repository; not an independently collected malicious corpus. Ordinary controls are synthetic catalog terms, not captured user traffic.",
        },
        "data_readiness_verdict": "Proposed for offline development only; owner approval is required before training. The row shape matches the deployed profiles, but repository-internal test groups and synthetic benign controls do not establish independent real-traffic performance.",
        "known_limits": [
            "SecLists rows are intent labels from payload-list categories, not proof that a vulnerable app executes the input.",
            "The source has file provenance but no author-supplied template groups; the audit derives template groups conservatively from decoded, normalized syntax.",
            "Catalog-derived ordinary queries cover the pinned app's vocabulary but are not captured user search traffic.",
            "Positive source groups are files from one aggregated repository; the held-out test is disjoint by source file but not independent by parent dataset.",
            "The repository-wide MIT license is present, but this audit did not independently verify every upstream contributor's rights or attribution for each imported list.",
            "No row-level overlap check was performed against the sealed capstone holdouts or the historical CRS evaluation.",
        ],
    }
    print(json.dumps(report, sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
