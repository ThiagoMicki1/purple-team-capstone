"""Create grouped, hash-only attestation and external dev/calibration XSS rows."""

import hashlib
import importlib.util
import json
import os
from collections import Counter, defaultdict
from pathlib import Path
from urllib.parse import parse_qsl, quote, urlsplit


ROOT = Path(__file__).resolve().parents[4]
HERE = Path(__file__).resolve().parent
TEMP = Path(os.environ["LOCALAPPDATA"]) / "Temp/phase5-xss-improvement-20261124"
DEV = Path(os.environ["LOCALAPPDATA"]) / "CapstonePhase2Staging"
PREVIOUS = ROOT / "evidence/original-workflow/ten-category-phase-5/phase5-xss-controlled-20261123"
DEV_HASHES = {
    "train-inputs.jsonl": "34ecdde8fc9153419e1414377bce6408f0c124b7433feba8d317c5c14acdc88b",
    "validation-inputs.jsonl": "94b734e18cf9dd608cf9defbc117f5180e369bbcb57ba5e097383c68fc565bfc",
}
PATT_REVISION = "08ea40e77db3f42ef8f20c65196f3936a19b6c86"
PATT_LICENSE = "a1c631e8d42f463b2275167321bb8c9ea1d40ee5f6f797c9f2e3cd5768263247"
SEED = "phase5-xss-improvement-dev-cal-20261124-v1"
TARGET_LIMIT = 2048


def sha_bytes(data):
    return hashlib.sha256(data).hexdigest()


def sha_file(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def load_previous_curator():
    path = PREVIOUS / "curate_xss_benchmark.py"
    spec = importlib.util.spec_from_file_location("previous_xss_curator", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def cap_target(value):
    target = "/search?q=" + quote(value, safe="-_.!~*'()", encoding="utf-8", errors="strict")
    return target if len(target.encode("utf-8")) <= TARGET_LIMIT else None


def make_record(value, label, source, group, group_key, template_id, pattern_family="mendeley_query"):
    target = cap_target(value)
    if target is None:
        return None
    return {
        "record_id": sha_bytes(f"{SEED}|{source}|{group_key}|{value}".encode("utf-8"))[:24],
        "label": label,
        "value": value,
        "method": "GET",
        "target": target,
        "body": "",
        "source": source,
        "group": group,
        "group_key": group_key,
        "template_group": template_id,
        "pattern_family": pattern_family,
        "input_profile": "projected_juice_shop_xss_search",
    }


def read_mendeley(name, curator, old_value_hashes, old_template_ids):
    path = DEV / name
    if sha_file(path) != DEV_HASHES[name]:
        raise ValueError(f"Approved development export hash changed: {name}")
    rows, stats = [], Counter()
    for line in path.read_text(encoding="utf-8").splitlines():
        row = json.loads(line)
        if row.get("label") not in ("xss", "benign"):
            continue
        try:
            pairs = parse_qsl(urlsplit(row["target"]).query, keep_blank_values=True,
                              strict_parsing=True, max_num_fields=128)
        except ValueError:
            stats["invalid_query_rows"] += 1
            continue
        q_values = [value for key, value in pairs if key == "q"]
        if len(q_values) != 1:
            stats["missing_or_ambiguous_q"] += 1
            continue
        value = q_values[0]
        normalized = curator.normalize(value)
        template = curator.template(value)
        value_hash = sha_bytes(normalized.encode("utf-8"))
        observed_template_id = sha_bytes(template.encode("utf-8"))[:24]
        if value_hash in old_value_hashes or observed_template_id in old_template_ids:
            stats["previous_failed_final_overlap_removed"] += 1
            continue
        target = cap_target(value)
        if target is None:
            stats["over_limit_removed"] += 1
            continue
        group_key = str(row["group"])
        source = "Mendeley-v2-approved-" + ("train" if name == "train-inputs.jsonl" else "validation")
        record = make_record(value, row["label"], source, "mendeley_q_" + row["label"],
                             group_key, observed_template_id)
        if record is not None:
            rows.append(record)
            stats[f"{row['label']}_retained"] += 1
    return rows, stats


def synthetic_controls(curator, old_value_hashes, old_template_ids):
    """Generate 200 benign strings in 50 template groups; parity controls stay split."""
    product = ["orange juice", "sparkling water", "notebook cover", "bike light", "travel mug",
               "wireless headphones", "glass bottle", "tea infuser", "phone case", "desk lamp"]
    names = ["O'Brien", "D'Arcy", "L'Enfant", "M'Baye", "N'Dour", "O'Keefe", "D'Amico", "D'Souza",
             "O'Rourke", "D'Angelo"]
    unicode = ["café crème", "naïve bayes", "piñata", "résumé", "smörgåsbord", "açaí", "façade",
               "jalapeño", "São Paulo", "東京"]
    tech = ["C++ API", "UTF-8 parser", "JSON schema", "TLS certificate", "Unicode normalization",
            "SQL query plan", "HTTP status code", "Python type hints", "Linux package manager",
            "WebSocket client"]
    values = []
    vocab = ["product guide", "delivery details", "care instructions", "size options", "color choices",
             "customer review", "return policy", "materials information", "store availability",
             "shipping estimate", "usage notes", "warranty information", "frequently asked questions",
             "catalog reference", "technical documentation", "examples and explanation"]
    for category, stems in (("product", product), ("apostrophe", names), ("unicode", unicode), ("technical", tech)):
        for family, stem in enumerate(stems):
            for variant in range(4):
                if category == "product":
                    value = f"{stem} {vocab[variant]} for model {family + 1} variant {variant + 1}"
                elif category == "apostrophe":
                    value = f"{stem} product {product[(family + variant) % len(product)]} {vocab[variant]}"
                elif category == "unicode":
                    value = f"{stem} {vocab[(family + variant) % len(vocab)]} {product[(family + variant) % len(product)]}"
                else:
                    value = f"{stem} {vocab[(family + variant) % len(vocab)]} reference {variant + 1}"
                values.append((category, family, variant, value))
    # Ten distinct long-query templates provide ordinary prose near the 2 KiB target bound.
    for family in range(10):
        for variant in range(4):
            words = []
            counter = 0
            while True:
                phrase = (f"{product[(family + counter + variant) % len(product)]} "
                          f"{vocab[(family + counter) % len(vocab)]} details ")
                proposal = "Please show the product catalog and delivery information. " + " ".join(words + [phrase])
                if cap_target(proposal) is None:
                    break
                words.append(phrase)
                counter += 1
            value = "Please show the product catalog and delivery information. " + " ".join(words)
            values.append(("long", family, variant, value))

    result, stats = [], Counter()
    seen_values, seen_templates = set(), set()
    for category, family, variant, value in values:
        normalized = curator.normalize(value)
        template = curator.template(value)
        value_hash = sha_bytes(normalized.encode("utf-8"))
        observed_template_id = sha_bytes(template.encode("utf-8"))[:24]
        if value_hash in old_value_hashes or observed_template_id in old_template_ids:
            stats["previous_failed_final_overlap_removed"] += 1
            continue
        if value_hash in seen_values:
            stats["exact_duplicate_removed"] += 1
            continue
        seen_values.add(value_hash)
        key = f"synthetic/{category}/{family:02d}"
        family_id = sha_bytes(key.encode("utf-8"))[:24]
        record = make_record(value, "benign", "synthetic_benign_v1", "synthetic_" + category,
                             key, family_id, "synthetic_" + category)
        if record is None:
            stats["over_limit_removed"] += 1
            continue
        if category == "long":
            stats["long_controls"] += 1
        result.append((category, family, record))
        seen_templates.add(family_id)
    stats["unique_template_groups"] = len(seen_templates)
    if len(result) != 200 or len(seen_templates) != 50:
        raise ValueError(f"Synthetic control generator produced {len(result)} rows / {len(seen_templates)} groups")
    return result, stats


def main():
    out_dir = TEMP / "development"
    out_dir.mkdir(parents=True, exist_ok=True)
    curator = load_previous_curator()
    previous_manifest = json.loads((PREVIOUS / "xss-final-manifest.json").read_text(encoding="utf-8"))
    old_value_hashes = {row["value_sha256"] for row in previous_manifest["positive_rows"] + previous_manifest["benign_rows"]}
    old_template_ids = {row["template_group"] for row in previous_manifest["positive_rows"]}
    old_benign_values = [value for _, value in curator.synthetic_benign()]
    old_template_ids.update(sha_bytes(curator.template(value).encode("utf-8"))[:24] for value in old_benign_values)

    patt_audit, patt_candidates, dev_values, dev_templates = curator.collect()
    patt_stats = Counter()
    remaining = []
    for row in patt_candidates:
        value_hash = sha_bytes(curator.normalize(row["value"]).encode("utf-8"))
        if value_hash in old_value_hashes or row["template_group"] in old_template_ids:
            patt_stats["previous_failed_final_rows_or_templates_removed"] += 1
            continue
        if row["source"] not in ("XSS Injection/1 - XSS Filter Bypass.md",
                                 "XSS Injection/5 - XSS in Angular.md"):
            patt_stats["other_sources_not_used_for_targeted_development"] += 1
            continue
        remaining.append(row)

    by_source = defaultdict(list)
    for row in remaining:
        by_source[row["source"]].append(row)
    patt_fit, patt_cal = [], []
    patt_split_counts = {}
    for source, rows in sorted(by_source.items()):
        rows = sorted(rows, key=lambda row: sha_bytes(f"{SEED}|{row['template_group']}".encode()))
        cal_count = 30 if "Filter Bypass" in source else 20
        if len(rows) <= cal_count:
            raise ValueError(f"Not enough source-disjoint rows for target group {source}")
        patt_cal.extend(rows[:cal_count])
        patt_fit.extend(rows[cal_count:])
        patt_split_counts[source] = {"fit": len(rows) - cal_count, "calibration": cal_count,
                                     "related_template_groups_kept_together": True}

    fit_m, fit_m_stats = read_mendeley("train-inputs.jsonl", curator, old_value_hashes, old_template_ids)
    cal_m, cal_m_stats = read_mendeley("validation-inputs.jsonl", curator, old_value_hashes, old_template_ids)
    fit_templates = {row["template_group"] for row in fit_m}
    cal_before = len(cal_m)
    cal_m = [row for row in cal_m if row["template_group"] not in fit_templates]
    cal_m_stats["fit_template_overlap_removed"] = cal_before - len(cal_m)

    synthetic, synthetic_stats = synthetic_controls(curator, old_value_hashes, old_template_ids)
    fit_controls, cal_controls = [], []
    for category, family, row in synthetic:
        (fit_controls if family % 2 == 0 else cal_controls).append(row)

    patt_fit_rows = [make_record(row["value"], "xss", "PayloadsAllTheThings", 
                                 "patt_" + ("filter_bypass" if "Filter Bypass" in row["source"] else "angular"),
                                 row["template_group"], row["template_group"], row["pattern_family"])
                     for row in patt_fit]
    patt_cal_rows = [make_record(row["value"], "xss", "PayloadsAllTheThings",
                                 "patt_" + ("filter_bypass" if "Filter Bypass" in row["source"] else "angular"),
                                 row["template_group"], row["template_group"], row["pattern_family"])
                     for row in patt_cal]
    fit_rows = [row for row in fit_m if row["label"] == "xss"] + [row for row in patt_fit_rows if row] + fit_controls
    cal_rows = [row for row in cal_m if row["label"] == "xss"] + [row for row in patt_cal_rows if row] + cal_controls
    cal_rows.extend(row for row in cal_m if row["label"] == "benign")
    fit_rows.extend(row for row in fit_m if row["label"] == "benign")

    fit_templates_all = {row["template_group"] for row in fit_rows}
    cal_templates_all = {row["template_group"] for row in cal_rows}
    exact_fit = {sha_bytes(curator.normalize(row["value"]).encode("utf-8")) for row in fit_rows}
    exact_cal = {sha_bytes(curator.normalize(row["value"]).encode("utf-8")) for row in cal_rows}
    if fit_templates_all & cal_templates_all or exact_fit & exact_cal:
        raise ValueError("development and calibration share exact values or template groups")

    for split, rows in (("fit", fit_rows), ("calibration", cal_rows)):
        (out_dir / f"{split}-rows.json").write_text(json.dumps({"rows": rows}, ensure_ascii=False), encoding="utf-8")

    def split_summary(rows):
        return {
            "rows": len(rows),
            "labels": dict(sorted(Counter(row["label"] for row in rows).items())),
            "positive_groups": dict(sorted(Counter(row["group"] for row in rows if row["label"] == "xss").items())),
            "benign_groups": dict(sorted(Counter(row["group"] for row in rows if row["label"] == "benign").items())),
            "unique_exact_values": len({sha_bytes(curator.normalize(row["value"]).encode("utf-8")) for row in rows}),
            "unique_template_groups": len({row["template_group"] for row in rows}),
            "no_raw_values_emitted": True,
        }

    manifests = {split: {"path_outside_repo": str(out_dir / f"{split}-rows.json"),
                         "sha256": sha_file(out_dir / f"{split}-rows.json"), **split_summary(rows)}
                 for split, rows in (("fit", fit_rows), ("calibration", cal_rows))}
    report = {
        "status": "GROUPED_DEV_CAL_READY",
        "protocol": "xss-dev-calibration/v1",
        "seed": SEED,
        "input_profile": {"method": "GET", "route": "/search", "parameter": "q", "body": "",
                           "decoded_user_value_feature": "q value after one parse_qsl decode",
                           "encoded_request_feature": "GET method + /search?q=<percent-encoded q> + empty body",
                           "target_utf8_cap": TARGET_LIMIT, "empty_is_scored": True,
                           "missing_or_over_limit_is_no_score": True},
        "development_exports": {name: {"sha256": sha_file(DEV / name)} for name in DEV_HASHES},
        "mendeley_query_rows": {"fit": dict(fit_m_stats), "calibration": dict(cal_m_stats)},
        "patt_source": {"revision": PATT_REVISION, "license_sha256": PATT_LICENSE,
                        "candidate_audit": patt_audit,
                        "old_failed_final_filter_counts": dict(patt_stats),
                        "targeted_groups_fit_calibration": patt_split_counts},
        "previous_failed_final_exclusions": {"positive_values_and_template_ids_from_redacted_manifest": True,
                                              "previous_synthetic_benign_templates_recomputed_from_generator_code": True,
                                              "raw_failed_final_fixture_opened": False,
                                              "capstone_original_holdouts_opened": False},
        "synthetic_benign_controls": {"fit_rows": len(fit_controls), "calibration_rows": len(cal_controls),
                                      "groups": dict(sorted(Counter(row["group"] for row in fit_controls + cal_controls).items())),
                                      "fit_calibration_templates_disjoint": True,
                                      "generation_stats": dict(synthetic_stats),
                                      "contains_near_limit_long_text": True},
        "split_overlap": {"exact_value_groups": 0, "template_groups": 0,
                          "mendeley_fit_validation_group_overlap_in_export": 0,
                          "PATT_template_grouped_split": True},
        "splits": manifests,
        "final_benchmark_scored": False,
        "model_fitting_started": False,
        "raw_values_in_report": False,
        "limitations": [
            "Mendeley exports have no app attribution; q values from other request contexts are projected to Juice Shop /search.",
            "PayloadsAllTheThings code examples indicate XSS testing intent, not observed execution.",
            "The failed final test rows and their positive templates were removed; source lineage overlap beyond exact/template checks is not provable.",
            "Synthetic long controls are stress controls, not a representative estimate of normal search lengths.",
        ],
    }
    (HERE / "xss-development-readiness.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"status": report["status"], "splits": {k: {key: v[key] for key in ("rows", "labels", "positive_groups", "benign_groups", "sha256")} for k, v in manifests.items()},
                      "patt_groups": patt_split_counts, "synthetic_counts": {"fit": len(fit_controls), "calibration": len(cal_controls)},
                      "exact_and_template_split_overlap": 0, "report": str(HERE / "xss-development-readiness.json"),
                      "raw_values_emitted": False}, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
