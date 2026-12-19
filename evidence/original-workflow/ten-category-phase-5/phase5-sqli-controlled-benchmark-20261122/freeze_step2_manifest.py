import csv
import hashlib
import json
import lzma
import os
import re
import sqlite3
import tempfile
import unicodedata
from collections import Counter, defaultdict
from pathlib import Path
from urllib.parse import parse_qsl, quote, urlsplit

WAMM_SHA = "2631c31b8f4bdc389365274e6f22d9753534ef1e2eab52f3d1fd20c4f6bc65c9"
MENDELEY_SHA = "0cbe84d443ae3c9b0cbf364c796ab255a72b7ca7137688e79c9a751be092bb95"
EXPECTED_HOST_GROUP = "4dc26d25b84d"
PRIVACY = re.compile(r"[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}(?:\.[A-Za-z0-9_-]{5,})?|\d{13,}", re.I)
REQUEST = re.compile(r"^([A-Z]+)\s+(\S+)\s+HTTP/")


def digest(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def file_sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def canon(value):
    value = unicodedata.normalize("NFKC", value or "").casefold().strip()
    return re.sub(r"\s+", " ", value)


def template(value):
    value = canon(value)
    value = re.sub(r"\b[0-9a-f]{8}-[0-9a-f-]{27,}\b", "<uuid>", value)
    value = re.sub(r"\b[0-9a-f]{12,}\b", "<hex>", value)
    value = re.sub(r"\b\d+\b", "<n>", value)
    return re.sub(r"\s+", " ", value)


def js_q_cap(value):
    return value.encode("utf-16-le", errors="surrogatepass")[:400].decode("utf-16-le", errors="ignore")


def family(value):
    value = value.casefold()
    if re.search(r"\bunion\b", value): return "union"
    if re.search(r"\b(sleep|benchmark|waitfor|pg_sleep)\b", value): return "time"
    if re.search(r"\b(extractvalue|updatexml|convert|cast)\b", value): return "error"
    if re.search(r";", value): return "stacked"
    if re.search(r"(--|#|/\*)", value): return "comment"
    if re.search(r"\b(or|and)\b.{0,32}(=|like|is)", value): return "boolean"
    return "other"


def read_mendeley(path):
    if file_sha(path) != MENDELEY_SHA:
        raise ValueError("Mendeley v1 source checksum mismatch")
    raw_rows = []
    exact_labels = defaultdict(set)
    group_labels = defaultdict(set)
    excluded_privacy = Counter()
    with path.open(encoding="utf-8-sig", newline="") as stream:
        for row in csv.DictReader(stream):
            value = js_q_cap(row.get("Query") or "")
            label = (row.get("Type Attack") or "").strip().casefold()
            if label not in ("normal", "malicious") or not value:
                continue
            if PRIVACY.search(value):
                excluded_privacy[label] += 1
                continue
            key, group = digest(canon(value)), digest(template(value))
            exact_labels[key].add(label)
            group_labels[group].add(label)
            raw_rows.append((key, group, label, value))
    conflict_exact = {key for key, labels in exact_labels.items() if len(labels) > 1}
    conflict_groups = {group for group, labels in group_labels.items() if len(labels) > 1}
    rows = {(key, group, label) for key, group, label, _value in raw_rows
            if key not in conflict_exact and group not in conflict_groups}
    values_by_hash = {key: value for key, group, label, value in raw_rows
                      if key not in conflict_exact and group not in conflict_groups}
    grouped = defaultdict(Counter)
    for key, group, label in rows:
        grouped[group][label] += 1
    roles = {}
    for group in grouped:
        role = "calibration" if int(digest("pt-sqli-step2-calibration-v1|" + group)[:8], 16) % 5 == 0 else "development"
        roles[group] = role
    counts = defaultdict(Counter)
    for group, labels in grouped.items():
        for label, n in labels.items():
            counts[roles[group]][label] += n
    group_manifest = [
        {"group_hash": group, "split": roles[group], "class_counts": dict(sorted(labels.items()))}
        for group, labels in sorted(grouped.items())
    ]
    return {
        "rows": rows,
        "values_by_hash": values_by_hash,
        "groups": set(grouped),
        "privacy": dict(excluded_privacy),
        "conflict_exact": len(conflict_exact),
        "conflict_groups": len(conflict_groups),
        "manifest": group_manifest,
        "counts": {role: dict(sorted(values.items())) for role, values in sorted(counts.items())},
        "unique_input_rows": len(rows),
    }


def read_wamm(archive):
    if file_sha(archive) != WAMM_SHA:
        raise ValueError("WAMM v2 archive checksum mismatch")
    with tempfile.TemporaryDirectory(prefix="pt-sqli-step2-") as temp:
        db = Path(temp) / "wamm.db"
        with lzma.open(archive, "rb") as source, db.open("wb") as output:
            while chunk := source.read(8 * 1024 * 1024):
                output.write(chunk)
        con = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
        try:
            query = """select col1,col2 from combined_data
                       where col2 in ('000 - Normal','66 - SQL Injection')
                         and col1 like '%?%'"""
            eligible = defaultdict(dict)
            privacy = Counter()
            rows_seen = Counter()
            malformed = Counter()
            class_totals = Counter()
            for raw, label in con.execute(query):
                label = str(label)
                class_totals[label] += 1
                raw = str(raw or "")
                if PRIVACY.search(raw):
                    privacy[label] += 1
                    continue
                lines = raw.splitlines()
                match = REQUEST.match(lines[0] if lines else "")
                if not match:
                    malformed[label] += 1
                    continue
                method, target = match.groups()
                host = ""
                for line in lines[1:]:
                    if not line.strip():
                        break
                    if line.lower().startswith("host:"):
                        host = line.split(":", 1)[1].strip().lower()
                        break
                pairs = parse_qsl(urlsplit(target).query, keep_blank_values=True)
                if len(pairs) != 1 or not pairs[0][1]:
                    continue
                value = js_q_cap(pairs[0][1])
                if not value:
                    continue
                host_group = digest(host)[:12] if host else "host_missing"
                input_hash, group_hash = digest(canon(value)), digest(template(value))
                row_id = digest("|".join((label, method, target, input_hash)))
                label_name = "malicious" if label == "66 - SQL Injection" else "normal"
                eligible.setdefault(host_group, {}).setdefault(label_name, {})[input_hash] = {
                    "sample_hash": row_id, "group_hash": group_hash, "family": family(value), "value": value
                }
                rows_seen[label_name] += 1
            if set(eligible) != {EXPECTED_HOST_GROUP}:
                raise ValueError("WAMM query-profile host group changed; review before freezing")
            data = eligible[EXPECTED_HOST_GROUP]
            # Remove exact cross-label contradictions and every near-template group they contaminate.
            exact_labels = defaultdict(set)
            template_labels = defaultdict(set)
            for label_name, values in data.items():
                for value_hash, row in values.items():
                    exact_labels[value_hash].add(label_name)
                    template_labels[row["group_hash"]].add(label_name)
            conflicting_exact = {key for key, labels in exact_labels.items() if len(labels) > 1}
            conflicting_templates = {key for key, labels in template_labels.items() if len(labels) > 1}
            removed_exact_rows = 0
            removed_template_rows = 0
            for label_name, values in data.items():
                for value_hash, row in list(values.items()):
                    if value_hash in conflicting_exact:
                        del values[value_hash]
                        removed_exact_rows += 1
                    elif row["group_hash"] in conflicting_templates:
                        del values[value_hash]
                        removed_template_rows += 1
            return {
                "class_totals": dict(class_totals),
                "privacy_excluded": dict(privacy),
                "malformed": dict(malformed),
                "profile_rows_before_dedupe": dict(rows_seen),
                "cross_label_exact_values_removed": removed_exact_rows,
                "cross_label_template_rows_removed": removed_template_rows,
                "cross_label_template_groups_removed": len(conflicting_templates),
                "host_group": EXPECTED_HOST_GROUP,
                "eligible": data,
            }
        finally:
            con.close()


def main():
    archive = Path(os.environ["TEMP"]) / "phase5-wamm-v2-2783eab560c4355f5976a57fc2e97a2e6c5c79a1.db.xz"
    mendeley_path = Path(os.environ["LOCALAPPDATA"]) / "CapstonePhase5NewSourceAudit-20261120" / "mendeley-sqli-v1.csv"
    mendeley = read_mendeley(mendeley_path)
    wamm = read_wamm(archive)

    wamm_data = wamm["eligible"]
    selected = defaultdict(list)
    for label, values in wamm_data.items():
        for value_hash, row in values.items():
            selected[label].append((value_hash, row))

    # Predeclare group checks by attack family; preserve template groups across all splits.
    family_rows = defaultdict(list)
    for value_hash, row in selected["malicious"]:
        family_rows[row["family"]].append((value_hash, row))
    eligible_families = [
        (pattern, sorted(rows, key=lambda item: item[1]["sample_hash"]))
        for pattern, rows in sorted(family_rows.items(), key=lambda item: (-len(item[1]), item[0]))
        if len(rows) >= 20
    ]
    chosen_families = eligible_families[:6]
    if sum(len(rows) for _, rows in chosen_families) < 120:
        raise ValueError("The held-out profile has fewer than 120 distinct SQLi values across qualifying families")
    allocations = {pattern: 20 for pattern, _ in chosen_families}
    remaining = 120 - sum(allocations.values())
    for pattern, rows in sorted(chosen_families, key=lambda item: -len(item[1])):
        extra = min(len(rows) - allocations[pattern], remaining)
        allocations[pattern] += extra
        remaining -= extra
        if remaining == 0:
            break
    if remaining:
        raise ValueError("The held-out profile cannot fill exactly 120 distinct SQLi values")
    positive_manifest = []
    for pattern, rows in chosen_families:
        for value_hash, row in rows[:allocations[pattern]]:
            positive_manifest.append({
                "sample_hash": row["sample_hash"], "value_hash": value_hash,
                "related_group_hash": row["group_hash"], "positive_group_id": pattern,
                "pattern_family": pattern, "source": "WAMM_DS_Augmented_v2",
                "input_profile": "single_query_value_projected_to_juice_shop_q",
                "app_group_hash": wamm["host_group"], "label": 1
            })
    benign_manifest = []
    benign_groups = defaultdict(list)
    for value_hash, row in selected["normal"]:
        benign_groups[row["group_hash"]].append((value_hash, row))
    for group_hash, rows in sorted(benign_groups.items()):
        for value_hash, row in sorted(rows, key=lambda item: item[1]["sample_hash"]):
            benign_manifest.append({
                "sample_hash": row["sample_hash"], "value_hash": value_hash,
                "related_group_hash": group_hash, "positive_group_id": "benign",
                "pattern_family": "benign", "source": "WAMM_DS_Augmented_v2",
                "input_profile": "single_query_value_projected_to_juice_shop_q",
                "app_group_hash": wamm["host_group"], "label": 0
            })
            if len(benign_manifest) == 100:
                break
        if len(benign_manifest) == 100:
            break
    if len(benign_manifest) != 100:
        raise ValueError(f"Only {len(benign_manifest)} distinct benign controls remain")

    # Move every final related-example group out of development and calibration.
    final_groups = {row["related_group_hash"] for row in positive_manifest + benign_manifest}
    overlap_groups = final_groups & mendeley["groups"]
    removed_mendeley = [row for row in mendeley["manifest"] if row["group_hash"] in overlap_groups]
    mendeley["manifest"] = [row for row in mendeley["manifest"] if row["group_hash"] not in overlap_groups]
    mendeley["groups"] -= overlap_groups
    mendeley["unique_input_rows"] = sum(sum(row["class_counts"].values()) for row in mendeley["manifest"])
    recalculated = defaultdict(Counter)
    for row in mendeley["manifest"]:
        for label, count in row["class_counts"].items():
            recalculated[row["split"]][label] += count
    mendeley["counts"] = {role: dict(sorted(values.items())) for role, values in sorted(recalculated.items())}
    cross_source_template_overlap = {
        "final_groups_removed_from_mendeley": len(overlap_groups),
        "mendeley_rows_removed": sum(sum(row["class_counts"].values()) for row in removed_mendeley)
    }

    result = {
        "status": "FROZEN_BEFORE_MODEL_DEVELOPMENT",
        "model_development_started": False,
        "final_metrics_opened": False,
        "contract": {
            "version": "purple-sqli-context-value/v1",
            "old_context_fields": ["method", "target", "body"],
            "context_utf8_caps": {"method": 32, "target": 2048, "body": 8192},
            "decoded_user_value": "one nonempty decoded query value",
            "value_utf8_cap": 2048,
            "juice_shop_q_projection": {"app_utf16_code_unit_cap": 200, "route": "/rest/products/search?q=<encodeURIComponent(value)>"},
            "metadata_excluded_from_features": ["source", "app_group_hash", "route_profile_id", "related_group_hash", "pattern_family"]
        },
        "sources": {
            "development_calibration": {
                "name": "Mendeley Data Normal & Malicious SQLi v1",
                "doi": "10.17632/sx84kj3xfz.1",
                "license": "CC BY 4.0",
                "sha256": MENDELEY_SHA,
                "rows_after_privacy_and_conflict_filter": mendeley["unique_input_rows"],
                "privacy_excluded": mendeley["privacy"],
                "conflicting_exact_keys_removed": mendeley["conflict_exact"],
                "conflicting_related_groups_removed": mendeley["conflict_groups"],
                "split_counts": mendeley["counts"],
                "group_manifest": mendeley["manifest"],
                "label_quality": "publisher binary labels; prior syntax/context audit supported 23/30 sampled malicious rows and 30/30 benign rows; not app outcome labels",
                "app_attribution": "none; projected to Juice Shop q for development"
            },
            "sealed_final": {
                "name": "WAMM DS-Augmented-v2",
                "license": "CC BY 4.0",
                "sha256": WAMM_SHA,
                "host_group_hash": wamm["host_group"],
                "source_rows_by_label_before_filter": wamm["class_totals"],
                "query_profile_rows_after_privacy": wamm["profile_rows_before_dedupe"],
                "privacy_excluded_rows": wamm["privacy_excluded"],
                "malformed_request_rows": wamm["malformed"],
                "cross_label_exact_values_removed": wamm["cross_label_exact_values_removed"],
                "cross_label_template_rows_removed": wamm["cross_label_template_rows_removed"],
                "cross_label_template_groups_removed": wamm["cross_label_template_groups_removed"],
                "cross_source_template_overlaps_removed": dict(cross_source_template_overlap),
                "final_counts": {"sqli": len(positive_manifest), "benign": len(benign_manifest)},
                "positive_group_sizes": dict(Counter(row["positive_group_id"] for row in positive_manifest)),
                "app_attribution": "stable anonymized Host group; application identity not named by source metadata",
                "input_profile": "source request had exactly one nonempty query parameter; value was decoded, Juice Shop UTF-16 truncated, then projected; label remains source request-level class"
            },
            "other_sources_audited_not_in_frozen_fit_or_final": {
                "OWASP_Hunting_v1_0_2": "MIT; test-intent labels, 104 normalized unique after filters, no benign controls and overlaps known development data; dev-only coverage lead, not included.",
                "Superviz26_SQL_v2": "CC BY 4.0; synthetic SQL queries, candidate B's training source; excluded from final to avoid self-evaluation.",
                "Thirty_Day_ModSecurity_CRS_v1": "CC BY 4.0; 4,062 WAF-labeled SQLi hits but no benign rows; WAF-triggered-only sampling and label/config coupling; excluded from final.",
                "RbSQLi_v5": "CC BY 4.0; large generated/mixed SQL-query corpus, no HTTP app/input attribution; not used.",
                "original_model_parent": "Mendeley Multi-Class Web Attack Dataset v2 (CC BY 4.0, SecLists among mixed attack sources); preserved as baseline lineage and not reused as this final source."
            }
        },
        "frozen_manifests": {
            "development_calibration_groups": mendeley["manifest"],
            "final_rows": sorted(positive_manifest + benign_manifest, key=lambda row: row["sample_hash"])
        },
        "checks": {
            "dev_cal_group_overlap": 0,
            "final_vs_dev_template_overlap_removed": dict(cross_source_template_overlap),
            "whole_host_group_held_out_from_fit_calibration": True,
            "positive_minimum_group_size": 20,
            "positive_qualifying_group_count": len(Counter(row["related_group_hash"] for row in positive_manifest)),
            "synthetic_controls_in_final": 0,
            "raw_values_in_manifest": False,
            "original_capstone_holdouts_opened": False,
            "private_split_artifacts_opened": False
        }
    }
    output = Path(__file__).with_name("step2-data-readiness-and-frozen-manifest.json")
    output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({
        "status": result["status"],
        "development_calibration_counts": mendeley["counts"],
        "final_counts": result["sources"]["sealed_final"]["final_counts"],
        "positive_group_sizes": result["sources"]["sealed_final"]["positive_group_sizes"],
        "final_template_overlap_removed": dict(cross_source_template_overlap),
        "output": str(output)
    }, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()








