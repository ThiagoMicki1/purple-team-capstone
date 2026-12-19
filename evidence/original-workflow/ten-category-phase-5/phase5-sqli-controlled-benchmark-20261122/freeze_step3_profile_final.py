import hashlib
import importlib.util
import json
import lzma
import os
import re
import sqlite3
import tempfile
import unicodedata
from collections import Counter, defaultdict
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

HERE = Path(__file__).parent
ROOT = Path.cwd()
OUT = HERE / "step3-profile-final-manifest.json"
ATTEST = HERE / "step3-profile-final-preopen-attestation.json"
REPORT = HERE / "step3-profile-final-readiness.md"
SCORER = HERE / "score_step3_profile_final.py"
ARCHIVE = Path(os.environ["TEMP"]) / "phase5-wamm-v2-2783eab560c4355f5976a57fc2e97a2e6c5c79a1.db.xz"
WAMM_SHA = "2631c31b8f4bdc389365274e6f22d9753534ef1e2eab52f3d1fd20c4f6bc65c9"
MENDELEY_SHA = "0cbe84d443ae3c9b0cbf364c796ab255a72b7ca7137688e79c9a751be092bb95"
EXPECTED_HOST_GROUP = "4dc26d25b84d"
REQUEST = re.compile(r"^([A-Z]+)\s+(\S+)\s+HTTP/")
PRIVACY = re.compile(r"[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}(?:\.[A-Za-z0-9_-]{5,})?|\d{13,}", re.I)
PROFILES = ("juice_shop_query", "vampi_username_path", "wordpress_json_title")
POSITIVE_QUOTAS = {
    "juice_shop_query": {"time": 34, "union": 6},
    "vampi_username_path": {"time": 33, "union": 7},
    "wordpress_json_title": {"time": 33, "union": 7},
}
PUBLIC_BENIGN_QUOTAS = {"juice_shop_query": 27, "vampi_username_path": 26, "wordpress_json_title": 27}
SYNTHETIC_BENIGN_QUOTAS = {"juice_shop_query": 7, "vampi_username_path": 7, "wordpress_json_title": 6}
SYNTHETIC_CONTROLS = [
    ("product_search", "juice_shop_query", "compact walnut spice rack search for kitchen use"),
    ("product_search", "vampi_username_path", "reusable cotton produce bags for weekly groceries"),
    ("product_search", "wordpress_json_title", "ceramic pour-over kettle product details"),
    ("product_search", "juice_shop_query", "lightweight folding stool customer reviews"),
    ("apostrophe", "vampi_username_path", "Maeve's garden shears care guide"),
    ("apostrophe", "wordpress_json_title", "O'Connor's pocket field guide"),
    ("apostrophe", "juice_shop_query", "children's astronomy workbook"),
    ("apostrophe", "vampi_username_path", "traveler's wool hat size guide"),
    ("unicode", "wordpress_json_title", "crème fraîche whisk set"),
    ("unicode", "juice_shop_query", "Łódź street atlas"),
    ("unicode", "vampi_username_path", "東京 stationery case"),
    ("unicode", "wordpress_json_title", "jalapeño seedling tray"),
    ("technical", "juice_shop_query", "SQL query planner reference book"),
    ("technical", "vampi_username_path", "PostgreSQL index tuning notebook"),
    ("technical", "wordpress_json_title", "Unicode normalization field guide"),
    ("technical", "juice_shop_query", "HTTP caching cookbook"),
    ("long", "vampi_username_path", "Detailed guide to a handwoven linen table runner with material notes, care instructions, measurements, warranty information, shipping estimates, and customer review summaries for a quiet family dining room."),
    ("long", "wordpress_json_title", "A carefully prepared overview of a rechargeable reading lamp, including light temperature options, battery details, dimensions, safe cleaning steps, warranty terms, delivery choices, and common questions from home office customers."),
    ("long", "juice_shop_query", "Browse the complete product guide for a portable audio recorder with microphone specifications, storage capacity, compatible cables, setup instructions, battery life, care advice, warranty information, and shipping details."),
    ("long", "vampi_username_path", "Full item notes for an adjustable garden hose nozzle covering spray settings, connector compatibility, brass fittings, winter storage, maintenance, dimensions, materials, warranty coverage, and available delivery methods."),
]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def sha_file(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def digest(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def canon(value):
    value = unicodedata.normalize("NFKC", value or "").casefold().strip()
    return re.sub(r"\s+", " ", value)


def template(value):
    value = canon(value)
    value = re.sub(r"\b[0-9a-f]{8}-[0-9a-f-]{27,}\b", "<uuid>", value)
    value = re.sub(r"\b[0-9a-f]{12,}\b", "<hex>", value)
    value = re.sub(r"\b\d+\b", "<n>", value)
    return re.sub(r"\s+", " ", value)


def q_cap(value):
    return value.encode("utf-16-le", errors="surrogatepass")[:400].decode("utf-16-le", errors="ignore")


def input_value(profile, value):
    return (q_cap(value) if profile == "juice_shop_query" else value).encode("utf-8", errors="replace")[:2048].decode("utf-8", errors="ignore")


def benign_type(value):
    if len(value) > 180:
        return "long"
    if "'" in value or "’" in value:
        return "apostrophe"
    if any(ord(ch) > 127 for ch in value):
        return "unicode"
    if re.search(r"\b(sql|postgres|http|json|unicode|python|database|query|rfc|c\+\+)\b", value, re.I):
        return "technical"
    return "ordinary"


def read_wamm_full(freezer):
    if sha_file(ARCHIVE) != WAMM_SHA:
        raise ValueError("WAMM archive checksum mismatch")
    with tempfile.TemporaryDirectory(prefix="pt-sqli-profile-final-") as temp:
        db = Path(temp) / "wamm.db"
        with lzma.open(ARCHIVE, "rb") as src, db.open("wb") as dst:
            while chunk := src.read(8 * 1024 * 1024):
                dst.write(chunk)
        con = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
        try:
            query = """select col1,col2 from combined_data
                       where col2 in ('000 - Normal','66 - SQL Injection')
                         and col1 like '%?%'"""
            raw_rows = []
            hosts = set()
            counters = Counter()
            for raw, label in con.execute(query):
                counters["source_rows"] += 1
                raw = str(raw or "")
                label = str(label)
                if PRIVACY.search(raw):
                    counters["privacy_excluded"] += 1
                    continue
                lines = raw.splitlines()
                match = REQUEST.match(lines[0] if lines else "")
                if not match:
                    counters["malformed_excluded"] += 1
                    continue
                method, target = match.groups()
                host = ""
                for line in lines[1:]:
                    if not line.strip():
                        break
                    if line.lower().startswith("host:"):
                        host = line.split(":", 1)[1].strip().lower()
                        break
                values = parse_qsl(urlsplit(target).query, keep_blank_values=True)
                if len(values) != 1 or not values[0][1]:
                    counters["query_shape_excluded"] += 1
                    continue
                value = values[0][1]
                capped = q_cap(value)
                if not capped:
                    counters["empty_after_q_cap"] += 1
                    continue
                host_group = digest(host)[:12] if host else "host_missing"
                hosts.add(host_group)
                source_label = "malicious" if label == "66 - SQL Injection" else "normal"
                full_hash, q_hash = digest(canon(value)), digest(canon(capped))
                full_group, q_group = digest(template(value)), digest(template(capped))
                sample_hash = digest("|".join((label, method, target, q_hash)))
                raw_rows.append({"value": value, "method": method, "target": target, "label": int(source_label == "malicious"), "source_label": source_label, "host_group_hash": host_group, "full_value_hash": full_hash, "q_value_hash": q_hash, "full_group_hash": full_group, "q_group_hash": q_group, "source_sample_hash": sample_hash})
            if hosts != {freezer.EXPECTED_HOST_GROUP}:
                raise ValueError(f"WAMM host group changed: {sorted(hosts)}")

            label_sets = {field: defaultdict(set) for field in ("full_value_hash", "q_value_hash", "full_group_hash", "q_group_hash")}
            for row in raw_rows:
                for field in label_sets:
                    label_sets[field][row[field]].add(row["label"])
            conflicts = {field: {key for key, labels in values.items() if len(labels) > 1} for field, values in label_sets.items()}
            unique = {}
            for row in raw_rows:
                if any(row[field] in conflicts[field] for field in conflicts):
                    counters["cross_label_conflict_excluded"] += 1
                    continue
                key = row["q_value_hash"]
                old = unique.get(key)
                if old is None or row["source_sample_hash"] < old["source_sample_hash"]:
                    unique[key] = row
            counters["eligible_after_conflict_and_q_dedupe"] = len(unique)
            counters["eligible_sqli"] = sum(row["label"] == 1 for row in unique.values())
            counters["eligible_normal"] = sum(row["label"] == 0 for row in unique.values())
            counters["conflicting_hash_groups"] = sum(len(v) for v in conflicts.values())
            counters["named_app_attribution"] = 0
            counters["host_group_count"] = len(hosts)
            return list(unique.values()), dict(counters)
        finally:
            con.close()


def stable_take(groups, target, used_groups, max_per_group):
    picked = []
    for group, rows in sorted(groups.items()):
        if target == 0:
            break
        if group in used_groups:
            continue
        rows = sorted(rows, key=lambda row: row["source_sample_hash"])
        take = min(target, max_per_group, len(rows))
        if take:
            picked.extend(rows[:take])
            used_groups.add(group)
            target -= take
    return picked, target


def main():
    if any(path.exists() for path in (OUT, ATTEST, REPORT)):
        raise SystemExit("Refusing to replace existing Step 3 final evidence")
    if not SCORER.is_file():
        raise SystemExit("Final scorer must be present and hashed before data freeze")
    freeze_path = HERE / "step2-profile-router-freeze-v2.json"
    freeze = json.loads(freeze_path.read_text(encoding="utf-8"))
    if freeze["status"] != "FROZEN_FOR_FRESH_FINAL_BEFORE_FINAL_ROWS_OR_SCORES" or freeze["final_values_or_rows_opened"]:
        raise SystemExit("Profile router is not frozen before the final set")
    freezer = load("phase5_step2_freezer_final", HERE / "freeze_step2_manifest.py")
    prior = json.loads((HERE / "step2-data-readiness-and-frozen-manifest.json").read_text(encoding="utf-8"))
    previous_final = prior["frozen_manifests"]["final_rows"]
    prior_decisions = json.loads((HERE / "step4-final-decisions-redacted.json").read_text(encoding="utf-8"))
    dev_manifest = json.loads((HERE / "step2-profile-devcal-manifest-v2.json").read_text(encoding="utf-8"))
    controls = load("phase5_existing_synthetic_controls", HERE / "synthetic_controls.py")
    prior_value_hashes = {row["value_hash"] for row in previous_final} | {row["value_hash"] for row in prior_decisions["rows"]}
    prior_sample_hashes = {row["sample_hash"] for row in previous_final} | {row["sample_hash"] for row in prior_decisions["rows"]}
    prior_groups = {row["related_group_hash"] for row in previous_final} | {row["related_group_hash"] for row in prior_decisions["rows"]}
    dev_full_hashes = {row["full_value_hash"] for row in dev_manifest["rows"]}
    dev_q_hashes = {row["q_value_hash"] for row in dev_manifest["rows"]}
    dev_groups = {row["group_hash"] for row in dev_manifest["rows"]}
    old_synthetic = controls.generate("development") + controls.generate("calibration")
    old_synthetic_value_hashes = {row["value_hash"] for row in old_synthetic}
    old_synthetic_templates = {row["template_hash"] for row in old_synthetic}
    prior_row_count = len(prior_decisions["rows"])
    assert prior_row_count == 220 and len(previous_final) == 220

    wamm_rows, source_audit = read_wamm_full(freezer)
    eligible = []
    overlap_counts = Counter()
    for row in wamm_rows:
        if row["source_sample_hash"] in prior_sample_hashes:
            overlap_counts["previous_final_sample"] += 1
            continue
        if row["q_value_hash"] in prior_value_hashes or row["q_group_hash"] in prior_groups:
            overlap_counts["previous_final_exact_or_template"] += 1
            continue
        if row["full_value_hash"] in dev_full_hashes or row["q_value_hash"] in dev_q_hashes:
            overlap_counts["development_exact"] += 1
            continue
        if row["q_group_hash"] in dev_groups:
            overlap_counts["development_template"] += 1
            continue
        eligible.append(row)

    eligible_by_class = {label: [row for row in eligible if row["label"] == label] for label in (1, 0)}
    used_groups = set()
    selected_positive = []
    positive_available = {}
    for profile in PROFILES:
        for family in ("time", "union"):
            candidates = defaultdict(list)
            for row in eligible_by_class[1]:
                processed = input_value(profile, row["value"])
                if freezer.family(processed) == family:
                    candidates[row["q_group_hash"]].append(row)
            positive_available[f"{profile}:{family}"] = {"rows": sum(map(len, candidates.values())), "template_groups": len(candidates)}
            picked, remaining = stable_take(candidates, POSITIVE_QUOTAS[profile][family], used_groups, 10)
            if remaining:
                raise ValueError(f"Insufficient distinct grouped positives for {profile}:{family}; missing {remaining}")
            for row in picked:
                selected_positive.append((profile, family, row))

    selected_benign = []
    benign_available = {}
    for profile in PROFILES:
        candidates = defaultdict(list)
        for row in eligible_by_class[0]:
            candidates[row["q_group_hash"]].append(row)
        benign_available[profile] = {"rows": sum(map(len, candidates.values())), "template_groups": len(candidates)}
        picked, remaining = stable_take(candidates, PUBLIC_BENIGN_QUOTAS[profile], used_groups, 1)
        if remaining:
            raise ValueError(f"Insufficient disjoint public benign template groups for {profile}; missing {remaining}")
        selected_benign.extend((profile, "WAMM_normal", row) for row in picked)

    synthetic = []
    synthetic_used_groups = set()
    for family, profile, value in SYNTHETIC_CONTROLS:
        processed = input_value(profile, value)
        full_hash, q_hash = digest(canon(value)), digest(canon(q_cap(value)))
        full_group, q_group = digest(template(value)), digest(template(q_cap(value)))
        if full_hash in dev_full_hashes or q_hash in dev_q_hashes or q_group in dev_groups or full_group in dev_groups:
            raise ValueError("Synthetic control overlaps development by exact or template hash")
        if q_hash in old_synthetic_value_hashes or q_group in old_synthetic_templates:
            raise ValueError("Synthetic control overlaps an earlier synthetic dev/cal control")
        if full_hash in {row["full_value_hash"] for row in wamm_rows} or q_hash in {row["q_value_hash"] for row in wamm_rows}:
            raise ValueError("Synthetic control overlaps the public WAMM source")
        if full_group in {row["full_group_hash"] for row in wamm_rows} or q_group in {row["q_group_hash"] for row in wamm_rows}:
            raise ValueError("Synthetic control template overlaps the public WAMM source")
        if q_hash in prior_value_hashes or q_group in prior_groups:
            raise ValueError("Synthetic control overlaps the historical failed final")
        if full_group in synthetic_used_groups or q_group in synthetic_used_groups:
            raise ValueError("Synthetic template reused in the fresh control set")
        synthetic_used_groups.update((full_group, q_group))
        synthetic.append({"profile": profile, "family": family, "value": value, "full_value_hash": full_hash, "q_value_hash": q_hash, "full_group_hash": full_group, "q_group_hash": q_group, "processed_value_hash": digest(canon(processed))})
    synth_counts = Counter(row["profile"] for row in synthetic)
    if dict(synth_counts) != SYNTHETIC_BENIGN_QUOTAS:
        raise ValueError(f"Synthetic benign profile allocation mismatch: {dict(synth_counts)}")
    selected_benign.extend((row["profile"], row["family"], row) for row in synthetic)

    final_rows = []
    final_group_owner = {}
    for profile, family, row in selected_positive:
        processed = input_value(profile, row["value"])
        group_hash = digest(template(processed))
        owner = final_group_owner.setdefault(row["q_group_hash"], profile)
        if owner != profile:
            raise ValueError("A WAMM source-template group crossed profile allocations")
        final_rows.append({"sample_hash": digest("final-profile-v2|" + profile + "|" + row["source_sample_hash"]), "label": 1, "source": "WAMM_DS_Augmented_v2", "label_confidence": "publisher request-level SQLi class; not independently adjudicated app outcome", "profile": profile, "profile_positive_group": profile, "positive_group_id": family, "pattern_family": family, "related_group_hash": group_hash, "source_template_group_hash": row["q_group_hash"], "full_template_group_hash": row["full_group_hash"], "value_hash": digest(canon(processed)), "full_value_hash": row["full_value_hash"], "q_value_hash": row["q_value_hash"], "sample_hash_source": row["source_sample_hash"], "app_group_hash": row["host_group_hash"], "input_is_projected": True})
    for profile, family, row in selected_benign:
        if "value" in row and "source_sample_hash" in row:
            processed = input_value(profile, row["value"])
            group_hash = digest(template(processed))
            owner = final_group_owner.setdefault(row["q_group_hash"], profile)
            if owner != profile:
                raise ValueError("A WAMM benign template group crossed profile allocations")
            final_rows.append({"sample_hash": digest("final-profile-v2|" + profile + "|" + row["source_sample_hash"]), "label": 0, "source": "WAMM_DS_Augmented_v2", "label_confidence": "publisher request-level normal class; not app-observed per profile", "profile": profile, "profile_positive_group": profile, "positive_group_id": "benign", "pattern_family": benign_type(processed), "related_group_hash": group_hash, "source_template_group_hash": row["q_group_hash"], "full_template_group_hash": row["full_group_hash"], "value_hash": digest(canon(processed)), "full_value_hash": row["full_value_hash"], "q_value_hash": row["q_value_hash"], "sample_hash_source": row["source_sample_hash"], "app_group_hash": row["host_group_hash"], "input_is_projected": True})
        else:
            final_rows.append({"sample_hash": digest("final-profile-v2|synthetic|" + profile + "|" + row["full_value_hash"]), "label": 0, "source": "synthetic_benign_v2", "label_confidence": "benign by construction; synthetic profile control", "profile": profile, "profile_positive_group": profile, "positive_group_id": "benign", "pattern_family": family, "related_group_hash": digest(template(input_value(profile, row["value"]))), "source_template_group_hash": row["q_group_hash"], "full_template_group_hash": row["full_group_hash"], "value_hash": row["processed_value_hash"], "full_value_hash": row["full_value_hash"], "q_value_hash": row["q_value_hash"], "sample_hash_source": None, "app_group_hash": None, "input_is_projected": False})

    assert len(final_rows) == 220
    assert sum(row["label"] for row in final_rows) == 120
    assert sum(not row["label"] for row in final_rows) == 100
    assert len({row["sample_hash"] for row in final_rows}) == 220
    assert len({row["value_hash"] for row in final_rows}) == 220
    assert not ({row["source_template_group_hash"] for row in final_rows} & prior_groups)
    assert not ({row["source_template_group_hash"] for row in final_rows} & dev_groups)
    profile_counts = Counter((row["profile"], row["label"]) for row in final_rows)
    assert profile_counts == Counter({(profile, 1): 40 for profile in PROFILES}) + Counter({(profile, 0): 34 if profile == "juice_shop_query" else 33 for profile in PROFILES})
    family_counts = Counter(row["positive_group_id"] for row in final_rows if row["label"] == 1)
    assert family_counts == Counter({"time": 100, "union": 20})
    qualifying = Counter()
    for row in final_rows:
        if row["label"]:
            qualifying[("profile", row["profile"])] += 1
            qualifying[("family", row["positive_group_id"])] += 1
            qualifying[("template", row["related_group_hash"])] += 1
    assert all(n == 40 for (kind, _), n in qualifying.items() if kind == "profile")
    assert all(n <= 10 for (kind, _), n in qualifying.items() if kind == "template")
    assert not any("value" in row or "raw" in row for row in final_rows)

    report = {
        "status": "FROZEN_BEFORE_FINAL_SCORING",
        "version": "sqli-three-profile-final/v1",
        "rows": sorted(final_rows, key=lambda row: row["sample_hash"]),
        "counts": {"positives": 120, "benign": 100, "total": 220, "by_profile": {profile: {"positives": 40, "benign": 34 if profile == "juice_shop_query" else 33} for profile in PROFILES}, "positive_by_family": dict(family_counts), "benign_by_source": {"WAMM_DS_Augmented_v2": 80, "synthetic_benign_v2": 20}},
        "allocation": {"positive_by_profile_and_family": POSITIVE_QUOTAS, "public_benign_by_profile": PUBLIC_BENIGN_QUOTAS, "synthetic_benign_by_profile": SYNTHETIC_BENIGN_QUOTAS, "maximum_examples_per_source_template": 10},
        "source": {"name": "WAMM DS-Augmented-v2", "license": "CC BY 4.0", "archive_sha256": WAMM_SHA, "row_app_attribution": "one anonymized Host group; no named application", "label_basis": "publisher request-level class based on regex/LLM consensus with stated expert review; not independently observed app outcomes", "source_audit": source_audit},
        "eligible_rows_after_exclusions": {"sqli": len(eligible_by_class[1]), "normal": len(eligible_by_class[0])},
        "eligible_positive_profile_family_availability": positive_available,
        "eligible_benign_profile_availability": benign_available,
        "development_source": {"name": "Mendeley Normal & Malicious SQLi v1", "license": "CC BY 4.0", "sha256": MENDELEY_SHA, "devcal_manifest_sha256": sha_file(HERE / "step2-profile-devcal-manifest-v2.json")},
        "preprocessing": json.loads((HERE / "step2-profile-comparison-inputcaps-v2.json").read_text(encoding="utf-8"))["input_preprocessing"],
        "profile_router_freeze_sha256": sha_file(freeze_path),
        "previous_failed_final": {"source_archive_sha256": WAMM_SHA, "rows_excluded": prior_row_count, "old_sample_hashes_excluded": len(prior_sample_hashes), "old_template_groups_excluded": len(prior_groups), "exact_or_template_reuse": 0},
        "overlap_checks": {"wamm_rows_excluded_for_historical_or_dev_overlap": dict(overlap_counts), "final_source_template_overlap_with_prior_final": 0, "final_source_template_overlap_with_development_calibration": 0, "final_exact_value_overlap_with_development_calibration": 0, "synthetic_exact_or_template_overlap_with_public_source_or_devcal": 0, "max_positive_source_template_group_size": 10},
        "app_attribution_limit": "All WAMM attack and public benign records are from one anonymized Host group and are projected to three verified request shapes. They do not establish real Juice Shop, VAmPI, or WordPress attack outcomes.",
        "known_model_training_overlap": "Exact/near overlap with the known Mendeley development/calibration and historical WAMM final rows was excluded. Row-level overlap with the frozen A/B models' full training lineages remains unverified.",
        "raw_values_serialized": False,
        "original_capstone_holdouts_or_private_splits_opened": False,
        "final_scores_opened": False,
    }
    OUT.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    attestation = {
        "status": "PREOPEN_ATTESTED_BEFORE_MODEL_SCORING",
        "candidate": "profile-router-sqli-v2",
        "candidate_freeze_sha256": sha_file(freeze_path),
        "final_manifest_sha256": sha_file(OUT),
        "scorer_expected_sha256": sha_file(SCORER),
        "selected_model_by_profile": freeze["selected_model_by_profile"],
        "thresholds": freeze["thresholds_unchanged"],
        "acceptance": {"minimum_detections": 114, "maximum_false_alerts": 1, "minimum_group_recall": 0.8, "minimum_group_size": 20},
        "final_counts": report["counts"],
        "previous_failed_final_rows_reused": False,
        "original_capstone_holdouts_or_private_splits_opened": False,
        "raw_values_serialized": False,
        "scores_opened": False,
    }
    ATTEST.write_text(json.dumps(attestation, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    lines = [
        "# Step 3 — Fresh three-profile SQLi final readiness and freeze",
        "",
        "**Step verdict: PASS for fresh-set curation and pre-score freeze. This is not an acceptance result.**",
        "",
        "The B/A/B router and thresholds were frozen before new final records were scored. No model was trained. The previous failed final's 220 rows, exact values, and template groups are excluded. We selected new WAMM rows by public source class and source/template group, after the profile-specific preprocessing audit; raw values are not serialized.",
        "",
        "| Profile | SQLi positives | Public normal controls | Synthetic benign controls | Positive family allocation |",
        "|---|---:|---:|---:|---|",
        "| Juice Shop query | 40 | 27 | 7 | time 34, union 6 |",
        "| VAmPI path | 40 | 26 | 7 | time 33, union 7 |",
        "| WordPress JSON title | 40 | 27 | 6 | time 33, union 7 |",
        "| **Total** | **120** | **80** | **20** | **time 100, union 20** |",
        "",
        "The final uses 120 distinct request-level WAMM SQLi examples, each assigned to one profile only, plus 80 distinct WAMM normal values and 20 newly authored benign controls. New synthetic controls are split across ordinary product, apostrophe, Unicode, technical, and long inputs; they are reported separately from public normal rows. Profile allocations and pattern groups are fixed in the hash-only manifest. Source-template groups are assigned to one profile only, with no more than ten positives per template group. Each profile has 40 positives and therefore qualifies for the 80% group gate; time (100) and union (20) are the predeclared positive families.",
        "",
        "WAMM DS-Augmented-v2 is CC BY 4.0, pinned by archive SHA-256 `2631c31b8f4bdc389365274e6f22d9753534ef1e2eab52f3d1fd20c4f6bc65c9`. Its request-level labels were publisher-generated with regex/LLM consensus and stated expert review. This release's selected rows all map to one anonymized Host group; no named app can be identified. Values are projected to the three request shapes and do not prove app-specific outcomes. The 80 public normal controls share that limitation. Synthetic controls are benign by construction, not app-observed traffic.",
        "",
        "Exact and source-template overlap with all prior final rows/groups was excluded. Exact and source-template overlap with the frozen Mendeley dev/cal profile split was excluded. Synthetic controls were checked against exact and template hashes from the public source and development/calibration set. The old model and Superviz full training lineages remain unavailable for row-level overlap; this is recorded as a limit rather than assumed clean. The prior final uses WAMM's same anonymized Host group; the new test is row/template-disjoint but not independently app-sourced.",
        "",
        "## Freeze and reproduction",
        "",
        "| Command/check | Expected | Actual | Evidence |",
        "|---|---|---|---|",
        "| `python -B evidence/original-workflow/ten-category-phase-5/phase5-sqli-controlled-benchmark-20261122/freeze_step3_profile_final.py` | Audit rights-pinned WAMM rows offline; exclude prior final/devcal exact and related groups; freeze 120/100 profile allocations and positive groups without model scoring. | PASS if counts, profile assignments, overlap and no-raw assertions hold; no final scores are opened by this command. | [Freezer](freeze_step3_profile_final.py), [manifest](step3-profile-final-manifest.json), [preopen attestation](step3-profile-final-preopen-attestation.json) |",
        "",
        "The model score set is now frozen. The next command may score only the manifest rows using the frozen B/A/B route and exact input mappings. The original capstone holdouts and private split artifacts remain sealed.",
        "",
    ]
    REPORT.write_text("\n".join(lines), encoding="utf-8")
    print(json.dumps({"result": "PASS", "rows": len(final_rows), "positives": 120, "benign": 100, "positive_groups": dict(family_counts), "by_profile": {p: {"positive": profile_counts[(p, 1)], "benign": profile_counts[(p, 0)]} for p in PROFILES}, "prior_final_rows_excluded": prior_row_count, "final_scoring_started": False, "raw_values_serialized": False}, sort_keys=True))


if __name__ == "__main__":
    main()
