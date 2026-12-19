import csv
import hashlib
import importlib.util
import json
import os
import re
import statistics
import sys
import time
import unicodedata
from collections import Counter, defaultdict
from pathlib import Path
from urllib.parse import quote

import joblib
import numpy as np
from threadpoolctl import threadpool_limits

HERE = Path(__file__).parent
ROOT = Path.cwd()
OUT = HERE / "step2-profile-comparison-inputcaps-v2.json"
ROW_MANIFEST = HERE / "step2-profile-devcal-manifest-v2.json"
OLD_DIR = ROOT / "evidence/phase-3/default/shared"
B_DIR = ROOT / "evidence/original-workflow/ten-category-phase-5/phase5-sqli-superviz26-ids-staging-20261121/candidate-package-v1"
PROFILES = ("juice_shop_query", "vampi_username_path", "wordpress_json_title")
OLD_THRESHOLD = 0.20708153611682614
B_THRESHOLD = 0.35786529154200997
MENDELEY_SHA = "0cbe84d443ae3c9b0cbf364c796ab255a72b7ca7137688e79c9a751be092bb95"
PRIVACY = re.compile(r"[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}(?:\.[A-Za-z0-9_-]{5,})?|\d{13,}", re.I)


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def sha(path):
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


def detector_cap(value):
    return value.encode("utf-8", errors="replace")[:2048].decode("utf-8", errors="ignore")


def profile_value(profile, value):
    return detector_cap(q_cap(value) if profile == "juice_shop_query" else value)


def request_for(profile, value):
    app_value = q_cap(value) if profile == "juice_shop_query" else value
    encoded = quote(app_value, safe="~!*'()-._")
    if profile == "juice_shop_query":
        return {"method": "GET", "target": "/rest/products/search?q=" + encoded, "body": ""}
    if profile == "vampi_username_path":
        return {"method": "GET", "target": "/users/v1/" + encoded, "body": ""}
    if profile == "wordpress_json_title":
        body = json.dumps({"status": "draft", "content": "Ordinary catalog draft for a normal input-profile check.", "title": value}, ensure_ascii=False)
        return {"method": "POST", "target": "/wp-json/wp/v2/posts", "body": body}
    raise ValueError("Unknown verified profile")


def counts(labels, flags):
    y = np.asarray(labels, dtype=bool)
    p = np.asarray(flags, dtype=bool)
    tp, fn = int(np.sum(y & p)), int(np.sum(y & ~p))
    fp, tn = int(np.sum(~y & p)), int(np.sum(~y & ~p))
    return {"tp": tp, "fn": fn, "fp": fp, "tn": tn,
            "precision": tp / (tp + fp) if tp + fp else None,
            "recall": tp / (tp + fn) if tp + fn else None,
            "fpr": fp / (fp + tn) if fp + tn else None, "no_score": 0}


def by_key(rows, flags, key_fn):
    groups = defaultdict(list)
    for index, row in enumerate(rows):
        groups[str(key_fn(row))].append(index)
    return {key: counts([rows[i]["label"] for i in indices], [flags[i] for i in indices])
            for key, indices in sorted(groups.items())}


def overlap(rows, a, b):
    y, a, b = (np.asarray(values, dtype=bool) for values in ([r["label"] for r in rows], a, b))
    return {
        "positive": {"A_only": int(np.sum(y & a & ~b)), "B_only": int(np.sum(y & ~a & b)), "both": int(np.sum(y & a & b)), "neither": int(np.sum(y & ~a & ~b))},
        "benign": {"A_only": int(np.sum(~y & a & ~b)), "B_only": int(np.sum(~y & ~a & b)), "both": int(np.sum(~y & a & b)), "neither": int(np.sum(~y & ~a & ~b))},
    }


def raw_synthetic(controls, split):
    source_split = "train" if split == "development" else split
    rows = []
    for family, bases in controls.BASES[source_split].items():
        for index, base in enumerate(bases):
            group = f"synthetic-{split}-{family}-{index:02d}"
            for variant in controls.VARIANTS[source_split]:
                if family == "long":
                    value = (f"{base} {variant} search for everyday use. Compare available sizes, colors, material, care instructions, dimensions, warranty, shipping options, and customer reviews before choosing this item for home or travel.")
                else:
                    value = f"{base} {variant}"
                rows.append({"value": value, "family": family, "source": "synthetic_juice_shop_controls_v1", "label": 0, "split": split, "group": group, "group_hash": controls.sha(group), "full_value_hash": controls.sha(controls.canon(value)), "full_template_hash": controls.sha(controls.template(value))})
    return rows


def read_mendeley_full(path, freezer):
    if sha(path) != MENDELEY_SHA:
        raise ValueError("Mendeley v1 source checksum mismatch")
    parsed = []
    exact_labels, full_template_labels, q_exact_labels, q_template_labels = (defaultdict(set) for _ in range(4))
    with path.open(encoding="utf-8-sig", newline="") as stream:
        for row in csv.DictReader(stream):
            value = row.get("Query") or ""
            label_name = (row.get("Type Attack") or "").strip().casefold()
            if label_name not in ("normal", "malicious") or not value or PRIVACY.search(value):
                continue
            label = int(label_name == "malicious")
            full_hash = digest(canon(value))
            full_group = digest(template(value))
            qvalue = q_cap(value)
            q_hash = digest(canon(qvalue))
            q_group = digest(template(qvalue))
            exact_labels[full_hash].add(label)
            full_template_labels[full_group].add(label)
            q_exact_labels[q_hash].add(label)
            q_template_labels[q_group].add(label)
            parsed.append((value, label, full_hash, full_group, q_hash, q_group))

    bad_full_values = {key for key, labels in exact_labels.items() if len(labels) > 1}
    bad_full_groups = {key for key, labels in full_template_labels.items() if len(labels) > 1}
    bad_q_values = {key for key, labels in q_exact_labels.items() if len(labels) > 1}
    bad_q_groups = {key for key, labels in q_template_labels.items() if len(labels) > 1}
    rows_by_q_hash = {}
    for value, label, full_hash, full_group, q_hash, q_group in parsed:
        if full_hash in bad_full_values or full_group in bad_full_groups or q_hash in bad_q_values or q_group in bad_q_groups:
            continue
        if q_hash in rows_by_q_hash:
            continue
        rows_by_q_hash[q_hash] = {"value": value, "label": label, "source": "mendeley_normal_malicious_sqli_v1", "full_value_hash": full_hash, "full_group_hash": full_group, "q_value_hash": q_hash, "group_hash": q_group}

    result = []
    for q_hash, row in sorted(rows_by_q_hash.items()):
        row = dict(row)
        row["split"] = "calibration" if int(digest("pt-sqli-profile-inputcaps-v2-calibration|" + row["group_hash"])[:8], 16) % 5 == 0 else "development"
        row["sample_hash"] = digest("mendeley-profile-v2|" + q_hash + "|" + row["group_hash"] + "|" + str(row["label"]))
        row["pattern_family"] = freezer.family(row["value"]) if row["label"] else "benign"
        result.append(row)
    conflict_count = len(bad_full_values) + len(bad_full_groups) + len(bad_q_values) + len(bad_q_groups)
    return result, len(parsed), conflict_count


def main():
    if OUT.exists() or ROW_MANIFEST.exists():
        raise SystemExit("Refusing to replace existing profile outputs")
    step2 = load("phase5_step2_freezer_v2", HERE / "freeze_step2_manifest.py")
    controls = load("phase5_synthetic_controls_v2", HERE / "synthetic_controls.py")
    source = Path(os.environ["LOCALAPPDATA"]) / "CapstonePhase5NewSourceAudit-20261120" / "mendeley-sqli-v1.csv"
    mendeley, parsed_count, conflict_count = read_mendeley_full(source, step2)
    synthetics = raw_synthetic(controls, "development") + raw_synthetic(controls, "calibration")
    rows = mendeley + synthetics
    for row in synthetics:
        row["pattern_family"] = row["family"]
        row["sample_hash"] = digest("synthetic-profile-v2|" + row["group"] + "|" + row["full_value_hash"])
        row["q_value_hash"] = digest(canon(q_cap(row["value"])))
        row["group_hash"] = row["full_template_hash"]
        row["label_confidence"] = "synthetic benign by construction"
    for row in mendeley:
        row["label_confidence"] = "publisher binary label; sampled review supports 23/30 malicious and 30/30 benign"

    assert len({r["sample_hash"] for r in rows}) == len(rows)
    assert len({r["group_hash"] for r in rows if r["split"] == "development"} & {r["group_hash"] for r in rows if r["split"] == "calibration"}) == 0
    assert not ({r["q_value_hash"] for r in rows if r["split"] == "development"} & {r["q_value_hash"] for r in rows if r["split"] == "calibration"})

    manifest_rows = [{k: row[k] for k in ("sample_hash", "full_value_hash", "q_value_hash", "group_hash", "source", "label", "pattern_family", "split", "label_confidence")} for row in rows]
    manifest = {"version": "sqli-profile-devcal-inputcaps-v2", "source_sha256": MENDELEY_SHA, "synthetic_generator_sha256": sha(HERE / "synthetic_controls.py"), "row_count": len(manifest_rows), "raw_values_serialized": False, "rows": sorted(manifest_rows, key=lambda r: r["sample_hash"])}
    ROW_MANIFEST.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    dev = sorted((r for r in rows if r["split"] == "development"), key=lambda r: r["sample_hash"])
    cal = sorted((r for r in rows if r["split"] == "calibration"), key=lambda r: r["sample_hash"])
    old = load("phase5_offline_detector_v2", ROOT / "scripts/offline_detector.py").Detector(OLD_DIR)
    contract = json.loads((B_DIR / "contract.json").read_text(encoding="utf-8"))
    assert old.contract["thresholds"]["sqli"] == OLD_THRESHOLD
    assert sha(B_DIR / "model.joblib") == contract["model_sha256"]
    assert sha(B_DIR / "vectorizer.joblib") == contract["vectorizer_sha256"]
    assert contract["threshold"] == B_THRESHOLD
    bmodel, bvec = joblib.load(B_DIR / "model.joblib"), joblib.load(B_DIR / "vectorizer.joblib")
    bcol = list(bmodel.classes_).index(True)
    report = {
        "status": "PROFILE_COMPARISON_COMPLETE_PROFILE_CAPS_CORRECTED",
        "development_calibration_manifest_sha256": sha(ROW_MANIFEST),
        "source_manifest_parent_sha256": sha(HERE / "step2-development-calibration-row-manifest.json"),
        "source_hashes": {"mendeley_v1": MENDELEY_SHA, "synthetic_generator": sha(HERE / "synthetic_controls.py")},
        "mendeley_raw_rows_parsed_after_basic_filter": parsed_count,
        "mendeley_conflict_hash_count_excluded": conflict_count,
        "split_counts": {s: {src: sum(r["source"] == src for r in rs) for src in sorted({r["source"] for r in rs})} for s, rs in (("development", dev), ("calibration", cal))},
        "thresholds_unchanged": {"A": OLD_THRESHOLD, "B": B_THRESHOLD},
        "models_unchanged": {"A": {"version": "v1-17914f353edfc958", "model_sha256": old.contract["files"]["shared.joblib"], "vectorizer_sha256": old.contract["files"]["tfidf.joblib"]}, "B": {"version": contract["model_fingerprint"], "model_sha256": contract["model_sha256"], "vectorizer_sha256": contract["vectorizer_sha256"]}},
        "prior_failed_final_values_reused": False,
        "raw_values_serialized": False,
        "final_rows_or_scores_opened": False,
        "original_capstone_holdouts_or_private_splits_opened": False,
        "input_preprocessing": {"juice_shop_query": "app cap 200 UTF-16 code units, then detector value cap 2048 UTF-8 bytes", "vampi_username_path": "no app truncation observed, then detector value cap 2048 UTF-8 bytes", "wordpress_json_title": "no app title truncation established, then detector value cap 2048 UTF-8 bytes", "A_context_caps_utf8_bytes": {"method": 32, "target": 2048, "body": 8192}},
        "profiles": {},
    }
    all_scores = {}
    latency = {}
    with threadpool_limits(limits=1):
        for profile in PROFILES:
            all_scores[profile] = {}
            latency[profile] = {}
            for model in ("A", "B"):
                split_scores = {}
                for split, split_rows in (("development", dev), ("calibration", cal)):
                    values = [profile_value(profile, row["value"]) for row in split_rows]
                    if model == "A":
                        requests = [request_for(profile, row["value"]) for row in split_rows]
                        texts = [load("phase5_offline_detector_v2", ROOT / "scripts/offline_detector.py").request_text(req) for req in requests]
                        scores = old.probabilities(texts)[:, 0]
                    else:
                        scores = bmodel.predict_proba(bvec.transform(values))[:, bcol]
                    flags = scores >= (OLD_THRESHOLD if model == "A" else B_THRESHOLD)
                    split_scores[split] = (scores, flags)
                all_scores[profile][model] = split_scores
                sample = dev[:min(500, len(dev))]
                ms = []
                for row in sample:
                    if model == "A":
                        req = request_for(profile, row["value"])
                        start = time.perf_counter_ns(); old.score(req); ms.append((time.perf_counter_ns() - start) / 1e6)
                    else:
                        value = profile_value(profile, row["value"])
                        start = time.perf_counter_ns(); bmodel.predict_proba(bvec.transform([value])); ms.append((time.perf_counter_ns() - start) / 1e6)
                latency[profile][model] = {"sample_rows": len(ms), "p50_ms": statistics.median(ms), "p95_ms": float(np.percentile(ms, 95))}

            profile_result = {}
            for model in ("A", "B"):
                profile_result[model] = {}
                for split, split_rows in (("development", dev), ("calibration", cal)):
                    _, flags = all_scores[profile][model][split]
                    processed_families = [step2.family(profile_value(profile, row["value"])) if row["label"] else "benign" for row in split_rows]
                    profile_result[model][split] = {
                        "overall": counts([r["label"] for r in split_rows], flags),
                        "by_source": by_key(split_rows, flags, lambda r: r["source"]),
                        "by_pattern_family": {name: counts([split_rows[i]["label"] for i, family in enumerate(processed_families) if family == name], [flags[i] for i, family in enumerate(processed_families) if family == name]) for name in sorted(set(processed_families))},
                        "no_score": 0,
                    }
            for split, split_rows in (("development", dev), ("calibration", cal)):
                af = all_scores[profile]["A"][split][1]
                bf = all_scores[profile]["B"][split][1]
                both = overlap(split_rows, af, bf)
                both["by_source"] = {}
                for source_name in sorted({r["source"] for r in split_rows}):
                    indices = [i for i, r in enumerate(split_rows) if r["source"] == source_name]
                    both["by_source"][source_name] = overlap([split_rows[i] for i in indices], af[indices], bf[indices])
                profile_result.setdefault("overlap", {})[split] = both
            report["profiles"][profile] = profile_result

    selected = {}
    for profile, result in report["profiles"].items():
        choices = []
        for model in ("A", "B"):
            metrics = result[model]["development"]["overall"]
            choices.append((-metrics["tp"], metrics["fp"], latency[profile][model]["p95_ms"], model))
        selected[profile] = min(choices)[3]
    report["development_selected_model"] = selected
    report["latency_local_single_thread"] = latency
    report["selection_rule"] = "development-only highest TP at unchanged thresholds; tie-break by lower FP, lower p95, then A"
    report["staging_benign_reference"] = {
        "juice_shop_query": {"cases": 9, "A_alerts": 0, "B_alerts": 0, "B_no_score_cases": 2, "source": "signed test adapter; standard IDS mirror remains route-only"},
        "vampi_username_path": {"cases": 8, "A_alerts": 0, "B_alerts": 3, "A_no_score_cases": 1, "B_no_score_cases": 2, "source": "signed test proxy"},
        "wordpress_json_title": {"cases": 2, "A_alerts": 0, "B_alerts": 0, "B_no_score_cases": 1, "source": "test-only hook/adapter"},
    }
    OUT.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"result": "PASS", "selected_model": selected, "development": {p: {m: report["profiles"][p][m]["development"]["overall"] for m in ("A", "B")} for p in PROFILES}, "calibration": {p: {m: report["profiles"][p][m]["calibration"]["overall"] for m in ("A", "B")} for p in PROFILES}, "no_score": 0, "raw_values_serialized": False, "final_opened": False}, sort_keys=True))


if __name__ == "__main__":
    main()
