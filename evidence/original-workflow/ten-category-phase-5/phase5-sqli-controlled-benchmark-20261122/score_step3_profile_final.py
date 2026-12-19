import hashlib
import importlib.util
import json
import math
import statistics
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path

import joblib
import numpy as np
from threadpoolctl import threadpool_limits

HERE = Path(__file__).parent
ROOT = Path.cwd()
MANIFEST = HERE / "step3-profile-final-manifest.json"
ATTEST = HERE / "step3-profile-final-preopen-attestation.json"
RESULT = HERE / "step3-profile-final-result.json"
DECISIONS = HERE / "step3-profile-final-decisions-redacted.json"
REPORT = HERE / "step3-profile-final-report.md"
OLD_DIR = ROOT / "evidence/phase-3/default/shared"
B_DIR = ROOT / "evidence/original-workflow/ten-category-phase-5/phase5-sqli-superviz26-ids-staging-20261121/candidate-package-v1"
PROFILES = ("juice_shop_query", "vampi_username_path", "wordpress_json_title")
Z = 1.959963984540054


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def wilson(success, total):
    if not total:
        return None
    p = success / total
    z2 = Z * Z
    denom = 1 + z2 / total
    center = (p + z2 / (2 * total)) / denom
    half = Z * math.sqrt((p * (1 - p) / total) + (z2 / (4 * total * total))) / denom
    return [max(0.0, center - half), min(1.0, center + half)]


def metrics(rows, decisions):
    positives = [i for i, row in enumerate(rows) if row["label"] == 1]
    benign = [i for i, row in enumerate(rows) if row["label"] == 0]
    tp = sum(decisions[i]["alert"] for i in positives)
    fn = len(positives) - tp
    fp = sum(decisions[i]["alert"] for i in benign)
    tn = len(benign) - fp
    precision = tp / (tp + fp) if tp + fp else None
    recall = tp / len(positives) if positives else None
    fpr = fp / len(benign) if benign else None
    f1 = 2 * precision * recall / (precision + recall) if precision is not None and recall is not None and precision + recall else None
    return {"tp": tp, "fn": fn, "fp": fp, "tn": tn, "precision": precision, "recall": recall, "recall_wilson95": wilson(tp, len(positives)), "false_positive_rate": fpr, "false_alert_rate_wilson95": wilson(fp, len(benign)), "f1": f1, "no_score": sum(decisions[i]["no_score"] for i in positives)}


def aggregate(rows, decisions, key_fn):
    buckets = defaultdict(list)
    for idx, row in enumerate(rows):
        buckets[str(key_fn(row))].append(idx)
    out = {}
    for key, indices in sorted(buckets.items()):
        out[key] = metrics([rows[i] for i in indices], [decisions[i] for i in indices])
    return out


def main():
    if any(path.exists() for path in (RESULT, DECISIONS, REPORT)):
        raise SystemExit("Refusing to replace Step 3 final score evidence")
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    attestation = json.loads(ATTEST.read_text(encoding="utf-8"))
    if manifest["status"] != "FROZEN_BEFORE_FINAL_SCORING" or attestation["status"] != "PREOPEN_ATTESTED_BEFORE_MODEL_SCORING":
        raise SystemExit("Final set/configuration is not pre-score frozen")
    if attestation["final_manifest_sha256"] != sha(MANIFEST) or attestation["scorer_expected_sha256"] != sha(Path(__file__)):
        raise SystemExit("Pre-open hash attestation mismatch")

    freezer = load("phase5_final_freezer_module", HERE / "freeze_step3_profile_final.py")
    router_module = load("phase5_router_freeze_module", HERE / "freeze_profile_router_v2.py")
    freeze = json.loads((HERE / "step2-profile-router-freeze-v2.json").read_text(encoding="utf-8"))
    assert sha(HERE / "step2-profile-router-freeze-v2.json") == attestation["candidate_freeze_sha256"]
    assert freeze["selected_model_by_profile"] == attestation["selected_model_by_profile"]
    wamm_rows, _ = freezer.read_wamm_full(load("phase5_step2_freezer_final_score", HERE / "freeze_step2_manifest.py"))
    wamm_by_sample = {row["source_sample_hash"]: row for row in wamm_rows}
    old = load("phase5_old_detector_final_score", ROOT / "scripts/offline_detector.py").Detector(OLD_DIR)
    bcontract = json.loads((B_DIR / "contract.json").read_text(encoding="utf-8"))
    if old.contract["thresholds"]["sqli"] != freeze["thresholds_unchanged"]["A"]:
        raise SystemExit("Old frozen threshold mismatch")
    if sha(B_DIR / "model.joblib") != freeze["models_unchanged"]["B"]["model_sha256"] or sha(B_DIR / "vectorizer.joblib") != freeze["models_unchanged"]["B"]["vectorizer_sha256"]:
        raise SystemExit("Superviz artifact hash mismatch")
    bmodel, bvec = joblib.load(B_DIR / "model.joblib"), joblib.load(B_DIR / "vectorizer.joblib")
    bcol = list(bmodel.classes_).index(True)
    rows = manifest["rows"]
    decisions = []
    latency = defaultdict(list)
    values_seen = set()
    with threadpool_limits(limits=1):
        for row in rows:
            if row["source"] == "WAMM_DS_Augmented_v2":
                source_row = wamm_by_sample.get(row["sample_hash_source"])
                if source_row is None:
                    raise ValueError("Frozen WAMM row cannot be reconstructed")
                value = source_row["value"]
                if source_row["label"] != row["label"] or source_row["q_value_hash"] != row["q_value_hash"] or source_row["full_value_hash"] != row["full_value_hash"]:
                    raise ValueError("Frozen WAMM row identity mismatch")
            else:
                match = next((item for item in freezer.SYNTHETIC_CONTROLS if item[1] == row["profile"] and freezer.digest(freezer.canon(item[2])) == row["full_value_hash"]), None)
                if match is None:
                    raise ValueError("Frozen synthetic control cannot be reconstructed")
                value = match[2]
                if row["label"] != 0:
                    raise ValueError("Synthetic positive is not permitted")

            processed_value = freezer.input_value(row["profile"], value)
            if hashlib.sha256(freezer.canon(processed_value).encode("utf-8")).hexdigest() != row["value_hash"]:
                raise ValueError("Profile preprocessing does not match frozen manifest")
            if hashlib.sha256(freezer.template(processed_value).encode("utf-8")).hexdigest() != row["related_group_hash"]:
                raise ValueError("Profile template hash does not match frozen manifest")
            if row["value_hash"] in values_seen:
                raise ValueError("Duplicate processed value in final")
            values_seen.add(row["value_hash"])

            request = router_module.choose(row["profile"], bool(processed_value), True, freeze["selected_model_by_profile"])
            if request is None:
                decisions.append({"score": None, "threshold": None, "alert": False, "no_score": True, "selected_model": None, "latency_ms": None})
                continue
            if request == "A":
                app_value = freezer.q_cap(value) if row["profile"] == "juice_shop_query" else value
                from urllib.parse import quote
                encoded = quote(app_value, safe="~!*'()-._")
                if row["profile"] == "juice_shop_query":
                    http_request = {"method": "GET", "target": "/rest/products/search?q=" + encoded, "body": ""}
                elif row["profile"] == "vampi_username_path":
                    http_request = {"method": "GET", "target": "/users/v1/" + encoded, "body": ""}
                elif row["profile"] == "wordpress_json_title":
                    body = json.dumps({"status": "draft", "content": "Ordinary catalog draft for a normal input-profile check.", "title": value}, ensure_ascii=False)
                    http_request = {"method": "POST", "target": "/wp-json/wp/v2/posts", "body": body}
                else:
                    raise ValueError("Unsupported frozen profile")
                start = time.perf_counter_ns()
                scored = old.score(http_request)
                duration = (time.perf_counter_ns() - start) / 1e6
                score = scored["scores"]["sqli"]
                threshold = freeze["thresholds_unchanged"]["A"]
            else:
                start = time.perf_counter_ns()
                score = float(bmodel.predict_proba(bvec.transform([processed_value]))[0, bcol])
                duration = (time.perf_counter_ns() - start) / 1e6
                threshold = freeze["thresholds_unchanged"]["B"]
            latency[row["profile"]].append(duration)
            decisions.append({"score": score, "threshold": threshold, "alert": bool(score >= threshold), "no_score": False, "selected_model": request, "latency_ms": duration})

    assert len(rows) == len(decisions) == 220
    assert sum(row["label"] for row in rows) == 120 and sum(not row["label"] for row in rows) == 100
    assert all(not d["no_score"] for d in decisions)
    metrics_all = metrics(rows, decisions)
    by_profile = aggregate(rows, decisions, lambda row: row["profile"])
    by_source = aggregate(rows, decisions, lambda row: row["source"])
    by_family = aggregate([row for row in rows if row["label"]], [decisions[i] for i, row in enumerate(rows) if row["label"]], lambda row: row["positive_group_id"])
    by_profile_positive = aggregate([row for row in rows if row["label"]], [decisions[i] for i, row in enumerate(rows) if row["label"]], lambda row: row["profile"])
    by_profile_source = {}
    for profile in sorted({row["profile"] for row in rows}):
        indices = [i for i, row in enumerate(rows) if row["profile"] == profile]
        by_profile_source[profile] = aggregate([rows[i] for i in indices], [decisions[i] for i in indices], lambda row: row["source"])
    by_profile_family = {}
    for profile in sorted({row["profile"] for row in rows}):
        indices = [i for i, row in enumerate(rows) if row["profile"] == profile and row["label"]]
        by_profile_family[profile] = aggregate([rows[i] for i in indices], [decisions[i] for i in indices], lambda row: row["positive_group_id"])
    template_groups = defaultdict(list)
    for i, row in enumerate(rows):
        if row["label"]:
            template_groups[row["related_group_hash"]].append(i)
    by_positive_template = {group: metrics([rows[i] for i in indices], [decisions[i] for i in indices]) for group, indices in sorted(template_groups.items()) if len(indices) >= 20}
    gate = attestation["acceptance"]
    group_recall = {"profile:" + key: value["recall"] for key, value in by_profile_positive.items() if sum(row["label"] for row in rows if row["profile"] == key) >= gate["minimum_group_size"]}
    group_recall.update({"family:" + key: value["recall"] for key, value in by_family.items() if sum(row["label"] == 1 and row["positive_group_id"] == key for row in rows) >= gate["minimum_group_size"]})
    for group, value in by_positive_template.items():
        group_recall["template:" + group] = value["recall"]
    group_recall["source_host:anonymized"] = metrics([row for row in rows if row["label"]], [decisions[i] for i, row in enumerate(rows) if row["label"]])["recall"]
    min_group_recall = min(value for value in group_recall.values() if value is not None)
    numeric_pass = metrics_all["tp"] >= gate["minimum_detections"] and metrics_all["fp"] <= gate["maximum_false_alerts"] and min_group_recall >= gate["minimum_group_recall"]

    redacted_rows = []
    for row, decision in zip(rows, decisions, strict=True):
        redacted_rows.append({"sample_hash": row["sample_hash"], "value_hash": row["value_hash"], "source": row["source"], "label": row["label"], "profile": row["profile"], "positive_group_id": row["positive_group_id"], "related_group_hash": row["related_group_hash"], "selected_model": decision["selected_model"], "score": decision["score"], "threshold": decision["threshold"], "alert": decision["alert"], "no_score": decision["no_score"]})
    if any("value" in row or "raw" in row for row in redacted_rows):
        raise ValueError("Raw data appeared in redacted decisions")
    DECISIONS.write_text(json.dumps({"raw_values_serialized": False, "rows": redacted_rows}, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    result = {
        "status": "FINAL_PROFILE_ROUTER_SCORED",
        "candidate": "profile-router-sqli-v2",
        "model_by_profile": freeze["selected_model_by_profile"],
        "thresholds": freeze["thresholds_unchanged"],
        "candidate_freeze_sha256": attestation["candidate_freeze_sha256"],
        "manifest_sha256": sha(MANIFEST),
        "attestation_sha256": sha(ATTEST),
        "scorer_sha256": sha(Path(__file__)),
        "acceptance": gate,
        "counts": {"total": len(rows), "positives": 120, "benign": 100, "profile_counts": manifest["counts"]["by_profile"]},
        "metrics": metrics_all,
        "by_profile": by_profile,
        "by_source": by_source,
        "by_profile_source": by_profile_source,
        "by_positive_family": by_family,
        "by_profile_positive_group": by_profile_family,
        "by_positive_profile": by_profile_positive,
        "positive_template_groups_n_ge_20": by_positive_template,
        "qualifying_group_recall": group_recall,
        "minimum_qualifying_group_recall": min_group_recall,
        "latency_local_single_thread": {profile: {"rows": len(values), "p50_ms": statistics.median(values), "p95_ms": float(np.percentile(values, 95))} for profile, values in latency.items()},
        "acceptance_numeric_pass": numeric_pass,
        "staging_required_by_numeric_result": numeric_pass,
        "data_independence_limit": "Fresh rows and source-template groups are disjoint from the prior WAMM final and dev/calibration; all WAMM examples remain one anonymized Host group from the same release. Profiles are projected, not named-app attack outcomes. Full row-level model training lineage overlap is not verified.",
        "no_score_positive_count": metrics_all["no_score"],
        "raw_values_serialized": False,
        "original_capstone_holdouts_or_private_splits_opened": False,
        "previous_failed_final_rows_reused": False,
        "labeled_security_records_sent_to_apps": False,
    }
    RESULT.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    labels = {"juice_shop_query": "Juice Shop query", "vampi_username_path": "VAmPI path", "wordpress_json_title": "WordPress JSON title"}
    lines = [
        "# Step 3 — Frozen three-profile final benchmark",
        "",
        f"**Step verdict: {'PASS' if numeric_pass else 'FAIL'} for the frozen controlled benchmark.**",
        "",
        "The frozen B/A/B router was scored once on the sealed 120-positive/100-benign set. The SQLi values remained offline; no records were sent to an app. Missing inputs would count as positive misses, but this manifest contained no no-score rows.",
        "",
        "| Scope | TP/FN | FP/TN | Precision | Recall (95% Wilson) | FPR (95% Wilson) | p95 ms | No-score positives |",
        "|---|---:|---:|---:|---:|---:|---:|---:|",
        f"| Total | {metrics_all['tp']}/{metrics_all['fn']} | {metrics_all['fp']}/{metrics_all['tn']} | {metrics_all['precision']:.2%} | {metrics_all['recall']:.2%} [{metrics_all['recall_wilson95'][0]:.2%}, {metrics_all['recall_wilson95'][1]:.2%}] | {metrics_all['false_positive_rate']:.2%} [{metrics_all['false_alert_rate_wilson95'][0]:.2%}, {metrics_all['false_alert_rate_wilson95'][1]:.2%}] | — | {metrics_all['no_score']} |",
        "",
        "| Profile | Model | TP/FN | FP/TN | Precision | Recall | FPR | p95 ms |",
        "|---|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for profile in PROFILES:
        m = by_profile[profile]
        lines.append(f"| {labels[profile]} | {freeze['selected_model_by_profile'][profile]} | {m['tp']}/{m['fn']} | {m['fp']}/{m['tn']} | {m['precision']:.2%} | {m['recall']:.2%} | {m['false_positive_rate']:.2%} | {result['latency_local_single_thread'][profile]['p95_ms']:.3f} |")
    lines.extend([
        "",
        "## Source and positive-group results",
        "",
        "| Source | TP/FN | FP/TN | Recall | FPR |",
        "|---|---:|---:|---:|---:|",
    ])
    for source, m in by_source.items():
        lines.append(f"| {source} | {m['tp']}/{m['fn']} | {m['fp']}/{m['tn']} | {m['recall'] if m['recall'] is not None else 0:.2%} | {m['false_positive_rate'] if m['false_positive_rate'] is not None else 0:.2%} |")
    lines.extend([
        "",
        "| Positive group | Detected / total | Recall (95% Wilson) | Gate |",
        "|---|---:|---:|---|",
    ])
    for group, recall in group_recall.items():
        if group.startswith("profile:"):
            m = by_profile_positive[group.split(":", 1)[1]]
        elif group.startswith("family:"):
            m = by_family[group.split(":", 1)[1]]
        else:
            m = metrics([row for row in rows if row["label"]], [decisions[i] for i, row in enumerate(rows) if row["label"]])
        interval = m.get("recall_wilson95")
        lines.append(f"| {group} | {m['tp']}/{m['tp'] + m['fn']} | {recall:.2%} [{interval[0]:.2%}, {interval[1]:.2%}] | {'PASS' if recall >= gate['minimum_group_recall'] else 'FAIL'} |")
    lines.extend([
        "",
        "**Acceptance limits:** at least 114/120 detections; no more than 1/100 benign alerts; at least 80% recall for every positive group with at least 20 records. The numeric benchmark result is as shown above. Independently of the numeric result, the source has no named app attribution: all public records come from one anonymized Host group in the same WAMM release as the historical final. This is a fresh row/template-disjoint projection set, not independent app-observed evidence. The model's full training-lineage overlap also remains unverified.",
        "",
        "The exact decision evidence is redacted to hashes, scores, thresholds, labels, profiles, and group IDs. No raw values, SQLi test records, credentials, cookies, or request bodies are stored. The original capstone holdouts and private split artifacts remained sealed.",
        "",
        "| Check | Expected | Actual | Evidence |",
        "|---|---|---|---|",
        "| `python -B evidence/original-workflow/ten-category-phase-5/phase5-sqli-controlled-benchmark-20261122/score_step3_profile_final.py` | Verify pre-open hashes, reconstruct frozen rows, apply B/A/B with the profile-specific caps, save aggregate/redacted results only. | PASS for scoring execution; the acceptance value is given above. | [Preopen](step3-profile-final-preopen-attestation.json), [result](step3-profile-final-result.json), [redacted decisions](step3-profile-final-decisions-redacted.json) |",
        "",
    ])
    REPORT.write_text("\n".join(lines), encoding="utf-8")
    print(json.dumps({"result": "SCORED", "numeric_pass": numeric_pass, "metrics": metrics_all, "by_profile": by_profile, "by_source": by_source, "minimum_qualifying_group_recall": min_group_recall, "staging_required": numeric_pass}, sort_keys=True))


if __name__ == "__main__":
    main()
