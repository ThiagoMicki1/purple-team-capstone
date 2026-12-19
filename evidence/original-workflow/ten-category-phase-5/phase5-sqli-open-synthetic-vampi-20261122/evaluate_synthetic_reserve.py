"""Seal and score a SQLi-only synthetic VAmPI-profile reserve; never writes inputs."""
import ast
import csv
import hashlib
import io
import json
import os
import re
import sys
import time
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path

import joblib
import numpy as np
from threadpoolctl import threadpool_limits

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
REJECTED_MANIFEST = HERE / "reserve-manifest.json"
MANIFEST = HERE / "reserve-manifest-clean.json"
RESULT = HERE / "evaluation-result.json"
DIAGNOSIS = HERE / "failure-diagnosis.json"
SOURCE_COMMIT = "4fcd3041f20bffcb8cb71346f09e171f7daca989"
SOURCE_URL = ("https://raw.githubusercontent.com/aziz-abibulaiev/web-attack-detector/"
              + SOURCE_COMMIT + "/src/corpus/attacks/payloads.py")
SOURCE_SHA256 = "0e04929677fce58b2b3672c9338e8bdbcee78c18a304bf5ba9a43890cea66acd"
VAMPI_COMMIT = "f16052dce83f05847133ec98f01c5193a41de7d8"
VAMPI_USER_MODEL_SHA256 = "4ce47b9850812e47140b2d2f2e20c08ae4b5338d168ce72f23e3127986ef6e1b"
VAMPI_SPEC_SHA256 = "35200f354f9c9968182fc19458295ed45bb4c368150348c46d5146a7e40a61c9"
EXPECTED_ARCHIVE_SHA256 = "9f19d1bb675a81d3baacc66f7d783c00f626cd5ad2297b049cfefe93ce2a6cc5"
DOMAIN_FILES = (
    "superviz26-full/OurAirports.csv", "superviz26-full/sakila.csv",
    "superviz26-full/AdventureWorks.csv", "superviz26-full/OHR.csv",
)
PACKAGE = HERE.parent / "phase5-sqli-superviz26-ids-staging-20261121" / "candidate-package-v1"
OLD_BUNDLE = ROOT / "evidence/phase-3/default/shared"
OLD_VERSION = "v1-17914f353edfc958"
OLD_THRESHOLD = 0.20708153611682614
NEW_FINGERPRINT = "b6a234a6bab4b2b10c99a1f814a91e92e014c594eec6a2d24bece5c497421804"
NEW_THRESHOLD = 0.35786529154200997


def sha(data):
    return hashlib.sha256(data).hexdigest()


def file_sha(path):
    h = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for block in iter(lambda: stream.read(8 * 1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def js200(value):
    return value.encode("utf-16-le", errors="surrogatepass")[:400].decode(
        "utf-16-le", errors="surrogatepass")


def bound(value):
    return value.encode("utf-8", errors="replace")[:2048].decode("utf-8", errors="ignore")


def normalized(value):
    import unicodedata
    text = unicodedata.normalize("NFKC", value).casefold().strip()
    return re.sub(r"[^a-z0-9]+", "", text)


def source_seeds():
    with urllib.request.urlopen(SOURCE_URL, timeout=30) as response:
        content = response.read()
    if sha(content) != SOURCE_SHA256:
        raise RuntimeError("Pinned MIT seed-source digest mismatch")
    module = ast.parse(content.decode("utf-8"))
    for node in module.body:
        if isinstance(node, ast.Assign) and any(
                isinstance(target, ast.Name) and target.id == "SQLI" for target in node.targets):
            values = ast.literal_eval(node.value)
            if len(values) != 21 or not all(isinstance(value, str) for value in values):
                raise RuntimeError("Pinned SQLi seed list shape changed")
            return values, sha(content)
    raise RuntimeError("Pinned SQLi seed list is missing")


def make_rows():
    seeds, source_hash = source_seeds()

    def pick(predicate):
        matches = [value for value in seeds if predicate(value)]
        if not matches:
            raise RuntimeError("A required pinned seed family is missing")
        return matches[0]

    numeric = pick(lambda s: re.search(r"\bOR\s+1=1", s, re.I) is not None)
    quoted = pick(lambda s: re.search(r"'1'\s*=\s*'1", s) is not None)
    union = pick(lambda s: re.search(r"UNION\s+SELECT\s+NULL,NULL,NULL", s, re.I) is not None)
    comment = pick(lambda s: re.match(r"[A-Za-z0-9_]+['\"]--", s) is not None)
    delay = pick(lambda s: re.search(r"SLEEP\(\d+\)", s, re.I) is not None)
    error = pick(lambda s: re.search(r"extractvalue\(\d+,", s, re.I) is not None)

    positives = {
        "boolean_numeric": [re.sub(r"1=1", f"{i}={i}", numeric, count=1) for i in range(1, 41)],
        "boolean_quoted": [re.sub(r"'1'\s*=\s*'1", f"'v{i:02d}'='v{i:02d}", quoted, count=1)
                           for i in range(1, 41)],
        "union_select": [re.sub(r"NULL,NULL,NULL", ",".join(["NULL"] * i), union, count=1)
                         for i in range(1, 31)],
        "comment_terminated": [re.sub(r"^[A-Za-z0-9_]+", f"member{i:02d}", comment, count=1)
                               for i in range(1, 41)],
        "time_delay": [re.sub(r"SLEEP\(\d+\)", f"SLEEP({i})", delay, count=1, flags=re.I)
                       for i in range(1, 41)],
        "error_function": [re.sub(r"extractvalue\(\d+,", f"extractvalue({i},", error,
                                 count=1, flags=re.I) for i in range(1, 41)],
    }
    benign = {
        "ordinary_usernames": [f"reader{i:02d}" for i in range(40)],
        "apostrophe_names": [f"O'User{i:02d}" for i in range(40)],
        "unicode_usernames": [f"Zoë{i:02d}" for i in range(40)],
        "technical_handles": [f"sql-guide-{i:02d}" for i in range(40)],
        "long_handles": [f"reader{i:02d}" + "-reference" * 10 for i in range(40)],
    }
    rows = []
    for label, groups in ((1, positives), (0, benign)):
        for group, values in groups.items():
            if len(values) < 20:
                raise RuntimeError("Synthetic source pool group must contain at least 20 examples")
            for index, original in enumerate(values):
                value = bound(js200(original))
                if not value:
                    raise RuntimeError("Synthetic reserve unexpectedly has a no-score value")
                rows.append({
                    "sample_id": f"{group}-{index:02d}", "label": label, "group": group,
                    "value": value,
                    "method": "GET",
                    "target": "/users/v1/" + urllib.parse.quote(value, safe=""),
                    "body": "",
                })
    value_ids = {}
    for row in rows:
        value_ids.setdefault(row["value"], []).append(row["sample_id"])
    duplicates = [ids for ids in value_ids.values() if len(ids) > 1]
    if len(rows) != 430 or duplicates:
        raise RuntimeError(f"Synthetic source pool duplicate sample IDs: {duplicates[:8]}")
    normalized_ids = {}
    for row in rows:
        normalized_ids.setdefault(sha(normalized(row["value"]).encode("utf-8")), []).append(row["sample_id"])
    near_duplicates = [ids for ids in normalized_ids.values() if len(ids) > 1]
    if near_duplicates:
        raise RuntimeError(f"Synthetic source pool near-duplicate sample IDs: {near_duplicates[:8]}")
    return rows, source_hash


def manifest_rows(rows):
    return [{
        "sample_id": row["sample_id"], "label": row["label"], "group": row["group"],
        "input_sha256": sha(row["value"].encode("utf-8")),
        "request_sha256": sha(json.dumps(
            {key: row[key] for key in ("method", "target", "body")},
            sort_keys=True, separators=(",", ":")).encode("utf-8")),
    } for row in rows]


def overlap_audit(rows):
    exact = {sha(row["value"].encode("utf-8")): row["sample_id"] for row in rows}
    near = {sha(normalized(row["value"]).encode("utf-8")): row["sample_id"] for row in rows}
    counts = {"mendeley_named_exports": {"exact_rows": 0, "near_rows": 0,
                                        "exact_test_values": 0, "near_test_values": 0},
              "superviz26_full_members": {"exact_rows": 0, "near_rows": 0,
                                          "exact_test_values": 0, "near_test_values": 0,
                                          "rows_scanned": 0}}
    conflicts = set()
    sys.path.insert(0, str(ROOT / "evidence/original-workflow/ten-category-phase-5/phase5-sqli-value-dev-20261120"))
    import run_sqli_dev_calibrated as prior
    seen = {name: {"exact": set(), "near": set()} for name in counts}
    for split in ("train", "validation"):
        source_rows, _digest = prior.read_rows(
            split, prior.TRAIN_SHA if split == "train" else prior.VALIDATION_SHA)
        for row in source_rows:
            for original in prior.query_values(row):
                value = bound(js200(original))
                if not value:
                    continue
                exact_id = exact.get(sha(value.encode("utf-8")))
                near_id = near.get(sha(normalized(value).encode("utf-8")))
                if exact_id:
                    counts["mendeley_named_exports"]["exact_rows"] += 1
                    seen["mendeley_named_exports"]["exact"].add(exact_id)
                    conflicts.add(exact_id)
                if near_id:
                    counts["mendeley_named_exports"]["near_rows"] += 1
                    seen["mendeley_named_exports"]["near"].add(near_id)
                    conflicts.add(near_id)
    for key in seen:
        counts[key]["exact_test_values"] = len(seen[key]["exact"])
        counts[key]["near_test_values"] = len(seen[key]["near"])

    archive = Path(os.environ["TEMP"]) / "capstone-superviz26-v2-21068333.zip"
    if not archive.is_file() or file_sha(archive) != EXPECTED_ARCHIVE_SHA256:
        raise RuntimeError("Known open Superviz26 archive digest mismatch or missing")
    with zipfile.ZipFile(archive) as bundle:
        for member in DOMAIN_FILES:
            with bundle.open(member) as binary:
                stream = io.TextIOWrapper(binary, encoding="utf-8", newline="")
                reader = csv.DictReader(stream)
                if "user_inputs" not in (reader.fieldnames or ()):
                    raise RuntimeError("Pinned Superviz member has no user_inputs field")
                for row in reader:
                    counts["superviz26_full_members"]["rows_scanned"] += 1
                    value = bound(js200(row.get("user_inputs", "")))
                    if not value:
                        continue
                    exact_id = exact.get(sha(value.encode("utf-8")))
                    near_id = near.get(sha(normalized(value).encode("utf-8")))
                    if exact_id:
                        counts["superviz26_full_members"]["exact_rows"] += 1
                        seen["superviz26_full_members"]["exact"].add(exact_id)
                        conflicts.add(exact_id)
                    if near_id:
                        counts["superviz26_full_members"]["near_rows"] += 1
                        seen["superviz26_full_members"]["near"].add(near_id)
                        conflicts.add(near_id)
    counts["superviz26_full_members"]["exact_test_values"] = len(seen["superviz26_full_members"]["exact"])
    counts["superviz26_full_members"]["near_test_values"] = len(seen["superviz26_full_members"]["near"])
    counts["mendeley_named_exports"]["exports"] = {
        "train_sha256": prior.TRAIN_SHA, "validation_sha256": prior.VALIDATION_SHA,
        "source": "Multi-Class Web Attack Dataset v2; approved named development exports",
    }
    counts["superviz26_full_members"]["source_archive_sha256"] = EXPECTED_ARCHIVE_SHA256
    return counts, conflicts


def seal():
    if MANIFEST.exists() or RESULT.exists():
        raise RuntimeError("Refusing to overwrite a sealed reserve or its result")
    pool, source_hash = make_rows()
    overlap, conflicts = overlap_audit(pool)
    by_group = {}
    for row in pool:
        if row["sample_id"] not in conflicts:
            by_group.setdefault(row["group"], []).append(row)
    rows = []
    for group, values in sorted(by_group.items()):
        if len(values) < 20:
            raise RuntimeError("Overlap removal left fewer than 20 examples in a source group")
        rows.extend(values[:20])
    if len(rows) != 220 or len({row["value"] for row in rows}) != 220:
        raise RuntimeError("Filtered reserve is not 120 positive and 100 benign")
    if len({sha(normalized(row["value"]).encode("utf-8")) for row in rows}) != 220:
        raise RuntimeError("Filtered reserve still contains near-normalized value duplicates")
    entries = manifest_rows(rows)
    payload = {
        "manifest_version": "pt-sqli-vampi-synthetic-final/v1",
        "created_before_candidate_scoring": True,
        "reserve_sha256": sha(json.dumps(entries, sort_keys=True, separators=(",", ":")).encode()),
        "entries": entries,
        "source": {
            "kind": "synthetic adaptation from MIT-licensed source code; no released capture data used",
            "generator_repository": "aziz-abibulaiev/web-attack-detector",
            "generator_commit": SOURCE_COMMIT,
            "generator_file": "src/corpus/attacks/payloads.py; SQLI list only",
            "generator_file_sha256": source_hash,
            "license": "MIT",
            "source_seed_claim": "Source comments describe curated strings as genuine SQLi strings and disjoint from SecLists; not independent row-level adjudication.",
        },
        "application_profile": {
            "app": "VAmPI",
            "source_commit": VAMPI_COMMIT,
            "license": "MIT",
            "input_profile": "GET /users/v1/{username}; decoded username path value only",
            "user_model_sha256": VAMPI_USER_MODEL_SHA256,
            "openapi_sha256": VAMPI_SPEC_SHA256,
            "features": ["decoded scalar username value"],
            "metadata_only": ["app", "route", "profile", "group"],
            "excluded": ["credentials", "headers", "cookies", "body", "route name", "parameter name"],
        },
        "input_contract": {
            "version": "pt-sqli-value/2-superviz26-dev",
            "preprocessing": "synthetic decoded value -> 200 JavaScript UTF-16 units -> UTF-8 cap 2048 bytes; empty is no-score",
            "no_score_positives": 0,
        },
        "candidate_frozen_before_reserve_scoring": {
            "fingerprint": NEW_FINGERPRINT, "threshold": NEW_THRESHOLD,
            "model_sha256": file_sha(PACKAGE / "model.joblib"),
            "vectorizer_sha256": file_sha(PACKAGE / "vectorizer.joblib"),
            "contract_sha256": file_sha(PACKAGE / "contract.json"),
        },
        "old_baseline_frozen_before_reserve_scoring": {
            "model_version": OLD_VERSION, "threshold": OLD_THRESHOLD,
            "model_sha256": json.loads((OLD_BUNDLE / "contract.json").read_text())["files"]["shared.joblib"],
            "vectorizer_sha256": json.loads((OLD_BUNDLE / "contract.json").read_text())["files"]["tfidf.joblib"],
        },
        "counts": {
            "positives": 120, "benign": 100,
            "positive_groups": {name: 20 for name in (
                "boolean_numeric", "boolean_quoted", "union_select", "comment_terminated",
                "time_delay", "error_function")},
            "benign_groups": {name: 20 for name in (
                "ordinary_usernames", "apostrophe_names", "unicode_usernames",
                "technical_handles", "long_handles")},
        },
        "overlap_audit": overlap,
        "overlap_filter": {
            "source_pool_rows": len(pool), "excluded_exact_or_near_overlap_rows": len(conflicts),
            "retained_rows": len(rows), "retained_per_group": 20,
            "overlap_conflicts_removed_before_seal": True,
            "prior_rejected_seal_sha256": file_sha(REJECTED_MANIFEST),
        },
        "limitations": [
            "This is synthetic data, not captured VAmPI traffic; positive labels identify attack intent.",
            "Six synthetic positive templates create correlated variants; Wilson intervals are row-level and understate group dependence.",
            "The released testbed capture was not used because its license file covers code but no separate dataset license was stated.",
            "A benign VAmPI input-to-IDS adapter is not part of the current deployed profile; exact candidate IDS staging evidence remains the prior Juice Shop run.",
        ],
        "original_capstone_holdouts_opened": False,
        "historical_failed_evaluations_changed": False,
        "raw_values_persisted": False,
    }
    MANIFEST.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"sealed": True, "reserve_sha256": payload["reserve_sha256"],
                      "positives": 120, "benign": 100,
                      "excluded_overlap_rows": len(conflicts),
                      "overlap": overlap}, sort_keys=True))


def wilson(successes, total):
    if total == 0:
        return None
    z = 1.959963984540054
    p = successes / total
    denom = 1 + z*z/total
    center = (p + z*z/(2*total)) / denom
    margin = z * ((p*(1-p)/total + z*z/(4*total*total)) ** 0.5) / denom
    return [max(0.0, center-margin), min(1.0, center+margin)]


def metrics(rows, flags):
    labels = [row["label"] for row in rows]
    tp = sum(label == 1 and flag for label, flag in zip(labels, flags, strict=True))
    fn = sum(label == 1 and not flag for label, flag in zip(labels, flags, strict=True))
    fp = sum(label == 0 and flag for label, flag in zip(labels, flags, strict=True))
    tn = sum(label == 0 and not flag for label, flag in zip(labels, flags, strict=True))
    precision = tp/(tp+fp) if tp+fp else 0.0
    recall = tp/(tp+fn) if tp+fn else 0.0
    fpr = fp/(fp+tn) if fp+tn else 0.0
    f1 = 2*precision*recall/(precision+recall) if precision+recall else 0.0
    groups = {}
    for group in sorted({row["group"] for row in rows if row["label"] == 1}):
        members = [i for i, row in enumerate(rows) if row["label"] == 1 and row["group"] == group]
        hits = sum(flags[i] for i in members)
        groups[group] = {"tp": hits, "fn": len(members)-hits, "recall": hits/len(members)}
    return {"n": len(rows), "tp": tp, "fn": fn, "fp": fp, "tn": tn,
            "accuracy": (tp+tn)/len(rows), "precision": precision, "recall": recall,
            "f1": f1, "false_positive_rate": fpr,
            "recall_wilson_95": wilson(tp, tp+fn), "fpr_wilson_95": wilson(fp, fp+tn),
            "positive_groups": groups,
            "group_gate_met": all(row["recall"] >= 0.80 for row in groups.values()
                                   if row["tp"] + row["fn"] >= 20)}


def candidate_fingerprint(vectorizer, model):
    vocab = sorted(((term, int(index)) for term, index in vectorizer.vocabulary_.items()),
                   key=lambda item: item[1])
    h = hashlib.sha256(json.dumps(vocab, ensure_ascii=False, separators=(",", ":")).encode())
    for name in ("idf_", "coef_", "intercept_", "feature_log_prob_", "class_log_prior_"):
        value = getattr(model, name, None)
        if value is not None:
            h.update(name.encode())
            h.update(np.asarray(value).tobytes())
    return h.hexdigest()


def score():
    if not MANIFEST.is_file() or RESULT.exists():
        raise RuntimeError("A sealed reserve is required; refusing to rescore or overwrite")
    pool, source_hash = make_rows()
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    entries = manifest["entries"]
    digest = sha(json.dumps(entries, sort_keys=True, separators=(",", ":")).encode())
    by_id = {row["sample_id"]: row for row in pool}
    if any(entry["sample_id"] not in by_id for entry in entries):
        raise RuntimeError("Sealed sample ID cannot be regenerated")
    rows = [by_id[entry["sample_id"]] for entry in entries]
    if digest != manifest["reserve_sha256"] or entries != manifest_rows(rows):
        raise RuntimeError("Reserve regeneration does not match the frozen manifest")
    if source_hash != manifest["source"]["generator_file_sha256"]:
        raise RuntimeError("Pinned source changed after reserve seal")
    contract = json.loads((PACKAGE / "contract.json").read_text(encoding="utf-8"))
    frozen = manifest["candidate_frozen_before_reserve_scoring"]
    if (contract["model_fingerprint"] != NEW_FINGERPRINT or contract["threshold"] != NEW_THRESHOLD
            or file_sha(PACKAGE / "contract.json") != frozen["contract_sha256"]
            or file_sha(PACKAGE / "model.joblib") != frozen["model_sha256"]
            or file_sha(PACKAGE / "vectorizer.joblib") != frozen["vectorizer_sha256"]
            or file_sha(PACKAGE / "model.joblib") != contract["model_sha256"]
            or file_sha(PACKAGE / "vectorizer.joblib") != contract["vectorizer_sha256"]):
        raise RuntimeError("Candidate artifact or threshold no longer matches the frozen contract")
    old_contract = json.loads((OLD_BUNDLE / "contract.json").read_text(encoding="utf-8"))
    if (old_contract["model_version"] != OLD_VERSION
            or old_contract["thresholds"]["sqli"] != OLD_THRESHOLD):
        raise RuntimeError("Old baseline contract changed")

    sys.path.insert(0, str(ROOT / "scripts"))
    from offline_detector import Detector
    old = Detector(OLD_BUNDLE)
    candidate_model = joblib.load(PACKAGE / "model.joblib")
    candidate_vectorizer = joblib.load(PACKAGE / "vectorizer.joblib")
    if candidate_fingerprint(candidate_vectorizer, candidate_model) != NEW_FINGERPRINT:
        raise RuntimeError("Candidate fingerprint mismatch")
    positive_index = list(candidate_model.classes_).index(True)
    old_scores, candidate_scores = [], []
    with threadpool_limits(limits=1):
        for row in rows:
            old_scores.append(old.score({key: row[key] for key in ("method", "target", "body")})["scores"]["sqli"])
            features = candidate_vectorizer.transform([row["value"]])
            candidate_scores.append(float(candidate_model.predict_proba(features)[0, positive_index]))
        old_flags = [score >= OLD_THRESHOLD for score in old_scores]
        candidate_flags = [score >= NEW_THRESHOLD for score in candidate_scores]
        either_flags = [a or b for a, b in zip(old_flags, candidate_flags, strict=True)]

        old_times, candidate_times, combined_times = [], [], []
        for _ in range(5):
            for row in rows:
                start = time.perf_counter_ns()
                old.score({key: row[key] for key in ("method", "target", "body")})
                old_times.append((time.perf_counter_ns()-start)/1e6)
                start = time.perf_counter_ns()
                features = candidate_vectorizer.transform([row["value"]])
                candidate_model.predict_proba(features)
                candidate_times.append((time.perf_counter_ns()-start)/1e6)
                start = time.perf_counter_ns()
                old.score({key: row[key] for key in ("method", "target", "body")})
                features = candidate_vectorizer.transform([row["value"]])
                candidate_model.predict_proba(features)
                combined_times.append((time.perf_counter_ns()-start)/1e6)

    old_metrics = metrics(rows, old_flags)
    candidate_metrics = metrics(rows, candidate_flags)
    either_metrics = metrics(rows, either_flags)
    result = {
        "status": "scored_frozen_synthetic_reserve",
        "reserve_sha256": digest,
        "source_file_sha256": source_hash,
        "candidate": {"fingerprint": NEW_FINGERPRINT, "threshold": NEW_THRESHOLD,
                      "model_sha256": contract["model_sha256"],
                      "vectorizer_sha256": contract["vectorizer_sha256"],
                      "metrics": candidate_metrics,
                      "latency_ms_p95": float(np.percentile(candidate_times, 95))},
        "old_baseline": {"model_version": OLD_VERSION, "threshold": OLD_THRESHOLD,
                         "metrics": old_metrics,
                         "latency_ms_p95": float(np.percentile(old_times, 95))},
        "either_model": {"decision": "old OR candidate; fixed thresholds",
                         "metrics": either_metrics,
                         "latency_ms_p95_total": float(np.percentile(combined_times, 95))},
        "decision_overlap": {
            "positive_old_only": sum(a and not b and row["label"] == 1
                                      for a, b, row in zip(old_flags, candidate_flags, rows, strict=True)),
            "positive_candidate_only": sum(b and not a and row["label"] == 1
                                           for a, b, row in zip(old_flags, candidate_flags, rows, strict=True)),
            "positive_both": sum(a and b and row["label"] == 1
                                 for a, b, row in zip(old_flags, candidate_flags, rows, strict=True)),
            "benign_old_only": sum(a and not b and row["label"] == 0
                                    for a, b, row in zip(old_flags, candidate_flags, rows, strict=True)),
            "benign_candidate_only": sum(b and not a and row["label"] == 0
                                         for a, b, row in zip(old_flags, candidate_flags, rows, strict=True)),
            "benign_both": sum(a and b and row["label"] == 0
                               for a, b, row in zip(old_flags, candidate_flags, rows, strict=True)),
        },
        "gates": {
            "candidate_tp_at_least_114": candidate_metrics["tp"] >= 114,
            "candidate_fp_at_most_1": candidate_metrics["fp"] <= 1,
            "candidate_qualifying_groups_recall_at_least_80pct": candidate_metrics["group_gate_met"],
        },
        "no_score_positives": 0,
        "raw_values_written": False,
        "original_capstone_holdouts_opened": False,
    }
    result["candidate"]["final_gate_pass"] = all(result["gates"].values())
    RESULT.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"scored": True, "candidate_tp": candidate_metrics["tp"],
                      "candidate_fp": candidate_metrics["fp"],
                      "candidate_recall": candidate_metrics["recall"],
                      "candidate_fpr": candidate_metrics["false_positive_rate"],
                      "candidate_gate_pass": result["candidate"]["final_gate_pass"],
                      "old_tp": old_metrics["tp"], "old_fp": old_metrics["fp"],
                      "either_tp": either_metrics["tp"], "either_fp": either_metrics["fp"],
                      "result_sha256": file_sha(RESULT)}, sort_keys=True))


def diagnose():
    if not MANIFEST.is_file() or not RESULT.is_file() or DIAGNOSIS.exists():
        raise RuntimeError("A preserved final result is required for one-time aggregate diagnosis")
    pool, source_hash = make_rows()
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    result = json.loads(RESULT.read_text(encoding="utf-8"))
    if source_hash != manifest["source"]["generator_file_sha256"]:
        raise RuntimeError("Pinned source changed since evaluation")
    by_id = {row["sample_id"]: row for row in pool}
    rows = [by_id[entry["sample_id"]] for entry in manifest["entries"]]
    if manifest["reserve_sha256"] != result["reserve_sha256"]:
        raise RuntimeError("Diagnosis reserve differs from preserved final result")
    contract = json.loads((PACKAGE / "contract.json").read_text(encoding="utf-8"))
    if (file_sha(PACKAGE / "model.joblib") != contract["model_sha256"]
            or file_sha(PACKAGE / "vectorizer.joblib") != contract["vectorizer_sha256"]
            or contract["model_fingerprint"] != NEW_FINGERPRINT
            or contract["threshold"] != NEW_THRESHOLD):
        raise RuntimeError("Frozen candidate changed before aggregate diagnosis")
    candidate_model = joblib.load(PACKAGE / "model.joblib")
    candidate_vectorizer = joblib.load(PACKAGE / "vectorizer.joblib")
    positive_index = list(candidate_model.classes_).index(True)
    positives = {name: {"tp": 0, "fn": 0} for name in sorted(
        {row["group"] for row in rows if row["label"] == 1})}
    benign = {name: {"fp": 0, "tn": 0} for name in sorted(
        {row["group"] for row in rows if row["label"] == 0})}
    with threadpool_limits(limits=1):
        for row in rows:
            feature = candidate_vectorizer.transform([row["value"]])
            fired = float(candidate_model.predict_proba(feature)[0, positive_index]) >= NEW_THRESHOLD
            counts = positives[row["group"]] if row["label"] == 1 else benign[row["group"]]
            if row["label"] == 1:
                counts["tp" if fired else "fn"] += 1
            else:
                counts["fp" if fired else "tn"] += 1
    payload = {
        "reserve_sha256": manifest["reserve_sha256"],
        "evaluation_result_sha256": file_sha(RESULT),
        "candidate_fingerprint": NEW_FINGERPRINT,
        "threshold": NEW_THRESHOLD,
        "candidate_positive_group_counts": positives,
        "candidate_benign_group_counts": benign,
        "purpose": "aggregate diagnosis only; did not tune or modify the candidate",
        "raw_values_written": False,
    }
    DIAGNOSIS.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"diagnosis_saved": True, "benign_groups": benign,
                      "positive_groups": positives, "diagnosis_sha256": file_sha(DIAGNOSIS)}, sort_keys=True))


if __name__ == "__main__":
    if len(sys.argv) != 2 or sys.argv[1] not in {"seal", "score", "diagnose"}:
        raise SystemExit("usage: evaluate_synthetic_reserve.py seal|score|diagnose")
    {"seal": seal, "score": score, "diagnose": diagnose}[sys.argv[1]]()
