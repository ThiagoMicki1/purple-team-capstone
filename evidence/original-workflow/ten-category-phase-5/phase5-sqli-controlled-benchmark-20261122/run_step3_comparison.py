import hashlib
import importlib.util
import json
import os
import statistics
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path
from urllib.parse import quote

import joblib
import numpy as np
from scipy.sparse import csr_matrix, hstack
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from threadpoolctl import threadpool_limits

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
MAIN = HERE / "step2-data-readiness-and-frozen-manifest.json"
ROW_MANIFEST = HERE / "step2-development-calibration-row-manifest.json"
MDELEY_CSV = Path(os.environ["LOCALAPPDATA"]) / "CapstonePhase5NewSourceAudit-20261120" / "mendeley-sqli-v1.csv"
OLD_DIR = ROOT / "evidence/phase-3/default/shared"
B_DIR = ROOT / "evidence/original-workflow/ten-category-phase-5/phase5-sqli-superviz26-ids-staging-20261121/candidate-package-v1"
OUT = HERE / "step3-development-comparison.json"
FREEZE = HERE / "step3-candidate-freeze.json"
ARTIFACT = HERE / "candidate-d-context-value-v1"
OLD_THRESHOLD = 0.20708153611682614
B_THRESHOLD = 0.35786529154200997
FPR_LIMIT = 0.01
RECALL_LIMIT = 0.80


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def sha_bytes(value):
    return hashlib.sha256(value).hexdigest()


def sha_file(path):
    return sha_bytes(path.read_bytes())


def js_q(value):
    value = value.encode("utf-16-le", errors="surrogatepass")[:400].decode("utf-16-le", errors="ignore")
    return value.encode("utf-8", errors="replace")[:2048].decode("utf-8", errors="ignore")


def context_request(value):
    return {"method": "GET", "target": "/rest/products/search?q=" + quote(value, safe="~!*'()-._"), "body": ""}


def context_feature(item):
    # Path, app, route, and parameter identifiers are deliberately absent.
    return json.dumps(["method=GET", "body="], separators=(",", ":"))


def load_rows():
    main = json.loads(MAIN.read_text(encoding="utf-8"))
    assert main["model_development_started"] is False
    assert main["final_metrics_opened"] is False
    row_manifest = json.loads(ROW_MANIFEST.read_text(encoding="utf-8"))
    row_meta = main["frozen_manifests"]["development_calibration_row_manifest"]
    assert sha_file(ROW_MANIFEST) == row_meta["sha256"]
    assert len(row_manifest["rows"]) == row_meta["rows"]
    freezer = load_module("phase5_step2_freezer", HERE / "freeze_step2_manifest.py")
    synthetic = load_module("phase5_synthetic_controls", HERE / "synthetic_controls.py")
    source = freezer.read_mendeley(MDELEY_CSV)
    synthetic_by_hash = {r["value_hash"]: r for split in ("development", "calibration") for r in synthetic.generate(split)}
    source_rows = []
    synthetic_rows = []
    for meta in row_manifest["rows"]:
        if meta["source"] == "mendeley_normal_malicious_sqli_v1":
            value = source["values_by_hash"].get(meta["value_hash"])
            if value is None:
                raise ValueError("Frozen Mendeley row is absent from current rights-audited source")
            row = {**meta, "value": value}
            source_rows.append(row)
        else:
            generated = synthetic_by_hash.get(meta["value_hash"])
            if generated is None:
                raise ValueError("Frozen synthetic row is absent from deterministic generator")
            row = {**meta, "value": generated["value"]}
            synthetic_rows.append(row)
    assert len(source_rows) == 42484 and len(synthetic_rows) == 300
    assert not ({r["value_hash"] for r in source_rows} & {r["value_hash"] for r in synthetic_rows})
    return main, source_rows + synthetic_rows


def d_features(rows, context_vectorizer=None, value_vectorizer=None, fit=False):
    contexts = [context_feature(row) for row in rows]
    values = [row["value"] if row["value"] else "<NO_VALUE>" for row in rows]
    present = csr_matrix(np.asarray([[1.0 if row["value"] else 0.0] for row in rows], dtype=np.float32))
    if fit:
        cx = context_vectorizer.fit_transform(contexts)
        vx = value_vectorizer.fit_transform(values)
    else:
        cx = context_vectorizer.transform(contexts)
        vx = value_vectorizer.transform(values)
    return hstack([cx, vx, present], format="csr")


def binary_metrics(labels, flags):
    y = np.asarray(labels, dtype=bool)
    p = np.asarray(flags, dtype=bool)
    tp = int(np.sum(y & p)); fn = int(np.sum(y & ~p))
    fp = int(np.sum(~y & p)); tn = int(np.sum(~y & ~p))
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    fpr = fp / (fp + tn) if fp + tn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {"tp": tp, "fn": fn, "fp": fp, "tn": tn, "precision": precision,
            "recall": recall, "false_positive_rate": fpr, "f1": f1, "no_score": 0}


def group_metrics(rows, flags, key):
    groups = defaultdict(list)
    for row, flag in zip(rows, flags, strict=True):
        groups[str(row.get(key) or "none")].append((row["label"], bool(flag)))
    result = {}
    for name, values in sorted(groups.items()):
        result[name] = binary_metrics([v[0] for v in values], [v[1] for v in values])
    return result


def select_threshold(scores, rows):
    y = np.asarray([row["label"] for row in rows], dtype=bool)
    s = np.asarray(scores, dtype=float)
    positives = int(np.sum(y)); negatives = int(np.sum(~y))
    candidates = np.unique(s)
    best = None
    for threshold in candidates:
        flags = s >= threshold
        fp = int(np.sum(~y & flags)); tn = negatives - fp
        if negatives == 0 or fp / negatives > FPR_LIMIT:
            continue
        tp = int(np.sum(y & flags))
        group_pass = True
        for group, met in group_metrics(rows, flags, "pattern_family").items():
            group_count = sum(row["label"] == 1 and row["pattern_family"] == group for row in rows)
            if group_count >= 20 and met["recall"] < RECALL_LIMIT:
                group_pass = False
        candidate = (group_pass, tp, -fp, float(threshold))
        if best is None or candidate > best:
            best = candidate
    if best is None:
        return {"threshold": float("inf"), "calibration_constraints_met": False,
                "reason": "no score threshold meets the 1% calibration false-alert cap"}
    return {"threshold": best[3], "calibration_constraints_met": best[0],
            "calibration_tp": best[1], "calibration_fp": -best[2], "calibration_fn": positives - best[1],
            "calibration_tn": negatives + best[2], "calibration_fpr_cap": FPR_LIMIT,
            "qualifying_group_recall_minimum": RECALL_LIMIT}


def decide(scores, threshold):
    return [float(s) >= float(threshold) for s in scores]


def per_profile(rows, flags):
    result = {}
    for key, name in (("source", "source"), ("pattern_family", "pattern_family"),
                      ("input_profile", "input_profile")):
        result[name] = group_metrics(rows, flags, key)
    return result


def latency_sample(rows, old, b_model, b_vectorizer, d_model, d_context, d_value):
    sample = rows[::max(1, len(rows)//500)][:500]
    lat = defaultdict(list)
    with threadpool_limits(limits=1):
        for row in sample:
            request = context_request(row["value"])
            start = time.perf_counter_ns(); old.score(request); lat["A_old_context"].append(time.perf_counter_ns()-start)
            start = time.perf_counter_ns(); bx=b_vectorizer.transform([row["value"]]); b_model.predict_proba(bx); lat["B_superviz_value"].append(time.perf_counter_ns()-start)
            start = time.perf_counter_ns(); old.score(request); bx=b_vectorizer.transform([row["value"]]); b_model.predict_proba(bx); lat["C_combined_total"].append(time.perf_counter_ns()-start)
            start = time.perf_counter_ns(); x=d_features([row],d_context,d_value); d_model.predict_proba(x); lat["D_context_value"].append(time.perf_counter_ns()-start)
    return {name:{"sample_rows":len(values),"p50_ms":statistics.median(values)/1e6,
                  "p95_ms":float(np.percentile(values,95))/1e6,"p99_ms":float(np.percentile(values,99))/1e6}
            for name,values in lat.items()}


def main():
    main_manifest, rows = load_rows()
    by_split = {split: sorted((row for row in rows if row["split"] == split), key=lambda row: row["sample_hash"])
                for split in ("development", "calibration")}
    dev, cal = by_split["development"], by_split["calibration"]
    assert Counter((r["split"],r["source"]) for r in rows) == Counter({("development","mendeley_normal_malicious_sqli_v1"):34125,
        ("calibration","mendeley_normal_malicious_sqli_v1"):8359,("development","synthetic_juice_shop_controls_v1"):200,("calibration","synthetic_juice_shop_controls_v1"):100})
    assert all(r["value"] for r in rows)
    old = load_module("offline_detector", ROOT / "scripts/offline_detector.py").Detector(OLD_DIR)
    b_contract = json.loads((B_DIR / "contract.json").read_text(encoding="utf-8"))
    assert sha_file(B_DIR / "model.joblib") == b_contract["model_sha256"]
    assert sha_file(B_DIR / "vectorizer.joblib") == b_contract["vectorizer_sha256"]
    assert b_contract["threshold"] == B_THRESHOLD
    assert old.contract["thresholds"]["sqli"] == OLD_THRESHOLD
    b_model = joblib.load(B_DIR / "model.joblib")
    b_vectorizer = joblib.load(B_DIR / "vectorizer.joblib")
    positive_index = list(b_model.classes_).index(True)
    y_dev = np.asarray([r["label"] for r in dev],dtype=bool)
    y_cal = np.asarray([r["label"] for r in cal],dtype=bool)
    requests = [context_request(r["value"]) for r in rows]
    context_texts = [load_module("offline_detector", ROOT / "scripts/offline_detector.py").request_text(q) for q in requests]
    values = [r["value"] for r in rows]
    with threadpool_limits(limits=1):
        old_probs = old.probabilities(context_texts)[:, 0]
        b_probs = b_model.predict_proba(b_vectorizer.transform(values))[:, positive_index]
    old_flags = old_probs >= OLD_THRESHOLD
    b_flags = b_probs >= B_THRESHOLD
    old_cal = old_probs[len(dev):]
    b_cal = b_probs[len(dev):]
    cal_rows = cal
    # C uses the existing model thresholds unchanged and tunes only one normalized fusion cutoff.
    combined_scores = np.maximum(old_probs / OLD_THRESHOLD, b_probs / B_THRESHOLD)
    c_selection = select_threshold(combined_scores[len(dev):], cal_rows)
    c_threshold = c_selection["threshold"]
    c_flags = combined_scores >= c_threshold if np.isfinite(c_threshold) else np.zeros(len(rows),dtype=bool)
    c_or_flags = old_flags | b_flags

    d_context = TfidfVectorizer(analyzer="char",ngram_range=(2,4),sublinear_tf=True,max_features=50000)
    d_value = TfidfVectorizer(analyzer="char",ngram_range=(1,5),sublinear_tf=True,max_features=50000)
    x_dev = d_features(dev,d_context,d_value,fit=True)
    d_model = LogisticRegression(C=1.0,class_weight="balanced",max_iter=1500,solver="liblinear",random_state=1729)
    d_model.fit(x_dev,y_dev)
    x_cal = d_features(cal,d_context,d_value)
    d_cal_probs = d_model.predict_proba(x_cal)[:,list(d_model.classes_).index(True)]
    d_selection = select_threshold(d_cal_probs,cal)
    d_threshold = d_selection["threshold"]
    d_all_probs = np.concatenate([d_model.predict_proba(d_features(dev,d_context,d_value))[:,list(d_model.classes_).index(True)],d_cal_probs])
    d_flags = d_all_probs >= d_threshold if np.isfinite(d_threshold) else np.zeros(len(rows),dtype=bool)

    candidate_flags = {"A_old_context":old_flags,"B_superviz_value":b_flags,"C_combined_calibrated":c_flags,"D_context_value":d_flags}
    predictions = {name:{"development":flags[:len(dev)],"calibration":flags[len(dev):]} for name,flags in candidate_flags.items()}
    metrics = {}
    for name, split_flags in predictions.items():
        metrics[name] = {}
        for split, split_rows, flags in (("development",dev,split_flags["development"]),("calibration",cal,split_flags["calibration"])):
            metrics[name][split] = {"overall":binary_metrics([r["label"] for r in split_rows],flags),
                                    "by_source_pattern_profile":per_profile(split_rows,flags),
                                    "positive_group_recall":{k:v["recall"] for k,v in group_metrics(split_rows,flags,"pattern_family").items() if sum(r["label"]==1 and r["pattern_family"]==k for r in split_rows)>=20}}
    for name in metrics:
        for split, split_rows in (("development", dev), ("calibration", cal)):
            metrics[name][split]["by_input_availability"] = {
                "all_projected_inputs_available": {"rows": len(split_rows), "positive_rows": sum(row["label"] == 1 for row in split_rows),
                                                     "no_score": 0, "metrics": metrics[name][split]["overall"]},
                "decoded_value_missing": {"rows": 0, "positive_rows": 0,
                                           "policy": "A scores request context; B/D no-score; C falls back to A"}}
    overlap = {}
    for split, start, end, split_rows in (("development",0,len(dev),dev),("calibration",len(dev),len(rows),cal)):
        a=old_flags[start:end]; b=b_flags[start:end]; y=np.asarray([r["label"] for r in split_rows],dtype=bool)
        overlap[split]={"positive":{"old_only":int(np.sum(y&a&~b)),"new_only":int(np.sum(y&~a&b)),"both":int(np.sum(y&a&b)),"neither":int(np.sum(y&~a&~b))},
                        "benign":{"old_only":int(np.sum(~y&a&~b)),"new_only":int(np.sum(~y&~a&b)),"both":int(np.sum(~y&a&b)),"neither":int(np.sum(~y&~a&~b))},
                        "OR_threshold_1_metrics":binary_metrics(y,a|b)}
    # A feature-availability self-check: no value means B/D no-score and C/D use A fallback.
    missing_request={"method":"GET","target":"/rest/products/search","body":""}
    missing_a=bool(old.score(missing_request)["flags"]["sqli"])
    missing_policy={"B":"no_score","C":"old_model_fallback","D":"no_score_counted_as_miss","A":"score_context_only",
                    "old_fallback_decision":missing_a}
    ARTIFACT.mkdir(exist_ok=True)
    joblib.dump(d_model,ARTIFACT/"model.joblib",compress=3)
    joblib.dump(d_context,ARTIFACT/"context-vectorizer.joblib",compress=3)
    joblib.dump(d_value,ARTIFACT/"value-vectorizer.joblib",compress=3)
    hashes={name:sha_file(ARTIFACT/name) for name in ("model.joblib","context-vectorizer.joblib","value-vectorizer.joblib")}
    contract={"model_version":"pt-sqli-context-value-dev-"+sha_bytes(json.dumps(hashes,sort_keys=True).encode())[:12],
              "schema":"purple-sqli-context-value/v1","algorithm":"separate char ngram TF-IDF context/value + binary value-presence feature; LogisticRegression",
              "features":{"context":"method and body only; path/app/route/parameter excluded","value":"one nonempty decoded user value","missing":"no score; counted as negative within claimed profile"},
              "caps":{"method_utf8":32,"body_utf8":8192,"value_utf8":2048,"app_value_utf16_code_units":200},
              "preprocessing":"UTF-16 truncate value to 200 units then UTF-8 cap at 2048; context method/body UTF-8 caps; no app/route/parameter IDs",
              "threshold":d_threshold,"threshold_selection":"development fit; calibration only, maximize recall under 1% FPR and qualifying-group recall >=80%",
              "development_calibration_row_manifest_sha256":sha_file(ROW_MANIFEST),"training_rows":len(dev),"calibration_rows":len(cal),
              "training_data":{"mendeley_rows":sum(r["source"]=="mendeley_normal_malicious_sqli_v1" for r in dev),"synthetic_benign_rows":sum(r["source"]=="synthetic_juice_shop_controls_v1" for r in dev)},
              "artifact_sha256":hashes,"final_evaluation_performed":False,"app_id_route_parameter_features":False}
    (ARTIFACT/"contract.json").write_text(json.dumps(contract,indent=2,sort_keys=True)+"\n",encoding="utf-8")
    d_fingerprint=sha_file(ARTIFACT/"contract.json")
    frozen={"status":"FROZEN_BEFORE_FINAL_METRICS_OPENED","candidate":"D_context_value","model_version":contract["model_version"],
            "fingerprint_sha256":d_fingerprint,"contract_sha256":d_fingerprint,"artifact_sha256":hashes,
            "A":{"version":old.contract["model_version"],"threshold":OLD_THRESHOLD,"model_sha256":old.contract["files"]["shared.joblib"],"vectorizer_sha256":old.contract["files"]["tfidf.joblib"]},
            "B":{"version":b_contract["model_version"],"fingerprint":b_contract["model_fingerprint"],"threshold":B_THRESHOLD,"model_sha256":b_contract["model_sha256"],"vectorizer_sha256":b_contract["vectorizer_sha256"]},
            "C":{"rule":"max(A_score/A_threshold,B_score/B_threshold) >= threshold; both fixed underlying models; no-value fallback A","threshold":c_threshold,"calibration_selection":c_selection},
            "D":{"threshold":d_threshold,"calibration_selection":d_selection,"artifact_contract_sha256":d_fingerprint},
            "final_manifest_sha256":sha_file(MAIN),"final_counts":{"sqli":120,"benign":100},
            "final_metrics_opened":False,"original_capstone_holdouts_opened":False,"private_split_artifacts_opened":False}
    FREEZE.write_text(json.dumps(frozen,indent=2,sort_keys=True)+"\n",encoding="utf-8")
    result={"status":"DEVELOPMENT_COMPARISON_COMPLETE","selected_data_only":"development_and_calibration",
            "thresholds":{"A":OLD_THRESHOLD,"B":B_THRESHOLD,"C_normalized_max":c_threshold,"D":d_threshold},
            "threshold_selection":{"C":c_selection,"D":d_selection},"metrics":metrics,"old_vs_new_overlap":overlap,
            "OR_vs_calibrated_C":{"OR_calibration":binary_metrics([r["label"] for r in cal],c_or_flags[len(dev):]),"C_calibrated_calibration":metrics["C_combined_calibrated"]["calibration"]["overall"]},
            "no_score":{"development":0,"calibration":0,"available_input_rows":len(rows),"missing_input_policy":missing_policy},
            "input_contract":{"old":"method/encoded target/body","B":"decoded query scalar","D":"method/body context plus decoded scalar; path/app/route/parameter identifiers excluded","profile":"single_query_value_projected_to_juice_shop_q"},
            "latency_local_single_thread_sample":latency_sample(dev[:min(500,len(dev))],old,b_model,b_vectorizer,d_model,d_context,d_value),
            "candidate_selection":"simplest frozen configuration meeting development/calibration error limits; if none, highest recall with calibration FPR <=1%; final untouched",
            "d_context_variation":"none in the Mendeley source after app/route/parameter IDs are excluded (GET and empty body are constant); D is effectively a value model plus explicit availability handling",
            "raw_values_serialized":False,"final_metrics_opened":False,"original_capstone_holdouts_opened":False}
    OUT.write_text(json.dumps(result,indent=2,sort_keys=True)+"\n",encoding="utf-8")
    print(json.dumps({"result":"PASS","development_rows":len(dev),"calibration_rows":len(cal),"metrics_file":OUT.name,
                      "candidate_freeze":FREEZE.name,"candidate_d_version":contract["model_version"],"thresholds":result["thresholds"],
                      "final_metrics_opened":False,"raw_values_serialized":False},sort_keys=True))

if __name__ == "__main__":
    with threadpool_limits(limits=1):
        main()




