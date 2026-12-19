import hashlib
import importlib.util
import json
import os
import statistics
import sys
import time
from collections import Counter,defaultdict
from pathlib import Path

import joblib
import numpy as np
from threadpoolctl import threadpool_limits

ROOT=Path.cwd(); HERE=Path(__file__).resolve().parent
MAIN=HERE/"step2-data-readiness-and-frozen-manifest.json"
FREEZE=HERE/"step3-candidate-freeze.json"
ATTEST=HERE/"step4-final-preopen-attestation.json"
DECISIONS=HERE/"step4-final-decisions-redacted.json"
OUT=HERE/"step4-final-benchmark-result.json"
ART=HERE/"candidate-d-context-value-v1"
WAMM_ARCHIVE=Path(os.environ["TEMP"])/"phase5-wamm-v2-2783eab560c4355f5976a57fc2e97a2e6c5c79a1.db.xz"

def load_module(name,path):
    spec=importlib.util.spec_from_file_location(name,path); module=importlib.util.module_from_spec(spec); sys.modules[name]=module; spec.loader.exec_module(module); return module

def sha(path): return hashlib.sha256(path.read_bytes()).hexdigest()

def wilson(k,n,z=1.959963984540054):
    if n==0: return None
    p=k/n; den=1+z*z/n; center=(p+z*z/(2*n))/den; margin=z*((p*(1-p)/n+z*z/(4*n*n))**0.5)/den
    return [max(0.0,center-margin),min(1.0,center+margin)]

def metrics(labels,flags,no_score=0):
    y=np.asarray(labels,dtype=bool); p=np.asarray(flags,dtype=bool)
    tp=int(np.sum(y&p)); fn=int(np.sum(y&~p)); fp=int(np.sum(~y&p)); tn=int(np.sum(~y&~p))
    precision=tp/(tp+fp) if tp+fp else 0.0; recall=tp/(tp+fn) if tp+fn else 0.0; fpr=fp/(fp+tn) if fp+tn else 0.0
    f1=2*precision*recall/(precision+recall) if precision+recall else 0.0
    return {"tp":tp,"fn":fn,"fp":fp,"tn":tn,"precision":precision,"recall":recall,"false_positive_rate":fpr,"f1":f1,"no_score":no_score,
            "recall_wilson95":wilson(tp,tp+fn),"false_alert_rate_wilson95":wilson(fp,fp+tn)}

def by_group(rows,flags,key):
    buckets=defaultdict(list)
    for row,flag in zip(rows,flags,strict=True): buckets[str(row.get(key) or "none")].append((row["label"],bool(flag)))
    result={}
    for name,items in sorted(buckets.items()): result[name]=metrics([x[0] for x in items],[x[1] for x in items])
    return result

def main():
    pre=json.loads(ATTEST.read_text(encoding="utf-8")); freeze=json.loads(FREEZE.read_text(encoding="utf-8")); manifest=json.loads(MAIN.read_text(encoding="utf-8"))
    assert pre["status"]=="FROZEN_BEFORE_FINAL_VALUES_OPENED" and pre["pre_final_metrics_opened"] is False
    assert sha(FREEZE)==pre["candidate_freeze_sha256"] and sha(MAIN)==pre["step2_manifest_sha256"]==freeze["final_manifest_sha256"]
    assert freeze["final_metrics_opened"] is False and freeze["candidate"]=="D_context_value"
    assert sha(ART/"contract.json")==pre["contract_sha256"]
    contract=json.loads((ART/"contract.json").read_text(encoding="utf-8"))
    for name,digest in contract["artifact_sha256"].items(): assert sha(ART/name)==digest
    assert sha(WAMM_ARCHIVE)==pre["source_archive_sha256"]

    # This is the first access to final input values; the verified freeze and pre-open attestation are already saved.
    freezer=load_module("phase5_step2_freezer",HERE/"freeze_step2_manifest.py")
    generator=load_module("phase5_synthetic_controls",HERE/"synthetic_controls.py")
    scorer=load_module("phase5_step3_runner",HERE/"run_step3_comparison.py")
    wamm=freezer.read_wamm(WAMM_ARCHIVE)
    final_manifest=manifest["frozen_manifests"]["final_rows"]
    final=[]
    for meta in final_manifest:
        label_name="malicious" if meta["label"]==1 else "normal"
        row=wamm["eligible"][label_name].get(meta["value_hash"])
        if row is None or row["sample_hash"]!=meta["sample_hash"] or row["group_hash"]!=meta["related_group_hash"]:
            raise ValueError("Sealed WAMM row membership no longer matches its frozen manifest")
        value=generator.bounded(generator.js_cap(row["value"]))
        final.append({**meta,"value":value})
    assert len(final)==220 and Counter(row["label"] for row in final)=={1:120,0:100}
    assert all(row["value"] for row in final)
    old=load_module("offline_detector",ROOT/"scripts/offline_detector.py").Detector(ROOT/"evidence/phase-3/default/shared")
    bdir=ROOT/"evidence/original-workflow/ten-category-phase-5/phase5-sqli-superviz26-ids-staging-20261121/candidate-package-v1"
    b_contract=json.loads((bdir/"contract.json").read_text(encoding="utf-8")); b_model=joblib.load(bdir/"model.joblib"); b_vec=joblib.load(bdir/"vectorizer.joblib")
    d_model=joblib.load(ART/"model.joblib"); d_context=joblib.load(ART/"context-vectorizer.joblib"); d_value=joblib.load(ART/"value-vectorizer.joblib")
    labels=np.asarray([r["label"] for r in final],dtype=bool); values=[r["value"] for r in final]
    requests=[scorer.context_request(value) for value in values]
    req_text=[load_module("offline_detector",ROOT/"scripts/offline_detector.py").request_text(req) for req in requests]
    bidx=list(b_model.classes_).index(True); didx=list(d_model.classes_).index(True)
    with threadpool_limits(limits=1):
        a_scores=old.probabilities(req_text)[:,0]
        b_scores=b_model.predict_proba(b_vec.transform(values))[:,bidx]
        d_scores=d_model.predict_proba(scorer.d_features(final,d_context,d_value))[:,didx]
    a_flags=a_scores>=freeze["A"]["threshold"]
    b_flags=b_scores>=freeze["B"]["threshold"]
    c_ratios=np.maximum(a_scores/freeze["A"]["threshold"],b_scores/freeze["B"]["threshold"])
    c_flags=c_ratios>=freeze["C"]["threshold"]
    d_scoreable=np.asarray([bool(value) for value in values])
    d_flags=(d_scores>=freeze["D"]["threshold"]) & d_scoreable
    configurations={"A_old_context":(a_scores,a_flags,np.zeros(len(final),dtype=bool)),
                    "B_superviz_value":(b_scores,b_flags,np.zeros(len(final),dtype=bool)),
                    "C_combined_calibrated":(c_ratios,c_flags,np.zeros(len(final),dtype=bool)),
                    "D_context_value":(d_scores,d_flags,~d_scoreable)}
    results={}
    for name,(scores,flags,no_score_mask) in configurations.items():
        no_scores=int(np.sum(no_score_mask)); m=metrics(labels,flags,no_scores)
        group=by_group(final,flags,"positive_group_id")
        positive_groups={k:v for k,v in group.items() if any(row["label"]==1 and row["positive_group_id"]==k for row in final)}
        min_group=min((v["recall"] for v in positive_groups.values()),default=0.0)
        m["positive_groups"]=positive_groups
        m["by_source"]=by_group(final,flags,"source")
        m["by_profile"]=by_group(final,flags,"input_profile")
        m["by_host_group_hash"]=by_group(final,flags,"app_group_hash")
        m["qualifying_group_recall_minimum"]=min_group
        m["passes_gates"]=(m["tp"]>=114 and m["fp"]<=1 and min_group>=0.8 and no_scores==0)
        results[name]=m
    # Single-row latency measurement on all 220 final inputs; values are never emitted.
    latency=defaultdict(list)
    with threadpool_limits(limits=1):
        for row,request,value in zip(final,requests,values,strict=True):
            start=time.perf_counter_ns(); old.score(request); latency["A_old_context"].append(time.perf_counter_ns()-start)
            start=time.perf_counter_ns(); bx=b_vec.transform([value]); b_model.predict_proba(bx); latency["B_superviz_value"].append(time.perf_counter_ns()-start)
            start=time.perf_counter_ns(); old.score(request); bx=b_vec.transform([value]); b_model.predict_proba(bx); latency["C_combined_total"].append(time.perf_counter_ns()-start)
            start=time.perf_counter_ns(); dx=scorer.d_features([row],d_context,d_value); d_model.predict_proba(dx); latency["D_context_value"].append(time.perf_counter_ns()-start)
    latency_report={key:{"rows":len(v),"p50_ms":statistics.median(v)/1e6,"p95_ms":float(np.percentile(v,95))/1e6,"p99_ms":float(np.percentile(v,99))/1e6} for key,v in latency.items()}
    decision_rows=[]
    for i,row in enumerate(final):
        decision_rows.append({"sample_hash":row["sample_hash"],"value_hash":row["value_hash"],"label":row["label"],
                              "pattern_family":row["pattern_family"],"positive_group_id":row["positive_group_id"],
                              "related_group_hash":row["related_group_hash"],"source":row["source"],
                              "input_profile":row["input_profile"],"app_group_hash":row["app_group_hash"],
                              "score":{"A":float(a_scores[i]),"B":float(b_scores[i]),"C_normalized_max":float(c_ratios[i]),"D":float(d_scores[i])},
                              "alert":{"A":bool(a_flags[i]),"B":bool(b_flags[i]),"C":bool(c_flags[i]),"D":bool(d_flags[i])}})
    DECISIONS.write_text(json.dumps({"rows":decision_rows,"raw_values_serialized":False},indent=2,sort_keys=True)+"\n",encoding="utf-8")
    selected=results[freeze["candidate"]]
    output={"status":"FINAL_BENCHMARK_SCORED_FROZEN_CANDIDATE","candidate":freeze["candidate"],"model_version":contract["model_version"],
            "candidate_contract_sha256":sha(ART/"contract.json"),"candidate_freeze_sha256":sha(FREEZE),
            "source":{"name":"WAMM DS-Augmented-v2","sha256":sha(WAMM_ARCHIVE),"license":"CC BY 4.0",
                      "app_group_hash":wamm["host_group"],"named_app_attribution_available":False,
                      "input_profile":"one decoded query value projected to Juice Shop q; not app-observed", 
                      "raw_values_serialized":False},
            "final_counts":{"sqli":120,"benign":100},"predeclared_positive_groups":{"time":100,"union":20},
            "thresholds":{"A":freeze["A"]["threshold"],"B":freeze["B"]["threshold"],"C":freeze["C"]["threshold"],"D":freeze["D"]["threshold"]},
            "metrics":results,"selected_candidate_passes":selected["passes_gates"],"latency_single_thread_local":latency_report,
            "acceptance":{"min_detections":114,"max_benign_false_alerts":1,"minimum_group_recall":0.8,"minimum_group_size":20},
            "independence_limit":"WAMM final has a stable anonymized Host group but no named app; exact/near overlap with filtered Mendeley development is zero. Row-level overlap with the old model's different Mendeley parent corpus and the Superviz training archive was not checked.",
            "staging_not_run":True,"final_metrics_opened":True,"original_capstone_holdouts_opened":False,"private_split_artifacts_opened":False,
            "redacted_decisions_file":DECISIONS.name,"preopen_attestation_sha256":sha(ATTEST)}
    OUT.write_text(json.dumps(output,indent=2,sort_keys=True)+"\n",encoding="utf-8")
    print(json.dumps({"result":"SCORED","selected":freeze["candidate"],"tp":selected["tp"],"fn":selected["fn"],"fp":selected["fp"],"tn":selected["tn"],
                      "precision":selected["precision"],"recall":selected["recall"],"fpr":selected["false_positive_rate"],
                      "groups":{k:v["recall"] for k,v in selected["positive_groups"].items()},"pass":selected["passes_gates"],
                      "final_values_written":False,"result_file":OUT.name},sort_keys=True))

if __name__=="__main__":
    with threadpool_limits(limits=1): main()
