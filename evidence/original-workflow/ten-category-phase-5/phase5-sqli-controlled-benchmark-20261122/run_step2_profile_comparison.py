import hashlib, importlib.util, json, os, statistics, sys, time
from collections import defaultdict
from pathlib import Path
from urllib.parse import quote

import joblib
import numpy as np
from threadpoolctl import threadpool_limits

HERE=Path(__file__).parent
ROOT=Path.cwd()
OUT=HERE/"step2-profile-comparison-corrected.json"
FREEZE=HERE/"step2-profile-routing-freeze-minfpr-v2.json"
OLD_DIR=ROOT/"evidence/phase-3/default/shared"
B_DIR=ROOT/"evidence/original-workflow/ten-category-phase-5/phase5-sqli-superviz26-ids-staging-20261121/candidate-package-v1"
PROFILES=("juice_shop_query","vampi_username_path","wordpress_json_title")
OLD_THRESHOLD=0.20708153611682614

def load_module(name,path):
    spec=importlib.util.spec_from_file_location(name,path); module=importlib.util.module_from_spec(spec); sys.modules[name]=module; spec.loader.exec_module(module); return module

def sha(path): return hashlib.sha256(path.read_bytes()).hexdigest()
def cap_value(value):
    bounded=value.encode("utf-16-le",errors="surrogatepass")[:400].decode("utf-16-le",errors="ignore")
    return bounded.encode("utf-8")[:2048].decode("utf-8",errors="ignore")
def request_for(profile,value):
    encoded=quote(value,safe="~!*'()-._")
    if profile=="juice_shop_query": return {"method":"GET","target":"/rest/products/search?q="+encoded,"body":""}
    if profile=="vampi_username_path": return {"method":"GET","target":"/users/v1/"+encoded,"body":""}
    if profile=="wordpress_json_title":
        payload={"status":"draft","content":"Ordinary catalog draft for a normal input-profile check.","title":value}
        return {"method":"POST","target":"/wp-json/wp/v2/posts","body":json.dumps(payload,ensure_ascii=False)}
    raise ValueError("Unknown verified profile")
def counts(y,p):
    y=np.asarray(y,dtype=bool); p=np.asarray(p,dtype=bool)
    tp=int(np.sum(y&p)); fn=int(np.sum(y&~p)); fp=int(np.sum(~y&p)); tn=int(np.sum(~y&~p))
    return {"tp":tp,"fn":fn,"fp":fp,"tn":tn,"precision":tp/(tp+fp) if tp+fp else None,"recall":tp/(tp+fn) if tp+fn else None,"fpr":fp/(fp+tn) if fp+tn else None,"no_score":0}
def split_counts(rows,flags,key):
    out={}
    for name in sorted({str(r.get(key) or "none") for r in rows}):
        inds=[i for i,r in enumerate(rows) if str(r.get(key) or "none")==name]
        out[name]=counts([rows[i]["label"] for i in inds],[flags[i] for i in inds])
    return out
def overlap(rows,a,b):
    y=np.asarray([r["label"] for r in rows],dtype=bool); a=np.asarray(a,dtype=bool); b=np.asarray(b,dtype=bool)
    return {"positive":{"A_only":int(np.sum(y&a&~b)),"B_only":int(np.sum(y&~a&b)),"both":int(np.sum(y&a&b)),"neither":int(np.sum(y&~a&~b))},"benign":{"A_only":int(np.sum(~y&a&~b)),"B_only":int(np.sum(~y&~a&b)),"both":int(np.sum(~y&a&b)),"neither":int(np.sum(~y&~a&~b))}}
def main():
    assert not FREEZE.exists(), "Routing freeze already exists; refusing to replace it"
    step3=load_module("phase5_step3_profile_source",HERE/"run_step3_comparison.py")
    meta,rows=step3.load_rows()
    old=load_module("offline_detector",ROOT/"scripts/offline_detector.py").Detector(OLD_DIR)
    bcontract=json.loads((B_DIR/"contract.json").read_text(encoding="utf-8"))
    assert old.contract["thresholds"]["sqli"]==OLD_THRESHOLD
    assert sha(B_DIR/"model.joblib")==bcontract["model_sha256"] and sha(B_DIR/"vectorizer.joblib")==bcontract["vectorizer_sha256"]
    assert bcontract["threshold"]==0.35786529154200997
    bmodel=joblib.load(B_DIR/"model.joblib"); bvec=joblib.load(B_DIR/"vectorizer.joblib"); bcol=list(bmodel.classes_).index(True)
    failed=json.loads((HERE/"step4-final-decisions-redacted.json").read_text(encoding="utf-8-sig"))
    failed_hashes={r["value_hash"] for r in failed["rows"]}
    assert all(r["value_hash"] not in failed_hashes for r in rows), "Prior failed-final value leaked into development comparison"
    dev=sorted((r for r in rows if r["split"]=="development"),key=lambda r:r["sample_hash"])
    cal=sorted((r for r in rows if r["split"]=="calibration"),key=lambda r:r["sample_hash"])
    report={"status":"PROFILE_COMPARISON_COMPLETE","selected_data_only":"existing_grouped_development_and_calibration","profiles":{},"source_manifest_sha256":sha(HERE/"step2-development-calibration-row-manifest.json"),"split_row_order":"sorted independently by development/calibration before scoring; no prefix slicing","split_counts":{split:{src:sum(r["source"]==src for r in split_rows) for src in sorted({r["source"] for r in split_rows})} for split,split_rows in (("development",dev),("calibration",cal))},"prior_failed_final_values_reused":False,"raw_values_serialized":False,"thresholds":{"A":OLD_THRESHOLD,"B":bcontract["threshold"]}}
    score_cache={}
    latency={}
    with threadpool_limits(limits=1):
        for profile in PROFILES:
            profile_data={}; score_cache[profile]={}; latency[profile]={}
            for model in ("A","B"):
                times=[]
                for split, split_rows in (("development",dev),("calibration",cal)):
                    vals=[cap_value(r["value"]) for r in split_rows]
                    if model=="A":
                        requests=[request_for(profile,v) for v in vals]
                        texts=[load_module("offline_detector",ROOT/"scripts/offline_detector.py").request_text(q) for q in requests]
                        scores=old.probabilities(texts)[:,0]
                    else:
                        scores=bmodel.predict_proba(bvec.transform(vals))[:,bcol]
                    flags=scores >= (OLD_THRESHOLD if model=="A" else bcontract["threshold"])
                    score_cache[profile][(split,model)]=(scores,flags)
                    row_result={"overall":counts([r["label"] for r in split_rows],flags),"by_source":split_counts(split_rows,flags,"source"),"by_pattern_family":split_counts(split_rows,flags,"pattern_family"),"all_values_nonempty":all(vals),"no_score":0}
                    profile_data.setdefault(model,{})[split]=row_result
                sample=dev[:min(500,len(dev))]
                for row in sample:
                    value=cap_value(row["value"]); req=request_for(profile,value)
                    t=time.perf_counter_ns(); old.score(req); times.append(("A",time.perf_counter_ns()-t))
                    t=time.perf_counter_ns(); bvec.transform([value]); bmodel.predict_proba(bvec.transform([value])); times.append(("B",time.perf_counter_ns()-t))
                for name in ("A","B"):
                    v=[ns/1e6 for model_name,ns in times if model_name==name]
                    latency[profile][name]={"sample_rows":len(v),"p50_ms":statistics.median(v),"p95_ms":float(np.percentile(v,95))}
            for split,split_rows in (("development",dev),("calibration",cal)):
                a=score_cache[profile][(split,"A")][1]; b=score_cache[profile][(split,"B")][1]
                ov=overlap(split_rows,a,b)
                ov["by_source"]={}
                for source in sorted({row["source"] for row in split_rows}):
                    ix=[i for i,row in enumerate(split_rows) if row["source"]==source]
                    ov["by_source"][source]=overlap([split_rows[i] for i in ix],a[ix],b[ix])
                profile_data.setdefault("overlap",{})[split]=ov
            report["profiles"][profile]=profile_data
    # Development-only router: minimize benign FPR, then maximize recall, then latency, then fixed name order.
    routing={}
    for profile in PROFILES:
        choices=[]
        for model in ("A","B"):
            m=report["profiles"][profile][model]["development"]["overall"]
            p95=latency[profile][model]["p95_ms"]
            choices.append((m["fpr"],-m["recall"],p95,model))
        routing[profile]=min(choices)[3]
    report["development_selected_router"]=routing
    report["latency_local_single_thread"]=latency
    report["router_rule"]="For each nonempty-value request, select exactly the development-chosen A or B model for that verified profile; fixed original model threshold. If selected model lacks its required input, record no-score. No OR or second-model fallback."
    for profile,model in routing.items():
        for split,split_rows in (("development",dev),("calibration",cal)):
            flags=score_cache[profile][(split,model)][1]
            report["profiles"][profile].setdefault("router",{})[split]={"selected_model":model,"metrics":counts([r["label"] for r in split_rows],flags),"by_source":split_counts(split_rows,flags,"source"),"by_pattern_family":split_counts(split_rows,flags,"pattern_family"),"no_score":0}
    for profile in PROFILES:
        selected=routing[profile]
        p95=latency[profile][selected]["p95_ms"]
        devm=report["profiles"][profile][selected]["development"]["overall"]
        report["profiles"][profile]["router_selection_basis"]={"development_fpr":devm["fpr"],"development_recall":devm["recall"],"selected_latency_p95_ms":p95,"selection_key":"minimize development FPR, maximize development recall, minimize p95, A before B"}
    freeze={"status":"FROZEN_FOR_FRESH_FINAL_BEFORE_FINAL_SCORING","rule_version":"profile-router-sqli-v1","profile_model":routing,"available_value_policy":"score only the selected model; if its input is absent, no-score; no OR/fallback","thresholds":{"A":OLD_THRESHOLD,"B":bcontract["threshold"]},"artifacts":{"A_model_sha256":old.contract["files"]["shared.joblib"],"A_vectorizer_sha256":old.contract["files"]["tfidf.joblib"],"B_fingerprint":bcontract["model_fingerprint"],"B_model_sha256":bcontract["model_sha256"],"B_vectorizer_sha256":bcontract["vectorizer_sha256"]},"development_calibration_manifest_sha256":sha(HERE/"step2-development-calibration-row-manifest.json"),"profile_comparison_sha256":None,"final_opened":False,"source_features":"A uses method/target/body as the frozen baseline; B uses the decoded value. Profile IDs only choose a single model and never enter model features."}
    report["staging_benign_reference"]={"juice_shop_query":{"cases":9,"A_alerts":0,"B_alerts":0,"B_no_score_cases":2,"source":"existing signed test adapter; native mirror route-only"},"vampi_username_path":{"cases":8,"A_alerts":0,"B_alerts":3,"A_no_score_cases":1,"B_no_score_cases":2,"source":"existing signed test proxy"},"wordpress_json_title":{"cases":2,"A_alerts":0,"B_alerts":0,"B_no_score_cases":1,"source":"existing test-only hook/adapter"}}
    OUT.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n",encoding="utf-8")
    freeze["profile_comparison_sha256"]=sha(OUT)
    FREEZE.write_text(json.dumps(freeze,indent=2,sort_keys=True)+"\n",encoding="utf-8")
    print(json.dumps({"result":"PASS","router":routing,"development_counts":{p:report["profiles"][p]["router"]["development"]["metrics"] for p in PROFILES},"calibration_counts":{p:report["profiles"][p]["router"]["calibration"]["metrics"] for p in PROFILES},"raw_values_serialized":False,"final_opened":False},sort_keys=True))

if __name__=="__main__": main()
