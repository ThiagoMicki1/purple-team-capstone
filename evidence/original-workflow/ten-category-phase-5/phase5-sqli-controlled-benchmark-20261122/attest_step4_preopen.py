import hashlib,json
from pathlib import Path
HERE=Path(__file__).parent
STEP2=HERE/"step2-data-readiness-and-frozen-manifest.json"
FREEZE=HERE/"step3-candidate-freeze.json"
ART=HERE/"candidate-d-context-value-v1"
OUT=HERE/"step4-final-preopen-attestation.json"
def sha(p): return hashlib.sha256(p.read_bytes()).hexdigest()
def main():
    s2=json.loads(STEP2.read_text(encoding="utf-8")); f=json.loads(FREEZE.read_text(encoding="utf-8")); c=json.loads((ART/"contract.json").read_text(encoding="utf-8"))
    assert sha(STEP2)==f["final_manifest_sha256"]
    assert f["status"]=="FROZEN_BEFORE_FINAL_METRICS_OPENED" and f["final_metrics_opened"] is False
    assert sha(ART/"contract.json")==f["fingerprint_sha256"]==c["artifact_sha256"].get("contract.json",f["fingerprint_sha256"])
    for name,digest in c["artifact_sha256"].items(): assert sha(ART/name)==digest
    assert f["candidate"]=="D_context_value" and c["threshold"]==f["D"]["threshold"]
    assert f["A"]["threshold"]==0.20708153611682614 and f["B"]["threshold"]==0.35786529154200997
    final=s2["frozen_manifests"]["final_rows"]
    assert len(final)==220 and sum(row["label"]==1 for row in final)==120 and sum(row["label"]==0 for row in final)==100
    att={"status":"FROZEN_BEFORE_FINAL_VALUES_OPENED","pre_final_metrics_opened":False,
         "step2_manifest_sha256":sha(STEP2),"final_row_manifest_sha256":s2["sources"]["sealed_final"]["sha256"],
         "final_counts_predeclared":{"sqli":120,"benign":100},
         "candidate_freeze_file":"step3-candidate-freeze.json","candidate_freeze_sha256":sha(FREEZE),
         "candidate":"D_context_value","model_version":c["model_version"],"contract_sha256":sha(ART/"contract.json"),
         "artifact_sha256":c["artifact_sha256"],"threshold":c["threshold"],
         "A_threshold":f["A"]["threshold"],"B_threshold":f["B"]["threshold"],"C_threshold":f["C"]["threshold"],
         "acceptance":{"min_detections":114,"max_benign_false_alerts":1,"minimum_group_recall":0.8,"minimum_group_size":20},
         "source_archive_sha256":s2["sources"]["sealed_final"]["sha256"],
         "original_capstone_holdouts_opened":False,"private_split_artifacts_opened":False,"raw_values_serialized":False}
    OUT.write_text(json.dumps(att,indent=2,sort_keys=True)+"\n",encoding="utf-8")
    print(json.dumps({"result":"PASS","attestation_sha256":sha(OUT),"candidate_freeze_sha256":sha(FREEZE),"candidate":c["model_version"],"threshold":c["threshold"],"final_counts_predeclared":{"sqli":120,"benign":100},"final_values_opened":False},sort_keys=True))
if __name__=="__main__": main()
