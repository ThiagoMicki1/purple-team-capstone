import hashlib,json
from collections import Counter
from pathlib import Path
HERE=Path(__file__).parent
FREEZE=HERE/"step3-candidate-freeze.json"
ATTEST=HERE/"step4-final-preopen-attestation.json"
RESULT=HERE/"step4-final-benchmark-result.json"
DECISIONS=HERE/"step4-final-decisions-redacted.json"
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def main():
    f=json.loads(FREEZE.read_text(encoding="utf-8")); a=json.loads(ATTEST.read_text(encoding="utf-8")); r=json.loads(RESULT.read_text(encoding="utf-8")); ds=json.loads(DECISIONS.read_text(encoding="utf-8"))
    assert a["status"]=="FROZEN_BEFORE_FINAL_VALUES_OPENED" and a["pre_final_metrics_opened"] is False
    assert sha(FREEZE)==a["candidate_freeze_sha256"]==r["candidate_freeze_sha256"]
    assert r["preopen_attestation_sha256"]==sha(ATTEST)
    assert r["candidate"]==f["candidate"]=="D_context_value"
    assert r["candidate_contract_sha256"]==f["fingerprint_sha256"]
    assert r["final_counts"]=={"sqli":120,"benign":100}
    assert len(ds["rows"])==220 and len({row["sample_hash"] for row in ds["rows"]})==220
    assert ds["raw_values_serialized"] is False
    assert all("value" not in row and "raw" not in row for row in ds["rows"])
    m=r["metrics"]
    assert (m["D_context_value"]["tp"],m["D_context_value"]["fn"],m["D_context_value"]["fp"],m["D_context_value"]["tn"])==(120,0,13,87)
    assert m["D_context_value"]["passes_gates"] is False
    assert m["D_context_value"]["qualifying_group_recall_minimum"]==1.0
    assert all(m[name]["passes_gates"] is True for name in ("A_old_context","B_superviz_value"))
    assert m["C_combined_calibrated"]["passes_gates"] is False
    assert r["staging_not_run"] is True
    assert r["original_capstone_holdouts_opened"] is False and r["private_split_artifacts_opened"] is False
    print(json.dumps({"result":"PASS","frozen_selected_candidate":"D_context_value","D_counts":"120/0 TP/FN, 13/87 FP/TN","D_gate":"FAIL: 13 benign alerts > 1 allowed",
                      "D_group_recalls":{"time":1.0,"union":1.0},"A_baseline_numeric_gate":True,"B_baseline_numeric_gate":True,
                      "posthoc_baseline_selection_disallowed":True,"raw_values_serialized":False,"staging_not_run":True},sort_keys=True))
if __name__=="__main__":main()
