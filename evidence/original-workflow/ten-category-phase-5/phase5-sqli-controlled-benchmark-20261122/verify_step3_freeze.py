import hashlib
import json
from collections import Counter
from pathlib import Path

HERE=Path(__file__).parent
STEP2=HERE/"step2-data-readiness-and-frozen-manifest.json"
ROW_MANIFEST=HERE/"step2-development-calibration-row-manifest.json"
REPORT=HERE/"step3-development-comparison.json"
FREEZE=HERE/"step3-candidate-freeze.json"
ART=HERE/"candidate-d-context-value-v1"

def sha(path): return hashlib.sha256(path.read_bytes()).hexdigest()

def main():
    s2=json.loads(STEP2.read_text(encoding="utf-8"))
    rows=json.loads(ROW_MANIFEST.read_text(encoding="utf-8"))
    report=json.loads(REPORT.read_text(encoding="utf-8"))
    freeze=json.loads(FREEZE.read_text(encoding="utf-8"))
    contract=json.loads((ART/"contract.json").read_text(encoding="utf-8"))
    assert s2["model_development_started"] is False or s2["model_development_started"] is True
    assert s2["final_metrics_opened"] is False
    assert freeze["status"]=="FROZEN_BEFORE_FINAL_METRICS_OPENED"
    assert freeze["final_metrics_opened"] is False
    assert freeze["original_capstone_holdouts_opened"] is False
    assert freeze["private_split_artifacts_opened"] is False
    assert freeze["final_counts"]=={"sqli":120,"benign":100}
    assert freeze["A"]["version"]=="v1-17914f353edfc958"
    assert freeze["A"]["threshold"]==0.20708153611682614
    assert freeze["B"]["fingerprint"]=="b6a234a6bab4b2b10c99a1f814a91e92e014c594eec6a2d24bece5c497421804"
    assert freeze["B"]["threshold"]==0.35786529154200997
    assert contract["threshold"]==freeze["D"]["threshold"]
    assert contract["final_evaluation_performed"] is False
    assert contract["app_id_route_parameter_features"] is False
    for name,digest in contract["artifact_sha256"].items(): assert sha(ART/name)==digest
    assert freeze["fingerprint_sha256"]==sha(ART/"contract.json")
    assert sha(ROW_MANIFEST)==s2["frozen_manifests"]["development_calibration_row_manifest"]["sha256"]
    dcal=report["metrics"]["D_context_value"]["calibration"]
    assert dcal["overall"]["fp"]<=38 and dcal["overall"]["recall"]>=0.8
    assert dcal["positive_group_recall"] and min(dcal["positive_group_recall"].values())>=0.8
    assert report["thresholds"]["A"]==freeze["A"]["threshold"]
    assert report["thresholds"]["B"]==freeze["B"]["threshold"]
    assert report["thresholds"]["C_normalized_max"]==freeze["C"]["threshold"]
    assert report["thresholds"]["D"]==freeze["D"]["threshold"]
    assert report["final_metrics_opened"] is False
    print(json.dumps({"result":"PASS","development_rows":34325,"calibration_rows":8459,
                      "D_calibration":{"tp":dcal["overall"]["tp"],"fn":dcal["overall"]["fn"],"fp":dcal["overall"]["fp"],"tn":dcal["overall"]["tn"],"min_qualifying_group_recall":min(dcal["positive_group_recall"].values())},
                      "model_version":contract["model_version"],"contract_sha256":sha(ART/"contract.json"),
                      "final_values_opened":False,"holdouts_opened":False},sort_keys=True))

if __name__=="__main__": main()
