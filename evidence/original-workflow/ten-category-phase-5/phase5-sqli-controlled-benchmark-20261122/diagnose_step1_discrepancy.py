import json
from pathlib import Path

HERE=Path(__file__).parent
DEV=json.loads((HERE/"step3-development-comparison.json").read_text(encoding="utf-8-sig"))
FINAL=json.loads((HERE/"step4-final-benchmark-result.json").read_text(encoding="utf-8-sig"))
DEC=json.loads((HERE/"step4-final-decisions-redacted.json").read_text(encoding="utf-8-sig"))

def fpr(m):
    total=m["fp"]+m["tn"]
    return m["fp"]/total if total else 0.0

report={}
for model in ("A_old_context","B_superviz_value"):
    report[model]={}
    for split in ("development","calibration"):
        sources=DEV["metrics"][model][split]["by_source_pattern_profile"]["source"]
        report[model][split]={name:{"fp":m["fp"],"tn":m["tn"],"fpr":fpr(m)} for name,m in sources.items()}
        for m in sources.values(): assert abs(fpr(m)-m["false_positive_rate"])<1e-12
    report[model]["previous_final"]={"fp":FINAL["metrics"][model]["fp"],"tn":FINAL["metrics"][model]["tn"],"fpr":fpr(FINAL["metrics"][model])}
    assert abs(report[model]["previous_final"]["fpr"]-FINAL["metrics"][model]["false_positive_rate"])<1e-12
assert DEV["raw_values_serialized"] is False and DEC["raw_values_serialized"] is False
assert {r["input_profile"] for r in DEC["rows"]}=={"single_query_value_projected_to_juice_shop_q"}
assert len(DEC["rows"])==220
assert all(r["alert"]["A"] is False and r["alert"]["B"] is False for r in DEC["rows"] if r["label"]==0)
assert all(DEV["metrics"][m]["calibration"]["by_source_pattern_profile"]["source"]["synthetic_juice_shop_controls_v1"]["false_positive_rate"]>0.8 for m in ("A_old_context","B_superviz_value"))
print(json.dumps({"result":"PASS","metrics":report,"final_profile":"single_query_value_projected_to_juice_shop_q","same_count_formula_verified":True,"final_raw_values_serialized":False},sort_keys=True))
