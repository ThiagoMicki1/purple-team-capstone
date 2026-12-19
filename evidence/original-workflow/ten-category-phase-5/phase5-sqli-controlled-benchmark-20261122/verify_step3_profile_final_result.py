import hashlib
import json
from collections import Counter
from pathlib import Path

HERE = Path(__file__).parent


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def counts(rows, decisions):
    tp = fn = fp = tn = no_score = 0
    for row, decision in zip(rows, decisions, strict=True):
        if row["label"]:
            if decision["alert"]:
                tp += 1
            else:
                fn += 1
            no_score += int(decision["no_score"])
        elif decision["alert"]:
            fp += 1
        else:
            tn += 1
    return {"tp": tp, "fn": fn, "fp": fp, "tn": tn, "no_score": no_score}


def main():
    manifest = json.loads((HERE / "step3-profile-final-manifest.json").read_text(encoding="utf-8"))
    attestation = json.loads((HERE / "step3-profile-final-preopen-attestation.json").read_text(encoding="utf-8"))
    result = json.loads((HERE / "step3-profile-final-result.json").read_text(encoding="utf-8"))
    decisions_file = json.loads((HERE / "step3-profile-final-decisions-redacted.json").read_text(encoding="utf-8"))
    router = json.loads((HERE / "step2-profile-router-freeze-v2.json").read_text(encoding="utf-8"))
    attempted_script = HERE / "score_step3_profile_final-attempted-v1.py"
    rows, decisions = manifest["rows"], decisions_file["rows"]

    assert len(rows) == len(decisions) == 220
    assert decisions_file["raw_values_serialized"] is False
    assert all(not any(key in row for key in ("value", "raw", "request", "body", "target")) for row in decisions)
    assert all(rows[i]["sample_hash"] == decisions[i]["sample_hash"] and rows[i]["label"] == decisions[i]["label"] and rows[i]["profile"] == decisions[i]["profile"] for i in range(len(rows)))
    assert all(decision["selected_model"] == router["selected_model_by_profile"][row["profile"]] for row, decision in zip(rows, decisions, strict=True))
    assert all(decision["threshold"] == router["thresholds_unchanged"][decision["selected_model"]] for decision in decisions)
    assert all(not decision["no_score"] for decision in decisions)
    assert attestation["candidate_freeze_sha256"] == sha(HERE / "step2-profile-router-freeze-v2.json")
    assert attestation["final_manifest_sha256"] == sha(HERE / "step3-profile-final-manifest.json")
    assert attestation["scorer_expected_sha256"] == result["scorer_sha256"] == sha(attempted_script)
    assert result["manifest_sha256"] == sha(HERE / "step3-profile-final-manifest.json")
    assert result["candidate_freeze_sha256"] == attestation["candidate_freeze_sha256"]
    assert result["thresholds"] == {"A": 0.20708153611682614, "B": 0.35786529154200997}
    assert result["raw_values_serialized"] is False and result["previous_failed_final_rows_reused"] is False
    assert result["original_capstone_holdouts_or_private_splits_opened"] is False
    assert result["labeled_security_records_sent_to_apps"] is False

    recomputed = counts(rows, decisions)
    stored = result["metrics"]
    assert all(recomputed[key] == stored[key] for key in ("tp", "fn", "fp", "tn", "no_score"))
    assert recomputed == {"tp": 120, "fn": 0, "fp": 3, "tn": 97, "no_score": 0}
    assert result["acceptance_numeric_pass"] is False
    assert result["staging_required_by_numeric_result"] is False
    assert result["minimum_qualifying_group_recall"] == 1.0
    assert Counter(row["source"] for row, decision in zip(rows, decisions, strict=True) if row["label"] == 0 and decision["alert"]) == Counter({"WAMM_DS_Augmented_v2": 1, "synthetic_benign_v2": 2})
    assert Counter(row["profile"] for row, decision in zip(rows, decisions, strict=True) if row["label"] == 0 and decision["alert"]) == Counter({"vampi_username_path": 2, "wordpress_json_title": 1})

    per_profile = {}
    for profile in router["selected_model_by_profile"]:
        indices = [i for i, row in enumerate(rows) if row["profile"] == profile]
        per_profile[profile] = counts([rows[i] for i in indices], [decisions[i] for i in indices])
    assert per_profile == {
        "juice_shop_query": {"tp": 40, "fn": 0, "fp": 0, "tn": 34, "no_score": 0},
        "vampi_username_path": {"tp": 40, "fn": 0, "fp": 2, "tn": 31, "no_score": 0},
        "wordpress_json_title": {"tp": 40, "fn": 0, "fp": 1, "tn": 32, "no_score": 0},
    }
    report = (HERE / "step3-profile-final-report.md").read_text(encoding="utf-8")
    assert "**Step verdict: FAIL" in report and "3/100" in report
    print(json.dumps({"result": "PASS", "recomputed_metrics": recomputed, "per_profile": per_profile, "acceptance_numeric_verdict": "FAIL", "conditional_staging": "NOT_RUN", "raw_values_serialized": False}, sort_keys=True))


if __name__ == "__main__":
    main()
