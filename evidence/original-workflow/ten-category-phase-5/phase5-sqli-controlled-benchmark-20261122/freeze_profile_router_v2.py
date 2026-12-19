import hashlib
import json
from pathlib import Path

HERE = Path(__file__).parent
COMPARISON = HERE / "step2-profile-comparison-inputcaps-v2.json"
MANIFEST = HERE / "step2-profile-devcal-manifest-v2.json"
FREEZE = HERE / "step2-profile-router-freeze-v2.json"
REPORT = HERE / "step2-profile-router-report-v2.md"
PROFILES = ("juice_shop_query", "vampi_username_path", "wordpress_json_title")


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def choose(profile, has_value, has_context, selected):
    if profile not in selected:
        return None
    primary = selected[profile]
    if primary == "B" and has_value:
        return "B"
    if primary == "A" and has_context:
        return "A"
    if has_value:
        return "B"
    if has_context:
        return "A"
    return None


def main():
    if FREEZE.exists() or REPORT.exists():
        raise SystemExit("Refusing to replace profile-router v2 evidence")
    comparison = json.loads(COMPARISON.read_text(encoding="utf-8"))
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    baseline = json.loads((HERE / "step3-candidate-freeze.json").read_text(encoding="utf-8"))
    assert comparison["final_rows_or_scores_opened"] is False
    assert comparison["raw_values_serialized"] is False
    assert manifest["raw_values_serialized"] is False
    assert comparison["development_calibration_manifest_sha256"] == sha(MANIFEST)

    selected = {}
    profile_selection = {}
    for profile in PROFILES:
        profile_data = comparison["profiles"][profile]
        picks = []
        for model in ("A", "B"):
            metrics = profile_data[model]["development"]["overall"]
            p95 = comparison["latency_local_single_thread"][profile][model]["p95_ms"]
            picks.append((-metrics["tp"], metrics["fp"], p95, model))
        model = min(picks)[3]
        selected[profile] = model
        overlap = profile_data["overlap"]["development"]
        profile_selection[profile] = {
            "selected_model": model,
            "development": profile_data[model]["development"]["overall"],
            "calibration": profile_data[model]["calibration"]["overall"],
            "p95_ms": comparison["latency_local_single_thread"][profile][model]["p95_ms"],
            "other_model_development": profile_data["B" if model == "A" else "A"]["development"]["overall"],
            "positive_overlap": overlap["positive"],
            "benign_overlap": overlap["benign"],
            "positive_overlap_by_source": {src: counts["positive"] for src, counts in overlap["by_source"].items()},
            "benign_overlap_by_source": {src: counts["benign"] for src, counts in overlap["by_source"].items()},
            "staging_benign": comparison["staging_benign_reference"][profile],
        }

    assert selected == {"juice_shop_query": "B", "vampi_username_path": "A", "wordpress_json_title": "B"}
    assert choose("juice_shop_query", True, True, selected) == "B"
    assert choose("vampi_username_path", True, True, selected) == "A"
    assert choose("wordpress_json_title", True, True, selected) == "B"
    assert choose("juice_shop_query", False, True, selected) == "A"
    assert choose("wordpress_json_title", False, True, selected) == "A"
    assert choose("vampi_username_path", True, False, selected) == "B"
    assert choose("vampi_username_path", False, False, selected) is None
    assert choose("unknown", True, True, selected) is None

    a, b = baseline["A"], baseline["B"]
    assert a["threshold"] == comparison["thresholds_unchanged"]["A"]
    assert b["threshold"] == comparison["thresholds_unchanged"]["B"]
    evidence = {
        "juice_shop": HERE / ".." / "phase5-sqli-superviz26-ids-staging-20261121" / "parameterized-search-ids-comparison.json",
        "vampi": HERE / ".." / "phase5-sqli-vampi-second-app-20261122" / "vampi-staging-report.json",
        "wordpress": HERE / "wp-json-profile-http-report.json",
    }
    assert all(path.is_file() for path in evidence.values())

    freeze = {
        "status": "FROZEN_FOR_FRESH_FINAL_BEFORE_FINAL_ROWS_OR_SCORES",
        "version": "profile-router-sqli-v2",
        "selected_model_by_profile": selected,
        "selection_rule": "development-only highest TP at unchanged thresholds; tie-break by lower development FP, lower p95 latency, then A",
        "thresholds_unchanged": {"A": a["threshold"], "B": b["threshold"]},
        "models_unchanged": {
            "A": {"version": a["version"], "model_sha256": a["model_sha256"], "vectorizer_sha256": a["vectorizer_sha256"], "threshold": a["threshold"], "input": "method/target/body"},
            "B": {"version": b["version"], "fingerprint": b["fingerprint"], "model_sha256": b["model_sha256"], "vectorizer_sha256": b["vectorizer_sha256"], "threshold": b["threshold"], "input": "decoded user value"},
        },
        "profile_preprocessing": comparison["input_preprocessing"],
        "profile_selection": profile_selection,
        "input_availability_rule": {
            "profile_primary": "Use exactly the model frozen for the verified profile when its required input is present.",
            "single_input_fallback": "If the primary input is absent, choose B for a nonempty decoded scalar; otherwise choose A for usable request context.",
            "no_score": "If neither input is usable or the profile is unsupported, emit no score. Never OR decisions or score both models for one request.",
        },
        "development_calibration_manifest_sha256": sha(MANIFEST),
        "profile_comparison_sha256": sha(COMPARISON),
        "staging_profile_evidence_sha256": {key: sha(path) for key, path in evidence.items()},
        "final_values_or_rows_opened": False,
        "prior_failed_final_rows_used": False,
        "original_capstone_holdouts_or_private_splits_opened": False,
        "raw_values_serialized": False,
        "limitations": [
            "The frozen development rows have no named-app attribution and are projected through the three verified request shapes.",
            "VAmPI and WordPress use test-only adapters; Juice Shop's native IDS mirror still forwards only the route.",
            "All three selected-model development/calibration false-alert rates remain far above the 1% limit.",
        ],
    }
    FREEZE.write_text(json.dumps(freeze, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    labels = {"juice_shop_query": "Juice Shop query", "vampi_username_path": "VAmPI path", "wordpress_json_title": "WordPress JSON title"}
    lines = [
        "# Step 2 — Corrected per-profile development comparison and router freeze",
        "",
        "**Step verdict: PASS for corrected development comparison and router freeze; acceptance remains open.**",
        "",
        "The preceding profile run and freeze applied Juice Shop's 200 UTF-16-unit app cap to every profile. That preprocessing did not match the VAmPI and WordPress handoffs, which had no app-level cap established. The prior run and freeze are preserved but superseded. This rerun rebuilt a hash-only development/calibration manifest from the rights-cleared Mendeley v1 raw `Query` values, grouped related examples by the query-capped template before split assignment, kept exact/template conflicts out, and separately projected each app profile with its verified cap. No models were trained, no thresholds changed, and no final rows were opened.",
        "",
        "| Profile | Router | Development TP/FN | Development FP/TN | Recall | FPR | Calibration TP/FN | Calibration FP/TN | p95 ms |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for profile in PROFILES:
        model = selected[profile]
        dev = comparison["profiles"][profile][model]["development"]["overall"]
        cal = comparison["profiles"][profile][model]["calibration"]["overall"]
        lines.append(f"| {labels[profile]} | {model} | {dev['tp']}/{dev['fn']} | {dev['fp']}/{dev['tn']} | {dev['recall']:.2%} | {dev['fpr']:.2%} | {cal['tp']}/{cal['fn']} | {cal['fp']}/{cal['tn']} | {comparison['latency_local_single_thread'][profile][model]['p95_ms']:.3f} |")
    lines.extend([
        "",
        "The frozen rule chooses B on Juice Shop query, A on VAmPI path, and B on WordPress JSON title. It selects the model with the most development detections at its unchanged threshold; ties use fewer development false alerts, then lower local p95. It does not use app or route text as classifier features. The fallback chooses one model only: decoded value available → B; otherwise valid request context → A; neither or unsupported profile → no-score.",
        "",
        "| Profile | A-only positive | B-only positive | A-only benign alert | B-only benign alert | Selected-model benign staging |",
        "|---|---:|---:|---:|---:|---|",
    ])
    for profile in PROFILES:
        ov = comparison["profiles"][profile]["overlap"]["development"]
        stage = comparison["staging_benign_reference"][profile]
        lines.append(f"| {labels[profile]} | {ov['positive']['A_only']} | {ov['positive']['B_only']} | {ov['benign']['A_only']} | {ov['benign']['B_only']} | {selected[profile]}: {stage[selected[profile] + '_alerts']}/{stage['cases']} |")
    lines.extend([
        "",
        "Against B on all profiles, routing to A on VAmPI adds 23 net development detections (405 A-only vs 382 B-only positives) and 39 net development benign alerts. The VAmPI staging sample had A 0/8 vs B 3/8 false alerts, but its size is diagnostic only. On WordPress, B adds 7,230 net development detections versus A and 4,562 more benign alerts. On Juice Shop, B adds one net detection and has 34 fewer alerts than A. The selected route has development FPR 62.00%, 62.28%, and 62.03% across query, path, and JSON, respectively; calibration remains 64.74%, 66.18%, and 64.79%.",
        "",
        "The source split contains 34,004 development and 8,352 calibration Mendeley rows plus 200/100 separate synthetic benign controls. The source audit supports 23/30 sampled malicious labels and 30/30 benign labels; it does not establish named-app outcomes. The synthetic source is shown separately: model A flagged 40/200 development controls in the query/path projections, and B flagged 0/200; both flagged 0/200 in WordPress. The previous WAMM final's 0/100 benign result remains a separate historical sample and was not reused.",
        "",
        "## Frozen inputs and evidence",
        "",
        "- Juice Shop: `q` decoded by the app, truncated to 200 UTF-16 units, then capped by the detector at 2,048 UTF-8 bytes.",
        "- VAmPI: one decoded username path segment, no app truncation observed, detector cap 2,048 UTF-8 bytes.",
        "- WordPress: decoded JSON `title`, no app title truncation established, detector cap 2,048 UTF-8 bytes.",
        "- A request context is method/target/body capped at 32/2,048/8,192 UTF-8 bytes; B receives only the decoded value. All value rows scored; development no-score count is 0.",
        "- On benign app staging, the existing tests verified empty/missing behavior. VAmPI and WordPress still use test-only adapters; the Juice Shop native mirror remains route-only.",
        "",
        "**Remaining gap:** the chosen route is nowhere near the 1% development/calibration false-alert limit. The fresh final must be scored as frozen and may fail. All attack records remain offline. The data has no named-app row attribution, so profile results are projections, not verified app-specific model performance.",
        "",
        "| Check | Expected | Actual | Evidence |",
        "|---|---|---|---|",
        "| `python -B evidence/original-workflow/ten-category-phase-5/phase5-sqli-controlled-benchmark-20261122/run_step2_profile_comparison_v2.py` | Use profile-correct preprocessing; compare unchanged A/B on same split rows; write hash-only dev/cal manifest; no final scoring. | PASS after two fail-fast schema corrections; final rerun exit 0, selected B/A/B, 42,656 manifest rows, 0 no-scores, raw values absent. | [Runner](run_step2_profile_comparison_v2.py), [comparison](step2-profile-comparison-inputcaps-v2.json), [manifest](step2-profile-devcal-manifest-v2.json) |",
        "| `python -B evidence/original-workflow/ten-category-phase-5/phase5-sqli-controlled-benchmark-20261122/freeze_profile_router_v2.py` | Freeze profile map, model hashes, thresholds, input caps, fallback and source evidence before final construction. | PASS; assertion checks confirm one model per profile and missing/unsupported behavior; final remains unopened. | [Freeze](step2-profile-router-freeze-v2.json) |",
        "| `python -B evidence/original-workflow/ten-category-phase-5/phase5-sqli-controlled-benchmark-20261122/verify_step4_final.py` | Preserve and revalidate previous failed benchmark integrity. | PASS: prior D result remains 120/120 TP and 13/100 FP; no prior rows used in the corrected development comparison. | [Prior final report](step4-benchmark-report.md) |",
        "",
    ])
    REPORT.write_text("\n".join(lines), encoding="utf-8")
    print(json.dumps({"result": "PASS", "router": selected, "freeze": FREEZE.name, "report": REPORT.name}, sort_keys=True))


if __name__ == "__main__":
    main()
