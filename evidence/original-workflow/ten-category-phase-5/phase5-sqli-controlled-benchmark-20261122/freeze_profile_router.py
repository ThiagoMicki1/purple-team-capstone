import hashlib
import json
from pathlib import Path

HERE = Path(__file__).parent
OUT = HERE / "step2-profile-router-freeze-v1.json"
REPORT = HERE / "step2-profile-router-report.md"


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def choose(profile, has_value, has_context, selected):
    if profile not in selected:
        return None
    primary = selected.get(profile)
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
    if OUT.exists() or REPORT.exists():
        raise SystemExit("Refusing to replace an existing router freeze or report")

    comparison_path = HERE / "step2-profile-comparison-corrected.json"
    comparison = json.loads(comparison_path.read_text(encoding="utf-8"))
    baseline = json.loads((HERE / "step3-candidate-freeze.json").read_text(encoding="utf-8"))
    profiles = comparison["profiles"]
    latency = comparison["latency_local_single_thread"]

    # Select one fixed model per profile: max development detections, then fewer FPs, p95, A.
    selected = {}
    selection = {}
    for profile, results in profiles.items():
        choices = []
        for model in ("A", "B"):
            metrics = results[model]["development"]["overall"]
            choices.append((-metrics["tp"], metrics["fp"], latency[profile][model]["p95_ms"], model))
        model = min(choices)[3]
        selected[profile] = model
        selection[profile] = {
            "selected_model": model,
            "rule": "highest development TP at the existing threshold; tie-break by lower FP, lower p95 latency, then A",
            "development": results[model]["development"]["overall"],
            "calibration": results[model]["calibration"]["overall"],
            "p95_ms": latency[profile][model]["p95_ms"],
            "other_model_development": results["B" if model == "A" else "A"]["development"]["overall"],
            "positive_overlap": results["overlap"]["development"]["positive"],
            "benign_overlap": results["overlap"]["development"]["benign"],
            "positive_overlap_by_source": {
                name: counts["positive"]
                for name, counts in results["overlap"]["development"]["by_source"].items()
            },
            "benign_overlap_by_source": {
                name: counts["benign"]
                for name, counts in results["overlap"]["development"]["by_source"].items()
            },
            "staging_benign": comparison["staging_benign_reference"][profile],
        }

    expected = {
        "juice_shop_query": "B",
        "vampi_username_path": "A",
        "wordpress_json_title": "B",
    }
    assert selected == expected, selected
    assert choose("juice_shop_query", True, True, selected) == "B"
    assert choose("vampi_username_path", True, True, selected) == "A"
    assert choose("wordpress_json_title", True, True, selected) == "B"
    assert choose("juice_shop_query", False, True, selected) == "A"
    assert choose("vampi_username_path", False, True, selected) == "A"
    assert choose("wordpress_json_title", False, True, selected) == "A"
    assert choose("vampi_username_path", True, False, selected) == "B"
    assert choose("unknown_profile", False, False, selected) is None
    assert choose("unknown_profile", True, True, selected) is None

    baseline_a, baseline_b = baseline["A"], baseline["B"]
    assert baseline_a["threshold"] == comparison["thresholds"]["A"]
    assert baseline_b["threshold"] == comparison["thresholds"]["B"]

    staging_files = {
        "juice_shop": HERE / ".." / "phase5-sqli-superviz26-ids-staging-20261121" / "parameterized-search-ids-comparison.json",
        "vampi": HERE / ".." / "phase5-sqli-vampi-second-app-20261122" / "vampi-staging-report.json",
        "wordpress": HERE / "wp-json-profile-http-report.json",
    }
    for path in staging_files.values():
        assert path.is_file(), path

    freeze = {
        "status": "FROZEN_FOR_FRESH_FINAL_BEFORE_FINAL_MANIFEST_OR_SCORES",
        "version": "profile-router-sqli-v2",
        "selected_model_by_profile": selected,
        "selection_rule": "development-only max TP at existing thresholds; tie-break by fewer development FPs, lower p95, then A",
        "input_availability_rule": {
            "profile_primary": "Use the one model frozen for the verified profile when its required input is present.",
            "single_input_fallback": "If the selected model lacks its required input, use exactly one available model: B for a nonempty decoded value, otherwise A for usable request context.",
            "no_score": "If neither input is usable or the profile is unsupported, emit no score; never OR model decisions.",
        },
        "unchanged_models": {
            "A": {"version": baseline_a["version"], "model_sha256": baseline_a["model_sha256"], "vectorizer_sha256": baseline_a["vectorizer_sha256"], "threshold": baseline_a["threshold"], "input": "method/target/body"},
            "B": {"version": baseline_b["version"], "fingerprint": baseline_b["fingerprint"], "model_sha256": baseline_b["model_sha256"], "vectorizer_sha256": baseline_b["vectorizer_sha256"], "threshold": baseline_b["threshold"], "input": "decoded user value"},
        },
        "profile_inputs": {
            "juice_shop_query": "GET /rest/products/search?q=<decoded app q>; app truncates to 200 UTF-16 code units; detector scalar cap 2048 UTF-8 bytes",
            "vampi_username_path": "GET /users/v1/<one decoded path segment>; detector scalar cap 2048 UTF-8 bytes; no app cap observed",
            "wordpress_json_title": "POST /wp-json/wp/v2/posts; decoded title scalar; detector cap 2048 UTF-8 bytes; old model receives capped method/target/body",
        },
        "profile_selection": selection,
        "source_manifest_sha256": comparison["source_manifest_sha256"],
        "development_profile_comparison_sha256": sha(comparison_path),
        "profile_input_evidence_sha256": {key: sha(path) for key, path in staging_files.items()},
        "final_values_or_rows_opened": False,
        "original_capstone_holdouts_or_private_splits_opened": False,
        "raw_values_serialized": False,
        "limits": [
            "Mendeley development/calibration is projected to all three profiles and has no row-level app attribution.",
            "The route is a controlled profile experiment; it is not a native integration for VAmPI or WordPress.",
            "Development false-alert rates remain far above the acceptance limit.",
        ],
    }
    OUT.write_text(json.dumps(freeze, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    lines = [
        "# Step 2 — Frozen profile router and model comparison",
        "",
        "**Step verdict: PASS for the frozen development comparison; no acceptance claim.**",
        "",
        "The corrected scorer sorted development and calibration rows independently before scoring. It compared the unchanged A and B models on the same rows under each verified input profile. A is the old request-context model; B is the Superviz decoded-value model. The profile router selects exactly one model, with no OR decision.",
        "",
        "| Input profile | Selected model | Development TP/FN | Development FP/TN | Recall | False-alert rate | Calibration TP/FN | Calibration FP/TN | p95 ms |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for profile, model in selected.items():
        dev = profiles[profile][model]["development"]["overall"]
        cal = profiles[profile][model]["calibration"]["overall"]
        label = {"juice_shop_query": "Juice Shop query", "vampi_username_path": "VAmPI path", "wordpress_json_title": "WordPress JSON title"}[profile]
        lines.append(f"| {label} | {model} | {dev['tp']}/{dev['fn']} | {dev['fp']}/{dev['tn']} | {dev['recall']:.2%} | {dev['fpr']:.2%} | {cal['tp']}/{cal['fn']} | {cal['fp']}/{cal['tn']} | {latency[profile][model]['p95_ms']:.3f} |")
    lines.extend([
        "",
        "Selection was predeclared as highest development TP at the existing threshold, with fewer FPs and lower p95 as tie-breakers. It freezes B for Juice Shop query, A for VAmPI path, and B for WordPress JSON title. The thresholds remain A `0.20708153611682614` and B `0.35786529154200997`. Calibration is a confirmation report only; it did not change thresholds or routing.",
        "",
        "| Profile | A-only positives | B-only positives | A-only benign alerts | B-only benign alerts | Existing benign staging |",
        "|---|---:|---:|---:|---:|---|",
    ])
    for profile in selected:
        overlap = profiles[profile]["overlap"]["development"]
        p, b = overlap["positive"], overlap["benign"]
        stage = comparison["staging_benign_reference"][profile]
        label = {"juice_shop_query": "Juice Shop query", "vampi_username_path": "VAmPI path", "wordpress_json_title": "WordPress JSON title"}[profile]
        lines.append(f"| {label} | {p['A_only']} | {p['B_only']} | {b['A_only']} | {b['B_only']} | A {stage['A_alerts']}/{stage['cases']}; B {stage['B_alerts']}/{stage['cases']} |")
    lines.extend([
        "",
        "The route adds 216 net detections versus B-on-every-profile in development, all from selecting A for VAmPI; the path model swap adds 63 development false alerts (A-only 304 vs B-only 241 benign examples). On synthetic development controls, A had 40/200 false alerts for both query and path projections while B had 0/200; the routed path selects A, so this remains a known risk. WordPress B gains 7,084 detections over A but adds 4,539 benign alerts in development. These are source- and projection-dependent development results, not app accuracy estimates.",
        "",
        "The corrected query false-alert discrepancy is concentrated in the Mendeley normal source, not synthetic controls: A 9,763/15,544 and B 9,752/15,544 development false alerts; the previous WAMM final had 0/100 for both. Synthetic control rates are separately retained. The previous failed D benchmark and its rows are not used by this comparison.",
        "",
        "## Input availability and staging limits",
        "",
        "All labeled development/calibration rows have a nonempty decoded scalar; offline no-score counts are zero. Existing benign staging records verify missing/empty handling: Juice Shop B has two no-score cases; VAmPI A has one missing-route no-score and B has two missing/empty no-scores; WordPress B has one missing-title no-score. The router uses A when only valid context remains, B when only a decoded value remains, and no-score when neither is usable. These are test adapters for VAmPI and WordPress; the Juice Shop IDS mirror is still route-only, so all value-specific comparison/staging evidence is test-only.",
        "",
        "**Remaining gap:** every projected profile fails the development false-alert limit by a wide margin. The final remains unopened. WAMM can supply generic query values but has no named-app row attribution, so projections cannot establish app-specific SQLi coverage. No model was trained or threshold changed.",
        "",
        "## Reproduction and evidence",
        "",
        "| Command/check | Expected | Actual | Evidence |",
        "|---|---|---|---|",
        "| `python -B evidence/original-workflow/ten-category-phase-5/phase5-sqli-controlled-benchmark-20261122/run_step2_profile_comparison.py` | Score sorted dev/cal splits for A and B by all three verified profiles; no raw values or final data. | PASS; split alignment verified; 0 no-score in labeled rows; previous failed-final values absent. | [Corrected JSON](step2-profile-comparison-corrected.json) |",
        "| `python -B evidence/original-workflow/ten-category-phase-5/phase5-sqli-controlled-benchmark-20261122/freeze_profile_router.py` | Select B/A/B by the fixed development-only rule; freeze model hashes, thresholds, mappings, and route before fresh final construction/scoring. | PASS; freeze status records final unopened and original holdouts/private splits untouched. | [Router freeze](step2-profile-router-freeze-v1.json) |",
        "| Input profile staging reports | Verify actual benign decoded-field handoff and no-score cases. | PASS with small controls; VAmPI and WordPress adapters are test-only. | [Input-profile audit](step1-input-profile-audit.md), [VAmPI](../phase5-sqli-vampi-second-app-20261122/vampi-staging-report.json), [WordPress](wp-json-profile-http-report.json), [Juice Shop](../phase5-sqli-superviz26-ids-staging-20261121/parameterized-search-ids-comparison.json) |",
        "",
    ])
    REPORT.write_text("\n".join(lines), encoding="utf-8")
    print(json.dumps({"result": "PASS", "route": selected, "freeze": OUT.name, "report": REPORT.name, "final_opened": False}, sort_keys=True))


if __name__ == "__main__":
    main()
