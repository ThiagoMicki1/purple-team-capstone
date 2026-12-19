# Step 2 — Frozen profile router and model comparison

**Step verdict: PASS for the frozen development comparison; no acceptance claim.**

The corrected scorer sorted development and calibration rows independently before scoring. It compared the unchanged A and B models on the same rows under each verified input profile. A is the old request-context model; B is the Superviz decoded-value model. The profile router selects exactly one model, with no OR decision.

| Input profile | Selected model | Development TP/FN | Development FP/TN | Recall | False-alert rate | Calibration TP/FN | Calibration FP/TN | p95 ms |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Juice Shop query | B | 16516/2065 | 9752/5992 | 88.89% | 61.94% | 4116/527 | 2479/1337 | 1.978 |
| VAmPI path | A | 16732/1849 | 9815/5929 | 90.05% | 62.34% | 4169/474 | 2514/1302 | 1.884 |
| WordPress JSON title | B | 16516/2065 | 9752/5992 | 88.89% | 61.94% | 4116/527 | 2479/1337 | 1.607 |

Selection was predeclared as highest development TP at the existing threshold, with fewer FPs and lower p95 as tie-breakers. It freezes B for Juice Shop query, A for VAmPI path, and B for WordPress JSON title. The thresholds remain A `0.20708153611682614` and B `0.35786529154200997`. Calibration is a confirmation report only; it did not change thresholds or routing.

| Profile | A-only positives | B-only positives | A-only benign alerts | B-only benign alerts | Existing benign staging |
|---|---:|---:|---:|---:|---|
| Juice Shop query | 883 | 899 | 267 | 216 | A 0/9; B 0/9 |
| VAmPI path | 909 | 693 | 304 | 241 | A 0/8; B 3/8 |
| WordPress JSON title | 2 | 7086 | 0 | 4539 | A 0/2; B 0/2 |

The route adds 216 net detections versus B-on-every-profile in development, all from selecting A for VAmPI; the path model swap adds 63 development false alerts (A-only 304 vs B-only 241 benign examples). On synthetic development controls, A had 40/200 false alerts for both query and path projections while B had 0/200; the routed path selects A, so this remains a known risk. WordPress B gains 7,084 detections over A but adds 4,539 benign alerts in development. These are source- and projection-dependent development results, not app accuracy estimates.

The corrected query false-alert discrepancy is concentrated in the Mendeley normal source, not synthetic controls: A 9,763/15,544 and B 9,752/15,544 development false alerts; the previous WAMM final had 0/100 for both. Synthetic control rates are separately retained. The previous failed D benchmark and its rows are not used by this comparison.

## Input availability and staging limits

All labeled development/calibration rows have a nonempty decoded scalar; offline no-score counts are zero. Existing benign staging records verify missing/empty handling: Juice Shop B has two no-score cases; VAmPI A has one missing-route no-score and B has two missing/empty no-scores; WordPress B has one missing-title no-score. The router uses A when only valid context remains, B when only a decoded value remains, and no-score when neither is usable. These are test adapters for VAmPI and WordPress; the Juice Shop IDS mirror is still route-only, so all value-specific comparison/staging evidence is test-only.

**Remaining gap:** every projected profile fails the development false-alert limit by a wide margin. The final remains unopened. WAMM can supply generic query values but has no named-app row attribution, so projections cannot establish app-specific SQLi coverage. No model was trained or threshold changed.

## Reproduction and evidence

| Command/check | Expected | Actual | Evidence |
|---|---|---|---|
| `python -B evidence/original-workflow/ten-category-phase-5/phase5-sqli-controlled-benchmark-20261122/run_step2_profile_comparison.py` | Score sorted dev/cal splits for A and B by all three verified profiles; no raw values or final data. | PASS; split alignment verified; 0 no-score in labeled rows; previous failed-final values absent. | [Corrected JSON](step2-profile-comparison-corrected.json) |
| `python -B evidence/original-workflow/ten-category-phase-5/phase5-sqli-controlled-benchmark-20261122/freeze_profile_router.py` | Select B/A/B by the fixed development-only rule; freeze model hashes, thresholds, mappings, and route before fresh final construction/scoring. | PASS; freeze status records final unopened and original holdouts/private splits untouched. | [Router freeze](step2-profile-router-freeze-v1.json) |
| Input profile staging reports | Verify actual benign decoded-field handoff and no-score cases. | PASS with small controls; VAmPI and WordPress adapters are test-only. | [Input-profile audit](step1-input-profile-audit.md), [VAmPI](../phase5-sqli-vampi-second-app-20261122/vampi-staging-report.json), [WordPress](wp-json-profile-http-report.json), [Juice Shop](../phase5-sqli-superviz26-ids-staging-20261121/parameterized-search-ids-comparison.json) |
