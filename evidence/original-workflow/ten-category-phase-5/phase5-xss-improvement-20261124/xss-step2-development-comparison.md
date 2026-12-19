# Controlled XSS improvement — Step 2

Date: 2026-11-24  
Verdict: **PASS for development selection only.** The frozen model and vectorizer are unchanged; only the XSS decision threshold is calibrated for the fresh final candidate. The final set has not been scored.

## False-alert discrepancy

The frozen XSS model did not reproduce a 75% false-alert rate on this XSS calibration set. At its original `0.23780463217514838` threshold it flagged 1/105 benign inputs; the single alert was the known 2,038-character repeated-`a` value that exactly fills the 2,048-byte `/search?q=` target. The previous 0/100 final set used different benign controls and did not include that boundary pattern. The discrepancy is explained by control composition, not a metric formula difference. The roughly 75% calibration false-alert figures in earlier Phase 5 records refer to SQLi, not this XSS evaluation.

The prior encoded-request development candidate behaved differently on the same XSS calibration inputs: its fixed threshold flagged 100/105 benign controls, while a calibration-selected threshold reduced that to 1/105 but left Angular recall at 13/20. Its earlier low false-alert result came from a different data split and is not transferable to this control mix.

## Same calibration rows

All configurations were scored on the same 264 positive and 105 benign inputs after appending the previously observed boundary probe. The 105 benign rows comprise 100 synthetic representative controls, 4 approved Mendeley benign query rows, and the 1 known boundary stress control. No row received an app or route feature beyond the verified request fields; the decoded-value model used only `q`.

| Configuration | Threshold | TP/FN | FP/TN | Precision | Recall | FPR | Qualifying source-group recall | Median / p95 latency |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- | ---: |
| Frozen request model, unchanged | `0.23780463217514838` | 246/18 | 1/104 | 99.60% | 93.18% | 0.95% | Mendeley 99.53%; Angular 75.0%; Filter Bypass 60.0% | 0.961 / 2.830 ms |
| Frozen request model, calibrated | `0.12230724995156012` | 257/7 | 1/104 | 99.61% | 97.35% | 0.95% | Mendeley 100%; Angular 90%; Filter Bypass 83.33% | 0.961 / 2.830 ms |
| Prior encoded-request candidate, unchanged | `0.49331529902562493` | 264/0 | 100/5 | 72.53% | 100% | 95.24% | Mendeley 100%; Angular 100%; Filter Bypass 100% | 0.390 / 1.766 ms |
| Prior encoded-request candidate, calibrated | `0.7131004212739778` | 251/13 | 1/104 | 99.60% | 95.08% | 0.95% | Mendeley 98.13%; Angular 65%; Filter Bypass 93.33% | 0.390 / 1.766 ms |
| New decoded-value character model, calibrated | `0.766723580161599` | 253/11 | 1/104 | 99.61% | 95.83% | 0.95% | Mendeley 99.53%; Angular 80%; Filter Bypass 80% | 0.352 / 1.723 ms |

No configuration had an offline no-score row. Empty values are scoreable; the pinned staging report separately confirms missing/non-string and over-limit values do not reach scoring. The prior candidate's fixed-threshold false alerts span benign Mendeley, apostrophe, long-prose, product, technical, Unicode, and boundary controls; the calibrated frozen baseline's one alert is only the boundary-repeat group.

The decoded-value model was fit only on the Step 1 fit split using character TF-IDF n-grams `(3,5)` and balanced logistic regression. Its hashes are model `97ecce78fd3f13ebb79c073deb0df3e8f10f7bee447995d4343f576897d94861` and vectorizer `bf82995566a2c45077acff0f4bc144184b0b0752961489fc23d3bf30dc37fcbb`. It did not beat the simpler calibrated frozen model and is not selected. The selected candidate preserves baseline model SHA-256 `05a49b0bf0c70fa289b976010aa61b1c9ddf0902eb485c852f37dd229f5c2828` and vectorizer SHA-256 `bd9ec5824b779b263e4b6ac17891ef64e9b43a86063abc1c04a8fffe145180cd`; only the XSS threshold changes to `0.12230724995156012`. SQLi threshold/configuration is unchanged.

## Group scope and limits

The calibration acceptance groups are the source groups retained from the prior failed benchmark: `patt_filter_bypass`, `patt_angular`, and the Mendeley query source group. They all meet 80% at the selected threshold. Pattern families are reported as diagnostics. One family, `documented_xss_code_example` (23 examples), has 17/23 recall for the selected baseline and 14/23 for the new decoded-value model. Treating every pattern-family label as a separate acceptance group leaves no passing candidate in this experiment; this stricter diagnostic is preserved in the linked result and is a limitation to carry into the final-group declaration.

All positives are projected to one Juice Shop search profile. Mendeley rows have no per-row app attribution or execution outcome, and source overlap with the frozen baseline's Mendeley-derived training lineage cannot be ruled out. PayloadsAllTheThings examples carry testing intent rather than confirmed execution outcomes. Calibration results are selection evidence, not final evidence.

## Commands and evidence

| Command | Expected | Actual | Evidence |
| --- | --- | --- | --- |
| `python -B evidence/original-workflow/ten-category-phase-5/phase5-xss-improvement-20261124/add_known_boundary_calibration.py` | Add the exact prior benign staging boundary probe to a separate calibration copy; ensure it overlaps neither fit nor prior final. | PASS; calibration is 264 positive / 105 benign; exact target is 2,048 UTF-8 bytes; no exact or template overlap. | [Boundary calibration readiness](xss-boundary-calibration-readiness.json) |
| `python -B evidence/original-workflow/ten-category-phase-5/phase5-xss-improvement-20261124/compare_xss_development.py` | Compare frozen baseline and prior encoded candidate at fixed and calibrated thresholds; train decoded-value model only if baseline calibration fails the predeclared source-group development gates; write redacted metrics. | PASS. Selected the unchanged baseline model at the calibrated threshold. Final scoring remained false. | [Selected development comparison](xss-development-comparison.json) |
| Strict pattern-family diagnostic from the same comparison command | Expose all calibration pattern-family metrics and the conditional decoded-value candidate. | PASS as a diagnostic. The decoded-value candidate was fit because the stricter `documented_xss_code_example` subgroup missed 80%; no candidate meets every pattern-family gate under this exploratory interpretation. | [Strict diagnostic comparison](xss-development-comparison-strict-pattern-gate.json) · [decoded model artifacts](artifacts/) |

No app source, IDS telemetry, router, gate, live routing, or production enforcement changed. The selected baseline threshold and fresh final manifest must be frozen together before final scoring.
