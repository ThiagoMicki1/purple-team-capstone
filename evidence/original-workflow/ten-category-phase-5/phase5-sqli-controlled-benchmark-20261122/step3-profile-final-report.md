# Step 3 — Frozen three-profile SQLi final benchmark

**Step verdict: FAIL for the frozen controlled benchmark.**

The frozen B/A/B router was scored on the sealed 120-positive/100-benign set. The exact model and thresholds were locked before scoring; no new model was fitted. Labeled SQLi rows remained offline and no records were sent to an app. Missing inputs count as positive misses; this final set had zero no-score positives.

| Scope | TP/FN | FP/TN | Precision | Recall (95% Wilson) | FPR (95% Wilson) | p95 ms | No-score positives |
|---|---:|---:|---:|---:|---:|---:|---:|
| Total | 120/0 | 3/97 | 97.56% | 100.00% [96.90%, 100.00%] | 3.00% [1.03%, 8.45%] | — | 0 |

| Profile | Selected model | TP/FN | FP/TN | Precision | Recall | FPR | p95 ms | No-score positives |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Juice Shop query | B | 40/0 | 0/34 | 100.00% | 100.00% | 0.00% | 0.799 | 0 |
| VAmPI path | A | 40/0 | 2/31 | 95.24% | 100.00% | 6.06% | 1.681 | 0 |
| WordPress JSON title | B | 40/0 | 1/32 | 97.56% | 100.00% | 3.03% | 0.698 | 0 |

| Profile/source | TP/FN | FP/TN | Recall | False-alert rate |
|---|---:|---:|---:|---:|
| Juice Shop query / WAMM_DS_Augmented_v2 | 40/0 | 0/27 | 100.00% | 0.00% |
| Juice Shop query / synthetic_benign_v2 | 0/0 | 0/7 | — | 0.00% |
| VAmPI path / WAMM_DS_Augmented_v2 | 40/0 | 0/26 | 100.00% | 0.00% |
| VAmPI path / synthetic_benign_v2 | 0/0 | 2/5 | — | 28.57% |
| WordPress JSON title / WAMM_DS_Augmented_v2 | 40/0 | 1/26 | 100.00% | 3.70% |
| WordPress JSON title / synthetic_benign_v2 | 0/0 | 0/6 | — | 0.00% |

| Source | TP/FN | FP/TN | Precision | Recall | False-alert rate (95% Wilson) |
|---|---:|---:|---:|---:|---:|
| WAMM_DS_Augmented_v2 | 120/0 | 1/79 | 99.17% | 100.00% | 1.25% [0.22%, 6.75%] |
| synthetic_benign_v2 | 0/0 | 2/18 | 0.00% | — | 10.00% [2.79%, 30.10%] |

| Qualifying positive group | Detections | Recall (95% Wilson) | Gate |
|---|---:|---:|---|
| profile:juice_shop_query | 40/40 | 100.00% [91.24%, 100.00%] | PASS |
| profile:vampi_username_path | 40/40 | 100.00% [91.24%, 100.00%] | PASS |
| profile:wordpress_json_title | 40/40 | 100.00% [91.24%, 100.00%] | PASS |
| family:time | 100/100 | 100.00% [96.30%, 100.00%] | PASS |
| family:union | 20/20 | 100.00% [83.89%, 100.00%] | PASS |
| profile-family:juice_shop_query:time | 34/34 | 100.00% [89.85%, 100.00%] | PASS |
| profile-family:vampi_username_path:time | 33/33 | 100.00% [89.57%, 100.00%] | PASS |
| profile-family:wordpress_json_title:time | 33/33 | 100.00% [89.57%, 100.00%] | PASS |
| source host (anonymized) | 120/120 | 100.00% [96.90%, 100.00%] | PASS |

## Gate result and limits

- Detection limit: at least 114/120; actual 120/120 — **PASS**.
- False-alert limit: at most 1/100; actual 3/100 — **FAIL**.
- Group recall limit: at least 80%; minimum qualifying group 100.00% — **PASS**.

The 3 false alerts are split as 1/80 public WAMM normal values and 2/20 synthetic benign controls. By profile they are 0/34 Juice Shop query, 2/33 VAmPI path, and 1/33 WordPress JSON title. All 120 positives were detected. The combined benchmark **fails** the written false-alert limit by two.

WAMM DS-Augmented-v2 is CC BY 4.0, archive SHA-256 `2631c31b8f4bdc389365274e6f22d9753534ef1e2eab52f3d1fd20c4f6bc65c9`. It contributes 120 publisher-labeled SQLi requests and 80 publisher-labeled normal requests. Twenty separate benign controls were authored for this test. All WAMM rows are from one anonymized Host group, the same release/group as the historical final; the 220 rows and their template groups are disjoint, but this is not an independent app-attributed sample. The three request shapes are projections; the data does not establish attack outcomes on Juice Shop, VAmPI, or WordPress. Exact/near overlap against the frozen models' complete training lineages remains unverified.

The scoring code saved the result and redacted decisions before a Markdown-rendering typo raised `NameError: by_positive_profile`. That was corrected by this separate report renderer; the model was not rescored and no selection or threshold changed.

No candidate passed all numeric gates, so the conditional IDS alert and disposable-recorder HTTP 403 checks were **not run**. No forced signal, app request with labeled data, source patch, telemetry change, gate activation, live routing, blocking, or XSS change was made.

## Reproduction and evidence

| Check | Expected | Actual | Evidence |
|---|---|---|---|
| `python -B evidence/original-workflow/ten-category-phase-5/phase5-sqli-controlled-benchmark-20261122/score_step3_profile_final.py` | Verify the pre-open hashes, reconstruct only the frozen manifest, apply the B/A/B route, and save aggregate plus redacted results. | Model scoring completed; result and decisions were saved. Exit 1 occurred in the Markdown-rendering tail due to the variable-name typo documented above. | [Preopen attestation](step3-profile-final-preopen-attestation.json), [result](step3-profile-final-result.json), [decisions](step3-profile-final-decisions-redacted.json) |
| `python -B evidence/original-workflow/ten-category-phase-5/phase5-sqli-controlled-benchmark-20261122/render_step3_profile_final_report.py` | Render the immutable saved result without rescoring. | PASS, exit 0. | [Renderer](render_step3_profile_final_report.py), this report |
| `python -B evidence/original-workflow/ten-category-phase-5/phase5-sqli-controlled-benchmark-20261122/verify_step3_profile_final_result.py` | Recompute class counts from redacted decisions, check freeze/thresholds, raw-value exclusion, and expected gate result. | PASS, exit 0; recomputed TP/FN/FP/TN `120/0/3/97`, and the verifier confirms the acceptance gate FAILs on the false-alert limit. | [Verifier](verify_step3_profile_final_result.py) |
