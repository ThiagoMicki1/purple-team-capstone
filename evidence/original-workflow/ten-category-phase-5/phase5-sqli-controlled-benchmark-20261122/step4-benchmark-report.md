# Step 4 — Frozen SQLi benchmark and Step 5 gate disposition

**Step 4 verdict: FAIL for the selected frozen candidate.** Candidate D detected all 120 positives, but alerted on 13 of 100 benign controls. The unchanged limit allows at most one. The two unchanged baselines also scored on the same final rows and happened to meet the numeric limits, but they failed development/calibration selection and cannot be substituted after seeing the final result. The calibrated combination C missed every positive. This result is preserved; no threshold or candidate was changed after the final was opened.

**Step 5 verdict: NOT RUN for acceptance.** The plan requires the exact passing configuration. No selected configuration passed. Existing isolated gate code treats `offline_model` as monitor-only; using a forced `eligible` gate signal would not demonstrate a real model decision. No new source/telemetry patch, forced decision, gate activation, XSS change, live route, or production blocking change was made.

## Frozen final result

Final rows were scored offline only with the frozen preprocessing and thresholds. All 220 rows had one nonempty scalar projected into Juice Shop `q`; no-score count was zero. The source is WAMM DS-Augmented-v2 under CC BY 4.0, archive SHA-256 `2631c31b8f4bdc389365274e6f22d9753534ef1e2eab52f3d1fd20c4f6bc65c9`. It contains one anonymized Host group and no named-app attribution. Thus this is a controlled projected-input benchmark, not an app-observed or whole-app-held-out result. Exact/near overlap with filtered Mendeley development/calibration groups was zero; row-level overlap with the old model parent and Superviz training source remains unverified. [WAMM repository](https://github.com/CyShield-Security-R-D/WAMM-Dataset-Repository); [Mendeley SQLi v1 record](https://data.mendeley.com/datasets/sx84kj3xfz/1).

| Setup | Frozen threshold | TP / FN | FP / TN | Precision | Recall (95% Wilson) | False-alert rate (95% Wilson) | F1 | No-score | p95 latency |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| A — old request-context model | `0.207082` | 120 / 0 | 0 / 100 | 100.00% | 100.00% [96.90%, 100.00%] | 0.00% [0.00%, 3.70%] | 1.0000 | 0 | 1.161 ms |
| B — Superviz decoded-value model | `0.357865` | 120 / 0 | 0 / 100 | 100.00% | 100.00% [96.90%, 100.00%] | 0.00% [0.00%, 3.70%] | 1.0000 | 0 | 0.566 ms |
| C — calibrated OR combination | `4.729959` | 0 / 120 | 0 / 100 | 0.00% | 0.00% [0.00%, 3.10%] | 0.00% [0.00%, 3.70%] | 0.0000 | 0 | 1.611 ms |
| D — context/value candidate (selected) | `0.214974` | 120 / 0 | 13 / 87 | 90.23% | 100.00% [96.90%, 100.00%] | 13.00% [7.76%, 20.98%] | 0.9486 | 0 | 0.979 ms |

The runner stores precision as zero for C because it emitted no positive predictions; mathematically, C precision is undefined in this case. All results are for the single projected profile and single anonymized source group. Positive-group breakdown (each group has at least 20 examples):

| Setup | Time group (n=100) | Union group (n=20) |
| --- | ---: | ---: |
| A — old request-context model | 100/100 (100.00%, 95% Wilson [96.30%, 100.00%]) | 20/20 (100.00%, 95% Wilson [83.89%, 100.00%]) |
| B — Superviz decoded-value model | 100/100 (100.00%, 95% Wilson [96.30%, 100.00%]) | 20/20 (100.00%, 95% Wilson [83.89%, 100.00%]) |
| C — calibrated OR combination | 0/100 (0.00%, 95% Wilson [0.00%, 3.70%]) | 0/20 (0.00%, 95% Wilson [0.00%, 16.11%]) |
| D — context/value candidate (selected) | 100/100 (100.00%, 95% Wilson [96.30%, 100.00%]) | 20/20 (100.00%, 95% Wilson [83.89%, 100.00%]) |

All positives and benign controls use source `WAMM_DS_Augmented_v2`, projected profile `single_query_value_projected_to_juice_shop_q`, and the same anonymized Host group. Final inputs were all available/nonempty; A/B/C/D no-score counts were zero. The 13 D false alerts have no app-grounded or named benign subtype attribution in the source; they are retained as a count rather than reverse-engineered from raw values.

On positives, the redacted decisions show the same 120 examples flagged by A, B, and D; C flagged none. On benign rows, A/B/C flagged none and D flagged 13. D therefore added no positive detections over A or B and added 13 false alerts. A and B meet the final count gates numerically, but both had roughly 75% benign FPR on calibration and were not selected; switching to either now would use final outcomes for candidate selection. C fails final recall. Do not treat post-final comparator outcomes as passing model selection.

## Acceptance and limits

| Gate | Required | Selected D | Result |
| --- | ---: | ---: | --- |
| Positive detections | at least 114/120 | 120/120 | PASS |
| Benign false alerts | at most 1/100 | 13/100 | **FAIL** |
| Time-group recall | at least 80% for n≥20 | 100/100 (100%) | PASS |
| Union-group recall | at least 80% for n≥20 | 20/20 (100%) | PASS |

For D, recall Wilson 95% CI is [96.90%, 100.00%] and false-alert-rate Wilson 95% CI is [7.76%, 20.98%]. Group recall intervals are listed above. The false-alert excess is the decisive gate failure. Named-app support, an app-held-out final, and row-level lineage overlap against the frozen models are not established, so this cannot support cross-app acceptance even if the numeric gate had passed.

## Step 5 — isolated lab enforcement

Not run as an acceptance check because there is no passing frozen configuration. This avoids enabling recorder enforcement from a candidate that falsely alerts on 13% of this benchmark. Existing `lab/protection/demo.py` keeps `source="offline_model"` monitor-only; the disposable gate consumes controlled signals. A forced eligible signal would be simulation, not correlation of D’s actual score with the proxy result. No new adapter was proposed or applied. Existing unrelated recorder-gate evidence is not evidence for this candidate. The exact-candidate proof remains unmet: real D positive decision → redacted monitor-only IDS alert; actual D decision → HTTP 403 only at disposable recorder; benign and out-of-scope forwarding; correlation and cleanup.

## Reproduction and checks

Commands are run from the Capstone checkout root. The public source files remain local audit inputs; SQLi values are never sent to an app.

| Command/check | Expected | Actual | Evidence |
| --- | --- | --- | --- |
| `python -B evidence/original-workflow/ten-category-phase-5/phase5-sqli-controlled-benchmark-20261122/verify_step1_profiles.py` | Verify benign Juice Shop, VAmPI, and WordPress JSON profiles and cleanup. | PASS, exit 0. | [Step 1 audit](step1-input-profile-audit.md), [verifier](verify_step1_profiles.py). |
| `python -B evidence/original-workflow/ten-category-phase-5/phase5-sqli-controlled-benchmark-20261122/verify_step2_manifest.py` | Verify source rights/hashes, grouped frozen splits, counts, privacy filters, no raw values, and sealed holdouts. | PASS, exit 0. Final 120/100; groups time=100, union=20; final/dev-cal group overlap=0. | [Step 2 readiness](step2-data-readiness.md), [manifest](step2-data-readiness-and-frozen-manifest.json). |
| `python -B evidence/original-workflow/ten-category-phase-5/phase5-sqli-controlled-benchmark-20261122/run_step3_comparison.py` then `python -B evidence/original-workflow/ten-category-phase-5/phase5-sqli-controlled-benchmark-20261122/verify_step3_freeze.py` | Compare A/B/C/D on grouped dev/cal only; freeze and verify candidate before final. | PASS, exit 0. D froze at `0.21497360907139404`; development/calibration constraints passed. | [Step 3 comparison](step3-development-comparison.md), [freeze verifier](verify_step3_freeze.py). |
| `python -B evidence/original-workflow/ten-category-phase-5/phase5-sqli-controlled-benchmark-20261122/attest_step4_preopen.py` then `python -B evidence/original-workflow/ten-category-phase-5/phase5-sqli-controlled-benchmark-20261122/score_step4_final.py` | Attest frozen candidate before scoring 120/100 final rows offline; serialize only redacted outputs. | Attestation preceded scoring; raw values not serialized; D failed FPR gate. | [Attestation](step4-final-preopen-attestation.json), [redacted decisions](step4-final-decisions-redacted.json), [result](step4-final-benchmark-result.json). |
| `python -B evidence/original-workflow/ten-category-phase-5/phase5-sqli-controlled-benchmark-20261122/verify_step4_final.py` | Verify freeze/attestation hashes, counts, redaction, candidate, gates, and sealed holdouts. | PASS as integrity check; confirms D acceptance FAIL and `staging_not_run=true`. | [Verifier](verify_step4_final.py). |
| Step 5 actual-model disposable-recorder exercise | Passing frozen model must produce real positive decision/IDS alert and actual 403 at the disposable recorder; benign/out-of-scope requests forward. | NOT RUN for acceptance because D failed; existing offline-model path is monitor-only. No forced signal, source patch, or gate activation. | This report; reviewed [demo.py](../../../../lab/protection/demo.py) and [gate.py](../../../../lab/protection/gate.py). |

Artifact identities: selected D `pt-sqli-context-value-dev-ae4486d4a3c8`; model SHA-256 `a4b7e8714132d4d1619b16b82def8a36dc1fa114f7477474c62db81e889ca08e`; contract SHA-256 `6482d023127cc06e9cb7573bcba7f98236db83059691bae1e865f0bf11b38b9b`; threshold `0.21497360907139404`; freeze SHA-256 `b26c975cde35bce7db700bb7df8e2f3463b5bc1cc6907f0da33f95c130f4abdd`. Step 2 manifest SHA-256 `a10a3ce3dec85983477149c191b1cf30f628f9abbee7c9612e35b9023d00680d`; pre-open attestation SHA-256 `4605810e217b27903a8bfbc863bed9b23cb0f32bc0ed607d294c06909abe2944`. Original holdouts/private split artifacts remained unopened. No app/model/IDS/gate source changed in Steps 4–5. XSS, live routing, production blocking, and later phases were untouched.
