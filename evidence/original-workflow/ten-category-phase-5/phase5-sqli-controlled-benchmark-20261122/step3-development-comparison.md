# Step 3 — SQLi candidate comparison and freeze

**Step verdict: PASS for development/calibration selection.** The selected candidate is D, a new regularized character model with separate context and decoded-value vectorizers plus explicit missing-value behavior. The candidate, preprocessing and threshold are frozen before opening final values. The context branch has no variation in the Mendeley source after path/app/route/parameter names are excluded (projected method is GET and body is empty); D is effectively a decoded-value model with an explicit availability feature. This limitation is recorded, not hidden.

## Frozen configurations

| Setup | Configuration |
| --- | --- |
| A | Unchanged `v1-17914f353edfc958`; SQLi threshold `0.20708153611682614`; method/encoded target/body. |
| B | Unchanged Superviz `sqli-superviz26-char-superviz26-v1-dev`; fingerprint `b6a234a6bab4b2b10c99a1f814a91e92e014c594eec6a2d24bece5c497421804`; threshold `0.35786529154200997`; decoded scalar. |
| C | Both fixed models. Raw OR is `A OR B`, with A fallback when no value is present. A calibrated diagnostic used `max(A_score/A_threshold, B_score/B_threshold) >= 4.7299590371456866`; the frozen underlying thresholds did not change. |
| D | `pt-sqli-context-value-dev-ae4486d4a3c8`; one logistic model over separate method/body context and decoded-value character n-grams, plus a value-availability feature. Threshold `0.21497360907139404`. Missing value is no-score and is a miss in a claimed profile. App/route/parameter names and other metadata are excluded. |

## Same-row results

Counts below include the separately listed synthetic benign controls. Scores were generated from the same development/calibration rows with each model's intended preprocessing. A and B kept their original versions and thresholds.

| Setup | Development TP/FN, FP/TN | Recall / FPR | Calibration TP/FN, FP/TN | Recall / FPR |
| --- | --- | --- | --- | --- |
| A — old context | 14,338/4,243; 12,238/3,506 | 77.16% / 77.73% | 3,497/1,146; 2,862/954 | 75.32% / 75.00% |
| B — Superviz value | 14,348/4,233; 12,191/3,553 | 77.22% / 77.43% | 3,468/1,175; 2,856/960 | 74.69% / 74.84% |
| C — raw OR | 14,957/3,624; 12,740/3,004 | 80.50% / 80.92% | 3,644/999; 2,985/831 | 78.48% / 78.22% |
| C — calibration-limited normalized max | 122/18,459; 130/15,614 | 0.66% / 0.83% | 34/4,609; 38/3,778 | 0.73% / 1.00% |
| D — selected | 18,579/2; 95/15,649 | 99.99% / 0.60% | 4,642/1; 37/3,779 | 99.98% / 0.97% |

The raw OR combination found SQLi examples that A missed: 619 new-only positives in development and 147 in calibration. It also added 502 and 123 benign alerts, respectively. Raising C's normalized cutoff to meet the calibration false-alert cap cut recall to 34/4,643, so C was rejected. A and B themselves exceed the development/calibration false-alert budget by a wide margin. D is the only setup that met both calibration constraints; its calibration recall exceeded 80% in all seven publisher-derived pattern groups, with the lowest at 99.88%.

D's benign controls are broken out in the full report: 0/200 synthetic development controls and 0/100 synthetic calibration controls alerted; Mendeley benign rows had 95/15,544 development alerts and 37/3,716 calibration alerts. All labeled rows in the scored splits had the projected context and a nonempty decoded value; no-score count was zero. The separate missing-value self-check records B/D no-score and C's A fallback.

Local single-thread latency, 500 development inputs: A p95 1.59 ms; B 0.90 ms; C end-to-end 2.47 ms; D 1.36 ms. The measurement is a local scorer sample, not production capacity.

## Artifact freeze

D model SHA-256 `a4b7e8714132d4d1619b16b82def8a36dc1fa114f7477474c62db81e889ca08e`; context vectorizer SHA-256 `074858174df654c37f96491a565efbc345ed896d687af0744a7444b3e1f21c73`; value vectorizer SHA-256 `3cf21c1fe3c42eb949b6c5725d112a0c6f4465ca2ca5517e6517f67294741c6d`; contract SHA-256 `6482d023127cc06e9cb7573bcba7f98236db83059691bae1e865f0bf11b38b9b`. The freeze records unchanged A/B hashes and thresholds, C's decision rule, D's preprocessing/threshold, final-manifest SHA-256, and `final_metrics_opened=false`. The first run's output and artifact snapshot were preserved before correcting D's missing-value policy; the corrected run reverified against the same calibration scores.

| Command/check | Expected | Actual | Evidence |
| --- | --- | --- | --- |
| `python -B run_step3_comparison.py` | Score A/B/C/D on the same 34,325 development and 8,459 calibration rows; tune C/D only here; freeze the selected artifact before final scoring; emit aggregates only. | First run revealed D's contract incorrectly described an A fallback. Preserved its report/freeze/artifact, corrected D to no-score counted as a miss, added explicit input-availability summaries, reran; same D model/threshold and metrics, with corrected contract. Final values remain unopened. | [Runner](run_step3_comparison.py) · [comparison JSON](step3-development-comparison.json) · [candidate freeze](step3-candidate-freeze.json) · [D contract](candidate-d-context-value-v1/contract.json). |
| `python -B verify_step3_freeze.py` | Check fixed A/B hashes/thresholds, D artifact hashes/contract, calibration limits/group minimum, and unopened final/holdout flags. | PASS: D calibration TP/FN/FP/TN `4642/1/37/3779`; minimum qualifying group recall `99.88%`; model `pt-sqli-context-value-dev-ae4486d4a3c8`; final values and original holdouts unopened. | [Verifier](verify_step3_freeze.py) · [candidate freeze](step3-candidate-freeze.json). |
| `python -B -m json.tool` on comparison and freeze JSON | Confirm valid structured reports. | PASS. | [Comparison](step3-development-comparison.json) · [freeze](step3-candidate-freeze.json). |

No source, IDS, gate, or telemetry code was changed in this step. The model is selected for the next controlled benchmark only; performance on the WAMM final set is not known and must not be inferred from development results.
