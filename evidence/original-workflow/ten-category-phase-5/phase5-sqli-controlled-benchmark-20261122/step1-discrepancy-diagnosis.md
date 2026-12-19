# Step 1 — Diagnose the calibration/final false-alert gap

**Correction to the initial note:** the first diagnosis trusted the stored Step 3 aggregates and incorrectly concluded there was no row-pairing issue. The Step 3 development runner scored `load_rows()` in source order (`Mendeley rows + synthetic rows`), then treated the first `len(development)` predictions as the sorted development rows and the remainder as calibration. The frozen row manifest is hash-sorted, not split-sorted, so A/B/C predictions were paired with the wrong labels/sources. The initial note is preserved as [superseded evidence](step1-discrepancy-diagnosis-initial-superseded.md); do not use its 75–82% rates. The arithmetic formula itself was correct, but the row alignment was not.

The bug affects Step 3 A/B/C development/calibration tables, their source/pattern breakdowns, and C's calibration-selected cutoff. It does **not** affect D's fit or calibration: D separately builds sorted development and calibration feature matrices. It does not affect Step 4's final-set A/B/D counts: that scorer used the same final-row order for values, labels, and predictions. The prior selected-D result remains **FAIL** at 13/100 benign alerts. The Step 4 C score remains only a diagnostic at a cutoff whose calibration selection was misaligned.

The corrected profile scorer sorts each frozen split before scoring. It confirms a large remaining source gap, but the synthetic-controls explanation changes:

| Model/profile | Development Mendeley normal | Development synthetic benign | Calibration Mendeley normal | Calibration synthetic benign | Prior WAMM final benign |
| --- | ---: | ---: | ---: | ---: | ---: |
| A — Juice Shop query | 9,763/15,544 (62.81%) | 40/200 (20.00%) | 2,497/3,716 (67.20%) | 20/100 (20.00%) | 0/100 |
| B — decoded value | 9,752/15,544 (62.74%) | 0/200 (0.00%) | 2,479/3,716 (66.71%) | 0/100 (0.00%) | 0/100 |

So the old “synthetic controls drive the mismatch” diagnosis was wrong. Corrected results show most A/B false alerts on Mendeley normal records, with B clean on synthetic controls and A alerting on one fifth. Both models still show high FPR on Mendeley normal rows, while the previous final shows 0/100 on WAMM. Source and label/input distribution is still the leading explanation for the remaining gap; the 100-row WAMM benign sample has a Wilson 95% upper bound of 3.70%, so it does not establish a true FPR below 1%.

All previous development and final metrics used only the Juice Shop query projection; the old final cannot explain VAmPI/WordPress behavior. On the corrected development rows, B is profile invariant because it sees only the same decoded scalar. A's request-context results change with the verified request shape:

| Profile projection | A development (recall / FPR) | A calibration (recall / FPR) | B development (recall / FPR) | B calibration (recall / FPR) |
| --- | ---: | ---: | ---: | ---: |
| Juice Shop GET query | 88.80% / 62.26% | 88.63% / 65.96% | 88.89% / 61.94% | 88.65% / 64.96% |
| VAmPI GET path segment | 90.05% / 62.34% | 89.79% / 65.88% | 88.89% / 61.94% | 88.65% / 64.96% |
| WordPress POST JSON title | 50.76% / 33.11% | 49.24% / 33.75% | 88.89% / 61.94% | 88.65% / 64.96% |

For WordPress, A's method/body context lowers false alerts but also loses about 39 percentage points of development recall. The benign handoff reports show Juice Shop 0/9 alerts for A/B; VAmPI A 0/8 vs B 3/8; WordPress title present 0/1 each, and for missing title B is no-score while A scores context without alert. Those app counts are small development controls, not acceptance rates. Empty/missing-value behavior remains per the verified input contract: choose a model with a usable input; if none is available, record no-score.

**Step 1 verdict: PASS for diagnosing and correcting the comparison path.** The corrected source/profile comparison is [Step 2 profile report](step2-profile-comparison-corrected.json). The previous failed WAMM final's exact rows and related groups remain excluded from any fresh final. No raw values, app attack requests, original capstone holdouts, or private split artifacts were opened in this diagnosis.

| Command/check | Expected | Actual | Evidence |
| --- | --- | --- | --- |
| Review of `run_step3_comparison.py` row assembly and prediction slicing | Confirm whether model predictions remain aligned with sorted development/calibration labels. | FAIL found: source-order `rows` were sliced by split length. D's separately constructed split matrices and Step 4 final scorer remain aligned. | [Step 3 runner](run_step3_comparison.py), [split manifest](step2-development-calibration-row-manifest.json). |
| `python -B evidence/original-workflow/ten-category-phase-5/phase5-sqli-controlled-benchmark-20261122/run_step2_profile_comparison.py` | Score each sorted frozen split independently for each verified profile; emit aggregate metrics and no raw values. | PASS on row alignment; corrected query rates above differ from the historical Step 3 aggregate. Re-run now adds unique-detection breakdowns by source. | [Corrected profile comparison](step2-profile-comparison-corrected.json). |
| `python -B evidence/original-workflow/ten-category-phase-5/phase5-sqli-controlled-benchmark-20261122/verify_step4_final.py` | Confirm the preserved frozen-D final result and sealed holdouts. | PASS integrity; D remains 120/120 positives and 13/100 benign alerts. The old final A/B scores remain valid. | [Frozen final result](step4-final-benchmark-result.json), [verifier](verify_step4_final.py). |
