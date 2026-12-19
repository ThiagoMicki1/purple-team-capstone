# Step 1 — Diagnose the calibration/final false-alert gap

**Step verdict: PASS for diagnosis; the discrepancy is explained by source mix and label/input distribution, not a count-formula error.** This does not change the previous failed benchmark or select a new model.

| Frozen model | Development Mendeley normal | Development synthetic benign | Calibration Mendeley normal | Calibration synthetic benign | Previous WAMM final benign |
| --- | ---: | ---: | ---: | ---: | ---: |
| A — old request-context | 12,080/15,544 (77.71%) | 158/200 (79.00%) | 2,780/3,716 (74.81%) | 82/100 (82.00%) | 0/100 |
| B — Superviz decoded value | 12,032/15,544 (77.41%) | 159/200 (79.50%) | 2,775/3,716 (74.68%) | 81/100 (81.00%) | 0/100 |

The high calibration false-alert rate is **not confined to synthetic controls**: Mendeley-normal rows also alert at about 75%. Synthetic controls are worse (81–82%), so they contribute, but cannot explain the result alone. The previous final has 100 WAMM normal requests with zero alerts for A and B. Its Wilson 95% interval still permits a false-alert rate up to 3.70%; 0/100 does not establish a true rate below the 1% limit.

The metric implementations in the existing development runner and final scorer use the same TP/FN/FP/TN definitions and FPR `FP/(FP+TN)`. The new diagnostic script recalculates those ratios from saved aggregates and confirms both reports. The thresholds and frozen model files are unchanged. No arithmetic discrepancy was found.

Both previous evaluation splits used the **same single projected Juice Shop `q` profile**; there is no prior path/JSON comparison to explain the gap by app profile. Mendeley development/calibration takes the publisher's `Query` value and projects it to `q`; WAMM final extracts the one URL-decoded query value and projects it to the same `q` request. Both value scorers receive the capped decoded scalar; A receives a reconstructed `GET` query target. The declared cap/mapping is aligned, but source distributions and label meanings differ: Mendeley binary “normal” rows are not observed Juice Shop search outcomes, WAMM normal rows are request-level corpus labels, and neither supplies named app attribution. The final set was also a small, hash-selected WAMM sample. This supports source/semantic distribution shift as the leading explanation; it does not prove the exact cause for each false alert.

The calibration errors span source and synthetic-control families, rather than one synthetic family: the five synthetic benign families have 70–100% FPR in calibration for A/B. The prior final exposes only an aggregate benign class, so a finer benign subfamily comparison against it is unavailable. The profile audit separately reports benign staging: Juice Shop 0/9 alerts; VAmPI A 0/8 and B 3/8; WordPress title-present 0/1 each, with missing-title B no-score and A scoring context. Those small staging counts are diagnostic, not acceptance rates.

**Limits carried forward:** previous failed-final rows and template groups are excluded from the next final; public source row/template groups must be fresh; profile-projected SQLi examples remain projections, not app-observed attacks. A profile can only support a narrow projected-input result unless app-attributed labeled evidence exists. No raw values, original holdouts, or private split artifacts were opened or serialized in this diagnosis.

| Command/check | Expected | Actual | Evidence |
| --- | --- | --- | --- |
| `python -B evidence/original-workflow/ten-category-phase-5/phase5-sqli-controlled-benchmark-20261122/diagnose_step1_discrepancy.py` | Recalculate source FPRs from saved aggregate reports; verify previous final profile, labels, and raw-value redaction without reading input values. | PASS, exit 0. Ratios match serialized FPRs; A/B are 0/100 on the prior final; no raw values read or written. | [Diagnostic runner](diagnose_step1_discrepancy.py), [four-way development comparison](step3-development-comparison.json), [previous final aggregate](step4-final-benchmark-result.json), [redacted decisions](step4-final-decisions-redacted.json). |
| Review of `run_step3_comparison.py`, `score_step4_final.py`, and `verify_step4_final.py` | Confirm metric formula, unchanged thresholds, input projection, and sealed-result integrity. | Same standard confusion-matrix/FPR calculation; same Juice Shop projected profile. The integrity verifier passed after the prior benchmark. | [Development runner](run_step3_comparison.py), [final scorer](score_step4_final.py), [final verifier](verify_step4_final.py). |
