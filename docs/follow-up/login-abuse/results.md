# Login-abuse study results

**Disposition: valid controlled-lab evaluation; the frozen model missed the recall target.** Its test recall was 68.97%, below the 70% threshold. It was not connected to the IDS, and the coverage count was not changed. No test-informed tuning was performed.

## Cohorts

| Cohort | Model | Fixed rate-limit rule | Support | Status / claim |
| --- | --- | --- | --- | --- |
| DAS Group RBA v1.0.0 | Not fitted | Not scored | Validation 1 positive / 129,531 benign groups; test 4 / 128,207 | Underpowered; provenance/schema audit only |
| Synthetic v2, fixed seed | Not fitted | Not scored | Train 416 / 1,310; validation 95 / 254; test 89 / 236 (positive / benign groups) | Nonconfirmatory after pre-freeze aggregate scenario exposure |
| Synthetic v3, random test seed | See below | See below | Validation 96 / 286; test 87 / 261 (positive / benign groups) | Controlled synthetic lab evidence only |

## Frozen candidate

- Model: `pt-login-rate-logreg-v3-synthetic`; logistic regression with train-only `StandardScaler`, `C=1`, balanced classes, `liblinear`, `max_iter=1000`, seed 17.
- Features: prior attempts, failures, successes, failure fraction, consecutive failures, and seconds since the previous event within five minutes.
- Cutoff: `0.8574210422508087`, selected on validation only under the 1% benign-event false-alert budget.
- Dataset: `synthetic-scenarios-v2-random-test-seed` under protocol v3. Test SHA-256: `26bfe57e69918acc8e0f4fa11f781c5a8ef6003a80f654d410f0366620f7ddae`; test-seed SHA-256: `601652443d7531a93acfb1b0b380d0355efa54da2a450c358bc875d2cfd19d63`.
- Model SHA-256: `2ee49c27c5c4b20d05201cd999297749684da60846f11fada5635b08bd75eaf1`; size 921 bytes. Configuration SHA-256: `dc059c97045349b14dde42b29f34760e9380331a82f7ba4f5f83c9f564eabd88`.
- Frozen at `2026-12-05T03:30:07Z`; source, model, configuration, preprocessing, baseline, development input digests, dependencies and test seal passed verification at `2026-12-05T03:30:19Z`, before test rows were opened. See [freeze check](../../../evidence/login-abuse-ml/freeze-check.txt) and [frozen manifest](../../../evidence/login-abuse-ml/frozen-manifest.json).

## Test comparison

There were 994 scored events: 87 positive onset events and 907 benign events across 87 positive and 261 benign groups.

| Method | TP | FP | TN | FN | Precision | Recall | False alerts / benign event | False-alert groups / benign groups |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Frozen model | 60 | 7 | 900 | 27 | 89.55% | 68.97% | 0.772% | 4 / 261 (1.53%) |
| Existing 10-failure rule | 0 | 0 | 907 | 87 | 0% | 0% | 0% | 0 / 261 (0%) |

The model made 67 alerts the rule did not; the rule made none the model missed. The model detected all 60 six-failure takeovers. It missed all 17 four-failure and all 10 valid-credential takeovers. It also alerted on four benign rapid-failure groups and three pre-onset events in positive six-failure groups. The fixed rule did not alert because the fixture contains at most six prior failures at the labeled onset. One additional true alert would have met the 70% point recall target.

Account-group bootstrap intervals (1,000 replicates) were 59.14%–78.35% for recall and 0.23%–1.35% for the false-alert rate. Median and p95 time from onset to alert were both 0 seconds for detected cases. No rows received no-score.

Validation recall was 75.00%, false-alert rate 0.773%, and warm p95 was 0.323 ms (p50 0.273 ms; 131 measured events after 1,000 warmups), below the 20 ms latency target. Training converged in 6 iterations. Test support, convergence, false-alert point rate and latency passed; **recall failed**. The group-bootstrap upper false-alert bound also crosses 1%, so the point result has material uncertainty.

## Per-scenario test results

| Scenario | Groups | Events | Model TP / FP / FN | Rule TP / FP / FN |
| --- | ---: | ---: | ---: | ---: |
| Benign failures | 24 | 103 | 0 / 0 / 0 | 0 / 0 / 0 |
| Benign rapid-failure burst | 4 | 28 | 0 / 4 / 0 | 0 / 0 / 0 |
| Ordinary success | 175 | 175 | 0 / 0 / 0 | 0 / 0 / 0 |
| Takeover after four failures | 17 | 85 | 0 / 0 / 17 | 0 / 0 / 17 |
| Takeover after six failures | 60 | 420 | 60 / 3 / 0 | 0 / 0 / 60 |
| Typo retries | 58 | 173 | 0 / 0 / 0 | 0 / 0 / 0 |
| Valid-credential takeover | 10 | 10 | 0 / 0 / 10 | 0 / 0 / 10 |

## Regressions and limits

`python -m py_compile scripts/prepare_login_abuse_synthetic_v3.py scripts/login_abuse_benchmark.py scripts/train_login_abuse.py scripts/evaluate_login_abuse.py tests/test_login_abuse_ml.py` passed. `python -B -m unittest tests.test_phase2_app_events tests.test_login_abuse_ml -v` passed all 12 checks: 4 signed-event/incident regressions and 8 login-abuse checks. The captured output is [here](../../../evidence/login-abuse-ml/regression-tests-20261204.txt).

All synthetic results are controlled lab evidence. The public RBA source is underpowered and separately unscored. The model was not integrated, so no model-driven incident, event deduplication, app-handoff, or detector-outage demo is claimed for this candidate. Existing rate-limit behavior remains covered by the prior [account-isolation check](../../../evidence/original-workflow/ten-category-phase-4/phase4-followup-proposal/telemetry-patched-phase4-runtime/phase4-followup-runtime-login-account.log) and [login-rate check](../../../evidence/original-workflow/ten-category-phase-4/phase4-followup-proposal/telemetry-patched-phase4-runtime/phase4-followup-runtime-ip-recovery.log). No category coverage count was changed.

Operator materials: [runbook](operator-runbook.md), [demo guide](demo.md), and [evidence index](../../../evidence/login-abuse-ml/README.md).
