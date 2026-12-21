# Login-abuse context follow-up results

Run once under the frozen [context protocol](evaluation-protocol.md). All outcomes are **controlled synthetic lab evidence**. The available Juice Shop/IDS event contract and the audited login fixture do not provide a trusted app-recognized-device state. The new feature was therefore an offline synthetic `recognized` / `unfamiliar` / `unknown` value. It contains no device identifier. Ordinary-success cases include unfamiliar and unknown states by design. Scenario labels were selected before a separate device-state draw; the flag was not used to assign or change labels. Since the draw is scenario-conditioned, this is an intentionally correlated synthetic signal, not an estimate of real device recognition.

The redacted [data audit](../../../../evidence/login-abuse-ml/data-audit.md) records that the existing `PT-LOGIN-RATE-001` IDS event is emitted for a rate-limit denial and has no authentication-outcome field. The prior [v3 result](../results.md) used synthetic event rows without a device-recognition state. No live login attempts, credentials, usernames, IP addresses, session values or raw device IDs were used here.

## Result

The matched original-feature logistic model had the highest recall at the frozen validation operating point: **63.83%**, compared with **60.64%** for context logistic and **45.74%** for the context early-warning rule. Context logistic beat the context rule by 14.89 percentage points, with a paired positive-account bootstrap 95% interval of 8.51 to 22.34 points. Adding device context did not improve the matched logistic model: recall was 3.19 points lower, precision was lower, and the event false-alert rate was higher than the original-feature model.

The context model passed the support, convergence, latency and 1% test event-alert checks, and it beat the context rule. It **failed the predeclared 70% recall gate**. No model was connected to IDS, and the coverage count did not change. Neither model detected any of the four-failure or valid-credential takeover onsets, the groups missed by the preserved prior model.

## Model-versus-rule table

All cutoffs were selected on validation with the same maximum 1% benign-event false-alert budget; no test cutoff was changed. `TP / FP / FN / TN` counts use the labeled onset event as the positive event. Recall and event false-alert intervals use 1,000 account-group bootstrap replicates.

| Method | Frozen operating point | TP / FP / FN / TN | Precision | Recall (95% group CI) | False alerts / benign event (95% CI) | False-alert benign groups | Warm p95 |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Existing 10-failure rate limit | 10 prior failures in 300 s | 0 / 0 / 94 / 1003 | 0.00% | 0.00% (0.00–0.00%) | 0 / 1003 (0.000%) | 0 / 282 (0.00%) | 0.0034 ms |
| Context early-warning rule | score cutoff 8 | 43 / 2 / 51 / 1001 | 95.56% | 45.74% (36.46–55.88%) | 2 / 1003 (0.199%; 0.000–0.503%) | 2 / 282 (0.71%) | 0.0026 ms |
| Original-feature logistic | probability cutoff 0.972394 | 60 / 4 / 34 / 999 | 93.75% | **63.83% (54.73–73.47%)** | 4 / 1003 (0.399%; 0.097–0.794%) | 4 / 282 (1.42%) | 0.1740 ms |
| Context logistic | probability cutoff 0.932145 | 57 / 10 / 37 / 993 | 85.07% | 60.64% (51.37–70.59%) | 10 / 1003 (0.997%; 0.473–1.600%) | 4 / 282 (1.42%) | 0.1731 ms |

Validation timing used 100 warm-up events and 937 measured events per method. The p50 values were 0.0025 ms for the fixed rule, 0.0021 ms for the context rule, 0.1443 ms for original-feature logistic and 0.1424 ms for context logistic. Latency is offline feature projection plus decision on this environment; it does not include an app handoff.

The context model's test confusion matrix includes six false alerts on pre-onset events in positive six-failure groups. Its four benign-account false alerts occurred in the benign rapid-failure-burst scenario. The group false-alert denominator excludes accounts that also contain a labeled positive onset; those pre-onset alerts remain counted in the benign-event false-alert rate.

## Per-scenario results

Positive scenarios report onset recall and signed time from onset to each detected account's first alert; negative delays indicate alerts before onset. “Early” counts alerts strictly before onset. The benign-group false-alert rate is not applicable in takeover-only scenarios because all groups there contain a positive onset.

| Positive scenario | Groups / events | Method | Onset recall | First-alert delay, median / p95 | Early-alert groups | False pre-onset alerts / benign event rows |
| --- | ---: | --- | ---: | ---: | ---: | ---: |
| Takeover after four failures | 23 / 115 | Existing rule | 0 / 23 | — | 0 | 0 / 92 |
|  |  | Context early rule | 0 / 23 | — | 0 | 0 / 92 |
|  |  | Original-feature logistic | 0 / 23 | — | 0 | 0 / 92 |
|  |  | Context logistic | 0 / 23 | — | 0 | 0 / 92 |
| Takeover after six failures | 60 / 420 | Existing rule | 0 / 60 | — | 0 | 0 / 360 |
|  |  | Context early rule | 43 / 60 (71.67%) | 0 / 0 s | 0 | 0 / 360 |
|  |  | Original-feature logistic | 60 / 60 (100%) | 0 / 0 s | 0 | 0 / 360 |
|  |  | Context logistic | 57 / 60 (95%) | 0 / 0 s | 6 | 6 / 360 (1.67%) |
| Valid-credential takeover | 11 / 11 | Existing rule | 0 / 11 | — | 0 | — |
|  |  | Context early rule | 0 / 11 | — | 0 | — |
|  |  | Original-feature logistic | 0 / 11 | — | 0 | — |
|  |  | Context logistic | 0 / 11 | — | 0 | — |

Benign scenarios had no positive events, so their recall is **not applicable**. The machine-readable result retains the shared metric helper's `0.0` empty-positive convention; this report marks those values not applicable rather than treating them as measured recall.

| Benign scenario | Groups / benign events | Existing rule false events / groups | Context rule false events / groups | Original logistic false events / groups | Context logistic false events / groups |
| --- | ---: | ---: | ---: | ---: | ---: |
| Ordinary success (includes unfamiliar and unknown devices) | 171 / 171 | 0 / 171; 0 / 171 | 0 / 171; 0 / 171 | 0 / 171; 0 / 171 | 0 / 171; 0 / 171 |
| Typo retries | 77 / 219 | 0 / 219; 0 / 77 | 0 / 219; 0 / 77 | 0 / 219; 0 / 77 | 0 / 219; 0 / 77 |
| Four-to-five benign failures | 30 / 133 | 0 / 133; 0 / 30 | 0 / 133; 0 / 30 | 0 / 133; 0 / 30 | 0 / 133; 0 / 30 |
| Seven-failure benign burst | 4 / 28 | 0 / 28; 0 / 4 | 2 / 28; 2 / 4 | 4 / 28; 4 / 4 | 4 / 28; 4 / 4 |

For positive groups detected by any method, the first-alert delay percentiles were zero because most alerts occurred at the onset. Context logistic also alerted before onset in six six-failure groups; its overall median and p95 signed delays remained zero. No method alerted in the four-failure or valid-credential groups.

## Frozen support and checks

| Partition | Groups | Positive / benign groups | Events |
| --- | ---: | ---: | ---: |
| Train | 1,667 | 417 / 1,250 | 4,898 |
| Validation | 357 | 89 / 268 | 1,037 |
| Test | 376 | 94 / 282 | 1,097 |

Both logistic fits converged. All methods had validation warm p95 below the 20 ms lab target. The final context-model gates were: recall **failed** (60.64% < 70%); event false-alert rate passed (0.997% <= 1%); warm p95 passed (0.1731 ms); support passed; convergence passed; and recall exceeded the context rule. Because recall failed, this model is not eligible for the conditional IDS demonstration.

The frozen context model and original-feature model decisions disagreed with the context rule on 22 model-only events, zero rule-only events and 45 shared alerts. Against the matched original-feature model, context logistic produced six model-only events, three original-only events and 61 shared alerts. These are event-level disagreements, not independent account counts.

## Preservation and scope

The earlier `pt-login-rate-logreg-v3-synthetic` artifact and its 68.97% recall result remain unchanged. The fresh follow-up test was read and scored once, after the attempt-02 freeze check passed. Its 256-bit seed remained outside the workspace and was not opened. The initial attempt-01 verification failure happened before any test JSONL or scenario map was opened; its artifacts and failure record are retained separately.

No device-recognition signal from Juice Shop or production was tested. The results support only this controlled synthetic scenario design. They do not establish performance on real users, credential attacks, or app telemetry. No new IDS incident, duplicate-suppression or detector-outage demo was run because the candidate failed its recall gate. The existing rate-limit feature code remains unchanged; a focused regression confirms its 10-prior-failure behavior. The project coverage count was not increased.

## Evidence

- [Frozen protocol](evaluation-protocol.md)
- [Final results JSON](../../../../evidence/login-abuse-ml/context-followup-attempt-02/final-results.json)
- [Freeze manifest](../../../../evidence/login-abuse-ml/context-followup-attempt-02/frozen-manifest.json)
- [Pre-test freeze verification](../../../../evidence/login-abuse-ml/context-followup-attempt-02/freeze-check.txt)
- [Validation and latency results](../../../../evidence/login-abuse-ml/context-followup-attempt-02/validation-results.json)
- [Regression output](../../../../evidence/login-abuse-ml/context-followup-attempt-02/regression-tests.txt)
- Code: [context projection](../../../../lab/protection/login_abuse_context_features.py), [synthetic cohort generator](../../../../scripts/prepare_login_abuse_context_synthetic.py), [benchmark and metrics](../../../../scripts/login_abuse_context_benchmark.py), [trainer](../../../../scripts/train_login_abuse_context.py), [freeze verifier and evaluator](../../../../scripts/evaluate_login_abuse_context.py), and [regression tests](../../../../tests/test_login_abuse_context.py)
- [Pretest verification failure retained from attempt 01](../../../../evidence/login-abuse-ml/context-followup/freeze-verification-attempt-01.json)
- [Runbook](runbook.md)
- [Demo disposition](demo.md)
