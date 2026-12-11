# PT-LOGIN-RATE-001 trusted-context follow-up protocol

Frozen before generating the cohort or fitting on 2026-12-04. This is one focused follow-up to the preserved `pt-login-rate-logreg-v3-synthetic` result. The original model, its 68.97% recall result, source hashes, and test partition remain unchanged. This study uses a new cohort and separate protocol; no original Capstone holdout is used.

## Question and evidence limit

Test whether one categorical feature—whether the app recognizes the device—improves login-abuse alerts, especially for the previously missed four-failure and valid-credential scenarios. The existing fixtures and DAS RBA source do not provide a trusted app-recognized-device flag. Therefore `device_state` is an explicitly synthetic, offline signal with states `recognized`, `unfamiliar`, and `unknown`. It is not captured from Juice Shop and supports no claim about real device recognition or real login traffic.

The flag contains no device identifier. Labels are assigned from predeclared account scenarios before the flag is sampled; the flag never determines, changes, or backfills a label. The flag is sampled from predeclared scenario-conditional probabilities, so it is deliberately noisy and associated with some scenarios. Benign ordinary-success groups include unfamiliar and unknown device states to represent legitimate device changes.

## Cohort and split

Generate 2,400 pseudonymous account groups. Assign exactly 25% positive groups within each split (nearest integer, Python `round`) before generating events. Whole groups are assigned by:

`int.from_bytes(SHA256(UTF-8("PT-LOGIN-RATE-001-context-v1-split:" + group_id)).digest()[:8], "big") % 10000`

Buckets 0–6999 are train, 7000–8499 validation, and 8500–9999 test. Train and validation use development seed `20261204`. Each run gets a fresh 256-bit test seed from the OS CSPRNG, stored outside the workspace; only its SHA-256 enters the manifests. Pre-freeze output may contain aggregate support and hashes, but no test scenario counts or rows. Keep the test JSONL and scenario map outside the repository. Preserve global event-time ordering and ten-minute nonoverlapping group slots.

Positive scenario mix: 70% takeover after six rapid failures, 20% takeover after four rapid failures, and 10% valid-credential takeover with no prior failure. Benign mix: 65% ordinary success, 25% one-to-three user-error retries then success, 9% four-to-five failures without success, and 1% seven rapid failures without success. Only the predeclared takeover-onset event is labeled positive.

Sample one device state per group after labels and scenarios are fixed, then repeat it on that group's events. Exact probabilities by scenario are:

| Scenario | Recognized | Unfamiliar | Unknown |
| --- | ---: | ---: | ---: |
| Takeover after six failures | 15% | 65% | 20% |
| Takeover after four failures | 10% | 80% | 10% |
| Valid-credential takeover | 5% | 85% | 10% |
| Ordinary success | 60% | 25% | 15% |
| Typo retries | 80% | 10% | 10% |
| Benign failures | 90% | 5% | 5% |
| Benign rapid-failure burst | 75% | 15% | 10% |

The ordinary-success distribution deliberately includes legitimate unfamiliar-device logins. Require at least 30 positive and 100 benign groups in both validation and test; otherwise do not fit a confirmatory candidate or open the test.

## Compared methods

All methods receive the same event stream, group assignment, current device state, and causal five-minute boundary.

1. **Existing rule:** alert after 10 prior failures in five minutes.
2. **Context early-warning rule:** score `prior_failures_5m + 2` for unfamiliar, `prior_failures_5m + 1` for unknown, and `prior_failures_5m` for recognized. Select the validation cutoff that maximizes recall while keeping false alerts at or below 1% of benign events.
3. **Original-feature logistic regression:** six existing causal features only.
4. **Context logistic regression:** the same six features plus one categorical device state represented by two indicators (`unfamiliar`, `unknown`); recognized is the reference state.

For both logistic models use train-only `StandardScaler` and `LogisticRegression(C=1, class_weight="balanced", solver="liblinear", max_iter=1000, random_state=17)`. Select each model's validation cutoff by maximum recall under the same 1% benign-event false-alert budget; ties use the lower cutoff. The no-alert operating point is eligible if no nonempty alert set meets the budget. Do not use the current outcome, labels, subject keys, scenario IDs, future events, or rule decisions as model features.

## Measures and pass criteria

Report event confusion counts, precision, recall at labeled onset, false alerts per benign event and per benign group, positive-group detection by or before onset, lead/delay to first alert (negative values indicate an early warning), no-score rows, paired disagreements, per-scenario results, and 1,000 account-group bootstrap intervals when support permits. Measure warm p50/p95 for each method on the validation stream; model latency includes feature projection plus `predict_proba`. The runtime lab gates remain at least 70% onset-event recall, at most 1% false alerts per benign event, at least the predeclared group support, convergence, and warm p95 at or below 20 ms.

Freeze and hash all code, the rule formula/cutoff, both models, preprocessing, model cutoffs, dependencies, development inputs, test digest, and test-seed digest before opening the test JSONL or scenario map. Verify the freeze first and preserve the first final result. The contextual ML candidate is eligible for the conditional IDS demo only if it passes the lab gates and has higher test onset-event recall than the context early-warning rule. Report the paired group-bootstrap recall difference; do not tune from final results. All outcomes are controlled synthetic lab evidence.
