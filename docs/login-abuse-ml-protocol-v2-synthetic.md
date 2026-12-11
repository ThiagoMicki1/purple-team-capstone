# PT-LOGIN-RATE-001 protocol v2 — controlled synthetic cohort

Revision 2 was frozen before fitting on 2026-12-04 after protocol v1's public RBA cohort failed its declared support gate. Preserve [protocol v1](login-abuse-ml-protocol.md) and its sealed, unscored public split. The RBA source contained 138 positive account groups total; the predeclared validation/test partitions contained only 1 and 4. This new cohort measures only a controlled scenario benchmark.

## Synthetic data and labels

Generate 2,400 independent pseudonymous account groups with seed `20261204`; assign 25% of groups to account-takeover scenarios before generating events. Choose positive scenario types with probabilities 70% takeover after six rapid failures, 20% takeover after four failures, and 10% valid-credential takeover with no prior failure. Choose benign scenario types with probabilities 65% ordinary success, 25% one-to-three user-error retries then success, 9% four-to-five failures without success, and 1% seven rapid failures without success. The label marks only the scenario's predeclared takeover-onset event. Labels are set before model/rule evaluation and are never computed from either method. Scenario IDs and group IDs are not model inputs.

Assign whole groups by `int.from_bytes(SHA256(UTF-8("PT-LOGIN-RATE-001-v2-synthetic-split:" + group_id)).digest()[:8], "big") % 10000`: 0–6999 train, 7000–8499 validation, 8500–9999 test. Use every generated group; preserve event time order. Place groups in nonoverlapping ten-minute time slots. Keep the sealed test JSONL and its membership manifest outside the repository. Require at least 30 positive and 100 benign groups in both validation and test; otherwise hold confirmatory scoring.

## Frozen methods and evaluation

Use the same event contract, six-feature causal five-minute projection, fixed `PT-LOGIN-RATE-001` rule (10 prior failed attempts in 300 seconds), and validation-only cutoff selection in [protocol v1](login-abuse-ml-protocol.md). Fit `StandardScaler` on train only, then logistic regression with `C=1`, `class_weight="balanced"`, `solver="liblinear"`, `max_iter=1000`, and `random_state=17`. Keep its metrics, bootstrap method, and pilot targets from protocol v1. The model does not use the current event outcome, label, scenario ID, subject key, future events, or rule decision. Unknown outcomes receive no score and do not update state. All source rows are synthetic and all results are controlled lab evidence only.

The first frozen final result is retained. The public RBA cohort remains an underpowered, unscored audit result; this synthetic result does not replace or generalize it.
