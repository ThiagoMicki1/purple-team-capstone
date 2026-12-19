# PT-LOGIN-RATE-001 ML evidence

## Audit and protocols

- [Public and synthetic data audit](data-audit.md)
- [v1 public cohort protocol](../../docs/login-abuse-ml-protocol.md)
- [v2 fixed-seed synthetic protocol](../../docs/login-abuse-ml-protocol-v2-synthetic.md) — preserved; its cohort is nonconfirmatory
- [v3 random-test-seed protocol](../../docs/login-abuse-ml-protocol-v3-synthetic.md)
- [v2 synthetic integrity note](synthetic-test-integrity-note.md)

## Frozen candidate and results

- [Model artifact](login_abuse_model.joblib)
- [Model configuration and validation metrics](model-config.json)
- [Validation results](validation-results.json)
- [Frozen hashes and method configuration](frozen-manifest.json)
- [Freeze verification before test access](freeze-check.txt)
- [One final test result](final-results.json)
- [Regression output](regression-tests-20261204.txt)
- [Local documentation-link check](doc-link-check.txt)

## Operator package

- [Results and model-versus-rule tables](../../docs/login-abuse-ml-results.md)
- [Runbook](../../docs/login-abuse-ml-runbook.md)
- [Demo guide](../../docs/login-abuse-ml-demo.md)

The raw public archive and all train, validation and test inputs remain outside the repository. The fresh v3 test seed is also outside the repository. Every ML result is controlled synthetic lab evidence; the test recall missed the predeclared target, so the candidate is not integrated and the coverage count did not change.

## Trusted-context follow-up

- [Follow-up protocol](../../docs/login-abuse-ml-context-protocol.md)
- [Results and per-scenario tables](../../docs/login-abuse-ml-context-followup-results.md)
- [Runbook](../../docs/login-abuse-ml-context-followup-runbook.md)
- [Conditional demo disposition](../../docs/login-abuse-ml-context-followup-demo.md)
- [Attempt 02 frozen models, validation, pre-test verification and final result](context-followup-attempt-02/)
- [Eight context regression checks](context-followup-attempt-02/regression-tests.txt)
- [Cohort aggregate and fresh test digest](context-followup-attempt-02/cohort-preparation.json)
- [Attempt 01 pretest verification failure](context-followup/freeze-verification-attempt-01.json)

The follow-up's recognized-device value is synthetic; it is not app telemetry. Its train, validation and test inputs, scenario map, salt and CSPRNG seed remain outside the repository in a dedicated LocalAppData directory; the workspace contains aggregate test support and digests only. The context model reached 60.64% recall and failed the 70% gate, so it was not connected to IDS. The original v3 model and 68.97% result remain preserved. The coverage count remains unchanged.
