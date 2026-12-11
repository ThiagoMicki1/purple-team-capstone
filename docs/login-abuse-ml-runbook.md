# PT-LOGIN-RATE-001 operator runbook

## Current disposition

The public RBA cohort is underpowered. Synthetic v2 is preserved as nonconfirmatory. Synthetic v3 passed the support gate and was evaluated after its freeze check, but its 68.97% test recall missed the 70% target. Keep the existing rate limiter as the active control; do not load the ML candidate into the IDS. See the [results](login-abuse-ml-results.md), [data audit](../evidence/login-abuse-ml/data-audit.md), [freeze check](../evidence/login-abuse-ml/freeze-check.txt), and [final results JSON](../evidence/login-abuse-ml/final-results.json).

## Regressions

From the workspace root:

```powershell
python -m py_compile scripts/prepare_login_abuse_synthetic_v3.py scripts/login_abuse_benchmark.py scripts/train_login_abuse.py scripts/evaluate_login_abuse.py tests/test_login_abuse_ml.py
python -B -m unittest tests.test_phase2_app_events tests.test_login_abuse_ml -v
```

The recorded run passed 12 tests; see `evidence/login-abuse-ml/regression-tests-20261204.txt`.

## Reproducing the scored run

The preserved external stage is `Join-Path $env:LOCALAPPDATA 'CapstoneLoginAbuse-PT-LOGIN-RATE-001-20261204\synthetic-v3-random-test-seed'`. It contains the named train, validation and test inputs, the test scenario map, and a random test-generation seed. Never print, open, or copy the seed into source, logs, development inputs or the repository. The first final result is retained; the evaluator refuses to overwrite it.

The recorded commands used this stage path:

```powershell
$stage = Join-Path $env:LOCALAPPDATA 'CapstoneLoginAbuse-PT-LOGIN-RATE-001-20261204\synthetic-v3-random-test-seed'
# Historical commands only; the preserved stage and evidence already exist.
python -B scripts/prepare_login_abuse_synthetic_v3.py $stage
python -B scripts/train_login_abuse.py $stage evidence/login-abuse-ml
python -B scripts/evaluate_login_abuse.py $stage evidence/login-abuse-ml
```

For a new attempt, set `$stage` to a new external path and use a separate evidence directory. The preserved stage already exists and must not be overwritten. Use a fresh test seed and freeze all methods before evaluation. Any tuning or revised performance claim now requires owner review, a revised protocol, and a fresh test; do not tune from the v3 final result or rescore its test partition.

## Runtime disposition

The v3 model failed recall acceptance and is not loaded into the IDS. No model-driven incident, duplicate-suppression, app-handoff, or detector-outage verification was run for it. The existing application rate limiter remains unchanged; its prior redacted checks are linked in the [results report](login-abuse-ml-results.md). All results here are controlled synthetic lab evidence and make no production accuracy claim.
