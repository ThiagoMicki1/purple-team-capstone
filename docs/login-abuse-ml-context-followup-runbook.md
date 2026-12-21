# PT-LOGIN-RATE-001 context follow-up runbook

This procedure reproduces the controlled offline comparison using a **new** cohort. It does not reopen the preserved prior holdouts or reuse the sealed follow-up test. The test seed is created by the OS CSPRNG, stored outside the workspace, and never needs to be opened by the operator.

## Requirements and inputs

- Python environment matching [requirements-detector.lock](../requirements-detector.lock).
- Windows PowerShell and a writable `%LOCALAPPDATA%` directory.
- The frozen [protocol](login-abuse-ml-context-protocol.md) and the code listed in the final freeze manifest.
- The fixture has no trusted device-recognition telemetry. The generator supplies only the explicitly labeled offline synthetic categorical signal.

## Fresh run

Run from the capstone directory. Choose new, empty paths for each fresh run; the generator and trainer refuse to overwrite their outputs.

```powershell
$run = 'context-rerun-01'
$stage = Join-Path $env:LOCALAPPDATA "CapstoneLoginAbuse-$run"
$evidence = Join-Path $PWD "evidence/login-abuse-ml/$run"
New-Item -ItemType Directory -Path $evidence | Out-Null

python -m unittest discover -s tests -p 'test_login_abuse_context.py' -v *> (Join-Path $evidence 'regression-tests.txt')
if ($LASTEXITCODE -ne 0) { throw 'Context regression checks failed' }

python scripts/prepare_login_abuse_context_synthetic.py $stage |
    Set-Content -Encoding utf8 (Join-Path $evidence 'cohort-preparation.json')
if ($LASTEXITCODE -ne 0) { throw 'Cohort generation failed' }

python scripts/train_login_abuse_context.py $stage $evidence
if ($LASTEXITCODE -ne 0) { throw 'Training or freeze failed' }

python scripts/evaluate_login_abuse_context.py $stage $evidence
if ($LASTEXITCODE -ne 0) { throw 'Freeze verification or final scoring failed' }
```

The generator prints development scenario counts and aggregate split support/digests only. Before freeze, do not inspect the test scenario map or test rows. The trainer reads only `train-inputs.jsonl` and `validation-inputs.jsonl`, plus aggregate manifests. The evaluator verifies code, models, preprocessing, cutoffs, dependencies and input digests, then writes `freeze-check.txt` before it opens the test JSONL or scenario map. It never reads the seed file.

## Interpret and handle the result

Read `final-results.json` and `model-config.json` only after evaluation completes. Use the frozen thresholds for the model-versus-rule table. Report event false alerts and benign-account false alerts separately, and render scenario recall as not applicable when that scenario has no positive examples. The code's shared metric helper emits `0.0` for zero-positive scenario recall; do not interpret that convention as measured performance.

The conditional IDS demonstration requires the context model to pass all frozen lab gates: at least 70% onset recall, no more than 1% benign-event false alerts, required test support, convergence, warm p95 no more than 20 ms, and greater test recall than the context early-warning rule. If any gate fails, retain the results, leave the model out of IDS, do not create a model incident, and do not change the coverage count.

Any threshold or model change informed by a final result needs a revised protocol and a genuinely fresh cohort with a new test seed. Do not rescore the current sealed follow-up test. Keep the existing rate limiter as the enforcement control throughout.
