# Phase 3 classifier validation

The shared classifier had the highest validation macro F1 and is the frozen candidate. Both learned organizations met all validation quality and runtime targets for both families. The grouped intervals include zero for the F1 differences, so validation alone does not establish that the shared model generalizes better.

| Candidate | Family | TP / FP / FN / TN | Precision | Recall | F1 | Benign FPR |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Class-prior baseline | SQLi | 474 / 1,934 / 0 / 0 | 19.68% | 100.00% | 0.3289 | 100.00% |
| Class-prior baseline | XSS | 388 / 2,020 / 0 / 0 | 16.11% | 100.00% | 0.2775 | 100.00% |
| Separate | SQLi | 471 / 8 / 3 / 1,926 | 98.33% | 99.37% | 0.9885 | 0.065% |
| Separate | XSS | 386 / 0 / 2 / 2,020 | 100.00% | 99.48% | 0.9974 | 0.000% |
| Shared | SQLi | 471 / 3 / 3 / 1,931 | 99.37% | 99.37% | 0.9937 | 0.065% |
| Shared | XSS | 387 / 0 / 1 / 2,020 | 100.00% | 99.74% | 0.9987 | 0.000% |

The shared SQLi false positives were one of 1,546 benign rows and two of 388 XSS rows. The separate SQLi false positives were one benign row and seven XSS rows. Neither XSS classifier produced a false positive in validation. The shared-minus-separate F1 difference was +0.0052 for SQLi (paired 95% interval −0.0010 to +0.0116) and +0.0013 for XSS (0.0000 to +0.0041). The intervals resample groups and keep validation-selected cutoffs fixed. They describe variability on this validation split and do not estimate the effect of repeating model selection on new data. [Machine-readable validation report](../../evidence/phase-3/default/validation-report.json)

| Candidate | Macro F1 | Warm p50 | Warm p95 | Deployed bytes |
| --- | ---: | ---: | ---: | ---: |
| Class-prior baseline | 0.3032 | 0.010 ms | 0.016 ms | 622 |
| Separate | 0.9929 | 0.578 ms | 0.998 ms | 1,079,478 |
| Shared | 0.9962 | 1.196 ms | 1.769 ms | 1,396,049 |

The benchmark uses an Intel Core i5-11400H Windows 11 host and one worker limited to one native thread. Each candidate scores the same 1,000 single requests in seed-1729 order after 200 warm-up calls. Each timed call returns both family scores and decisions. Times include UTF-8 input bounding, feature encoding, inference and cutoff checks. The 1,000 inputs span 8–846 bytes with a median of 74 bytes and p95 of 244 bytes. This is the validation input distribution. Bundle size includes the contract, model files and fitted preprocessing, with shared dependencies excluded. [Environment](../../evidence/phase-3/environment.txt) · [Initial run](../../evidence/phase-3/default-run.txt)

## Frozen model and contract

The selection rule chooses the shared model because its validation macro F1 is higher. Frozen version `v1-17914f353edfc958` uses SQLi cutoff `0.20708153611682614` and XSS cutoff `0.23780463217514838`. Both families met the validation pilot and await final evaluation. Both baseline families miss precision and benign FPR and are IDS-only research results. No weighting change was run because both learned organizations met all pilot criteria. [Frozen manifest](../../evidence/phase-3/frozen.json)

The offline contract takes string fields `method`, `target` (path and query) and `body`, capped to 32, 2,048 and 8,192 UTF-8 bytes respectively. It returns the contract and model versions and a score and flag for each family. Flags indicate score cutoff crossings. Use only trusted bundles that match the frozen manifest. The Python loader verifies the declared file hashes before deserializing Joblib objects. This validation does not establish blocking readiness for Juice Shop. The final app evidence currently supports benign FPR and latency only.

## Repeat the Phase 3 build

Use Python 3.12.4 with the versions in [requirements-detector.txt](../../requirements-detector.txt). From the capstone directory, run these commands with the two approved development exports in the locations documented in [AGENTS.md](../../AGENTS.md). Each training run requires a fresh output directory.

```powershell
python -m pip install -r requirements-detector.txt
python -B scripts/train_detectors.py evidence/phase-3/rebuild
python -B scripts/offline_detector.py evidence/phase-3/rebuild/shared
```

The build checks both development input digests before fitting. It writes validation metrics and bootstrap intervals, per-row score arrays without request text, and versioned bundles. The runtime smoke command scores three inert fixtures, including a multibyte input at the byte cap. Rebuilds on the recorded environment reproduce the score and artifact hashes. Wall-clock latency varies by run. [Reproduction and offline checks](../../evidence/phase-3/freeze-check.txt)
