# Purple Team capstone final evidence

The frozen shared detector led on public-test macro F1 (0.9949 versus 0.9916 for the separate pair). The separate pair scored faster and used a smaller bundle. Both learned candidates met every measurable pilot target. The results support a comparison on this public dataset and normal-use measurements on the pinned reference app.

## Public unseen-group test

The test has 2,407 rows. Support is 1,546 benign rows in 1,351 groups, 473 SQLi rows in 473 groups, and 388 XSS rows in 385 groups. Benign FPR uses all 1,546 benign rows as the denominator. An other-family misclassification counts toward the confusion matrix and precision but uses the separate count shown below.

| Candidate | Family | TP / FP / FN / TN | Precision | Recall | F1 | Benign FP | Other-family FP |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Class prior | SQLi | 473 / 1,934 / 0 / 0 | 19.65% | 100.00% | 0.3285 | 1,546 | 388 |
| Class prior | XSS | 388 / 2,019 / 0 / 0 | 16.12% | 100.00% | 0.2776 | 1,546 | 473 |
| Separate | SQLi | 469 / 7 / 4 / 1,927 | 98.53% | 99.15% | 0.9884 | 1 | 6 |
| Separate | XSS | 384 / 0 / 4 / 2,019 | 100.00% | 98.97% | 0.9948 | 0 | 0 |
| Shared | SQLi | 469 / 2 / 4 / 1,932 | 99.58% | 99.15% | 0.9936 | 0 | 2 |
| Shared | XSS | 386 / 1 / 2 / 2,018 | 99.74% | 99.48% | 0.9961 | 0 | 1 |

The separate SQLi benign FPR was 0.065%. The other learned rows recorded 0%. The class-prior benign FPR was 100% for both families. The grouped paired bootstrap used 2,000 draws. The shared-minus-separate F1 difference was +0.0052 for SQLi (95% interval +0.0011 to +0.0102) and +0.0013 for XSS (−0.0027 to +0.0055). The XSS interval includes zero. This estimates uncertainty for the frozen pair on this dataset's groups. [Machine-readable report with full intervals and denominators](../evidence/phase-6/final-metrics.json)

## Reference-app holdout and runtime

The pinned Juice Shop capture has 120 benign requests across five flows and 24 sessions. Both learned candidates had zero false alerts for each family. The class-prior baseline flagged all 120 requests for each family. A zero-event grouped bootstrap reflects the observed sample and cannot bound false alerts on unseen types of benign traffic. Precision, recall and F1 for positive Juice Shop traffic are unavailable. Blocking readiness on Juice Shop remains unestablished.

| Candidate | Clean validation p50 / p95 | Public test p50 / p95 | Juice Shop p50 / p95 | Bundle bytes |
| --- | ---: | ---: | ---: | ---: |
| Class prior | 0.008 / 0.010 ms | 0.009 / 0.020 ms | 0.008 / 0.014 ms | 622 |
| Separate | 0.460 / 0.775 ms | 0.503 / 0.932 ms | 0.386 / 0.603 ms | 1,079,478 |
| Shared | 1.030 / 1.536 ms | 0.935 / 1.353 ms | 0.780 / 1.087 ms | 1,396,049 |

The Windows 11 Intel i5-11400H host used Python 3.12.4, one worker, and one native thread per library. Each validation and public benchmark uses 200 warm-up and 1,000 timed single-request calls that include feature extraction and both family scores. The app benchmark uses 200 development warm-up calls followed by one timed call per app request. The bundle size includes model files, contract and fitted preprocessing. All candidates met the 20 ms p95 and 50 MiB size limits. The class prior remains IDS-only because it missed precision and benign FPR. Both learned candidates met the measurable pilots, and the included demo uses the frozen model in monitoring mode. [Clean benchmark](../evidence/phase-6/rebuilt-validation.json) · [Evaluation transcript](../evidence/phase-6/evaluation-run.txt)

## Reproducibility and evidence index

| Evidence | Result and location |
| --- | --- |
| Evaluated revision | Clean clone of `9fa3ecb1740d55ae2101fab51d7bf13ab397338e`. [Clone verification](../evidence/phase-6/clean-clone-retry.txt) |
| Data provenance and seal | Mendeley v2 baseline (CC BY 4.0, DOI `10.17632/zhzd5j9ffy.2`) and the pinned benign reference-app capture. Verified SHA-256 before scoring. At evaluation time, the inputs were in local staging. After Phase 6, the owner authorized their archival in [the private Phase 2 archive](../research-data/phase2-staging-post-evaluation/README.md). [Dataset audit](dataset-audit.md) · [Seal and release log](../progress.md) |
| Frozen artifacts | Shared `v1-17914f353edfc958` with validation-selected SQLi and XSS thresholds. Separate and baseline candidates also preserved. [Manifest and digests](../evidence/phase-3/frozen.json) |
| Clean Compose checks | Both defensive fixtures, five ordinary routes, and 14 state assertions passed. The proxy demo replayed 24 simulated decisions, two offline-model checks, actual recovery and state persistence. [Runner transcript](../evidence/phase-6/clean-lab-command.txt) · [Defensive report](../evidence/phase-6/clean-lab/defensive.json) · [Protection matrix](../evidence/phase-6/clean-lab/exercise.json) · [Post-restart state](../evidence/phase-6/clean-lab/verify-restarted.json) |
| Hosted push and PR | Both runs completed successfully using the pinned defensive workflow. The draft PR adds a documentation-only change to exercise the trigger. [Push run](https://github.com/ThiagoMicki1/purple-team-capstone/actions/runs/44224463057) · [PR run](https://github.com/ThiagoMicki1/purple-team-capstone/actions/runs/44224537848) · [Verification PR](https://github.com/ThiagoMicki1/purple-team-capstone/pull/1) |
| Operator commands | [Clean-run instructions](../README.md) · [Defensive checks and patch evidence](defensive-checks.md) · [Incident response and demo](protection-demo.md) |

The public dataset labels describe request families. The independent fixture checks verify defensive invariants and the incident matrix demonstrates simulated policy outcomes. The single proxy remains an availability dependency. No separate advisor rubric or second-person cold-run requirement was supplied.
