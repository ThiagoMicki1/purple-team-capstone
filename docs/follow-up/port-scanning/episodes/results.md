# Port-scan episode follow-up results — DOROTHEA v1

**Status:** final D2 score completed once. The detector met the episode recall, false-incident-rate, support, and warm-latency thresholds, and beat the rule on timely episode recall. The frozen source-separation check failed: 2,746 HMAC source IDs matched development IDs. Therefore `model_pass=false`, monitor follow-up was not eligible, no monitor was run, and coverage is unchanged. The original CIDDS-002 result remains unchanged.

## Data and freeze

DOROTHEA D1 and D2 are public NetFlow v5 captures released under CC BY 4.0 ([D1 record](https://zenodo.org/records/4106730), [D2 record](https://zenodo.org/records/4106738)). The source paper describes generated benign web, SMTP, and SSH traffic; emulated port scans; and separate D1/D2 network address spaces. D2's slow scans have 5–10 seconds between requests. The source has appeared in prior research, so this is fresh to Capstone but not a secret benchmark ([source paper](https://www.mdpi.com/1424-8220/20/24/7294)). Service-discovery and authorized-inventory benign controls are not documented.

The D1 audit and frozen protocol are [here](data-audit.md) and [here](evaluation-protocol-v1.md). Train and validation were separated by source groups (4,243 train and 1,819 validation; zero overlap). The model, feature/scoring source, reused pipeline, fixed rule, validation cutoffs, config, and protocol hashes were verified before D2 rows were read. The official D2 MD5 matched `6c549b5b6d2b897adc984d62bbbc8a55`; its scored-file SHA-256 is `714688523724ffdf25bb3ceddeac7ad8034fc1fd1ef754f28b3cca3bfef1f9ce`.

Frozen operating points: logistic probability cutoff `1.0`; fixed rule `distinct_destination_ports_capped_1024 >= 1024`. Both used the same causal 10-second source windows, episode grouping, and 60-second source-level incident deduplication. The one-shot marker is `scored_once`; do not rerun or reopen the D2 CSV.

## Episode-level comparison

| Method | Scan episodes detected / support | On-time at 60 s | 95% Wilson interval | Missed episodes | False incidents / benign source-hour groups | 95% Poisson interval | First incident among detected episodes | Warm p95 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- | ---: |
| Logistic model | 465 / 504 | 92.26% | 89.60–94.29% | 39 | 1 / 20,401 = 0.0000490 | 0.00000124–0.0002731 | median 30 s; p95 30 s | 0.2868 ms |
| Fixed rule | 187 / 504 | 37.10% | 33.00–41.40% | 317 | 0 / 20,401 = 0 | 0–0.0001808 | median 30 s; p95 30 s | 0.0011 ms |

The model detected 465/465 episodes it alerted on within 60 seconds; it missed 39. The rule detected 187/187 alerted episodes within 60 seconds; it missed 317. The model improved on-time episode recall by 55.16 percentage points at this frozen operating point. Episode disagreements were: both 187, model only 278, rule only 0, neither 39 (504 total). The model emitted 26 duplicate-suppressed decisions; the rule emitted none.

## Window metrics and original CIDDS-002 result

The new episode criteria apply only to DOROTHEA. This table keeps the original CIDDS-002 window-level gates separate and reports the new capture's window metrics for context; the old gates are not retroactively applied to DOROTHEA.

| Study / method | Window precision (95% interval) | Scan-window recall (95% interval) | False alerts per benign window | Episode result | First alert (median / p95) | Warm p95 |
| --- | ---: | ---: | ---: | --- | --- | ---: |
| CIDDS-002 original — logistic | 71.78% (70.97–72.58) | 50.31% (49.55–51.06) | 0.918% | 23/23 episodes detected | 20 s / 421 s | 0.155 ms |
| CIDDS-002 original — rule | 80.37% (79.33–81.36) | 27.58% (26.91–28.26) | 0.313% | 17/23 episodes detected | 960 s / 9,484 s | 0.0006 ms |
| DOROTHEA follow-up — logistic | 99.80% (98.89–99.97) | 4.62% (4.25–5.03) | 0.00077% | 465/504 on time | 30 s / 30 s | 0.2868 ms |
| DOROTHEA follow-up — rule | 100.00% (97.99–100.00) | 1.71% (1.49–1.97) | 0% | 187/504 on time | 30 s / 30 s | 0.0011 ms |

The CIDDS-002 test had 17,038 scan windows in 23 episodes and 366,897 benign windows in 4,717 benign source-hour groups. Its predeclared window gates were at least 95% precision and 70% scan-window recall; both methods failed both gates. See the preserved [original result](../flow-windows/results.md) and [original final JSON](../../../../evidence/port-scan-flow/cidds002-v1/final-results.json).

DOROTHEA D2 contained 1,160,976 CSV rows (600,767 label-0 and 560,209 label-1), 10,920 scan windows in 504 episode proxies across 255 scan-source groups, and 129,833 benign windows in 20,401 source-hour groups. The model's scan-window confusion counts were TP 505 / FN 10,415; the rule's were TP 187 / FN 10,733. Paired window outcomes were: both alert 187, model only 319, rule only 0, neither 140,247. D2's benign traffic is generated web, email, and SSH; the single model false incident cannot be assigned to a subtype from the published binary label.

## Frozen-gate failure and disposition

The frozen source-separation check compared HMACs of source-address strings made with the same per-study salt. D2 produced 2,746 source IDs also present in D1 train/validation, so the frozen `no_train_or_validation_source_overlap` check is false. The published paper describes distinct D1 and D2 address spaces, making this an unresolved discrepancy. No raw D2 rows will be reopened after the one-shot score to diagnose it, and no post-score adjustment or rescore is permitted. The overlap gate remains failed in `final-results.json`; it is not treated as a pass based on the paper description alone.

| Frozen screen | Result |
| --- | --- |
| At least 30 test scan episodes and 1,000 benign source-hour groups | Pass: 504 and 20,401 |
| On-time episode recall at least 70% | Pass: 92.26% |
| False incidents at most 0.01 per benign source-hour group | Pass: 0.0000490 |
| Warm scorer p95 at most 20 ms | Pass: 0.2868 ms |
| No source-ID overlap with development | **Fail: 2,746** |
| Overall frozen model gate | **Fail** |
| Useful advantage over the fixed rule | Pass: +55.16 percentage points on-time episode recall |
| Monitor follow-up | **Not eligible; not run** |

The one-shot monitor disposition is recorded in [monitor-followup-not-run.json](../../../../evidence/port-scan-flow/dorothea-v1/monitor-followup-not-run.json). No IDS alert, scan, generated traffic, packet replay, gate, or enforcement was tested. The ten-category coverage count remains unchanged.

## Focused regressions

Before the freeze, Python compilation and all seven focused regressions passed. They cover flow-time reconstruction, label/feature redaction, source and episode grouping, idle-gap episode creation, duplicate suppression, incident metrics, and validation cutoff selection. The preserved output is [regressions-pretest.txt](../../../../evidence/port-scan-episode/regressions-pretest.txt). No scoring code or frozen artifact was changed after the test.

## Limits

This is offline evidence from a public, previously published, emulated capture. The attack labels are generated and binary; the study cannot identify scanner tool, inventory intent, or benign subtype. A single source-ID overlap gate failed, so the strong episode score is not confirmatory under the frozen protocol and did not trigger monitor integration. No production, live-network, IDS, or enforcement claim is supported.
