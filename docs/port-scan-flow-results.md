# Port-scan flow study results — CIDDS-002 v1

**Status:** final week2 score written once; candidate **failed** the predeclared window-level precision and recall gates. Evidence is from a public emulated capture, not live or synthetic traffic. The source audit and frozen protocol are [here](port-scan-flow-data-audit.md) and [here](port-scan-flow-protocol-v1.md).

## Frozen comparison

The study used the same 10-second source-window pipeline for both methods. Training and validation were split by whole `AttackID` episodes and benign source-hour groups from week1; the full week2 capture was held for final scoring. Before reading week2 rows, the protocol, feature/training code, train and validation summaries, logistic model, config, rule, cutoffs, dependencies, source archive hash, and week2 member identity were frozen and verified. The frozen record is `evidence/port-scan-flow/cidds002-v1/frozen.json`; [pretest verification](../evidence/port-scan-flow/cidds002-v1/pretest-verification.json) passed.

| Method | Frozen operating point | Test precision | Scan-window recall | Scan episodes detected | False alerts per benign window | Benign source-hour groups alerted | Time to first alert | Warm p95 |
| --- | --- | ---: | ---: | ---: | ---: | ---: | --- | ---: |
| Logistic model | score ≥ `0.9563262409850759` | 71.78% (70.97–72.58) | 50.31% (49.55–51.06) | 23/23 (100%; 85.69–100) | 0.918% (0.888–0.950) | 465/4,717 (9.86%) | median 20 s; p95 421 s | 0.155 ms |
| Fixed rule | distinct destination ports ≥ `7` | 80.37% (79.33–81.36) | 27.58% (26.91–28.26) | 17/23 (73.91%; 53.53–87.45) | 0.313% (0.295–0.331) | 202/4,717 (4.28%) | median 960 s; p95 9,484 s | 0.0006 ms |

Test support was 17,038 scan windows in 23 `AttackID` episodes and 366,897 benign windows in 4,717 source-hour groups. Intervals are Wilson 95% intervals. No per-tool or per-scan-method recall is reported because the observed CSV label is only the coarse `scan` family.

## Gate result and comparison

The operating points were selected on week1 validation at a shared maximum benign-window alert budget of 1%. The model met the final false-alert and warm-latency gates, but its 71.78% precision and 50.31% scan-window recall missed the 95% precision and 70% recall thresholds. Its 100% episode recall means it emitted at least one alert in every test episode; the predeclared recall gate is window-level, so this does not convert the result to a pass. The fixed rule also missed the precision and window-recall gates.

The model added 22.73 percentage points of window recall and detected six more scan episodes than the rule, with alerts much earlier. It traded away 8.59 percentage points of precision and alerted in more than twice as many benign source-hour groups. The fixed rule is quieter and more precise; the model is more sensitive. Neither method passes the frozen screening gates, so the model was not connected to the IDS or recorder.

## One-shot scoring and reporting diagnosis

`final-results.json` and the external `scored_once` marker were written successfully. The command then exited with a `KeyError` while printing its last summary field: the console requested `benign_episode_groups`, while the metrics schema names this `benign_source_hour_groups`. The traceback is preserved in `final-score-console.txt`; the failure diagnosis is [here](../evidence/port-scan-flow/cidds002-v1/postscore-failure-diagnosis.json). The frozen scorer source matching the recorded hash is preserved as `evidence/port-scan-flow/cidds002-v1/frozen-scoring-source.py`. A one-field reporting correction was applied to the working script after scoring and its six focused regressions passed; it did not alter the model, features, cutoffs, predictions, or saved results. The holdout was not reopened or rescored.

All conclusions are limited to this two-week emulated CIDDS-002 capture with one scanner source. The ten-category coverage count is unchanged. There was no live traffic, IDS integration, gate, or mitigation test for port scanning.
