# Port-scan flow evidence index — CIDDS-002 v1

Status: the offline public emulated-capture evaluation completed once. The model failed the recorded precision and window-recall thresholds. The data source, label audit, and predeclared protocol are linked from [the data audit](../../docs/port-scan-flow-data-audit.md), [protocol](../../docs/port-scan-flow-protocol-v1.md), [results](../../docs/port-scan-flow-results.md), and [runbook](../../docs/port-scan-flow-runbook.md).

- `development-preparation-attempt-01.json`: preserved week1-only preparation; test member unopened.
- `regressions-pretest.txt`: compile and six focused regressions before freeze/test.
- `cidds002-v1/pretest-verification.json`: passing code/model/config/data/protocol hash checks; test member unopened.
- `cidds002-v1/frozen.json`, `config.json`, `model.joblib`: frozen artifacts and exact cutoffs.
- `cidds002-v1/validation-results.json`: train/validation-only method comparison.
- `cidds002-v1/final-results.json`, `test-data-audit.json`: one-shot week2 results and aggregate data audit.
- `cidds002-v1/test-access-attempted.json` exists only in external `%LOCALAPPDATA%\CapstonePortScanStudy\study-cidds002-v1-final` and records `scored_once`.
- `cidds002-v1/final-score-console.txt`: preserves the post-score `KeyError` in the console summary. All final metrics had already been written.
- `cidds002-v1/postscore-failure-diagnosis.json`: explains the output-field mismatch and confirms no rescore.
- `cidds002-v1/frozen-scoring-source.py`: source snapshot whose SHA-256 matches `frozen.json`.
- `cidds002-v1/postscore-regressions.txt`: six focused regressions and compilation after the reporting-only field correction.

Raw source rows and split salt stay outside the repository. No raw network identifiers, packet captures, or traffic payloads are stored in this evidence folder. The study does not add to the ten-category coverage count and has no live IDS or enforcement evidence.

- cidds002-v1/postscore-reporting-patch.json: records the reporting-only source correction after the one-shot test, the preserved frozen scoring-source hash, and that no scoring rerun occurred.

## DOROTHEA episode-level follow-up

The later public DOROTHEA follow-up has its own [data audit](../../docs/port-scan-episode-data-audit.md), [frozen protocol](../../docs/port-scan-episode-protocol-v1.md), [results](../../docs/port-scan-episode-results.md), [runbook](../../docs/port-scan-episode-runbook.md), and [evidence index](../port-scan-episode/README.md). Its one-shot model score met performance thresholds and outperformed the fixed rule on episode recall, but the frozen source-separation check found 2,746 matching HMAC source IDs. No monitor integration was eligible or run; coverage is unchanged. The original CIDDS-002 result above remains unchanged and failed its window-level gates.

