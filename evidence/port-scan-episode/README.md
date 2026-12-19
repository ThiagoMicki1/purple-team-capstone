# Port-scan episode evidence — DOROTHEA v1

This index records the DOROTHEA D1/D2 audit, predeclared freeze, and one-shot D2 result. D2 was unopened at freeze; its official hash was verified before its rows were scored once. See the [audit](../../docs/port-scan-episode-data-audit.md), [protocol](../../docs/port-scan-episode-protocol-v1.md), [results](../../docs/port-scan-episode-results.md), and [runbook](../../docs/port-scan-episode-runbook.md).

- `regressions-pretest.txt`: compilation and seven focused tests passed before freeze.
- `dorothea-v1/pretest-verification.json`: passing code, pipeline, protocol, model, config, and source-snapshot hash checks; D2 rows not read.
- `dorothea-v1/frozen.json`: frozen source, protocol, D1 partitions, model, config, rule, and cutoffs.
- `dorothea-v1/model.joblib`, `config.json`, `validation-results.json`: frozen candidate and development-only results.
- `dorothea-v1/frozen-scoring-source.py`: scoring source whose SHA-256 matches the frozen record.
- `dorothea-v1/final-results.json`, `test-data-audit.json`: one-shot test score, aggregate audit, and frozen screening-gate outcome. The score met four performance/support checks but failed the source-ID overlap gate (2,746 matches); no rescore is allowed.
- `dorothea-v1/test-access-attempted.json` in the external stage records the one-shot access and `scored_once` completion.
- `d2-download-attempt-01.json`: records the initial PowerShell wrapper error, official file hash match, and absence of row access before scoring.
- `dorothea-v1/monitor-followup-not-run.json`: records why no IDS monitor run was eligible or performed.
- D1 raw CSV, D2 raw CSV, split salt, and derived row partitions remain outside the repository under `%LOCALAPPDATA%\CapstonePortScanEpisodeStudy_20261205`.
- The original CIDDS-002 week2 result and its failed window gates remain preserved at `../port-scan-flow/cidds002-v1/final-results.json`. The new DOROTHEA score does not change the ten-category coverage count.
