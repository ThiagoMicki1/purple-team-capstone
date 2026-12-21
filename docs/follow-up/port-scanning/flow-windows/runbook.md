# Port-scan flow study runbook — CIDDS-002

The study uses the official CIDDS-002 flow archive staged outside the repository at `%LOCALAPPDATA%\CapstonePortScanStudy\source\CIDDS-002.zip`. The one-shot week2 test for `study-cidds002-v1-final` has been consumed. Do not run its `score-test` command again. The raw archive, split salt, and derived partitions remain outside the repository; derived rows contain only numeric summaries and HMAC group digests.

## Regressions

```powershell
python -B -m py_compile scripts/portscan_flow_study.py tests/test_portscan_flow_study.py
python -B -m unittest tests.test_portscan_flow_study -v
```

Six focused checks cover label separation, no raw-ID/port export, ambiguous window exclusion, private-source scoping, group separation, cutoff selection, and grouped reporting metrics. Recorded output: `evidence/port-scan-flow/cidds002-v1/postscore-regressions.txt`.

## Study commands

The actual run used a fresh external staging folder and an evidence path that did not exist. These commands document the frozen sequence; the final `score-test` step must be run once only on a fresh authorized study path.

```powershell
$archive = "$env:LOCALAPPDATA\CapstonePortScanStudy\source\CIDDS-002.zip"
$stage = "$env:LOCALAPPDATA\CapstonePortScanStudy\study-cidds002-v1-final"
$evidence = "evidence/port-scan-flow/cidds002-v1"
python -B scripts/portscan_flow_study.py prepare-dev $archive $stage
python -B scripts/portscan_flow_study.py train-freeze $archive $stage $evidence
```

Before final scoring, verify `frozen.json` digests, `pretest-verification.json`, group overlap, protocol hash, and absence of `test-access-attempted.json`. Then, once only:

```powershell
python -B scripts/portscan_flow_study.py score-test $archive $stage $evidence
```

The command writes its access marker before opening week2. If it fails after that point, preserve the error and result files; do not repeat the score on that path. The historical `cidds002-v1-final` test already completed, and only the post-score console summary raised a `KeyError`; saved metrics are the final one-shot result.

## Operating scope

- Labels use source `attacker/scan` rows as positives and `normal` rows as benign; victim and ambiguous windows are excluded.
- Features are aggregate source-host windows. IPs, port values, exact times, labels, descriptions, and episode IDs do not enter the model or derived rows.
- Rule and model thresholds are selected on validation with the same ≤1% benign-window alert budget. Both methods and cutoffs are stored in `config.json` and `frozen.json` before test access.
- The model failed the precision and window-recall gates. Do not connect this candidate to the IDS, recorder, or any gate. A new confirmatory result requires a new source/protocol/holdout; this scored week2 capture is not reusable.
