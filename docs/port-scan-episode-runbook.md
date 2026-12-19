# Port-scan episode study runbook — DOROTHEA v1

This runbook covers the frozen, offline DOROTHEA episode study. The generated partitions, audit record, and post-evaluation test-access record are in the [follow-up archive](../research-data/follow-up-archive/README.md) and can be restored under `%LOCALAPPDATA%\CapstonePortScanEpisodeStudy_20261205`. The DOROTHEA raw source remains available from its linked CC BY 4.0 publisher releases. The test rows and split salt are exposed to private-repository collaborators, so do not rerun them as a confirmatory test. The original CIDDS-002 week2 source and protected login/Juice Shop holdouts remain out of scope.

## Regressions

```powershell
python -B -m py_compile scripts/portscan_episode_study.py tests/test_portscan_episode_study.py
python -B -m unittest tests.test_portscan_episode_study -v
```

The pre-freeze output is `evidence/port-scan-episode/regressions-pretest.txt`. It covers NetFlow v5 time reconstruction, independent labels, raw-ID redaction, source/episode grouping, 60-second duplicate suppression, incident-level metrics, and validation cutoff selection.

## Frozen study inputs

- D1 development file: `%LOCALAPPDATA%\CapstonePortScanEpisodeStudy_20261205\source\netflow_without_sampling_50-50_train.csv`.
- D2 one-shot test file: `%LOCALAPPDATA%\CapstonePortScanEpisodeStudy_20261205\source\netflow_without_sampling_50-50_test.csv`, downloaded only after the frozen/pretest checks pass. Verify the official MD5 in the frozen record.
- Stage: `%LOCALAPPDATA%\CapstonePortScanEpisodeStudy_20261205\study-dorothea-episode-v1`.
- Evidence: `evidence/port-scan-flow/dorothea-v1`.

The D1 preparation and freeze have completed. The pretest record passed; the D2 CSV and rows were not accessed before the freeze. The D2 score is one-shot. Do not rerun `score-test` on this stage. If a failure occurs after `test-access-attempted.json` is written, preserve it and do not retry.

```powershell
$root = Join-Path $env:LOCALAPPDATA 'CapstonePortScanEpisodeStudy_20261205'
$d1 = Join-Path (Join-Path $root 'source') 'netflow_without_sampling_50-50_train.csv'
$d2 = Join-Path (Join-Path $root 'source') 'netflow_without_sampling_50-50_test.csv'
$stage = Join-Path $root 'study-dorothea-episode-v1'
$evidence = 'evidence/port-scan-flow/dorothea-v1'
python -B scripts/portscan_episode_study.py prepare-dev $d1 $stage
python -B scripts/portscan_episode_study.py train-freeze $stage $evidence
# After a passing pretest verification only, download the official D2 file:
Invoke-WebRequest 'https://zenodo.org/records/4106738/files/netflow_without_sampling_50-50_test.csv?download=1' -OutFile $d2
python -B scripts/portscan_episode_study.py score-test $d2 $stage $evidence
```

The command writes a read-started marker before parsing D2. It fails closed if the official file MD5 or frozen identity does not match. After scoring, its `scored_once` marker prevents repeat access. Do not tune or refreeze from D2.

## Final D2 disposition

The exact D2 file passed its official MD5 check and was scored once. The preserved result is `evidence/port-scan-flow/dorothea-v1/final-results.json`. The model met recall, false-incident-rate, support, and latency gates and beat the rule on timely episode recall, but the frozen source-separation check found 2,746 HMAC source IDs shared with D1. The published paper describes distinct D1/D2 address spaces; this discrepancy is unresolved. Do not reopen D2, change the freeze, or rescore. See [the follow-up results](port-scan-episode-results.md).

The monitor-only condition is false because the overall frozen model gate failed. `monitor-followup-not-run.json` records this disposition. No monitor or gate run occurred, and the coverage count remains unchanged. The original [CIDDS-002 v1 result](port-scan-flow-results.md) is preserved and still fails its original window-level precision and recall gates.

## Monitor-only condition

Run a real frozen-model alert and duplicate-suppression check only if `final-results.json` reports both `model_pass=true` and `monitor_followup_eligible=true`. The monitor exercise must use an inert numeric D2 flow summary, keep the model in monitor-only mode, verify duplicate handling, and tear down its isolated IDS. Do not scan, generate traffic, replay packets, or activate a gate. If either condition is false, leave the model offline and record why no monitor run occurred.
