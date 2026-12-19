# Phase 5 selective-lab command ledger

Date: 2026-11-24. Commands ran in isolated local Docker Compose staging. The approved fixture was mounted read-only into the scorer-only helper; it was not sent to Juice Shop, the proxy, or the recorder. The temporary copy has since been deleted. Do not copy any raw fixture values into logs.

## Standard installer and regressions

Run from the disposable checkout root (`standard-install-checkout`) with the local pinned images available:

```powershell
python -B scripts/onboard_compose.py inspect --compose compose.yaml --status prelaunch --ids-profile juice-shop
python -B scripts/onboard_compose.py install --compose compose.yaml --status prelaunch --ids-profile juice-shop --confirm-lab-inputs
python -B scripts/onboard_compose.py install --compose compose.yaml --status prelaunch --ids-profile juice-shop --confirm-lab-inputs
python -B .purple-team/onboard.py check --ids
python -B .purple-team/onboard.py rollback
```

Expected: inspection succeeds; first install adds the managed profile; second install adds zero files; IDS check passes monitor-only; rollback removes the generated files. Actual: PASS, `12`, `0`, `passed=true`, `blocking_enabled=false`, then 12 removed and zero pre-existing managed files retained. Outputs: `installer-inspect.txt`, `installer-install-first.txt`, `installer-install-repeat.txt`, `standard-check-ids.txt`, and `installer-rollback-cleanup.txt`.

The first unit-test run inherited `GIT_CONFIG_*` overrides which broke the test fixture's `git init`. The corrected process-local run removed those overrides from the test child only, then ran:

```powershell
python -B -m unittest discover -s tests -v
```

Expected and actual: PASS, 44/44. Logs: `unit-tests.txt` (initial environment failure) and `unit-tests-git-env-cleared.txt` (corrected rerun).

## Isolated request and gate checks

The test Compose overlay is `phase5-standard-proxy.compose.yaml`; it starts the installed proxy, Juice Shop, IDS, and disposable recorder. It mounts `run_proxy_checks.py`, `run_active_query_only.py`, and `run_monitor_query_only.py` read-only. To repeat, restore the approved fixture to a temporary path, set `$env:PURPLE_PHASE5_FIXTURE` to that path, then run from `standard-install-checkout`:

```powershell
$phase5Evidence = (Resolve-Path ..).Path # adjust to the phase5-selective-lab evidence directory
docker compose -p purple-phase5-onboarding-20261124 -f compose.yaml -f .purple-team/compose.json -f .purple-team/compose.ids.json -f "$phase5Evidence/phase5-standard-proxy.compose.yaml" run --rm --no-deps -T --entrypoint python phase5-checks -B /staging/run_active_query_only.py
docker compose -p purple-phase5-onboarding-20261124 -f compose.yaml -f .purple-team/compose.json -f .purple-team/compose.ids.json -f "$phase5Evidence/phase5-standard-proxy.compose.yaml" run --rm --no-deps -T --entrypoint python phase5-checks -B /staging/run_proxy_checks.py profiles
docker compose -p purple-phase5-onboarding-20261124 -f compose.yaml -f .purple-team/compose.json -f .purple-team/compose.ids.json -f "$phase5Evidence/phase5-standard-proxy.compose.yaml" exec -T detector python -B /protection/ids.py gate monitor PT-SQLI-001
```

For the controlled gate proof, the detector image was explicitly overridden to `purple-team/offline-ids:phase5-sqli-router-gate-20261123` (ID `sha256:55e47c57f2caa3b722db25e3abef15aead7948a7202816046b3c0c4e382363d1`), with router/model directories mounted read-only as in the overlay. Enforcement was enabled only by `PURPLE_TEAM_SQLI_LAB_GATE_ENABLED=1` for the lab process and finding `PT-SQLI-001`; the default remained off. The request helper uses the approved offline fixture to create the inert request and records only the fixture hash/length, selected model, score, threshold, request ID, HTTP status, and recorder count.

Expected active result: real above-threshold model decision, HTTP 403, zero recorder calls, source `offline_model`, redacted incident. Actual: PASS, model B score `0.882592759733467`, threshold `0.35786529154200997`, HTTP 403, zero calls. Logs: `active-real-model-query-only.json` and `active-block-incident-evidence.json`.

Expected monitor result after `gate monitor PT-SQLI-001` and `PURPLE_TEAM_SQLI_LAB_GATE_ENABLED=0`: same model decision, HTTP 200, one recorder call, redacted monitor incident. Actual: PASS with the same score and threshold; incident reason `offline_model_monitoring`. Logs: `monitor-positive-query-only-final.json`, `monitor-positive-incident-final.json`, and `gate-status-monitor-final.json`.

Benign and scope profiles ran with the same test helper in both modes. Expected: all controls forward and unsupported/no-score cases do not become SQLi blocks. Actual: 15/15 HTTP 200 in each mode; the ordinary `/search` request reached Juice Shop and recorder cases reached the recorder. Logs: `profiles-sqli-active-gate-image.json` and `profiles-monitor-final.json`.

## Gate lifecycle and cleanup

```powershell
powershell -ExecutionPolicy Bypass -File scripts/verify_gate.ps1 -Approval owner-approved-phase-4-lab -EvidenceDirectory evidence/original-workflow/ten-category-phase-5/phase5-xss-precision-20261124/gate-lifecycle-final
docker compose -p purple-phase5-onboarding-20261124 -f compose.yaml -f .purple-team/compose.json -f .purple-team/compose.ids.json -f "$phase5Evidence/phase5-standard-proxy.compose.yaml" down --volumes --remove-orphans
python -B .purple-team/onboard.py rollback
```

The gate lifecycle command is reused evidence, not a new run against this image. It passed 40 lifecycle records and covered trusted-fix/revision validation, finding-specific retirement, and rollback. This run's cleanup removed the Compose containers, network, and volumes (zero remained), rolled back 12 generated installer files (zero pre-existing files retained), and removed the temporary fixture. `git status --short` in the scratch checkout was empty. The inert evidence checkout remains because automatic review rejected recursive deletion; its remaining files are `.git`, `compose.yaml`, and `juice-shop-profile-inputs.json`. Evidence: `cleanup-verification.json`, `compose-down-cleanup.txt`, and `installer-rollback-cleanup.txt`.

## Important limitation

The standard combined image was also run with the active SQLi finding. It scored the same model B fixture but forwarded it. Its packaged `/protection/demo.py` returns monitor-only for `offline_model` and lacks the approved lab gate guard. The passing 403 is therefore proof of the controlled gate-capable image and lab proxy path only, not proof that the standard install image enforces. The exact minimal source change still awaiting approval is to copy `lab/protection/demo.py` into `lab/Detector.JuiceShop.Dockerfile`, then build a new immutable detector image and repeat the standard-install proof. The existing portable bundle's pinned image ID must not be overwritten.
