# Capstone expansion operator guide

This guide covers the local Express and Django secure-CI fixtures and the SBOM monitor. It records verified identities, completed work, and research limitations.

## Current state

- Express onboarding, pinned local CI, and an eligible release passed in `exp-express-20261204-01`. Its exact approved image passed the integrated and manual clean-release trials in separate disposable Compose projects; both independent PT-BAC-001 retests and teardowns passed. See the [cell evidence and timing](../../../../evidence/capstone-expansion/phase-3/express-clean-release-20261204-01/summary.json) and the [approval request](../../../../evidence/capstone-expansion/phase-3/express-stage-approval-request.json).
- The original Django run `django-20261204-02` remains held by Grype. The exact approved Dockerfile patch is applied; updated-source run `django-20261204-09` passed all five local CI checks and release policy. Its exact approved image passed both integrated and manual no-port internal Compose stages, PostgreSQL-backed health, independent PT-BAC-001, and teardown. See the [release verification](../../../../evidence/capstone-expansion/phase-2/django-20261204-09/approved-patch-release-verification.json), [integrated lifecycle](../../../../evidence/capstone-expansion/phase-2/django-20261204-09/staging-run-01/lifecycle-summary.json), and [manual lifecycle](../../../../evidence/capstone-expansion/phase-2/django-20261204-09/manual-stage-run-01/lifecycle-summary.json).
- All 24 comparison cells are complete: four clean-release runtimes, eight expected pre-Compose holds, and 12 full Compose defensive/retest trials. The new manual and integrated cases use the same timing boundary. See the [24-row results table](../../../../evidence/capstone-expansion/results-table.md), [verification](../../../../evidence/capstone-expansion/phase-3/remaining-trials-20261204/matrix-verification.json), and [runner correction](../../../../evidence/capstone-expansion/phase-3/remaining-trials-20261204/trial-runner-correction.json).
- The original Express deployment finding `DEP-c06e147b6f64f7b72639` (`CVE-2025-60876`) is closed in the real-only state after an approved replacement stage, passing health/PT-BAC-001, a fresh real scan with zero matches, and clean teardown. The [original finding ledger](../../../../evidence/capstone-expansion/phase-4/express-20261204-01/real-grype-state-rebuilt-20261204.json), [approved replacement lifecycle](../../../../evidence/capstone-expansion/phase-4/express-node22-scratch-proposal/replacement-lifecycle-summary.json), [replacement PT-BAC-001 retest](../../../../evidence/capstone-expansion/phase-4/express-node22-scratch-proposal/staging-20261204-02/post-stage-retest.json), [fresh Grype scan](../../../../evidence/capstone-expansion/phase-4/express-node22-scratch-proposal/replacement-fresh-real-grype-scan.json), and [closure record](../../../../evidence/capstone-expansion/phase-4/express-node22-scratch-proposal/replacement-finding-closure.json) are linked here. The close command requires independent PT-BAC-001 evidence bound to the same project and image. See also the [monitor package verification](../../../../evidence/capstone-expansion/phase-4/monitor-package-verification-final-20261204.json) and [idempotent closure re-verification](../../../../evidence/capstone-expansion/phase-4/replacement-closure-reverification-20261204-01/verification.json).
- The later `CAPSTONE-SYNTHETIC-20261204-01` advisory remains open in the separate replay snapshot and is not a real advisory or Grype detection. The snapshot retains its original baseline CVE row; it was not used to close or change the real-only state. Replay evidence is [here](../../../../evidence/capstone-expansion/phase-4/later-advisory-replay-20261204-01/result-retry.json).
- The ML-versus-rules comparison is unmeasured. Read the [data-readiness verdict](../../../../evidence/capstone-expansion/phase-5-data-readiness.md) before planning any new evaluation.

## Run the local fixture workflow

From the workspace root in PowerShell, choose a new run ID each time:

```powershell
.\scripts\demo_secure_ci_integration.ps1 -App express -RunId exp-express-YYYYMMDD-NN
.\scripts\demo_secure_ci_integration.ps1 -App django -RunId exp-django-YYYYMMDD-NN
```

Each command copies only the checked-in Compose fixture into a disposable Git repository, runs normal onboarding, records a simulated owner approval for that disposable fixture, installs only the reviewed generated files, confirms idempotent reapply, runs unit/Semgrep/secrets/Compose/required checks, and builds and scans an OCI candidate. The simulation is local fixture evidence; it is not authorization to patch the target fixture or stage an image. Reports are stored under `evidence/secure-ci-integration/demo/<RunId>/` for Express and `evidence/capstone-expansion/phase-2/<RunId>/` for Django. Large OCI archives stay under `%LOCALAPPDATA%\CapstoneSecureCIArtifacts\`.

For the frozen scanner pins, the current Express run used Semgrep 1.173.0, detect-secrets 1.5.0, Syft 1.57.2, and Grype 0.121.3. The completed run is [exp-express-20261204-01](../../../../evidence/secure-ci-integration/demo/exp-express-20261204-01/verification.json). It is eligible. The same exact image was staged and independently retested through both methods; the [preflight and per-method records](../../../../evidence/capstone-expansion/phase-3/express-clean-release-20261204-01/summary.json) show the approved identities and cleanup.

The original Django run is [django-20261204-02](../../../../evidence/capstone-expansion/phase-2/django-20261204-02/verification.json). Its five local checks passed, but Grype reported 3 Critical, 126 High, and 4 Unknown matches, so it was not staged. The owner-approved one-file patch was then applied; updated-source run [django-20261204-09](../../../../evidence/capstone-expansion/phase-2/django-20261204-09/approved-patch-release-verification.json) is eligible with 0 Critical/High/Unknown and exact Dockerfile, archive, and image identity verified. Its integrated and manual stages, independent PostgreSQL-backed health and PT-BAC-001 checks, and zero-resource teardowns are recorded in the [integrated lifecycle](../../../../evidence/capstone-expansion/phase-2/django-20261204-09/staging-run-01/lifecycle-summary.json) and [manual lifecycle](../../../../evidence/capstone-expansion/phase-2/django-20261204-09/manual-stage-run-01/lifecycle-summary.json). Hosted Django Actions were not run.

## Run and verify SBOM monitoring

Register only a release that has a real exact-image approval and a running stage record whose expected and observed manifest, health check, and defensive test all match:

```powershell
python -B scripts/sbom_monitor.py register `
  --release <release-record.json> `
  --approval <promotion-approval.json> `
  --staging <staging-record.json> `
  --sbom <candidate.cdx.json> `
  --output <new-deployment.json>
```

Rescan the stored CycloneDX SBOM with the pinned Grype binary. Use a new output path for every attempt:

```powershell
python -B scripts/sbom_monitor.py scan `
  --deployment <deployment.json> `
  --state <finding-state.json> `
  --output <new-scan.json> `
  --grype evidence/secure-ci-onboarding/phase-4/tools/grype.exe
```

The monitor verifies the registered SBOM hash, Grype version, database validity and freshness, and scan identity. A held or invalid scan does not update finding state. Successful repeated observations use one stable ID per deployment and advisory.

If historical advisory snapshots are unavailable, an explicitly labeled redacted replay may exercise replay handling. It must refer to a component in the registered SBOM and requires `--allow-redacted-replay`. Keep `source: redacted_replay` visible. The replay of CVE-2025-60876 uses an advisory already present in the original scan and proves deduplication only. A separate `CAPSTONE-SYNTHETIC-20261204-01` replay opened and updated its own finding; its corrected advisory-to-alert interval is 0.14 seconds. It is explicitly synthetic, not a real advisory or Grype detection. See [the replay record](../../../../evidence/capstone-expansion/phase-4/later-advisory-replay-20261204-01/result-retry.json) and [timing correction](../../../../evidence/capstone-expansion/phase-4/later-advisory-replay-20261204-01/timing-correction.json).

Close a finding only after a new release in the same repository has a real promotion approval, a running stage record with matching image identity, passing health and defensive checks, and a fresh real Grype scan that no longer matches the advisory:

```powershell
python -B scripts/sbom_monitor.py close `
  --state <finding-state.json> `
  --finding-id <open-finding-id> `
  --release <replacement-release-record.json> `
  --approval <replacement-promotion-approval.json> `
  --staging <replacement-staging-record.json> `
  --retest <independent-pt-bac001-retest.json> `
  --sbom <replacement.cdx.json> `
  --scan-output <new-scan.json> `
  --output <closure.json> `
  --grype evidence/secure-ci-onboarding/phase-4/tools/grype.exe
```

The replacement request was approved for release `77c9fa96769d87f8279a61e9d723a48be641c5eaa12eebd84d65778dcfaf0269`, manifest `sha256:0f988a3b75ff744bc28de6c7c7e6c6027a6cfe34e445662952a2d2855a647f78`, and archive SHA-256 `a7d7b29b4561513d2fc7e937daa444388525ddf761877ed3c0c124af01eeee65`. Its one approved internal, no-port stage, independent health/PT-BAC-001 retest, fresh Grype scan, real finding closure, and clean teardown are recorded in the [lifecycle summary](../../../../evidence/capstone-expansion/phase-4/express-node22-scratch-proposal/replacement-lifecycle-summary.json). Earlier Distroless and Alpine candidates remain ineligible.

The close command requires the independent retest record. It binds PT-BAC-001 results to the staged project and exact running manifest, and records the retest SHA-256 in the closure and finding state. The verified Express retest is [here](../../../../evidence/capstone-expansion/phase-4/express-node22-scratch-proposal/staging-20261204-02/post-stage-retest.json); a missing, failed, cross-project, or wrong-image retest must leave the finding state unchanged.

## Phase 5: ML-versus-rules data gate

The current ML-versus-rules comparison is held and unmeasured. Review the [candidate-by-candidate readiness report](../../../../evidence/capstone-expansion/phase-5-data-readiness.md) and [machine summary](../../../../evidence/capstone-expansion/phase-5-data-readiness.json) before attempting any future evaluation. Mendeley v1 has a CC BY 4.0 record but does not document independent CMDi/path-traversal-only labels, grouped support, the frozen URL/body projection, or separation from the Mendeley v2 source already used by the project. WAMM derives from the already-used SR-BH corpus. Other candidates lack rights, full HTTP fields, or group support.

The frozen model remains `cmdi-lfi-v2-b85d4c2e277d6ec3` with CMDi cutoff `0.09768416422695433` and path-traversal cutoff `0.2867923014352786`; its manifest and contract hashes are in the readiness JSON and [model-freeze report](../../../../evidence/cmdi-lfi-extension/phase-3-model-freeze.md). No cohort was eligible, so no rules baseline was frozen or scored, no examples were opened, and no release request was submitted. Do not infer comparative value from the prior model-only evaluation. A future attempt must first document independent labels, matching request fields, adequate independent groups, and provenance separation; then freeze the exact cohort and rules/model protocol before requesting release authorization for that exact cohort.

## Focused regression checks

Run the suites from the workspace root:

```powershell
$oldGitConfigCount = $env:GIT_CONFIG_COUNT
$env:GIT_CONFIG_COUNT = '0'
try {
  python -B -m unittest tests.test_secure_ci_onboard tests.test_secure_ci_policy tests.test_sbom_monitor
} finally {
  if ($null -eq $oldGitConfigCount) { Remove-Item Env:GIT_CONFIG_COUNT -ErrorAction SilentlyContinue }
  else { $env:GIT_CONFIG_COUNT = $oldGitConfigCount }
}
```

The final saved focused run passed 44 tests: [regression-tests-final-20261204-02.txt](../../../../evidence/capstone-expansion/phase-6/regression-tests-final-20261204-02.txt), with machine summary [here](../../../../evidence/capstone-expansion/phase-6/regression-tests-final-20261204-02.json).

## Evidence boundaries

Local fixture results, hosted GitHub results, and replay results are separate. Hosted Express trusted release run [47405576696](https://github.com/ThiagoMicki1/capstone-secure-ci-integration-20261204/actions/runs/47405576696) succeeded on main at source revision `90d6df55638552bf9d3cae1285c9ffe36149aaf6`. Its release artifact is eligible; nine extracted payload hashes plus the OCI archive and SBOM hashes were checked in [saved verification evidence](../../../../evidence/capstone-expansion/phase-6/hosted-express-release-47405576696/verification.json). The GitHub API archive digest is recorded, but the ZIP itself could not be rehashed locally because a direct archive-stream probe returned HTTP 403. This hosted release is separate from the local comparison and was not staged. Django GitHub Actions were not run. No production deployment or registry push was performed. No holdout, raw source, private audit, or split-membership artifact was opened or used during this expansion.
