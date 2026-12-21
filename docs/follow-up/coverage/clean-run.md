# Ten-category clean run guide

This guide describes the local Phase 5 checks and their boundaries. It uses pinned local Compose images and synthetic fixtures. The no-gate path publishes no host ports. The gate commands below invoke only the same two disposable recorder rules already separately approved: `PT-SQLI-001` and `PT-XSS-001`. That approval does not cover another rule or live routing.

## 1. Run the shared local checks

From the repository root in PowerShell:

```powershell
python -B -m unittest discover -s tests -v

$ci = @('--env-file', 'lab/onboarding.env', '-p', 'purple-phase5-clean',
    '-f', 'lab/compose.yaml', '-f', 'lab/compose.checks.yaml', '-f', 'lab/compose.isolated.yaml')
docker compose @ci config --quiet
docker compose @ci run --pull never --rm -T checks
docker compose @ci down --volumes --remove-orphans
```

Expected results are a passing shared unit suite and a JSON defensive report with `passed: true`, `proxy_blocking: false`, two defensive fixtures, and five ordinary routes. Compose has zero published ports and no gate overlay. `--pull never` uses the already available local images and avoids an image download. The earlier Phase 5 base run passed 23 unit tests and the local defensive check on Capstone revision `585a853dff45c21475fa375bf0bd27b6026ac834` with the pinned Juice Shop profile at `36870cbbdfe7864698e1adf644c7bf772f67ebb7`.

The post-approval Phase 5 candidate regression passed 27 tests. The first attempt had ten onboarding failures because inherited `GIT_CONFIG_*` variables were malformed (`GIT_CONFIG_VALUE_0` was missing); the rerun cleared those variables only in the isolated test process. See the [pass log](../../../evidence/original-workflow/ten-category-phase-5/phase5-applied-rerun-20261120/capstone-unittest-pass.log), [initial failure](../../../evidence/original-workflow/ten-category-phase-5/phase5-applied-rerun-20261120/capstone-unittest-inherited-git-env-failure.log), and [environment diagnostic](../../../evidence/original-workflow/ten-category-phase-5/phase5-applied-rerun-20261120/capstone-git-env-diagnostic.log).

Run teardown even if an assertion fails. Confirm the project has no remaining containers, networks, or volumes:

```powershell
docker ps -a --filter 'label=com.docker.compose.project=purple-phase5-clean'
docker network ls --filter 'label=com.docker.compose.project=purple-phase5-clean'
docker volume ls --filter 'label=com.docker.compose.project=purple-phase5-clean'
```

The Phase 5 run's recorded reports are [the local CI report](../../../evidence/original-workflow/ten-category-phase-5/local-ci-report.json), [config review](../../../evidence/original-workflow/ten-category-phase-5/local-ci-config-review.json), [unit log](../../../evidence/original-workflow/ten-category-phase-5/local-unittest.log), and [cleanup check](../../../evidence/original-workflow/ten-category-phase-5/cleanup-check.json).

## 2. Run the combined IDS and gate rehearsal

This verifier covers multiple active findings, conflicting and stale retest evidence, eligible and forwarded decisions, finding-specific retirement, rollback, outage/recovery, and audit. It exercises controlled lab decisions; the learned detector stays in monitor mode. The verifier removes its volumes when finished.

```powershell
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File scripts/verify_gate.ps1 `
    -Approval owner-approved-phase-4-lab `
    -EvidenceDirectory evidence/original-workflow/ten-category-phase-5/gate-proof
```

Expected result: exit code 0 and `Phase 4 matrix passed (40 records).` The term in that console message is the existing verifier name; this run is recorded as Phase 5 combined-gate evidence. See [the 40-row matrix](../../../evidence/original-workflow/ten-category-phase-5/gate-proof/matrix.json), [redacted IDS events](../../../evidence/original-workflow/ten-category-phase-5/gate-proof/events.jsonl), [gate audit](../../../evidence/original-workflow/ten-category-phase-5/gate-proof/audit.jsonl), and [console log](../../../evidence/original-workflow/ten-category-phase-5/gate-proof-console.log).

## 3. Verify the forwarded-event incident lifecycle

The following Phase 5 supplement starts a fresh isolated project, activates only the same two approved recorder rules, forwards an uncertain SQLi decision, checks that it creates a scoped incident, and advances that incident through acknowledge, investigate, document, and close. It also asserts the SQLi route forwarded with HTTP 200, the eligible XSS route was blocked with HTTP 403, ordinary traffic returned HTTP 200, and both finding states remained independent. No product source changes are part of this runner.

```powershell
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File `
    evidence/original-workflow/ten-category-phase-5/run-phase5-combined-incidents.ps1 `
    -EvidenceDirectory evidence/original-workflow/ten-category-phase-5/incident-proof
```

Expected result: exit code 0 and `Forwarded-event incident was investigated and closed; both gates remained independently active.` The runner uses `--pull never` and removes its volumes in `finally`. Evidence: [route outcomes](../../../evidence/original-workflow/ten-category-phase-5/incident-proof/controlled-routes.json), [initial incident](../../../evidence/original-workflow/ten-category-phase-5/incident-proof/forwarded-incident.json), [completed lifecycle](../../../evidence/original-workflow/ten-category-phase-5/incident-proof/incident-list-closed.json), and [gate state](../../../evidence/original-workflow/ten-category-phase-5/incident-proof/gate-status.json).

## 4. Rebuild and run the approved SQLi/XSS score-input smoke

This reproduces the approved Phase 5 app/detector candidates from the preserved source contexts and already-cached Phase 4 base images. It uses no pull or network during image build. First confirm those base tags are present locally; this procedure does not download images.

```powershell
$evidence = 'evidence/original-workflow/ten-category-phase-5/phase5-applied-rerun-20261120'
$appImage = 'purple-team/juice-shop-phase5-sqli-xss:57ffbd0982e2f8d7583bccbbe690446b1d2c911c'
$detectorImage = 'purple-team/offline-ids-phase5-score-input:244fafd667a43063be9a981ea3bfb7aa1a973a68'

docker build --pull=false --network=none -t $appImage "$evidence/phase5-runtime-build-context/app"
docker build --pull=false --network=none -t $detectorImage "$evidence/phase5-runtime-build-context/detector"
docker image inspect --format '{{.Id}}' $appImage
docker image inspect --format '{{.Id}}' $detectorImage

powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File `
    "$evidence/run-phase5-runtime.ps1"
```

Expected: both local image builds use cached bases; the runtime runner resolves the exact local image tags, starts only the app and detector on an internal event network, confirms no gate or host-published app/proxy ports, and tears down the project. The probe sends one ordinary control and one inert example for SQLi and XSS. It checks signed, redacted, source-revision-bound, monitor-only records and no raw marker in logs or incident state.

Recorded result: app image ID `sha256:f34f94e810c61d6b96330832101795174c038093123617c49aae81be3a208daf`; detector image ID `sha256:e0537cf92a25197c96456f4c6ffee0579889ed3ac67de670fd10dd544dffce83`. The frozen model `v1-17914f353edfc958` scored the ordinary/inert SQLi pair `0.0472 / 0.2617` and ordinary/inert XSS pair `0.0396 / 0.9863`. Each category has only one control and one probe, so this is a plumbing smoke check, not measured category coverage. The XSS input was not rendered in a browser DOM. See the [runtime attestation](../../../evidence/original-workflow/ten-category-phase-5/phase5-applied-rerun-20261120/phase5-score-input-runtime-attestation.json), [detector log](../../../evidence/original-workflow/ten-category-phase-5/phase5-applied-rerun-20261120/phase5-runtime-detector.log), [build contexts and evidence hashes](../../../evidence/original-workflow/ten-category-phase-5/phase5-applied-rerun-20261120/phase5-applied-rerun-sha256.txt), and [image/base records](../../../evidence/original-workflow/ten-category-phase-5/phase5-applied-rerun-20261120/phase5-runtime-image-ids.txt).

The candidate build contexts are archived under the rerun evidence directory. The app context contains only the Dockerfile and the three compiled JavaScript files changed for this smoke; the detector context contains its Dockerfile and approved IDS source. The runtime runner itself does not rebuild or pull images and fails if the exact candidate tags are absent.

## 5. Cleanup and keep the evidence

Use `docker compose ... down --volumes --remove-orphans` for the project used by a check. The verifier scripts include teardown; the local CI path has its own teardown command. Keep the redacted reports outside the Compose volumes. Query resources by `com.docker.compose.project` label and require zero containers, networks, and volumes. The recorded [Phase 5 cleanup check](../../../evidence/original-workflow/ten-category-phase-5/cleanup-check.json) shows zero resources for all three executed projects.

No command in this guide trains a model, freezes a dataset split, reads a holdout, stages a live route, or enables production enforcement. Do not treat a passed local rule rehearsal or the four-record score-input smoke as authorization for a different finding or deployment.

## 6. Current limits

The Phase 5 CI and gate mechanics passed, but the ten-category phase did not pass its coverage gate. SQLi/XSS signed score inputs now reach the frozen detector and flagged one inert example each; one control/probe pair is too small to establish coverage or a false-alert rate. Command injection has separate Paperless argv-boundary and Capstone adapter-event tests, but not one end-to-end process-and-IDS flow. ClamAV did not detect EICAR embedded in valid JPEG metadata/comments. Login-abuse calibration and cross-replica state remain open. See the [coverage matrix](coverage-matrix.md) and [progress record](../../archive/original-workflow/original-workflow-progress.md).
