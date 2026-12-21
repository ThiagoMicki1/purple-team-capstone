# Secure CI integration runbook

## Traceable local run

From the Capstone workspace in PowerShell, choose a new run ID:

    .\scripts\demo_secure_ci_integration.ps1 -RunId demo-YYYYMMDD-NN

The script copies only the checked-in Express Compose fixture into a disposable temporary Git repository. It invokes normal onboarding, writes the proposal outside that checkout, records an explicitly simulated fixture-owner approval, previews and installs only the approved paths, verifies zero-write reapply, runs the five local CI checks, and creates a release record. It sets `GIT_CONFIG_COUNT=0` only for its child commands so injected task-runner Git settings cannot break fixture Git operations.

Evidence is written to `evidence/secure-ci-integration/demo/<RunId>/`. The OCI archive and full release output are written under `%LOCALAPPDATA%\CapstoneSecureCIArtifacts\<RunId>\`; `artifact-location.txt` records the directory. The script creates no remote GitHub changes and does not access model holdouts.

The completed local run is `demo-20261204-06`. Its [traceable demo record](../../../../evidence/secure-ci-integration/demo/demo-20261204-06/traceable-demo.json) joins normal onboarding, seven approved CI files, five passing local checks, the exact approved release and image, exact-image staging, PT-BAC-001 retest, scoped gate retirement, one redacted IDS incident, and cleanup. The generated `verification.json` is preserved as the record made before staging; `traceable-demo.json` is its post-stage addendum.

## Hosted GitHub Actions

The private disposable repository is `ThiagoMicki1/capstone-secure-ci-integration-20261204`. PR #3 merged the reviewed Express fixture, PR #1 merged exactly the seven generated CI files, PR #4 fixed the Python bytecode clean-check, and PR #5 added sanitized failure diagnostics. Latest main commit `cd61626b35f8e2cc76b132954da53496f9746a06` passed all five Security CI jobs in run [47305778336](https://github.com/ThiagoMicki1/capstone-secure-ci-integration-20261204/actions/runs/47305778336). Positive PR checks passed; draft PR #2 remains the synthetic negative control.

Trusted release run [47305778056](https://github.com/ThiagoMicki1/capstone-secure-ci-integration-20261204/actions/runs/47305778056) is still held: Docker build and Grype database status failed, and the artifact contains no OCI image or eligible release. The safe diagnostic reports `build_failed`, exit 1, no BuildKit step; it does not expose raw subprocess output. See [run record and artifact hashes](../../../../evidence/secure-ci-integration/hosted/trusted-release-run-03.json). A cache-disabled local build of the same normalized fixture source passed, but does not explain or substitute for the hosted result. The hosted release step remains open and no hosted image was staged.

Local stage, PT-BAC-001 retest, scoped gate retirement, redacted IDS incident, and cleanup are complete in the traceable demo. The latest local policy suite passed 12 tests. One onboarding suite assertion remains newline-sensitive: 18 of 19 tests passed, and the failure compared CRLF/LF in the proposal diff. The separately recorded onboarding demo installed the approved seven files successfully.

The current complete hosted state and report hashes are in `evidence/secure-ci-integration/hosted/current-runs-audit.json`. Repository settings were unchanged; there was no production deployment or registry push. Holdout access was none.
## Repeat-run approval boundaries

For another run, keep these approvals separate and bind them to exact evidence:

- Source changes: approve the exact diff before applying it.
- Release promotion and staging: approve the repository, source revision, release digest, record hash, and OCI manifest.
- Temporary gate activation: approve the exact finding, environment, route, operation, release, retest report hash, and retirement path.
- Remote GitHub actions: approve the named repository and precise event, PR, merge, or release operation. A hosted trusted-release event and settings change need their own approval.

## Data boundary

Use only the authorized secure-CI fixture and redacted evidence. The Capstone holdout instructions remain in force; no holdout or private model artifact was accessed during this run.
