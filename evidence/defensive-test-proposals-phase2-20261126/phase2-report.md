# Defensive test proposal workflow — Phase 2

Date: 2026-11-26  
Verdict: **PASS for the approved Express check. Phase 3 has not started.**

Added the approved missing/invalid-auth assertion to the existing isolated Express assessment check. It retains root and owner success cases and cross-owner denial. The assessment report records the check as successful only when both unauthenticated cases return HTTP 401; the proposal workflow reports the control verified only when both status observations are present. Unit regressions confirm a missing result or failed assertion leaves the control unverified.

## Commands and results

| Command/check | Expected | Actual | Evidence |
| --- | --- | --- | --- |
| `python -B -m py_compile scripts/assess_compose.py scripts/propose_defensive_tests.py tests/test_assess_compose.py` | Changed Python code parses. | PASS, exit 0. | [Compile output](compile-final.txt) |
| `python -B scripts/run_assessment_regressions.py` | Assessment, onboarding, discovery, and IDS regressions pass, including the new failed/missing-result cases. | PASS, 59/59 tests. | [Regression output](regressions-final.txt) |
| `python -B scripts/assess_compose.py express --output evidence/defensive-test-proposals-phase2-20261126/express-assessment.json` | Run the existing health and policy checks in the isolated, source-derived assessment image and verify the pinned installed image. | PASS: 10 successful checks, 0 candidates, 0 confirmed findings, 4 optional checks `not_run`. Policy observations: root 200, owner 200, other owner 403, missing credentials 401, invalid credentials 401. Installed image identity/source match and source/traffic configuration stayed unchanged. | [Assessment output](assessment-command.txt) · [Report](express-assessment.json) |
| `python -B scripts/propose_defensive_tests.py express --assessment-report evidence/defensive-test-proposals-phase2-20261126/express-assessment.json --output evidence/defensive-test-proposals-phase2-20261126/express-test-proposals.json` | Recognize the completed auth-negative control only when both 401 observations are present. | PASS: `coverage_verified`, no missing controls, no remaining proposals; app, CI, and monitoring hashes unchanged. | [Command output](proposal-command.txt) · [Coverage report](express-test-proposals.json) |
| `docker image inspect sha256:afd7bc843a16f699e73f9912239895486aaad64ab0733a2543041d0f5df9edb1` | Confirm the disposable assessment image was removed. | PASS: image absent; report also records temporary build context and image removed. | [Cleanup verification](cleanup-verification.txt) |
| Evidence consistency assertions | Check revision, installed and assessment image identities, five expected HTTP results, proposal status, read-only flags, and evidence files. | PASS. | [Validation output](report-validation.txt) |
| Phase 1/2 report link and runner-hash validation | Confirm report links resolve and the assessment report binds the exact current runner/revision. | PASS. | [Documentation validation](documentation-validation.txt) |

## Tested identities

- Repository `HEAD`: `585a853dff45c21475fa375bf0bd27b6026ac834`.
- Current assessment runner SHA-256: `1043993b16dc001f08902661ae41f40b5aa460338807cb7862d92ecad26753c4`.
- Express source snapshot SHA-256: `894788dd1c9a8f09936af4bf54f4313e04251943834bd1ee4da3ed4ca3354339`.
- Pinned installed Express image: `purple-onboarding-express:phase2-assessment-reviewed-20261125`, ID `sha256:b198262b406b1613ac60b6d8e0e518dd39f437521f8648e5414951ec2bdc90b1`. Its embedded app and health-test source matched the workspace.
- Disposable source-derived assessment image: `sha256:afd7bc843a16f699e73f9912239895486aaad64ab0733a2543041d0f5df9edb1`; local base ID `sha256:4e60ec2ddc7851b62bffb4382f4819162035fc981af76c3eac7da58b7eb5cb36`. Its copied `app.mjs` and `health.test.mjs` hashes matched the workspace; the image and build context were removed after the check.
- Local Docker Engine: `29.9.3` (`desktop-linux`).

The negative cases use no credentials and an inert invalid bearer value. The check emits only status codes and a fixed policy ID; it does not log credentials or request values. The existing ordinary success (owner 200), cross-owner denial (403), root health (200), detector, monitoring, and gate configurations were not changed. No app source file, CI workflow, or monitoring configuration changed.

Docker Desktop was started with a hidden window to run the assessment and remains running; only the disposable assessment image and build context were removed. The engine was left up to avoid stopping any unrelated local workload.

The four `not_run` assessment items are optional advisory/dependency scans: the local Grype database is stale, `pip-audit` and Trivy are unavailable, and the fixture has no standalone dependency manifest. These do not affect the regression verdict. Django’s proposed authentication-negative check remains unimplemented because approval covered the Express check only. `/lookup` behavior and Django `/healthz` remain unknown as recorded in Phase 1.

Full Phase 1 proposal and prior assessment evidence remain available in [the Phase 1 report](../defensive-test-proposals-phase1-20261126/phase1-report.md). No live traffic, publishing, gate change, or production enforcement occurred.
