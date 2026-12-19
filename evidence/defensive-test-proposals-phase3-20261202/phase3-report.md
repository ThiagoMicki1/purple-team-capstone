# Defensive assessment CI and operator handoff — Phase 3 follow-up

Date: 2026-12-02  
Verdict: **PASS for local CI and the updated assessment/proposal handoff. No later phase started.**

The existing assessment CI path now exercises the approved Express authentication-negative check through `scripts/assess_compose.py`; no workflow edit was needed because CI already runs the assessment regression suite and both assessment commands. The local CI-equivalent passed and validated both reports against checkout `HEAD`. The operator path distinguishes Express coverage as verified from the still-open Django proposal and unconfirmed scanner candidates.

## Commands and results

| Command/check | Expected | Actual | Evidence |
| --- | --- | --- | --- |
| `powershell -NoProfile -ExecutionPolicy Bypass -File evidence/defensive-test-proposals-phase3-20261202/run_phase3_ci.ps1` | Run assessment regressions, image-pinned Express/Django assessments, and CI report validation without overwriting historical evidence. | PASS on retry. Local CI summary passed at revision `585a853dff45c21475fa375bf0bd27b6026ac834`; 59/59 tests; both reports passed revision, redaction, image/source binding, cleanup, and required-check validation. | [Runner](run_phase3_ci.ps1) · [Final command output](ci-run-final.txt) · [Validated summary](local-ci/summary.json) · [Regression results](local-ci/unit-tests.txt) |
| Express assessment within the CI runner | Verify root/owner success, cross-owner denial, missing/invalid-auth denial, source binding, and cleanup. | PASS: 10 successful, 0 candidates, 0 confirmed findings, 4 optional checks `not_run`. HTTP results: root 200, owner 200, other owner 403, missing credentials 401, invalid credentials 401. | [Express assessment](local-ci/express.json) |
| Django assessment within the CI runner | Preserve existing behavior and explicitly report candidates and unavailable checks. | PASS as an assessment report: 8 successful, 2 unconfirmed secret-scanner candidates, 0 confirmed findings, 4 optional checks `not_run`. | [Django assessment](local-ci/django.json) |
| `python -B scripts/propose_defensive_tests.py express --assessment-report evidence/defensive-test-proposals-phase3-20261202/local-ci/express.json --output evidence/defensive-test-proposals-phase3-20261202/local-ci/express-proposals.json` | Operator can see the already-tested control as verified. | PASS: `coverage_verified`, zero missing controls, zero new proposals. App, CI, and monitoring hashes unchanged. | [Express operator output](local-ci/express-proposals.json) |
| `python -B scripts/propose_defensive_tests.py django --assessment-report evidence/defensive-test-proposals-phase3-20261202/local-ci/django.json --output evidence/defensive-test-proposals-phase3-20261202/local-ci/django-proposals.json` | Operator can distinguish existing coverage, the open proposal, unknown behavior, and unconfirmed scanner candidates. | PASS: one authentication-negative proposal remains for Django; its two scanner candidates remain unconfirmed. App, CI, and monitoring hashes unchanged. | [Django operator output](local-ci/django-proposals.json) |
| `docker image inspect` for the two source-derived assessment image IDs | No temporary assessment image remains. | PASS: both images absent; both reports record build contexts removed. | [Cleanup verification](cleanup-verification.json) |
| Evidence consistency and report-link validation | Verify the CI summary, revisions, image cleanup, proposal coverage, and all report links. | PASS. Reader handles the PowerShell-generated UTF-16 summary JSON. | [Validation output](handoff-validation.txt) |

The first local CI attempt ran the regressions, then stopped because Docker Desktop was no longer running. Docker Desktop was started hidden; Engine `29.9.3` became available and the runner passed on retry. A proposal-output capture attempt initially passed PowerShell's `-Append` token to the CLI; both proposal commands were rerun with corrected capture. A supplemental evidence parser initially assumed UTF-8 for the PowerShell-generated UTF-16 summary; it was made BOM-aware and the assertions passed. These were harness/environment errors, not failing app assertions. See [initial Docker failure](attempts/attempt1-docker-error.txt), [first-run regression output](attempts/attempt1-unit-tests.txt), [proposal capture error](local-ci/proposal-cli-capture-error.txt), [encoding diagnostic](attempts/handoff-validation-encoding.txt), and [engine restart record](docker-restart.txt).

## Tested identities

- Checkout `HEAD`: `585a853dff45c21475fa375bf0bd27b6026ac834`.
- Assessment runner SHA-256: `1043993b16dc001f08902661ae41f40b5aa460338807cb7862d92ecad26753c4`.
- Proposal runner SHA-256: `311bd39a559803c382ce5c9730d01bb5f275163a8327731d93b63fbc0f436b60`.
- Regression runner SHA-256: `55c2b0d1b8dfd054c95150a009db1a64081f9dfe8d60d135512c77dd50bcd79c`.
- Assessment regression test module SHA-256: `e4cdec7d79115289f9e48b7fcd368af5c8210ef3eadc376605878ff7251e98bb`.
- CI report validator SHA-256: `176235c40e2f42198293ba3f8d32934593dadb6d066047d0a685bcab1b3d3ca6`.
- Express app snapshot SHA-256: `894788dd1c9a8f09936af4bf54f4313e04251943834bd1ee4da3ed4ca3354339`; installed image `sha256:b198262b406b1613ac60b6d8e0e518dd39f437521f8648e5414951ec2bdc90b1`; disposable assessment image `sha256:a18fd924045f4793b2308e941c3c5e7ba5b494a7b87147806f7dbeadeb3da58f`.
- Django app snapshot SHA-256: `1dfdf4c2176cf7bc81a0487cd5bc754477555c496ef5fdc7aaa1b7d85ecbedcd`; installed image `sha256:a5626236433f698bf01604a3e0bf2dc69e3b9e2b0a9e54785c777ccbb32624e4`; disposable assessment image `sha256:5cede87aa84553b5097c2e3ee4111ade848091b08aedf42cda1fd4e96564fa9f`.
- Existing workflow file SHA-256: `56a76ac5632deb06f6fdf3dd2a0f59b8d26bbe5669beaac6a5e5bfc4e441b283`; it was unchanged. The workflow calls the same regression runner, both assessments, and `verify_assessment_ci.py` against `GITHUB_SHA`.

For the install/repeat/check/rollback portion, reused the existing independent cold-start operator evidence because this follow-up changed no installer, app, or profile behavior: [operator report](../defensive-assessment-phase3-20261125/operator/operator-report.md) and [command ledger](../defensive-assessment-phase3-20261125/operator/commands.md). This turn reran the updated assessment, regression, and proposal-review steps. The onboarding guide and fix-and-retest runbook document the current sequence; the proposal output does not activate a gate.

Four optional advisory/dependency checks remain `not_run`: the local Grype database is stale, `pip-audit` and Trivy are unavailable, and the fixtures lack standalone dependency manifests. Hosted GitHub Actions was not dispatched; publishing was outside scope. The worktree contains uncommitted changes, so this is local CI-equivalent evidence bound to `HEAD` plus the exact tool and app-source hashes, not a hosted run of a committed revision. Docker Desktop remains running; no temporary assessment images or build contexts remain.
