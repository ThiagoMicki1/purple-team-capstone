# Defensive test proposal workflow — Phase 1

Date: 2026-11-26  
Verdict: **PASS for the read-only proposal gate. Phase 2 has not started.**

The proposal flow was exercised against Express (partial configured coverage) and Django (no configured app defensive suite). Both reports are tied to repository revision `585a853dff45c21475fa375bf0bd27b6026ac834` and the exact app snapshots used by the prior successful isolated assessments. The existing owner/cross-owner checks are recognized as security coverage; Express health is kept separate. Each case produced one actionable authentication-negative proposal. `/lookup` behavior is explicitly unknown on both apps; Django `/healthz` is also unknown because PostgreSQL was unavailable during that assessment. No app files, CI, or monitoring configuration changed.

## Commands and results

| Command/check | Expected | Actual | Evidence |
| --- | --- | --- | --- |
| `python -B scripts/propose_defensive_tests.py express --assessment-report evidence/defensive-assessment-phase3-20261125/local-ci/express.json --output evidence/defensive-test-proposals-phase1-20261126/express-test-proposals.json` | One revision-bound proposal; separate verified, missing, and unknown coverage; no side effects. | PASS. One high-priority proposal; no confirmed findings; app, CI, and monitoring hashes unchanged. | [Proposal JSON](express-test-proposals.json), [CLI output](proposal-cli-success.txt) |
| `python -B scripts/propose_defensive_tests.py django --assessment-report evidence/defensive-assessment-phase3-20261125/local-ci/django.json --output evidence/defensive-test-proposals-phase1-20261126/django-test-proposals.json` | Same output contract for the app with no configured suite. | PASS. One high-priority proposal; no confirmed findings; app, CI, and monitoring hashes unchanged. Two prior secret-scanner candidates remain unconfirmed and generated no automatic proposal. | [Proposal JSON](django-test-proposals.json), [CLI output](proposal-cli-success.txt) |
| `python -B -m py_compile scripts/assess_compose.py scripts/propose_defensive_tests.py tests/test_assess_compose.py` | Changed code parses. | PASS, exit 0. | [Compile output](compile-final.txt) |
| `python -B scripts/run_assessment_regressions.py` | Proposal and assessment regressions pass. | PASS, 55/55 tests. | [Regression output](focused-regressions-final.txt) |
| `docker context show`; `docker info --format '{{.ServerVersion}}'` | Confirm current local engine availability for a fresh assessment. | Context is `desktop-linux`; Docker daemon is unavailable (`npipe:////./pipe/dockerDesktopLinuxEngine` missing). A fresh app-container check could not run in this turn. | [Docker status](docker-daemon-status.txt), [Docker error](docker-info.txt), [incomplete Express attempt](express-assessment.json) |

The incomplete current Express report is not used as passing app evidence: its `PT-BAC-001-check` is `not_run`, the installed image ID is unavailable, and the disposable image build did not complete. Instead, the proposal flow consumed the preserved successful isolated reports with exact matching checkout revision and app source snapshots:

| App | Source snapshot | Successful assessment image | Installed image | Source-bound assessment SHA-256 |
| --- | --- | --- | --- | --- |
| Express | `894788dd1c9a8f09936af4bf54f4313e04251943834bd1ee4da3ed4ca3354339` | `sha256:ab719785e6f2234a0e7959b23f96fb1db2a709929c3fd7eabeffd44c6e533e95` | `sha256:b198262b406b1613ac60b6d8e0e518dd39f437521f8648e5414951ec2bdc90b1` | `8d448c89c98ae7d50525c20e52ec900f83a288651fdfa335377b884228283d57` |
| Django | `1dfdf4c2176cf7bc81a0487cd5bc754477555c496ef5fdc7aaa1b7d85ecbedcd` | `sha256:a66584710ed68416ef1846e66b7b59baa89b5dc6b681755d4f6764e51d2a95e4` | `sha256:a5626236433f698bf01604a3e0bf2dc69e3b9e2b0a9e54785c777ccbb32624e4` | `73f85cbf9a7a7261139757af47965242d3d30cde4ceec0b6d7320a2e9ad1bc6a` |

The successful source-bound assessment reports are [Express](../defensive-assessment-phase3-20261125/local-ci/express.json) and [Django](../defensive-assessment-phase3-20261125/local-ci/django.json). They were recorded at the same repository revision and app source snapshots listed above. Those reports used assessment-tool SHA-256 `59a05fad173150e903acd0a3ed57e44856fd78cc226bbf55f32f6a1c7799f720`; the current proposal-enabled tool has SHA-256 `7e281b79ca955172aa9a84cc78af004181d36dbd2267bdbc7c5069bdf08004e3`. Proposal output SHA-256 values are Express `716514f5c0597e030646de8f88d6ca26c23f325c1b4147359a448412c09689e7` and Django `a1668b6e2384752fea334ee7abf6e8b6eed1b68f3d90f7db34f5100549db7147`.

## Proposed check awaiting approval

Approve or reject this one check before Phase 2:

- **ID:** `PT-BAC-001-authentication-negative`
- **Route/control:** `GET /rest/basket/:id` authentication guard.
- **Expected behavior:** absent or invalid bearer credentials return HTTP 401 before owner lookup.
- **Existing coverage:** the source-bound assessment already verifies owner success (200) and cross-owner denial (403); it does not test missing or invalid credentials. The Express health check is not counted as security coverage. Django has no configured app test suite, though its isolated assessment check verifies the same owner/cross-owner behavior.
- **Suggested locations:** existing `scripts/assess_compose.py::EXPRESS_CHECK` for Express and `scripts/assess_compose.py::DJANGO_CHECK` for Django.

No assertion was added. No live traffic, publishing, monitoring change, or gate action occurred. A PowerShell output-capture attempt initially passed `-Append` to the Python CLI and failed; the capture was corrected and both CLI commands then passed. See [capture error](proposal-cli-capture-error.txt) and the successful rerun above.
