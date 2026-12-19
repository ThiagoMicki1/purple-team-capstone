# Defensive security assessment workflow — Phase 3

**Phase 3 verdict: PASS for the local CI and operator-handoff gate.** The workflow, local CI-equivalent, reference-app assessment flow, candidate review, rerun, and cleanup passed. Hosted GitHub Actions was not dispatched. No live routing, production blocking, or finding-driven gate activation occurred.

## Implementation

- Extended the existing GitHub Actions workflow with an `assessment` job; the existing isolated Juice Shop `checks` job remains in place.
- The new job builds the Express and Django reference images from the checked-out source, captures their exact Docker IDs, runs the assessment regression subset and both app assessments, validates revision binding/redaction/image source/required checks/cleanup, and uploads `assessment-<sha>` for 14 days.
- Added `scripts/verify_assessment_ci.py`. Scanner candidates remain human review items and do not fail or auto-confirm; confirmed findings, required check failures, missing required tools, unexpected `not_run`, revision mismatch, redaction errors, or cleanup failures fail the CI job. Only the named optional advisory and manifest checks may remain `not_run`, and are reported as open evidence gaps.
- Added `scripts/run_assessment_regressions.py` to run the focused assessment, onboarding, discovery, and signed-event suites while removing inherited `GIT_CONFIG_*` environment overrides from the child test process.
- Added explicit full-image-ID arguments to the assessment command for source-built CI images. The exact ID is captured in each report; default local pins remain configured. Updated the Django assessment pin to its source-current reviewed image after verifying the old image had source drift and failed its ownership check.

## Local checks

Tested repository `HEAD`: `585a853dff45c21475fa375bf0bd27b6026ac834`. The working tree has local changes; reports also hash the relevant source files and assessment tool.

| Command/check | Expected | Actual | Evidence |
| --- | --- | --- | --- |
| `powershell -NoProfile -File evidence/defensive-assessment-phase3-20261125/run_local_ci.ps1` | Run focused regressions, Express and Django assessments, then validate both reports against the checkout revision and source hashes. | PASS. 50/50 tests; summary passes at HEAD `585a853dff45c21475fa375bf0bd27b6026ac834`. The worktree had local changes; reports separately hash app, assessment-tool, and rules inputs. The independent operator snapshot was committed as scratch revision `3c2613baba939c26a0503d9509390735c1e7103a`. Express: 10 successful, 0 candidates, 4 optional `not_run`. Django: 8 successful, 2 secret-scanner candidates, 4 optional `not_run`. | [Runner script](run_local_ci.ps1) · [unit tests](local-ci/unit-tests.txt) · [final CI summary](local-ci/summary-final.json) · [Express report](local-ci/express.json) · [Django report](local-ci/django.json) |
| Workflow YAML parse with PyYAML `BaseLoader` | Both jobs and the assessment artifact step are present and parse. | PASS. | [Validation output](workflow-yaml-validation.txt) |
| `docker compose --env-file onboarding.env -p purple-assessment-phase3 -f compose.yaml -f compose.checks.yaml -f compose.isolated.yaml run --rm -T checks` with `GITHUB_SHA` set to tested HEAD | Existing isolated Juice Shop check stays monitor-only; ordinary app/proxy responses and approved defensive regressions pass. | PASS; report revision matches HEAD, `proxy_blocking` is false, 5 ordinary routes returned HTTP 200, both source-fix fixtures and 16 finding-retirement cases passed. | [Compose report](lab-compose-checks.json) · [startup log](lab-compose-checks-stderr.txt) |
| `powershell -NoProfile -File evidence/defensive-assessment-phase3-20261125/cleanup_lab_compose.ps1` | No disposable Compose containers, networks, or volumes remain. | PASS; project resources removed; existing pinned images retained. | [Cleanup report](lab-compose-cleanup.json) |

### Artifact identities and findings

| App | Source snapshot SHA-256 | Reviewed image ID | Base image ID | Assessment result counts |
| --- | --- | --- | --- | --- |
| Express | `894788dd1c9a8f09936af4bf54f4313e04251943834bd1ee4da3ed4ca3354339` | `sha256:b198262b406b1613ac60b6d8e0e518dd39f437521f8648e5414951ec2bdc90b1` | `sha256:4e60ec2ddc7851b62bffb4382f4819162035fc981af76c3eac7da58b7eb5cb36` | 10 success, 0 candidates, 0 confirmed, 4 `not_run` |
| Django | `1dfdf4c2176cf7bc81a0487cd5bc754477555c496ef5fdc7aaa1b7d85ecbedcd` | `sha256:a5626236433f698bf01604a3e0bf2dc69e3b9e2b0a9e54785c777ccbb32624e4` | `sha256:c8b0b62a2a3af799e70b16e856c6837ee8995f5e5f6b13b9a14fa3c6f8ba2b22` | 8 success, 2 scanner candidates, 0 confirmed, 4 `not_run` |

Both app images embedded the workspace source hashes. Django's two redacted secret candidates remain unconfirmed. Four optional checks were not run per app: dependency manifest scan, image advisory scan, Trivy, and pip-audit. Local Grype data remains stale; the assessment does not refresh it. The public `node:22-bookworm-slim` and `python:3.12-slim` tags are mutable; CI captures the resolved IDs per run. No app vulnerability was confirmed by this phase.

## Corrections and operator handoff

The first focused unit run failed: the CI-validator test mutated a required check instead of a secret candidate, and 26 onboarding test setups inherited conflicting `GIT_CONFIG_*` variables. The test was corrected and a focused runner now strips those variables only from its own process. A first local PowerShell CI-wrapper attempt also treated unittest's stderr output as a terminating native-command error; the runner now directs unittest output to stdout. Both failed outputs are retained. The corrected final run passed 50/50.

The fresh operator used separate Express and Django app checkouts plus a scratch source snapshot at `3c2613baba939c26a0503d9509390735c1e7103a`. The handoff covered discovery, explicit field approval, inspect, initial/repeat install, ordinary checks, IDS input checks, assessment, candidate review, rerun, report review, and rollback. The scratch checkout and temporary assessment images were removed. This used the same workstation and Docker engine, not a separate machine.

The operator initially used the `:local` app tags. Those images returned HTTP 404 on all 11 configured form cases while their health routes returned HTTP 200. The operator switched to the source-current reviewed images; both then delivered 11 benign decisions with HTTP 200 app responses and HTTP 204 scorer acknowledgements. Empty, missing, repeated, and unsupported-content-type inputs produced no-score. Blocking remained disabled and raw values were absent from telemetry. This image-selection requirement is now explicit in the onboarding guide.

The package audit confirmed that the portable `installer-source.zip` contains the onboarding tool and guide but not the Phase 3 assessment runner or rules. The guide now says to use the full Purple Team source checkout at the revision being assessed; the installer ZIP alone is not an assessment source checkout. The independent operator used a scratch source snapshot containing the current Phase 3 files. This package limitation and the same-machine scope are recorded in the [operator report](operator/operator-report.md).

The hosted GitHub Actions workflow was not dispatched. The local workflow-equivalent, report validator, 50-test focused regression suite, YAML parse, and existing isolated Compose/IDS regression passed. `actionlint` was unavailable. Optional advisory/manifest checks remain open, and Django's two redacted secret-scanner candidates remain unconfirmed. No source or traffic patch was applied to either reference app.

Docker Compose resources, app rollback, the operator scratch tree, and temporary assessment images were cleaned up. Three Python `__pycache__` directories remain in the workspace. The path-checked removal request was rejected by automatic command review before execution; no alternate deletion was attempted. See the [cache cleanup record](workspace-cache-cleanup.txt), [operator report](operator/operator-report.md), [commands](operator/commands.md), [operator cleanup record](operator/cleanup-verification.json), and [final local CI summary](local-ci/summary-final.json).
