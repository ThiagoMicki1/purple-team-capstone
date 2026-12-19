# Phase 3 cold-start operator command ledger

Run date: 2026-11-25. All commands ran on the local Windows host and local Linux Docker Engine; no registry pulls, paid tools, public endpoints, live routing, production traffic, gates, or labeled SQLi fixtures were used.

## Scratch revisions and trusted inputs

- Original repository HEAD: `585a853dff45c21475fa375bf0bd27b6026ac834`.
- Scratch source snapshot revision: `3c2613baba939c26a0503d9509390735c1e7103a` (parent `585a853dff45c21475fa375bf0bd27b6026ac834`).
- Express app checkout revision: `5fae6cbb13e0a79e47741a652a243d8fd33021c9`.
- Django app checkout revision: `bcc81dcd52a7bd69c0ba5de0ccfa1409cb8b316a`.
- Assessment tool SHA-256: `59a05fad173150e903acd0a3ed57e44856fd78cc226bbf55f32f6a1c7799f720`.
- Approved form-profile SHA-256: `2d419fc706ba95933daadd3378e7be08d0c8a321328a2a04889c8466024dd28c`.

The source was cloned locally with `git clone --no-hardlinks --quiet <repo-root> <scratch>/Capstone`; current guide, assessment tool/rules, onboarding tool, route fixtures, and the two runtime helpers were copied from the supplied working tree and committed in the scratch snapshot. The original HEAD did not track these inputs. The package ZIP check is in `clean-package-content-check.json`.

Before the app-root checkouts were created, one inspect attempt from `Capstone/tests/compose-onboarding/express` returned `Run this command from the root of the application checkout` (exit 1); no app config was installed by that attempt. The fixture directory was nested under the repository Git root, not an app Git root. The commands below ran from separate fresh app Git roots.
## Onboarding commands

For each separate app checkout (current location is the app's Git root):

```powershell
$installer = '<scratch>\Capstone\scripts\onboard_compose.py'
python -B $installer discover-inputs --project-root . --routes-manifest .\discovery-routes.json
# Saved proposal as UTF-8 without BOM; SHA-256 2a3a82b96bc4ac7f130c433d3f66967ccbf6d8a8275ff3dec82ea72a22546834.
# Created field-approvals.json bound to that hash and compiled the approved profile:
python -B $installer approve-inputs --proposal .\input-proposal.json --approvals .\field-approvals.json --output .\input-profiles.json
python -B $installer inspect --compose compose.yaml --status prelaunch --ids-input-profiles .\input-profiles.json
python -B $installer install --compose compose.yaml --status prelaunch --ids-input-profiles .\input-profiles.json --confirm-lab-inputs
# Repeated the identical install command.
python -B .purple-team/onboard.py check
python -B .purple-team/onboard.py check --ids
python -B .purple-team/onboard.py rollback
```

Expected: the same approved `POST /lookup`, URL-encoded `q` form profile on both apps, idempotent installation, benign HTTP 200, signed monitor-only handoff, rollback, and cleanup. Actual: inspect passed; install/repeat added 12/0 files; ordinary check returned HTTP 200. The default `:local` app images returned HTTP 404 for all 11 form probe cases while `/health` or `/healthz` returned HTTP 200; the IDS check correctly failed and cleaned its project.

Retry used the source-current pinned app image via the supported Compose substitution, without changing app source or the detector:

```powershell
$env:PURPLE_TEAM_APP_IMAGE = 'purple-onboarding-express:phase2-assessment-reviewed-20261125'
$env:PURPLE_TEAM_EXPECTED_IMAGE_ID = 'sha256:b198262b406b1613ac60b6d8e0e518dd39f437521f8648e5414951ec2bdc90b1'
python -B .purple-team/onboard.py check --ids
Remove-Item Env:PURPLE_TEAM_APP_IMAGE,Env:PURPLE_TEAM_EXPECTED_IMAGE_ID
```

For Django the same commands used:

```powershell
$env:PURPLE_TEAM_APP_IMAGE = 'purple-onboarding-django:assessment-reviewed-20261125'
$env:PURPLE_TEAM_EXPECTED_IMAGE_ID = 'sha256:a5626236433f698bf01604a3e0bf2dc69e3b9e2b0a9e54785c777ccbb32624e4'
python -B .purple-team/onboard.py check --ids
Remove-Item Env:PURPLE_TEAM_APP_IMAGE,Env:PURPLE_TEAM_EXPECTED_IMAGE_ID
```

Both retries passed with 11 form decisions, HTTP 200 app responses and scorer HTTP 204 acknowledgements; the out-of-scope health request returned HTTP 200 without scoring. Empty, missing, repeated, and unsupported-content-type cases produced no-score. Four benign controls were classified by the development detector; this confirms handoff only, not accuracy. Raw values were absent from telemetry. `blocking_enabled=false`; each check reported no remaining containers, networks, or volumes. `rollback` removed 12 managed files, retained zero preexisting files, and removed the generated `.purple-team` directory.

## Assessment and Express check rerun

```powershell
python -B scripts/assess_compose.py express --output evidence/defensive-assessment-phase3-20261125/operator/express-assessment.json
python -B scripts/assess_compose.py django --output evidence/defensive-assessment-phase3-20261125/operator/django-assessment.json
```

Expected: revision-bound, redacted reports with exact image/source binding, Express health and `PT-BAC-001` results, Django candidates, tool availability, and cleanup. Actual: Express exit 0, 10 successful checks, 0 candidates, 0 confirmed findings, 4 not run; source-current image `sha256:b198262b406b1613ac60b6d8e0e518dd39f437521f8648e5414951ec2bdc90b1` matched source. The `PT-BAC-001` check passed with synthetic root/owner HTTP 200 and cross-owner HTTP 403; health passed. The temporary image `sha256:3bb82b9719198e7fe81afd2a905e3e687434790f7ddd49a821c5944cd76ea456` and build context were removed.

Django exit 0, 8 successful checks, 2 scanner candidates, 0 confirmed findings, 4 not run. Its current assessment pin `purple-onboarding-django:assessment-reviewed-20261125`, ID `sha256:a5626236433f698bf01604a3e0bf2dc69e3b9e2b0a9e54785c777ccbb32624e4`, matched the current app source. The two candidates are redacted `detect-secrets` secret-keyword reviews in the fixture; neither is confirmed. The Django database-backed health endpoint was not exercised by the documented assessment.

Both reports list these four checks as not run: invalid/stale local Grype advisory database (built 2026-08-24), no standalone dependency lock/manifest, `pip-audit` absent, and Trivy absent. Local Semgrep 1.173.0, detect-secrets 1.5.49, and Grype 0.114.0 ran/queried without refreshing advisory data or using a remote service.

Full redacted reports: `express-assessment.json` and `django-assessment.json`. Onboarding outcomes are summarized in `onboarding-results.json`.

