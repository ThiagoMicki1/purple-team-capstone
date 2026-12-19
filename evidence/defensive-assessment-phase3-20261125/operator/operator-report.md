# Phase 3 cold-start assessment review

**Assessment result: Express PASS; Django has open review/tool gaps.** The v2 assessment output distinguishes successful checks, unconfirmed scanner candidates, and checks that did not run. The overall cold-start guide is **PARTIAL**: the assessment result is clear once the current source snapshot is supplied, but a clean checkout of the published Git revision/package does not contain all assessment inputs, and the documented form-profile command initially used app images without the configured route.

## Express image/source finding

The historical Phase 1 comparison identified an image/source mismatch on the old Express image `purple-onboarding-express:phase2-input-profiles-20261124` (`sha256:bb0ee15d…e8b80f3`): embedded `app.mjs` hash `979d3ac6…388d967` differed from current source `5b8fdeb8…40aee3`, and the image-pinned `PT-BAC-001` check failed. The Phase 2 review pinned `purple-onboarding-express:phase2-assessment-reviewed-20261125` (`sha256:b198262b…bdc90b1`). This cold-start rerun confirmed that pin matches both app/test source hashes, the health check passes, and `PT-BAC-001` passes with synthetic root/owner HTTP 200 and cross-owner HTTP 403. The Express assessment reports 10 successful checks, no candidates or confirmed findings, and 4 not-run checks. This is an assessment-integrity result; it does not confirm or resolve an application vulnerability.

## Django and local-tool gaps

The fresh Django report uses `purple-onboarding-django:assessment-reviewed-20261125` (`sha256:a5626236…32624e4`) and reports that its embedded source matches the assessed `app.py`. It has 8 successful checks, 2 unconfirmed `detect-secrets` secret-keyword candidates, no confirmed findings, and 4 not-run checks. The database-backed Django health endpoint was not exercised. The prior Phase 2 review and coverage matrix still say the Django image/source mismatch is open; that statement is stale against this fresh report. No source, matrix, or documentation change was made here.

Both reports leave the following coverage open: local Grype 0.114.0 has an invalid advisory database built 2026-08-24; neither fixture has a standalone dependency lock/manifest; `pip-audit` and Trivy are unavailable. Semgrep 1.173.0 and detect-secrets 1.5.49 are available. No advisory refresh or network service was used.

## Cold-start onboarding observations

Two clean app Git checkouts were created from the documented Express/Django fixtures. Discovery proposed the same form profile and correctly marked it pending until approval. The standard install added 12 files and repeated install added zero; ordinary checks returned HTTP 200. With the Compose `:local` image tags, `check --ids` returned 404 for all 11 configured form cases while health returned 200. The retry with the source-current pinned app image passed on both apps: 11 benign form decisions, HTTP 200 app responses, scorer HTTP 204 acknowledgements, 4 explicit no-score cases, redacted telemetry, and blocking disabled. The model classified four benign controls; this verifies handoff only and is not an accuracy result. Rollback removed the 12 generated files and the checks reported no remaining Compose resources.

The current Compose guide does not show the `PURPLE_TEAM_APP_IMAGE`/`PURPLE_TEAM_EXPECTED_IMAGE_ID` selection used to run the pinned app image. A direct attempt to use the sample app directory inside the parent repo also failed the installer’s Git-root requirement; creating separate app-root checkouts resolved it. The guide says to use an app Git root, but the in-repo sample directories are not independent Git roots.

## Reproducibility limitation

The original repository HEAD was `585a853dff45c21475fa375bf0bd27b6026ac834`. The current Compose guide, onboarding tool, assessment tool/rules, helper modules, and test fixtures used for this run were untracked at that HEAD. I copied these specific working-tree inputs into a temporary local clone and committed them as scratch revision `3c2613baba939c26a0503d9509390735c1e7103a`; the assessment reports bind to that snapshot. The delivered `installer-source.zip` (SHA-256 `650cf9945aa19626955c8c413fae2e1b4455c148ed2c1c4b43715dc19f9ac8e1`) contains `onboard_compose.py` and the Compose guide but not `assess_compose.py` or `security_assessment_rules.yml`. A fresh clone of the original Git HEAD or the package alone therefore cannot reproduce this complete onboarding-plus-assessment run.

This was an independent agent run with new scratch/app checkouts, but it used the same workstation and Docker daemon; it was not a separate machine or engine. The original holdouts and private split artifacts were not opened. No labeled fixtures were used. No live traffic, gates, or production configuration were changed.

Cleanup verification passed: the temporary clone and app checkouts were removed; both assessment-only image tags were absent; Compose cleanup and app rollback checks had already reported zero remaining resources. The only retained files are the redacted evidence listed below.

## Evidence

- [Express assessment](express-assessment.json)
- [Django assessment](django-assessment.json)
- [Onboarding results](onboarding-results.json)
- [Command ledger](commands.md)
- [Scratch source manifest](scratch-source-manifest.json)
- [Package-content check](clean-package-content-check.json)
- [Cleanup verification](cleanup-verification.json)

