# Capstone expansion demo record

## Express local workflow

Run the pinned local fixture workflow:

```powershell
.\scripts\demo_secure_ci_integration.ps1 -App express -RunId exp-express-20261204-01
```

The exact seven-file onboarding proposal installed and idempotent reapply added zero files. Unit, Semgrep, detect-secrets 1.5.0, Compose, and required checks passed. Grype 0.121.3 and Syft 1.57.2 produced an eligible release with zero Critical/High/Unknown findings and three Medium findings. The approved manifest passed integrated and manual clean-release stages in separate disposable projects, with health, independent PT-BAC-001, and cleanup verified. See the [clean-release summary](phase-3/express-clean-release-20261204-01/summary.json).

Integrated time to verified staging was 9.413 seconds from the stage entrypoint; manual time was 47.091 seconds from evidence review. These start boundaries differ. The Express numbers do not support a speed ratio. Active operator time and approval wait were not instrumented.

## Django local workflow

The original run `django-20261204-02` remains held by Grype. The owner-approved one-file Dockerfile change removed SQLite support from the PostgreSQL-backed fixture. Updated-source run `django-20261204-09` passed all five local CI checks and the release policy. Its approved release digest `f9968399fa4f14f157b3d076648932076d0348bc7d6cf012e9c5ca661141e4b9` has manifest `sha256:d310f995d010f8ffc1a22497afeee1777817a4e656d5a63956844c8b1a0961ee`.

Both integrated and manual isolated Compose projects passed running-image identity, PostgreSQL-backed HTTP 200 health, defensive tests, independent PT-BAC-001 owner/cross-owner checks, and teardown with zero containers, networks, and volumes. The integrated stage-to-verified measure was 12.037 seconds after shared approval/preflight. The manual trial took 113.495 seconds from Docker load after the same preflight (the comparable stage-entry boundary), or 125.668 seconds from evidence review. It recorded 10 top-level actions. See the [integrated lifecycle](phase-2/django-20261204-09/staging-run-01/lifecycle-summary.json) and [manual lifecycle](phase-2/django-20261204-09/manual-stage-run-01/lifecycle-summary.json).

## Post-release SBOM monitor

Three real Grype scans of the same approved Express deployment, manifest, and SBOM matched `CVE-2025-60876` and deduplicated to `DEP-c06e147b6f64f7b72639`. The exact approved Node 22 scratch replacement passed running-image identity, health, PT-BAC-001 and teardown. A fresh Grype 0.121.3 scan with valid DB v6.1.10 found zero matches and the affected BusyBox packages were absent from the replacement SBOM. The real finding closed. Re-verifying closure with the saved retest was idempotent and left the real finding state unchanged. See the [replacement lifecycle](phase-4/express-node22-scratch-proposal/replacement-lifecycle-summary.json), [closure re-verification](phase-4/replacement-closure-reverification-20261204-01/verification.json), and [corrected monitor package check](phase-4/monitor-package-verification-final-20261204.json).

The separate `CAPSTONE-SYNTHETIC-20261204-01` redacted replay remains open with two observations. It is not a real advisory or Grype detection. Its UTC-aware advisory-to-alert correction is 0.14 seconds; the original erroneous negative interval is preserved as history and superseded by the [timing correction](phase-4/later-advisory-replay-20261204-01/timing-correction.json).

## Comparison status

All 24 app/method/case cells are complete: four clean-release runtimes, eight expected stale-approval/wrong-image pre-Compose holds, four failed-defensive holds, four missing-retest holds, and four passing-retest isolated closures. Each row records expected and observed outcomes. The 12 additional manual/integrated trials used the same timing boundary and list elapsed time and operator actions in the [results table](results-table.md); full identity, PT-BAC-001, no-port Compose, and teardown evidence is in the [matrix verification](phase-3/remaining-trials-20261204/matrix-verification.json).

Four integrated attempt-01 retests were superseded after a runner assertion incorrectly required an empty project immediately after staging. Their projects tore down cleanly, with no finding-state change; all four corrected attempt-02 runs passed. Details are in the [runner correction record](phase-3/remaining-trials-20261204/trial-runner-correction.json).

## Hosted release, data readiness, and limits

Hosted Express trusted release run [47405576696](https://github.com/ThiagoMicki1/capstone-secure-ci-integration-20261204/actions/runs/47405576696) succeeded and produced an eligible artifact for source `90d6df55638552bf9d3cae1285c9ffe36149aaf6`. Nine extracted payload hashes and the OCI archive/SBOM hashes were verified. The GitHub API ZIP digest is recorded, but the downloaded ZIP itself was not locally rehashed: a direct archive-stream probe returned HTTP 403. This hosted image is distinct from the local comparison image and was not staged. See [hosted run verification](phase-6/hosted-express-release-47405576696/verification.json).

The ML-versus-rules outcome remains held and unmeasured. Candidate review found that Mendeley v1 is CC BY 4.0 but does not establish independent path-traversal-only labels, per-class/group support, URL/payload field semantics, or separation from project-used Mendeley v2. WAMM derives from SR-BH 2020, whose public test split was already used for model-only evaluation. HttpParamsDataset is parameter-only without verified group support, and ECML/PKDD reuse terms remain unresolved. No candidate archive or row was downloaded or scored, and no exact-cohort release was requested. See the [candidate assessment](phase-5-data-readiness.md) and its [preserved prior verdict](phase-5-data-readiness-before-20261204-review.md).
