# Capstone expansion protocol

Frozen 2026-12-04, before collecting new expansion results.

## Scope and baseline

Compare the existing secure CI handoff with a manual handoff on the checked-in Express and Django Compose fixtures. Keep the two original reference apps and one later advisory finding as the core scope. Use the existing synthetic PT-BAC-001 ownership controls as the defensive retest. This is local fixture evidence; it does not establish a live application vulnerability or production deployment.

The Express baseline is [traceable-demo.json](../../../../evidence/secure-ci-integration/demo/demo-20261204-06/traceable-demo.json): source revision `cda5defb4b6bc6efe2da92c156fff2b526c788de`, release digest `18ce41dd382bd3f22bcae3407bb898eb32abf8faf0653f8edc229b4671fc14fb`, manifest `sha256:c01d02df93c2ee67bcf0479a7e4d3ce9c68d8821218a5882c97be183efef894e`, exact-image local staging passed, and independent PT-BAC-001 retest passed. The hosted PR and main-push CI runs passed; the hosted trusted release failed before producing an artifact. Its approved `-B` fix is applied locally and passed 11 policy tests, but no hosted retry result is in the saved evidence yet.

The historical Express local secret-scan report used detect-secrets 1.5.49 while the corrected workflow and frozen policy pin 1.5.0. Reuse the old release only as provenance; rerun the Express local CI under the frozen scanner pins before including it in the paired comparison.

## Frozen tools and controls

- Secure CI policy: `secure-ci/v1`; required jobs: unit, Semgrep, secrets, Compose, and the required aggregate.
- Pins: Semgrep 1.173.0, detect-secrets 1.5.0, Syft 1.57.2, and Grype 0.121.3. Grype blocks Critical, High, and Unknown; its database age limit is 168 hours. Record the actual DB built time and version for each scan.
- Build each app once from its reviewed source revision. Both methods receive the same release record, CycloneDX SBOM, Grype output, source-scan outputs, policy, OCI archive, test identity, and synthetic scenario inputs for that app.
- Use separate clean disposable Compose projects and finding-state files for every app/method/case cell. No public test, Juice Shop holdout, raw dataset, or private split artifact is part of this study.
- Case order is fixed as clean release, failed defensive test, stale approval, wrong image, missing retest, and passing retest. For Express, run integrated then manual on odd-numbered cases and manual then integrated on even-numbered cases; reverse that order for Django. One run per cell; report counts, not statistical confidence intervals.

## Methods and measurements

The **manual handoff** uses the documented commands one step at a time: inspect the proposal, approve its exact file scope, install, run each required check, create and review the release evidence, verify the exact OCI identity, stage only under a matching image approval, and run the independent retest. The **integrated handoff** uses the normal onboarding and generated CI/release/staging entry points. Neither method changes app source or activates a runtime gate.

Count one operator action for each human-started command, file edit, evidence review, or approval decision. Count automated subcommands inside a runner as zero separate actions. Record process wall time separately from active operator time. `time_to_verified_staging` starts at the first action for the clean-release case and ends when the staging record verifies the expected running image, health, and defensive test. For held cases, report time to the correct hold. Record CI wall time from job start through required aggregate completion. Record owner approval waiting separately; local simulated approval wait is zero. Do not infer a fresh-operator effect; one operator runs the local study.

| Case | Expected integrated and manual decision |
|---|---|
| Clean release | Required checks pass; release is eligible; exact approval permits staging; observed image, health, and defensive test match. |
| Failed defensive test | Hold release or reject staging; do not promote or close a finding. |
| Stale approval | Reject before staging; preserve the release and finding state. |
| Wrong image | Reject before staging; preserve the release and finding state. |
| Missing retest | Keep the intended finding open; no state change. |
| Passing retest | Accept the image-bound independent retest and change only the intended finding. |

Report per-case expected and observed decisions, correct decisions, wrong holds, incorrect promotions, incorrect closures, operator actions, active operator time, elapsed time, CI overhead, and approval wait. A stage or closure counts as correct only when its release, image, test, and finding evidence bind to the same approved fixture run. If an exact-image approval is missing, hold that positive case and report the dependency; do not stage by inference.

## Reuse and exclusions

Reuse the verified historical Express staging/retest as baseline evidence at its recorded scope. New paired timing and Django results must be collected after this freeze. Keep hosted GitHub results distinct from local results. A redacted advisory replay is labeled as replay and never presented as a real scanner detection. The fixed ML-versus-rules protocol may proceed only on fresh, rights-cleared, independently labeled data; otherwise report data readiness only.
