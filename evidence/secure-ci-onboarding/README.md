# Secure CI onboarding evidence

## Scope

The installation and release runs used disposable Express repositories under the local temporary directory. No real target repository, hosted Actions run, branch protection, push protection, or environment setting was changed. No capstone holdout, raw source dataset, or private split/audit artifact was opened or enumerated.

## Owner approval flow

1. Discovery produced a proposal bound to the fixture root, base revision, digest, and seven-file scope. The current code proposal is in [the final disposable review](phase-4/eligible/owner-review.md).
2. The fixture owner record [approves that exact proposal digest](phase-4/eligible/owner-approval.simulated.json) with `simulation=true`; it is explicitly a local simulation, not real owner approval.
3. The preview listed seven managed additions, installation added seven, and identical reapplication reused all seven with zero writes. Phase 2 also covers stale approval, scope mismatch, conflict, partial-write, and rollback controls.
4. The owner replied `continue` to approve local staging of release `d5585cbe83b3463e6b7c9ddce1d7d23cc3f7ab600e7f69b23b5ded7502e775d7` at source `e99b258c2b12f0198fadd0397fb07e6faaf2cdfd`, manifest `sha256:1b4588eae5c69b277561340922a8771ef44a2fbb28c463ffc421498912271d3f`. The first runner attempt failed closed and rolled back because Compose waited on its one-shot defensive service. The corrected Compose sequence passed health, test, and digest checks, then cleaned up. That approval does not bind a later source revision or release record.
5. The updated candidate is [eligible at `edeaac2`](phase-5/candidate-release-fixed-2/release-record.json), release digest `fb03c67cfc4853629d25fe4cbb32fa920950d329ff04c86c18cbc979bcb0ee6a`, manifest `sha256:1b4588eae5c69b277561340922a8771ef44a2fbb28c463ffc421498912271d3f`. The [new approval request](phase-5/promotion-request-fixed.json) is pending. The old approval cannot authorize it, even though the manifest bytes match.

## Local verification

- Phase 3 PR-equivalent checks passed on the clean fixture: unit, Semgrep, detect-secrets, Compose, workflow parse, and aggregate required gate. Synthetic secret and failing defensive regression controls both blocked, with redacted reports.
- The onboarding and release-policy unit suite passed all 19 tests, including staging orchestration, stale/missing approvals, artifact mismatch, stale database, and the current Grype database version format. The focused rerun is in [Phase 5 unit evidence](phase-5/stage-orchestration-unit-rerun.json); the initial test-double failure is preserved alongside it.
- The updated clean revision passed all four local CI jobs and the required gate: [unit](phase-5/local-ci-stagefix/unit.json), [Semgrep](phase-5/local-ci-stagefix/semgrep.json), [detect-secrets](phase-5/local-ci-stagefix/secrets.json), [Compose](phase-5/local-ci-stagefix/compose.json), and [aggregate](phase-5/local-ci-stagefix/required.json). The [release input freeze](phase-5/pre-release-freeze-4.json) binds `edeaac2a4f124785b325ca8f30e48883d2763ed0`.
- Syft 1.57.2 produced CycloneDX JSON; Grype 0.121.3 scanned that SBOM using valid database v6.1.10 (schema 6). The database is within the 168-hour policy window.
- [Held release](phase-4/held-control/candidate-release/release-record.json): synthetic vulnerable dependency control demonstrating a blocking Critical advisory; decision `held`, 1 Critical, 0 High, 0 Unknown; image test passed; never promoted.
- The new [release record and SBOM/scan evidence](phase-5/candidate-release-fixed-2/) are eligible: 0 Critical/High/Unknown, 3 Medium, and a valid Grype database within the 168-hour window. [Cross-check](phase-5/candidate-release-fixed-verification-2.json) validates the source revision, clean checkout, release digest, evidence hashes, scanned manifest, loaded image, database age, and local CI reports.
- [Staging preflight](phase-5/staging-preflight.json) passed. The prior approved image’s [failed wait reproduction](phase-5/stage-wait-reproduction.json) and [corrected Compose diagnostic](phase-5/stage-orchestration-diagnostic.json) are recorded, including clean teardown. The new candidate has not been staged; its digest-specific approval is pending.
- The [evidence integrity audit](evidence-integrity-audit.json) parsed all 159 JSON evidence files, found no invalid JSON or synthetic secret canary, confirmed the held and eligible decisions, and verified the new approval is still pending.

## Hosted verification

Hosted Actions were not run. GitHub settings remain unknown. The task supplied no named remote target or authorization for hosted work.

## Finding loop

[The revision-bound handoff](phase-5/finding-loop-handoff.json) is prepared but awaits staging evidence. No finding was retired or changed. CI and release evidence do not replace the existing finding-specific retest. Existing lab results were left untouched.
