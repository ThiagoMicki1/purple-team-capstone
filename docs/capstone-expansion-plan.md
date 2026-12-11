# Capstone expansion after secure CI integration

Verify that secure CI transfers from Express to Django. Compare the integrated workflow with a manual handoff, then close a post-release dependency finding using an existing SBOM. Run a separate ML-versus-rules experiment when fresh, independently labeled data meets its eligibility checks.

## Execution status

- **Phase 1 passed.** The frozen protocol and baseline are in [capstone-expansion-protocol.md](capstone-expansion-protocol.md) and [phase-1-baseline.json](../evidence/capstone-expansion/phase-1-baseline.json). The exact approved Express release passed integrated and manual clean-release staging in separate disposable Compose projects. Both running-image checks, PT-BAC-001 retests, and teardowns passed. See the [two clean-release cells](../evidence/capstone-expansion/phase-3/express-clean-release-20261204-01/summary.json).
- **Phase 2 passed for the local scope.** The approved one-file Dockerfile patch was rebuilt in a disposable checkout; all five local CI checks and release policy passed. The exact approved image passed one integrated no-port internal stage, database-backed health, independent PT-BAC-001, and zero-resource teardown. Django GitHub Actions were not run. See the [patched release verification](../evidence/capstone-expansion/phase-2/django-20261204-09/approved-patch-release-verification.json) and [stage lifecycle](../evidence/capstone-expansion/phase-2/django-20261204-09/staging-run-01/lifecycle-summary.json).
- **Phase 3 passed.** All 24 app/method/case cells are complete: four clean-release runtimes, eight correctly held pre-Compose stale-approval/wrong-image controls, and 12 full Compose failed-defensive/missing-retest/passing-retest trials. Every row records expected and observed behavior. New manual and integrated trials share a timing boundary; the four corrected integrated retries and their clean attempt-01 teardowns remain documented. See the [results table](../evidence/capstone-expansion/results-table.md), [trial verification](../evidence/capstone-expansion/phase-3/remaining-trials-20261204/matrix-verification.json), and [runner correction](../evidence/capstone-expansion/phase-3/remaining-trials-20261204/trial-runner-correction.json).
- **Phase 4 passed for the real finding lifecycle.** Three real Grype scans on the original approved deployment deduplicated `CVE-2025-60876`. The exact Node 22 scratch replacement passed isolated staging, health, PT-BAC-001, a fresh valid-database Grype scan with zero matches, and teardown; the affected BusyBox packages were absent and the real-only finding is closed. Closure re-verification was idempotent and did not rewrite the finding state. The later-advisory replay remains explicitly synthetic and separate, with a corrected 0.14-second timing. See the [lifecycle evidence](../evidence/capstone-expansion/phase-4/express-node22-scratch-proposal/replacement-lifecycle-summary.json), [monitor verification](../evidence/capstone-expansion/phase-4/monitor-package-verification-final-20261204.json), and [monitor join](../evidence/capstone-expansion/phase-4-monitor-demo.json).
- **Phase 5 remains held and unmeasured.** The new Mendeley v1 metadata lead is rights-cleared but lacks independently verified path-traversal labels, group support, field semantics, and defensible separation from the project-used Mendeley v2 source. WAMM is derived from the already-used SR-BH source. No candidate passes all gates; no evaluation was scored. See the [updated data-readiness verdict](../evidence/capstone-expansion/phase-5-data-readiness.md).
- **Phase 6 package is reconciled.** The results table, operator guide, demo, summary, hosted Express run 47405576696, payload hashes, and focused regressions are linked from the package verification. All 24 comparison cells are complete. The ML-versus-rules result remains explicitly unmeasured; the candidate review did not access candidate archives or any protected data.

See the [operator guide](capstone-expansion-runbook.md), [evidence index](../evidence/capstone-expansion/README.md), and [results table](../evidence/capstone-expansion/results-table.md).
The current link/hash check is [recorded here](../evidence/capstone-expansion/phase-6-package-verification.json).

Reuse the existing CI tools and finding records. Limit the core study to two Compose reference apps and one post-release dependency finding. Start in disposable local environments.

## Phase 1 — Verify the Express baseline and freeze the experiment

- Read the [integration plan](secure-ci-integration-plan.md), [evidence](../evidence/secure-ci-integration/README.md), and [operator runbook](secure-ci-integration-runbook.md). Use the newest verified artifacts. The December 4 evidence records local approval-scope and onboarding fixes, hosted PR attempts without a green aggregate, a policy-held build, and a pending staging and retest chain. Preserve failures and reuse verified results at their inspected revision and scope.
- Follow the integration plan for unfinished steps. Check scanner pins and the approved scan scope, including ordinary tracked files, checkout metadata, and known public checksums. Verify a synthetic negative control for any scanner correction. Keep policy-held releases held while addressing the underlying finding in a reviewed change. Prepare Django and monitor work independently while a hosted or release action waits.
- Freeze the comparison protocol before collecting results. Give the manual and integrated handoffs the same app fixtures, scanner outputs, tests, policy, and expected decisions. Record case order, repeat count, what counts as a manual action, and the timing boundaries. Measure CI duration, active operator time, and approval waiting time separately.

**Pass when.** The Express evidence map and protocol are saved. Use Express results in the paired study only after the CI output, approved staging, and finding-specific retest can be traced to the same release. Track hosted verification by actual run, event, and tested revision.

## Phase 2 — Extend the secure CI workflow to Django

- Add the minimum supported Django configuration to the existing Compose onboarding, CI, release, and staging commands. Reuse the checked-in Django fixture, its approved ownership checks, and existing assessment logic. Bind the health, build, and test configuration to the reviewed proposal. Preserve Express behavior.
- Exercise discovery, review, approved install, reapply, CI, SBOM creation and scanning, eligible release, exact-image staging, independent defensive retest, and teardown or rollback. Use approved ordinary controls and synthetic state. Stay within the fixture's verified database and route scope.

**Pass when.** The same entry point proposes the correct Django checks and writes exactly the approved files. An eligible Django staging run and a negative retest control produce the expected results. Express regressions still pass. Identify hosted and local-equivalent results separately.

## Phase 3 — Run the paired workflow comparison

- Compare the manual and integrated handoffs on both apps under the frozen protocol. Use predefined cases such as a clean release, a failed defensive test, stale approval, wrong image, missing retest, and a passing retest for one finding. Vary case order where feasible. Preserve failed runs and retries.
- Report correct decisions, wrong holds, incorrect promotions or closures, operator actions, time to verified staging, and added CI runtime. Include denominators and per-case outcomes. Have a fresh operator follow the runbook when one is available and record who performed the run.

**Pass when.** The results table covers both methods and both apps over the predeclared cases. A valid integrated retest changes only the intended finding. Invalid evidence preserves the required state. An interrupted or incomplete comparison is reported with the missing cases and actual constraints.

## Phase 4 — Detect and resolve a dependency risk after release

1. **Register one verified deployment.** Store repository, environment, source revision, release record, observed image identity, SBOM hash, and verification time. Use the original CycloneDX SBOM from the running approved artifact.
2. **Rescan the stored SBOM.** Add a repeatable command using the existing Grype reports and a valid, sufficiently fresh advisory database. Record scanner, database, image and SBOM identities, scan time and outcome. First verify this via manual invocation in isolated staging. A scheduled job in an authorized repo can call the same command. [Grype scan targets](https://oss.anchore.com/docs/guides/vulnerability/scan-targets/) · [Grype advisory database](https://oss.anchore.com/docs/guides/vulnerability/database/)
3. **Open or update one finding.** Correlate a new advisory with the exact deployed image and affected dependency. Record component identity and version, advisory, severity, first and last seen, and fix availability. Deduplicate repeated scans and make writes safe to retry. Invalid, stale, missing or interrupted scans preserve open findings. A component match is evidence for review and does not establish exploitability in the application.
4. **Verify a reviewed replacement.** Run a focused dependency update through the existing CI and exact-image staging approval. Close the dependency finding only after a fresh verified scan shows the affected component is fixed or removed on the approved running replacement and defensive tests pass. Verify that wrong-image, failed-test, failed-scan and unrelated evidence preserve the finding. Keep dependency closure and temporary runtime gate retirement as distinct decisions.
5. **Prove the later advisory.** Use verified historical advisory snapshots if available. Otherwise use an explicitly labeled redacted replay while keeping the original deployed SBOM and image fixed. Independently run the real Grype scanner on the stored SBOM. Record which decisions came from the scanner and which came from replay. Measure advisory-to-alert time, duplicates on repeat scans, and closure correctness.

**Pass when.** The unchanged deployed image is correctly identified, a later advisory opens exactly one finding, repeat scans update it, and only a verified replacement closes it. The evidence includes a real scanner run and a repeatable advisory lifecycle. [NIST secure development and vulnerability response](https://csrc.nist.gov/pubs/sp/800/218/final)

## Phase 5 — Test whether ML adds value over rules

- Freeze the existing CMDi and path-traversal models and cutoffs and a fixed rules baseline. Predeclare data eligibility, classes, input projection, metrics, and handling for insufficient support. Use the [existing label-screening protocol](cmdi-lfi-extension-protocol.md) as context for the research question.
- Use only fresh rights-cleared data with independently assigned labels. Audit dataset and template overlap using authorized provenance and keep every example inert and offline. Keep the original capstone and extension holdouts, private membership records, and original raw data outside this experiment.
- Score both methods on the same eligible rows. Report precision, recall, benign false alerts with denominators, paired disagreements, and latency. Report grouped uncertainty where support permits. If independent labels or sample support cannot be verified, deliver a data-readiness report and keep the confirmatory result open. [ML evaluation pitfalls in security](https://arxiv.org/abs/2010.09470)

**Pass when.** Publish the frozen protocol, eligibility evidence, and aggregate comparison with its limits. A missing qualifying dataset leaves the ML result unmeasured and allows packaging of the completed CI and dependency work.

## Phase 6 — Package and verify the capstone evidence

- Deliver an operator runbook and a short demo showing the Express–Django comparison and one post-release finding from first alert through verified closure. Include the ML result or the data-readiness verdict. Distinguish local, hosted and replay evidence, and record held and unrun steps.
- Save redacted outputs under `evidence/capstone-expansion/`. Tie decisions to source revision, image and SBOM digests, scanner and advisory versions, approvals, timings and finding IDs. Keep large artifacts outside the repo with verified hashes and references. Map the resulting claims to the IEEE report and presentation requirements.

**Pass when.** The guide and evidence let a clean operator follow each completed experiment and verify its stated scope. Every remaining gap has an explicit status and blocker.

## Automatic continuation and approvals

When a phase passes, save expected and observed results, give a brief update, and continue automatically. Diagnose failed checks, retry within scope, and do independent work while a specific action waits. Routine local implementation, evaluation, and disposable fixture verification have standing authorization through the agent prompt.

Use action-specific authorization for remote GitHub changes or hosted runs, configured schedules on a real repo, a reviewed target-app patch, an exact release promotion, and temporary runtime gate activation. Reuse existing approvals when they cover the exact action. Mark simulation as such in disposable fixtures. Follow [AGENTS.md](../AGENTS.md) and preserve the capstone holdout restrictions.
