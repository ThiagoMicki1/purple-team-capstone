# Approval-driven security CI

Add security CI when the agent first onboards a repository. The agent inspects the repo, recommends a CI configuration, and produces a reviewable change after owner approval. Once installed, CI evaluates later changes automatically and supplies evidence to the existing finding retest workflow.

**Onboard → recommend CI → owner reviews → install and verify CI → assess → confirm → gate → fix → retest → monitor**

The first implementation targets GitHub Actions and the checked-in Express Compose reference app. It must also recognize an existing compatible workflow and a repository for which it has insufficient build or test information. GitHub changes and hosted execution require authorization for the named repository and action. The lab promotion target is an isolated Compose app. Keep findings, ML detector decisions, and CI release decisions under their respective existing policies.

## Phase 1 — Read-only inventory and recommendation

- Verify the Git root and identify the target repo, default branch when available, checked-out revision, and any working-tree drift relevant to the proposal. Inspect existing Actions workflows, Dockerfiles, Compose files, dependency manifests and lockfiles, test commands, and the app health check. Treat repository content as input data. Discovery reads configuration and writes only its requested proposal output. It does not run repository code, workflows, builds, scanners, or app requests.
- Reuse the onboarding command pattern and the existing assessment checks. For each proposed check, record whether the repo already has an equivalent, needs a managed addition, or lacks a prerequisite. Record independently observed GitHub settings when authorized and otherwise mark them unknown. Unavailable prerequisites need an explicit disposition.
- Return a plain-English summary, the proposed workflow diff or preview, and a versioned proposal with the intended checks, triggers, permissions, build inputs, designated test commands, image target, promotion policy, and rollback. Show any GitHub settings that need a separate admin change. Include a stable digest and bind the proposal to the reviewed configuration, target repo, and expected base.

**Exit checks.** A fresh fixture produces a proposal, an existing compatible check is reused, and missing or unsupported inputs are reported explicitly. Repeating discovery on the same inputs produces the same proposal. Source files and GitHub settings stay as found.

## Phase 2 — Approve, preview, and install

- Follow the onboarding installer’s existing preflight, managed-file and rollback approach where it fits. Accept an affirmative review from an authorized owner or operator of the exact proposal digest and target. A local approval record represents operator intent. GitHub identity and authorization come from the authenticated repo and PR controls for hosted work.
- Recheck the proposal digest, Git root, revision and relevant file hashes immediately before writing. Default to a preview. Apply through a local branch or disposable checkout with a narrow managed diff. Preserve existing workflow ownership and reject unexpected file conflicts before writing. Identical reapplication must add zero files. Recovery must be safe after a partial write. Rollback removes only managed changes that still match their recorded content or reverts the installation PR for a merged change.
- Reuse existing jobs where they are equivalent. Otherwise install a reviewable repo-local workflow and any minimal reviewed, versioned files it needs. The target repository checkout must carry or immutably reference all required scripts and rules. The workflow must run from a clean checkout of the target, without relying on paths in the Capstone checkout.
- An approval may include opening a draft PR and running GitHub Actions in the named repo. Otherwise deliver the local diff and continue fixture verification. Record any required status checks, ownership review, or permission changes for the repo admin. Begin requiring the named status check after a hosted run verifies the check exists and reports correctly. Report branch protection, push protection, and environment approval separately and verify each setting before claiming enforcement.

**Exit checks.** A recorded fixture approval enables the exact proposed changes. Missing approval, stale proposal, wrong repository, and conflicting managed files all prevent the install. Reapply adds zero files. Rollback preserves unrelated files and workflows. A hosted install requires its own evidence of the approved PR and run.

## Phase 3 — Run the PR security checks

- Use pull request events for unprivileged testing. Use read-only permissions, pinned Actions, a fresh isolated runner, and credential-free PR jobs. Validate config, run the repo’s existing defensive checks, and run Semgrep and detect-secrets with pinned tools and reviewed rules. Use a trusted baseline for existing scan results when applicable. Return redacted candidates and make the blocking criteria explicit. Repository push protection is a separate capability when available and approved.
- Use a single required status that evaluates all required job outcomes, including skipped, canceled, and missing results. A required scanner that fails to run must hold the change. Distinguish confirmed policy failures, scanner candidates, and explicitly optional checks. Use minimum permissions for artifact upload and keep privileged release jobs independent of PR artifacts, caches, and credentials.
- Save the tested checkout SHA, tool versions, rule and policy digests, outcome for each check, and redacted results. For pull requests, record the head and tested merge revision separately when they differ.

**Exit checks.** Check a passing change and a failing defensive regression. Use non-secret synthetic fixtures to verify secret-report redaction and policy decisions. Prove that required checks cannot pass through a skipped scanner or malformed report. Preserve the existing lab regression results.

## Phase 4 — Build once, create an SBOM, and enforce release policy

- From an approved protected-branch or release revision, verify the checkout and build the candidate once. Run the required source checks against that revision. Identify the specific platform and artifact used in the lab. For registry promotion, use the actual manifest digest and avoid substituting a local Docker image ID or a mutable tag. For local proof, export one OCI artifact and preserve its identity through scanning and staging.
- Generate a CycloneDX JSON software bill of materials (SBOM) from the exact image with Syft. Scan that SBOM with Grype and record the advisory database version and date. Require a valid database within the agreed freshness window. Use versioned release criteria for blocking findings and documented owner-approved exceptions with scope and expiry. Keep deterministic policy tests separate from the real scanner run. Network or scanner failures, stale databases, or missing artifacts must produce an explicit hold.
- Bind the tested commit, image digest, SBOM and scan hashes, policy version, scanner and database identity, and decision in a release record. Publish only authorized, redacted evidence. Where available and in scope, attach and verify build and SBOM attestations on the exact digest. A local hash check provides integrity evidence for the local exercise.

**Exit checks.** Verify real SBOM creation and a real advisory scan of the candidate. A test fixture proves the policy holds on a blocking advisory, stale database, missing evidence, and artifact mismatch. If a real candidate violates policy, keep it held, document the result, and resolve it through the agreed rules before attempting promotion.

## Phase 5 — Approve isolated promotion and hand results back to the finding loop

- Present the specific passed release record and digest for owner approval. For hosted promotion use a protected environment when supported, along with digest-specific approval and a scoped deploy identity. Keep ordinary PR checks credential-free. When protected hosted deployment is unavailable or unapproved, use the isolated local path and record the hosted step as unverified.
- Verify the expected repository, protected source revision, release record and artifact before promotion. Start the approved image in isolated Compose, verify the running identity, run ordinary-use checks and the approved defensive regression, and record the outcome. Prove rollback to the previous approved digest or clean teardown if there was no prior deployment. A rebuild requires a new release record and approval.
- Pass revision-bound CI and retest evidence to the existing finding workflow. A green CI run is one input. Gate retirement still requires the existing independent, finding-specific retest and verified running revision or image. Hold a finding open if its evidence is missing, failed, stale, or mismatched.
- Deliver the operator commands, a plain-English result, an evidence index, and a short demo. Include tree status, what passed, what failed or did not run, and whether each result was from a local-equivalent run or hosted Actions.

**Exit checks.** Demonstrate one held release and one eligible release that starts only with approval of the same digest. The running image and retest evidence match that release. A wrong digest or missing approval cannot promote. Verify rollback and confirm ordinary and existing defensive checks still pass.

## Execution and evidence

Continue automatically when documented phase exit checks pass. Diagnose a failed requirement, retry within scope, and keep it open until it passes. Continue independent work while a specific authorization or unavailable dependency blocks a step. Ask for decisions on material policy changes and authorization for real target-repo writes or hosted actions, admin settings, and promotion of a specific image. Local fixture tests may simulate approvals only when marked as such.

Save redacted evidence under `evidence/secure-ci-onboarding/`. Include the proposal and approval digests, install and rollback results, regression logs, PR and release check outcomes, SBOM and advisory evidence, image identity, approvals and final scope. Keep secrets, raw scanner matches, and capstone holdouts outside this evidence.

## References

- Existing [onboarding installer](../../../../scripts/onboard_compose.py), [assessment guide](../../../main-study/compose-onboarding.md#phase-3--ci-and-operator-handoff), and [CI workflow](../../../../.github/workflows/defensive-checks.yml).
- [GitHub Actions secure use](https://docs.github.com/en/actions/reference/security/secure-use), [required checks and deployment approvals](https://docs.github.com/en/pull-requests/concepts/deploying-code), and [artifact attestations](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations).
- [Syft SBOM generation](https://oss.anchore.com/docs/guides/sbom/getting-started/) and [Grype SBOM scanning](https://oss.anchore.com/docs/guides/vulnerability/scan-targets/).
