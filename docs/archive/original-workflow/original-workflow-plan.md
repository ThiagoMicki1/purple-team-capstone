# Purple Team implementation plan

## Deliverable

Let a developer ask their coding agent to use Purple Team in a supported Node.js/Express repository. The agent asks whether the app is live, configures a safe local review and CI workflow, produces evidence-backed findings and proposed fixes, and records which fixes have been verified. A separate proxy can run the bundled detector in monitoring mode and enforce a temporary, owner-approved gate for eligible findings. Start with SQL injection and cross-site scripting, using Docker Compose and GitHub Actions.

The completed capstone supplies the offline models, fixture checks, reverse proxy, and simulated policy and incident workflow. Its proxy forwards traffic without consulting the detector. This plan adds onboarding, application-specific defensive checks, and a real runtime connection between proxy and detector. It uses source review, defensive invariant tests, and existing approved findings as evidence. Production observations use ordinary authorized traffic and health telemetry. Automated exploit reproduction and attack-style production probes are outside this plan.

## Developer workflow

- **App is live.** Assess an isolated copy first. Present scoped findings and proposed fixes. Ask separately before routing ordinary live traffic through the IDS in monitoring mode. If the measured behavior qualifies and an unresolved finding has an owner-approved rule, enable its temporary gate. Retest on pushes and pull requests. Retire each gate to IDS after its own verified fix is deployed. The owner can also choose monitoring without temporary blocking.
- **App is prelaunch.** Assess the isolated copy and repeat the review, patch approval, and retest cycle. Report the status of each finding and which checks ran. Prepare IDS as a launch option. Enable it on the live app only after the owner confirms launch and approves routing. If the owner launches with an unresolved finding, apply the same readiness and approval requirements as the live branch.
- **Status is unknown.** Continue local analysis and ask the owner to confirm deployment status before any live action.

## Phase 1 — Onboarding and isolation

Create a repository-local installation workflow for coding agents. Ask the live-status question first. Record the supported app entry point, health route, how a deployed revision is identified, and what evidence the owner can provide. Make the resulting Compose and CI changes reviewable. Reuse the current lab and check entry point. Start an isolated copy with synthetic data, scoped credentials, and no access to production services or secrets.

**Exit gate.** A clean checkout of a supported repository can be onboarded twice without duplicate configuration, then start and stop its lab successfully. The live, prelaunch, unknown, and unsupported-profile cases all produce the expected actions. Installation and defensive CI require no production credentials. Show evidence that the lab cannot reach production services.

## Phase 2 — Finding, patch review, and retest

Record a stable finding ID, application revision, family, affected route or input, source evidence, and verifier result. Keep detector alerts distinct from verified findings. Use defensive invariants such as parameter binding at the database boundary and context-appropriate escaping at the rendering boundary. Present a minimal patch and its test for human review. After approval, run the check on the candidate fix with the gate disabled. Run the same defensive checks on pushes and pull requests, and publish a redacted report tied to the exact revision. Include ordinary application behavior and clearly report unchecked areas.

**Exit gate.** One case per family fails its defensive assertion before the fix and passes after the approved patch, with normal behavior preserved. A missing, failed, timed-out, or wrong-revision result leaves the finding open. Push and pull-request runs both publish the correct revision and per-finding outcomes. The workflow demonstrates a new application check through the supported entry point, beyond the original recorder fixtures.

## Phase 3 — Real IDS monitoring

Connect the bundled offline detector to the reverse proxy so it can score actual application requests. Begin in the local lab. Approve data boundaries for the fields scored and retained. Keep logged event data redacted and record the model version, route, classification, and disposition. Use the existing incident lifecycle for acknowledgment, investigation, documentation, and closure. Specify detector timeouts, readiness, and failure behavior. An IDS detector outage forwards requests and raises a monitoring-health alert.

**Exit gate.** Ordinary requests traverse the scoring path without changing application responses. An inert test decision creates a redacted alert and incident record. Detector failure, timeout, restart, and recovery pass. No raw bodies or credentials reach incident logs. Report end-to-end proxy latency against the unmodified baseline, observed false alerts, supported routes, and model version. Get owner approval before running a live monitoring pilot.

## Phase 4 — Enforce and retire a per-finding gate in the lab

Use the same detector and proxy for a narrowly scoped gate. A block requires an unresolved finding, an explicitly enabled rule, the enrolled route and family, and an eligible high-confidence decision. Keep the configured detector-outage behavior scoped to the enrolled route. Give the owner an audited means to return to monitoring. Retire a gate only when a trusted defensive retest passed with blocking disabled and the fixed revision is confirmed running in that environment.

**Exit gate.** Drive the real proxy with ordinary requests and controlled detector decisions. Verify an eligible opted-in request is blocked, benign and out-of-scope requests forward, and unsupported or uncertain signals can alert without blocking. Prove that a passing PR or stale result alone cannot lift a deployed gate. Verify that deploying the approved, retested revision retires only its finding. Cover missing evidence, rollback to an older revision, detector outage, restarts, and manual return to IDS. Report actual HTTP outcomes as well as policy decisions.

## Phase 5 — Owner-approved live rollout and operating handoff

Start with a limited monitoring pilot on a supported app. Use the owner’s existing health endpoint, ordinary application traffic, and health telemetry to check the pilot. Require explicit approval before routing changes and separate approval before enabling any blocking rule. Keep open findings in review while collecting evidence. Enable a narrow gate only after the pilot passes and the owner has approved the response to detector outage. Rehearse rollback and restoration to IDS. Keep any later containment action a separate, audited decision.

**Exit gate.** An independent operator follows the runbook and demonstrates both onboarding branches, the fix/retest/release cycle, incident handling, and rollback. The monitoring pilot meets approved service budgets, direct origin reachability matches the deployment design, and telemetry confirms the deployed revision before any gate retires. For enabled blocking, record the owner’s approval, eligibility evidence, and the route, finding, and rollback control. Where evidence is insufficient, close the rollout in IDS mode and record why.

## Pilot criteria and approval rules

- Approve latency, error, false-alert, and rollback budgets before collecting pilot results. Suggested starting criteria are at most 20 ms of added p95 end-to-end latency under representative load, zero unintended blocks in the agreed staging acceptance suite, and restoration to monitoring within five minutes in the rollback drill. Record workload, duration, and sample counts.
- Require fresh, labeled evidence relevant to the app and enrolled route before learned blocking. Record per-family precision, recall, benign false-positive rate, and uncertainty. The capstone’s public results and benign-only target capture are insufficient on their own for this decision. If relevant positive evidence is unavailable or the budget is missed, stay in monitoring. Tune only on development evidence and use a fresh evaluation set for another readiness decision.
- Reuse the current checks, detector bundle, proxy, and policy where they meet the new requirements.
- Work on one phase at a time. Diagnose a failed check, try a targeted correction, and rerun the failed check plus affected regressions. Preserve the results. Keep an unverified gate open and give the owner the concrete blocker if meaningful work cannot continue. After each passing phase, report expected and actual results, evidence, remaining risks, and requested decisions. End the turn and wait for explicit approval naming the next phase. Phase approval is separate from approving a source patch, a live routing change, or an enforcement rule.

## Project references

- [Original scope and workflow](../../main-study/project-scope.md)
- [Capstone final evidence](../../main-study/final-evidence.md)
- [Existing protection demo](../../main-study/phase-5-protection.md)
- [Per-finding protection](../../adr/0013-track-protection-per-confirmed-finding.md) and [detector failure behavior](../../adr/0014-use-mode-specific-detector-failure-handling.md)
