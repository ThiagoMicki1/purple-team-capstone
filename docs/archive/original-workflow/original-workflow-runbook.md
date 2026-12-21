# Purple Team operating runbook

The current handoff is **IDS-only**. The owner reported that a live target and an independent operator are unavailable. The isolated lab is the verified environment. The existing lab gates cover two project-owned recorder routes and controlled decisions. Live routing and enforcement each require a separate owner decision. [Phase evidence and status](original-workflow-progress.md)

## 1. Onboard and assess an isolated copy

Ask the owner whether the app is live before installing the workflow. Record the application, environment, status, entry point, existing health route, and how the owner can confirm the image digest and source SHA of the running release.

| Answer | Operator action |
| --- | --- |
| Live | Install and assess the supported profile in an isolated checkout. Use the local report to review findings with the owner. Request explicit routing approval if a monitoring pilot is ready. |
| Prelaunch | Run the same isolated assessment and fix review. Confirm launch and obtain separate routing approval before a live pilot. |
| Unknown | Continue with local assessment and confirm deployment status before live action. |
| Unsupported | Record the profile mismatch and stop installation. |

Follow the onboarding guide for a clean checkout of the pinned Juice Shop profile, idempotent installation, and the isolated Compose and GitHub Actions checks. Use synthetic data and the lab’s scoped sample accounts. Store only redacted evidence in Git. [Onboarding and installation](original-workflow-onboarding.md)

## 2. Review, retest, and verify a release

1. Record the finding ID, family, affected route or input, source evidence, and current application revision. Treat detector alerts as triage inputs. Use independent defensive checks to verify the finding. If the app has no or partial security-test coverage, generate a revision-bound test proposal from the assessment report; distinguish verified coverage, missing checks, and unknown behavior. Send unclear expected behavior to the owner before writing an assertion. [Test proposal workflow](../../main-study/compose-onboarding.md#propose-tests-for-security-coverage-gaps)
2. Show the proposed defensive check to the owner and obtain approval for that specific assertion. Add only the approved check to its named isolated runner; a test approval does not approve an app-source fix, which requires separate patch approval. Run the check on the exact revision in the isolated copy with blocking disabled. Check ordinary responses and document coverage gaps.
3. Archive the trusted CI report for the exact tested checkout. For GitHub pull requests, identify the tested merge commit. Capture the report digest and each finding’s verdict. Keep the finding open if the result is missing, failed, timed out, or for the wrong revision.
4. After deployment, use trusted runtime telemetry for that environment to map the actual running image digest to the source SHA. Confirm that the approved fix and retested revision are running. A passing CI job by itself cannot retire a gate. Keep every other rule in its current state and audit any retirement. For the recorder lab, the running fixture’s source hash is the per-finding deployment evidence. [CI evidence](../../../evidence/original-workflow/phase-2/hosted-verification.txt) · [Lab release and rollback commands](original-workflow-gates.md)

## 3. Run a limited monitoring pilot after approval

Before collecting pilot measurements, record the owner’s approval of the target environment, cohort or traffic share, eligible routes and fields, retention, measurement window, rollback owner, and all service budgets. Confirm the owner’s existing health endpoint and expected direct-origin reachability from each authorized vantage point.

| Measure | Record before the pilot | Measure during the pilot |
| --- | --- | --- |
| End-to-end latency | Allowed added p95 and representative workload. The plan suggests starting with a limit of 20 ms. | Baseline and monitored p50/p95 over comparable windows, with counts, duration, and route mix. |
| HTTP errors and availability | Allowed increase in error rate, availability floor, and stop threshold. | Count and rate of failures for the baseline and pilot. Check the existing health endpoint and detector readiness independently. |
| False alerts and blocking | Maximum false-alert rate, benign-labeling method, and expected block count for the suite. The plan suggests zero unintended blocks. | Reviewed benign alerts and benign denominator, with unknown labels recorded separately. Verify ordinary requests continue to forward in IDS mode. |
| Rollback | Approved restoration time and the operator with authority to revert. The plan suggests restoration to monitoring within five minutes. | Time from the approved rollback action to verified recovery of ordinary traffic and IDS. |

1. Ask for explicit routing approval after the baseline, stop conditions, rollback command or change record, and evidence sources are agreed. Apply only that approved change. Observe ordinary authorized traffic and existing health telemetry.
2. Confirm the approved path through the proxy and the expected direct-origin access using authorized health checks and deployment telemetry. Record the running revision and monitor proxy health, detector readiness, forwarding, and redacted decisions for the agreed window.
3. If the window, sample size, or evidence is incomplete, record the gap and keep the rollout in IDS mode. If a stop threshold is breached, use the approved rollback and verify health and ordinary forwarding. Keep source changes and other containment actions under their own approvals. [Lab IDS profile and data boundary](original-workflow-ids.md)

## 4. Handle incidents, enforcement decisions, and rollback

For monitoring alerts, acknowledge the record and assign an operator. Investigate the fixed route, model version, classification, and disposition using the owner’s authorized telemetry. Document the conclusion and relevant finding or deployment revision, then close the incident. Avoid copying bodies, credentials, cookies, or raw query strings into evidence. A detector outage in IDS mode forwards traffic and emits a monitoring-health alert. If the proxy itself becomes unavailable, use the approved routing rollback. [Incident commands](original-workflow-ids.md)

Keep the rollout in IDS if fresh app- and route-relevant labels, precision, recall, benign false-positive rates, or uncertainty are unavailable. A production gate requires a passed pilot and separate recorded approval for the finding, method and route, family, eligibility, outage behavior, operator, and rollback control. The lab approval applies to the disposable recorder exercise. [Lab enforcement and retirement evidence](../../../evidence/original-workflow/phase-4/verification/matrix.json)

For rollback, record the change time and the prior verified route and revision. Switch an approved temporary gate to IDS or restore the prior routing, as applicable. Use the existing health endpoint and ordinary responses to confirm service recovery. Confirm model readiness and a redacted monitoring decision when IDS is restored. Reconcile gates against the running revision after an application rollback. A rollback to an affected release invalidates the newer release’s retirement proof. The lab’s prepare, deploy, and finish sequence demonstrates this without production traffic. [Lab rollback procedure](original-workflow-gates.md) · [IDS-only rehearsal](../../../evidence/original-workflow/phase-5/rollback.json)

For the IDS-only rehearsal, use a fresh local project and keep the same app container for both proxy configurations. The checks wait for the app and exercise the existing routes.

```powershell
$base = @('-p', 'purple-handoff-rehearsal', '--env-file', 'lab/onboarding.env',
    '-f', 'lab/compose.yaml', '-f', 'lab/compose.checks.yaml',
    '-f', 'lab/compose.isolated.yaml')
$ids = $base + @('-f', 'lab/compose.ids.yaml')
docker compose @base up -d --wait proxy
docker compose @base run --rm -T checks
Get-Content -Raw lab/protection/verify_ids.py | docker compose @base run --rm -T checks python - search
docker compose @ids up -d --wait proxy detector
Get-Content -Raw lab/protection/verify_ids.py | docker compose @ids run --rm -T checks python - search
docker compose @ids stop detector
Get-Content -Raw lab/protection/verify_ids.py | docker compose @ids run --rm -T checks python - search
docker compose @ids logs --no-log-prefix proxy
docker compose @base up -d --wait proxy
Get-Content -Raw lab/protection/verify_ids.py | docker compose @base run --rm -T checks python - search
docker compose @ids up -d --wait proxy detector
Get-Content -Raw lab/protection/verify_ids.py | docker compose @ids run --rm -T checks python - search
docker compose @ids run --rm -T checks
docker compose @ids logs --no-log-prefix detector
docker compose @ids down --volumes
```

The search should return HTTP 200 with the same body hash across both proxy configs and during detector outage. The temporary Compose orphan warning during baseline rollback refers to the stopped detector. Using the full IDS file list at teardown removes the rehearsal resources.

## 5. Collect the operator record

Record the operator, date, environment, branch exercised, command or authorized telemetry source, expected and observed outcomes, and redacted evidence link. The independent operator should demonstrate both onboarding branches, a fix/retest/release cycle, incident handling, and rollback from the runbook. Record any help used or step that could not be completed. For a live pilot, attach the approval and budget record, traffic window and counts, origin access evidence, deployed revision, and the decision to remain in IDS or separately approve enforcement. [Local rehearsal and open exit items](original-workflow-progress.md)
