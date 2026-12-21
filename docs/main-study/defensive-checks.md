# Phase 4 defensive checks

Run the isolated reference app, proxy and check service from the capstone root with Docker and Compose.

```powershell
docker compose -f lab/compose.yaml -f lab/compose.checks.yaml run --rm -T checks
docker compose -f lab/compose.yaml -f lab/compose.checks.yaml down
```

The check service emits a JSON report to stdout and returns 0 when both approved source revisions are verified and every ordinary-use and retest-state check passes. An overall failure returns 1. Run the cleanup command after either outcome. The job runs the same commands on push and pull request, with read-only contents access and unconditional cleanup. Local run reports record normalized fixture source digests and the pinned Juice Shop source revision. Hosted run reports also include the checkout commit supplied as `GITHUB_SHA`. [Workflow](../../.github/workflows/defensive-checks.yml)

| Check | Before patches | After approved patches |
| --- | --- | --- |
| PT-SQLI-001 separate binding | Failed and open | Passed and verified |
| PT-XSS-001 HTML text escaping | Failed and open | Passed and verified |
| Ordinary Juice Shop routes | 5/5 passed | 5/5 passed |
| Retest decision rules | 10/10 passed | 14/14 passed with added incomplete and unapproved cases |
| Compose check exit | 1 | 0 |

The retried clean run reproduced the full post-fix JSON report. Twelve invalid retest cases across the two findings left the targeted finding open. Two matching-revision positive controls reached verified state. All runs used the pinned ordinary forwarding proxy with blocking disabled. The fixture checks examine database and rendering call records. The five integration requests exercise normal Juice Shop use. [Approved diffs](defensive-patch-review.md) · [Pre-fix report](../../evidence/phase-4/before.json) · [Post-fix report](../../evidence/phase-4/retest.json) · [Comparison](../../evidence/phase-4/compare-check.txt)

Local validation confirmed the workflow triggers, read-only permission, upstream checkout revision, Compose command and cleanup. The hosted push and pull-request checks completed successfully during Phase 6, as recorded in the [final evidence report](final-evidence.md). [Local workflow evidence](../../evidence/phase-4/workflow-check.txt)
