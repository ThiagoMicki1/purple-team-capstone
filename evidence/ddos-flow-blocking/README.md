# PT-DDOS-FLOW-001 evidence index

All detection metrics are controlled synthetic lab evidence. The labeled public-source audit and refusal rationale are in [the data audit](../../docs/ddos-flow-data-audit.md); the fixed protocol is in [the synthetic protocol](../../docs/ddos-flow-protocol-synthetic-v1.md).

## Final result and code checks

- First one-time score, preserved after a later packaging failure: `frozen/final-results.json`.
- Post-fix one-time score: `frozen-attempt-02/final-results.json`.
- Pretest source/dependency verification: `frozen-attempt-02/pretest-freeze-verification.json`.
- Focused 9-test run, compile, Compose config, and hash checks: `regressions-attempt-02.txt`.
- Fresh cohort preparation metadata: `cohort-preparation-attempt-02.txt`; the test rows and seed remain outside the repository.
- Freeze console: `freeze-attempt-02.txt`; final-score console: `final-score-attempt-02-console.txt`.

## Runtime evidence

- Missing image dependency diagnosis: `monitor-start-failure.txt`.
- Fixed image startup/health proof for attempt 02: `container-startup-attempt-02.txt`.
- Actual frozen-model incident, duplicate suppression, and benign decision: `monitor-demo-attempt-02-internal.txt` and `monitor-redacted-incidents-attempt-02.txt`.
- Host-port refusal observed on the internal Docker network: `monitor-demo-attempt-02.txt`; the successful proof stayed on the internal network.
- Post-package freeze hash recheck and gate-before-approval state: `post-package-freeze-recheck.txt` and `gate-state-before-approval.txt`.
- Host-configured versus active container port bindings: `container-port-inspect.txt`.
- Superseded approval ID01: [original request](../../docs/ddos-flow-gate-approval-request.md). It was never approved and cannot activate the gate.
- Refreshed approved terms for ID02: [approval request v2](../../docs/ddos-flow-gate-approval-request-v2.md).
- Hash-hardening regression output: `runtime-gate-hash-regressions.txt` (11 tests passed; `py_compile` passed).
- Refreshed runtime identity and preserved freeze/result digests: `runtime-approval-v2-identity.json`; code diff and pre-change source snapshots: `runtime-approval-v2.diff` and `runtime-approval-before/`.

## Approved isolated recorder block

Owner approval `DDOS-GATE-APPROVAL-2026-12-05-02` was exercised once in the isolated recorder. The exact frozen model decision produced HTTP 403 for `GET /ddos-recorder/targeted` before the recorder counter changed. `/control` and `/below-threshold` returned 200 and were recorded. With the IDS stopped while the gate was active, targeted and control requests returned 200 and reached the recorder. After operator retirement, a fresh frozen alert was recorded in monitor-only mode and the target forwarded with HTTP 200.

- Full request, activation, outage, retirement, and counter evidence: `gate-live-demo-v2.txt`.
- Redacted frozen model decision and monitor events: `gate-live-redacted-incident-v2.json`, `gate-live-latest-decision-v2.json`, and `gate-live-redacted-events-v2.txt`.
- Cleanup proof: `gate-live-teardown-v2.txt` (zero remaining project containers, volumes, and networks).
- Normal alert, duplicate suppression, and benign behavior: `monitor-demo-attempt-02-internal.txt` and `monitor-redacted-incidents-attempt-02.txt`.

The disposable stack is torn down and no gate is active. The detection scores remain controlled synthetic lab evidence; the HTTP rejection is a separate verified local recorder result. Neither result establishes production DDoS mitigation. The ten-category count was not increased.

