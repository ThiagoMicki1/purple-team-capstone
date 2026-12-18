# Temporary DDoS recorder gate approval request

**Status: superseded; approval ID `DDOS-GATE-APPROVAL-2026-12-05-01` was not approved and is no longer accepted by the runtime. The gate remains inactive.**

Use the [refreshed approval request](ddos-flow-gate-approval-request-v2.md), which pins the actual frozen configuration digest at activation and request-decision time.

The post-fix frozen candidate passed the predeclared controlled synthetic lab gates and produced a real redacted incident through the isolated IDS. See [results](ddos-flow-blocking-results.md) and [monitor demo](ddos-flow-blocking-demo.md).

Please approve or decline this exact disposable recorder action:

| Field | Proposed value |
| --- | --- |
| Approval ID | `DDOS-GATE-APPROVAL-2026-12-05-01` |
| Service | `capstone-ddos-recorder` in the internal Compose lab |
| Request | `GET /ddos-recorder/targeted` |
| Rejection | HTTP 403 before the request reaches the recorder |
| Required decision | Fresh (at most 60 seconds old) alert from the frozen model at or above its frozen cutoff |
| Model version / SHA-256 | `pt-ddos-flow-logreg-synthetic-v1` / `d94492337b3247cfb8ebdee9ba32a6ffbf0e12ffdcd3cbf8aeaaecd27a1372cb` |
| Configuration SHA-256 / cutoff | `42e03292f8401e11983b1f3a8df16f4638e76780dd371b29e30789e733722c5f` / `0.95946843334675` |
| Expiry | 600 seconds; operator retirement is available sooner |
| Unchanged controls | `/ddos-recorder/control` and `/ddos-recorder/below-threshold` forward |
| Fail-open | Monitor outage, missing/stale/benign/wrong-scope decision, expiry, or retirement forwards normally |
| Test input | One inert validation summary and ordinary low-volume GET requests; no flood or packet replay |
| Rollback | Retire with the same approval ID, verify monitor-only forwarding, then remove the isolated Compose volumes |

The Compose network is internal. The successful demo used clients inside that network; no host port was opened. Approval would authorize only this temporary local rejection, not real infrastructure or network mitigation.
