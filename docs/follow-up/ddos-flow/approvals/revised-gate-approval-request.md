# Refreshed temporary DDoS recorder gate approval request

**Status: owner-approved and exercised in the isolated recorder; gate retired and inactive.** Approval covered only the exact disposable action below. The live proof and teardown are recorded in [the verification evidence](../../../../evidence/ddos-flow-blocking/gate-live-demo-v2.txt), [the redacted decision](../../../../evidence/ddos-flow-blocking/gate-live-redacted-incident-v2.json), and [the cleanup record](../../../../evidence/ddos-flow-blocking/gate-live-teardown-v2.txt).

The detector’s frozen attempt-02 evaluation and monitor-only evidence remain unchanged. The post-evaluation runtime patch now requires the approved configuration digest, actual frozen `config.json` digest, frozen manifest digest, active gate digest, and trusted IDS decision digest to match at activation and every targeted request. A missing or mismatched decision hash fails open to forwarding. See the [runtime diff](../../../../evidence/ddos-flow-blocking/runtime-approval-v2.diff), [runtime identity record](../../../../evidence/ddos-flow-blocking/runtime-approval-v2-identity.json), and [passing regression evidence](../../../../evidence/ddos-flow-blocking/runtime-gate-hash-regressions.txt).

Please approve or decline this exact disposable recorder action:

| Field | Approved value requested |
| --- | --- |
| Approval ID | `DDOS-GATE-APPROVAL-2026-12-05-02` |
| Service | `capstone-ddos-recorder` on the isolated internal Compose network |
| Request | `GET /ddos-recorder/targeted` |
| Rejection | HTTP 403 before the request reaches the recorder |
| Model version / SHA-256 | `pt-ddos-flow-logreg-synthetic-v1` / `d94492337b3247cfb8ebdee9ba32a6ffbf0e12ffdcd3cbf8aeaaecd27a1372cb` |
| Frozen configuration SHA-256 | `42e03292f8401e11983b1f3a8df16f4638e76780dd371b29e30789e733722c5f` |
| Frozen model cutoff | `0.95946843334675` |
| Required decision | Trusted IDS alert at or above cutoff, at most 60 seconds old, with `config_sha256` equal to both the approved digest and the hash of the actual frozen `config.json` |
| Runtime image | `purple-team/ddos-flow-ids:v1`, image ID `sha256:caa559d08e8d0ab038bb6765db61217c440e779d806920cd4c0310dd89bcfdfe` |
| Proxy SHA-256 | `b960b7f04fe13e957079adb369e4b9839d07c86300a688ec1394883d99a4f03c` |
| Gate operator SHA-256 | `0473bbc157b7489b0600365ca6b62110c988dde443374643dea6dea9afc56485` |
| IDS / flow scorer SHA-256 | `8f065ff89a5b5fcf8ed16171cd3645d765eb062955377faaf1ec8ffcf3b97c59` / `402d8d87980ac65df44f8afaccd93d93a4bd53c8510540ed75bedf203e728285` |
| Expiry | 600 seconds maximum; retire sooner with the operator command |
| Unchanged controls | `/ddos-recorder/control` and `/ddos-recorder/below-threshold` forward |
| Fail-open | Missing or mismatched config hash, stale/missing/benign/wrong-scope decision, monitor outage, expiry, or retirement forwards normally |
| Test input | Inert validation flow summary and ordinary low-volume GET requests; no flood or packet replay |
| Rollback | Retire with approval ID `DDOS-GATE-APPROVAL-2026-12-05-02`, confirm monitor-only forwarding, then remove the isolated Compose volumes |

The runtime is identified by the image plus the proxy/operator source hashes above. These gate changes did not alter the trained model, frozen cutoff, or offline score. Approval authorized only this temporary local recorder rejection, not production infrastructure or network mitigation.

Observed result: the targeted request returned 403 before recorder arrival; control routes returned 200; monitor outage and operator retirement both restored forwarding; the frozen model continued to record a redacted monitor incident; and all disposable resources were removed. The synthetic detector metrics and the verified recorder block remain separate evidence claims.
