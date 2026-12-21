# DDoS flow isolated monitor demo

## Verified in attempt 02

The candidate passed its frozen synthetic gates before this demo. A runner on the Compose internal network mounted only the validation input file read-only and sent a selected inert summary to the running IDS. The IDS loaded the frozen attempt-02 bundle and produced:

```json
{
  "decision": "alert",
  "disposition": "monitor_only",
  "incident_action": "incident_created",
  "model_version": "pt-ddos-flow-logreg-synthetic-v1",
  "score": 0.99998932,
  "threshold": 0.95946843334675,
  "input_values_serialized": false
}
```

Repeating the same synthetic window returned `duplicate_suppressed`. The ordinary validation example scored `0.00069599`, returned `benign`, and did not create an incident. The stored IDS records identify the frozen model and configuration hashes and set `raw_summary_serialized` to false; the report above omits the generated correlation ID and feature digest.

Ordinary low-volume `GET` requests through the proxy all returned 200 and reached the recorder: targeted, control, and below-threshold. During a monitor stop, targeted and control requests still returned 200 and reached the recorder. The monitor then returned to healthy readiness and targeted forwarding continued. Final recorder counts were targeted 3, control 2, below-threshold 1. The operator status remained `{"mode":"monitor"}`; no gate was activated.

The detailed redacted event record is in `evidence/ddos-flow-blocking/monitor-redacted-incidents-attempt-02.txt`; request and outage outcomes are in `evidence/ddos-flow-blocking/monitor-demo-attempt-02-internal.txt`.

## Transport note

The Compose network is marked internal. On this Docker Desktop run, the configured host port bindings did not appear in `NetworkSettings.Ports`, and a host request to `127.0.0.1:9001` was refused. That failed connection is preserved in `evidence/ddos-flow-blocking/monitor-demo-attempt-02.txt`. The successful proof used the internal Compose network: the validation runner called `monitor:9000`, and an ordinary client inside the proxy container called its loopback listener. This kept the proof inside the isolated network; no host port was opened to work around the isolation.

## Gate disposition

The owner approved the exact terms in [the refreshed request](approvals/revised-gate-approval-request.md), and approval ID `DDOS-GATE-APPROVAL-2026-12-05-02` passed one isolated recorder run. A fresh frozen decision at `0.99998932` exceeded the unchanged `0.95946843334675` cutoff and activated the matching-hash gate. The targeted request returned HTTP 403 before reaching the recorder (counter unchanged at 4); control and below-threshold requests returned 200 and reached it. During an IDS outage while the gate was active, targeted and control both returned 200 and reached the recorder. After operator retirement, a new alert stayed monitor-only and the target forwarded with HTTP 200. The stack was torn down with no project containers, volumes, or networks remaining. The runtime is not active now.

Duplicate suppression and an ordinary benign no-alert were observed in the separate monitor-only demonstration above. The gate proof used inert validation flow summaries and ordinary low-volume GET requests; no flood or packet replay was performed. Full evidence: [approved gate run](../../../evidence/ddos-flow-blocking/gate-live-demo-v2.txt), [redacted incident](../../../evidence/ddos-flow-blocking/gate-live-redacted-incident-v2.json), [redacted event log](../../../evidence/ddos-flow-blocking/gate-live-redacted-events-v2.txt), and [clean teardown](../../../evidence/ddos-flow-blocking/gate-live-teardown-v2.txt). This proves a local recorder rejection under the approved lab configuration, not production traffic mitigation.

## Refreshed gate-runtime checks

The gate pins configuration SHA-256 `42e03292f8401e11983b1f3a8df16f4638e76780dd371b29e30789e733722c5f` at activation and decision time. Tests cover activation refusal on missing/mismatched trusted hashes and changed config files, plus a proxy-handler request returning 200 to the recorder when the trusted decision hash is missing or mismatched. The monitor-only check was repeated against the updated proxy runtime; it remained healthy, produced a frozen alert, suppressed a duplicate, kept benign traffic quiet, and forwarded targeted/control/below-threshold requests. Gate status remained `monitor`.

The current runtime hashes and preserved freeze/result digests are in [the runtime identity record](../../../evidence/ddos-flow-blocking/runtime-approval-v2-identity.json).
