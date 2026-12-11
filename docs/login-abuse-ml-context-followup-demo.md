# PT-LOGIN-RATE-001 context follow-up demo disposition

**Conditional IDS demo held.** The frozen context model reached 60.64% recall, below the 70% gate. It passed the event false-alert budget, support, convergence and latency checks, and exceeded the context rule, but every predeclared gate is required. The model was not loaded into IDS.

No model-driven incident was created, so duplicate suppression for this candidate was not exercised. No app handoff was made for this candidate, no ordinary-login or detector-outage demonstration was run as part of this conditional branch, and no detector outage was induced. The test events were inert offline synthetic rows. This record does not imply a live alert or real device-recognition telemetry.

The existing login rate-limit code and policy configuration were not changed. The focused regression confirms that it still alerts on the request after 10 prior failures in the 300-second window. The follow-up did not claim a new outage test or app handoff. No coverage count was changed.

Machine-readable disposition: [demo-evidence.json](../evidence/login-abuse-ml/context-followup-attempt-02/demo-evidence.json). See the [results report](login-abuse-ml-context-followup-results.md) for the failed gate and the [runbook](login-abuse-ml-context-followup-runbook.md) for the conditional demo criteria.
