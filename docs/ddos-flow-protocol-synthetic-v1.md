# DDoS flow-summary protocol — synthetic v1

- **Status:** Frozen before final cohort generation and final candidate fitting.
- **Evidence class:** Controlled lab; synthetic only.
- **Question:** Does logistic regression add DDoS-window recall over a fixed packet-rate rule at the same validation benign-alert budget?

## Scope and inputs

- One observation is a completed 10-second service window. The exporter is assumed to have finalized counts before scoring. No partial window is scored; absent, non-finite, negative, oversized, or unknown fields produce no score and never block.
- The exact numeric feature allowlist is: packets/s, bytes/s, flows/window, distinct-source count bucket, SYN fraction, UDP fraction, ICMP fraction, mean flow duration, and bytes/packet. The source-count feature is a coarse count, not an identifier. Payloads, addresses, ports, timestamps, capture names, labels, and episode IDs are excluded from model inputs.
- Positive scenarios are synthetic distributed UDP, distributed SYN, and low-rate multi-vector DDoS. Negative scenarios are ordinary service traffic, legitimate flash crowd, and maintenance surge. The generator draws labels and group membership before drawing feature values. Benign surges are explicit controls.
- There are three complete splits by independent generated episode: train 30 positive / 120 benign groups, validation 30 / 120, and sealed test 30 / 120. Each split has ten positive groups per attack scenario and forty benign groups per control scenario. Each group has two pre-onset windows followed by five labeled attack windows if positive, or seven benign windows otherwise. No group or adjacent window crosses splits.
- Test generation uses a fresh 256-bit operating-system random seed kept outside the repository. The test file and seed are held outside the workspace under a dedicated DDoS study directory. Only the test artifact digest and fixed group-support design are recorded before scoring; scenario-level test metrics remain sealed.
- A preliminary code check may use only the deterministic train and validation generators. The final cohort is generated once after the feature, scoring, monitor, and policy code is stable; its fresh test seed and test digest are recorded before the final model fit. The preliminary check is development evidence and is never counted as final scoring.

## Frozen comparison

1. **Rate rule:** `packets_per_second >= cutoff`; the feature and comparison logic are fixed before fitting. Select the cutoff on validation only.
2. **Model:** a single `StandardScaler` + L2 logistic regression (`C=1`, fixed solver/seed) using only the nine allowlisted features. Select its score cutoff on validation only.
3. For each method, choose the highest-recall cutoff whose validation benign-window false-alert rate is at most 1%. Resolve ties by higher precision, then the higher cutoff. Both methods use identical windows and the same validation alert budget.
4. Freeze and hash the feature code, preprocessing, model, rate-rule definition, both cutoffs, schema, policy, source files, dependency versions, and train/validation inputs before opening the test rows. Test scoring is one-shot. Preserve the first final result; no post-test tuning.

## Measures and gates

- Report window precision/recall and false-alert count / benign-window denominator.
- Report episode recall by attack scenario, positive episode groups detected / positive episode groups; benign-only groups alerted / benign-only groups; pre-onset false alerts in positive episodes; and false alerts per benign burst scenario.
- Report time from first labeled attack-window start to first emitted alert, including misses as not detected. Report warm p95 scorer latency from an in-process repeated score call; window acquisition time is outside this measure.
- Report no-score count, paired method disagreements, Wilson 95% intervals for window and episode rates, and an episode-group bootstrap where support permits. Synthetic uncertainty applies only to this generated population. Synthetic results are not pooled with any public-source data.
- A candidate meets the numeric lab gates only if precision is at least 95%, recall at least 70%, benign-window false-alert rate at most 1%, and warm p95 at most 20 ms. A gate pass authorizes only the controlled-lab alert path and the request for separately approved recorder policy activation; it does not support an operational deployment claim.

## Isolation and expected policy

- All dataset rows and generated summaries remain inert. No flood, replay, or attack traffic is generated or sent.
- The monitor accepts only a bounded, signed internal summary for the fixed app, environment, service, and route. It stores a redacted score decision; duplicate windows suppress repeated open incidents. Monitor outage fails open and does not change recorder forwarding.
- The requested temporary policy, if later approved, will affect only `GET /ddos-recorder/targeted` in a loopback-only disposable recorder, return `403` for a current eligible model alert, and forward `/ddos-recorder/control` and `/ddos-recorder/below-threshold`. It expires after exactly 600 seconds and can be retired earlier by the operator. The exact request ID is `DDOS-GATE-APPROVAL-2026-12-05-01`; this identifies the pending review and is not an approval. Default, expired, retired, missing-decision, stale-decision, and monitor-outage behavior is monitor-only forwarding. Exact activation remains separately gated on owner approval.
