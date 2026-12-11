# PT-DDOS-FLOW-001 results

## Evidence scope

These measurements are **controlled synthetic lab evidence**. The public-source audit did not establish the independent DDoS episode support and reuse terms needed for a confirmatory public-flow evaluation, so no public packet capture or flow data was acquired. See [the source audit](ddos-flow-data-audit.md) and the frozen [synthetic protocol](ddos-flow-protocol-synthetic-v1.md).

The first one-time score remains unchanged under `evidence/ddos-flow-blocking/frozen/`. Its candidate passed the score gates, but the subsequent container start exposed an image packaging defect (`input_profiles.py` was missing). That trace is retained. The packaging fix did not change the features, model, threshold procedure, or scorer; because packaging is in the source manifest, the post-fix result was evaluated on a new external cohort and stored separately in `evidence/ddos-flow-blocking/frozen-attempt-02/`. The first test was not reopened or used for tuning.

## Frozen attempt 02

- Cohort: 1,050 windows in 150 disjoint episode groups: 30 positive groups (10 each for distributed SYN, distributed UDP, and low-rate multi-vector) and 120 benign groups (40 each for ordinary, flash crowd, and maintenance surge).
- Train and validation each had the same 30/120 positive/benign group support. Cross-split episode overlap was zero.
- The fresh test seed was generated outside the workspace; only its SHA-256 was recorded: `c9fcce7fa6073e0b8900742e23b9c7400188764c9f467bc83cedcfa75afca0f9`.
- The source, dependency, model, configuration, threshold, and seal checks passed before scoring. Freeze time: 2026-12-05 05:49:11 UTC; pretest verification: 05:50:06 UTC; the evaluator then read and scored the test once.
- Test file SHA-256: `404a5bacf8678543a6b08fb8b941aed6d4bd219d49174b8f44654ab02a28a753`.
- Model SHA-256: `d94492337b3247cfb8ebdee9ba32a6ffbf0e12ffdcd3cbf8aeaaecd27a1372cb`.
- Configuration SHA-256: `42e03292f8401e11983b1f3a8df16f4638e76780dd371b29e30789e733722c5f`.
- Validation-selected cutoffs: logistic score `0.95946843334675`; fixed rule `packets_per_second >= 922.165`.

Both methods scored the same 1,050 frozen windows. The cutoffs were selected on validation at the same maximum 1% benign-window false-alert budget.

| Method | TP / FP / FN / TN | Precision | Window recall | Positive episode recall | Benign-window false alerts | Benign groups alerted | Warm p95 scorer latency | Alert time median / p95 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Logistic model | 150 / 0 / 0 / 900 | 100.00% | 100.00% | 30/30 (100.00%) | 0/900 (0.000%) | 0/120 (0.000%) | 0.175 ms | 10 / 10 s |
| Fixed rate rule | 58 / 3 / 92 / 897 | 95.08% | 38.67% | 14/30 (46.67%) | 3/900 (0.333%) | 2/120 (1.667%) | 0.013 ms | 10 / 27 s |

The model alerted on 92 positive windows the rule missed. The rule produced three false alerts, all in flash-crowd windows; the model produced none. Paired counts were 58 both-alert, 92 model-only, 3 rule-only, and 897 neither.

### Per-scenario results

| Scenario | Logistic model | Fixed rate rule |
| --- | --- | --- |
| Distributed SYN | 10/10 episodes; 50/50 windows; first alert 10 s median / 10 s p95 | 4/10 episodes; 8/50 windows; 20 s median / 37 s p95 among detected episodes |
| Distributed UDP | 10/10 episodes; 50/50 windows; 10 s / 10 s | 10/10 episodes; 50/50 windows; 10 s / 10 s |
| Low-rate multi-vector | 10/10 episodes; 50/50 windows; 10 s / 10 s | 0/10 episodes; 0/50 windows; no alert |
| Ordinary benign | 0/280 false windows; 0/40 groups alerted | 0/280; 0/40 |
| Flash crowd | 0/280; 0/40 | 3/280 false windows (1.071%); 2/40 groups alerted (5.00%) |
| Maintenance surge | 0/280; 0/40 | 0/280; 0/40 |

The model's 95% Wilson intervals were 97.50–100% for window recall, 88.65–100% for episode recall, 0–0.425% for benign-window false-alert rate, and 0–3.10% for benign-group false-alert rate. For the rule they were 31.25–46.65%, 30.23–63.86%, 0.113–0.975%, and 0.458–5.874%, respectively. A 2,000-replicate episode-group bootstrap gave the rule 22.86–55.49% recall and 0–0.874% benign-window false-alert rate; the model's bootstrap replicates were constant at the observed perfect synthetic score. These intervals describe this generated cohort, not deployment risk.

| Recorded lab gate | Result |
| --- | --- |
| Model precision at least 95% | Pass |
| Model recall at least 70% | Pass |
| Model benign-window false-alert rate at most 1% | Pass |
| Model warm p95 latency at most 20 ms | Pass |
| Required group support | Pass |
| Candidate eligible for controlled-lab alert proof | Yes |

The rate rule is a useful, cheaper baseline but does not meet the recall target. The logistic model performed better on this synthetic cohort and is eligible for the isolated monitor demonstration. The model's perfect score is likely optimistic because the synthetic feature distributions are scenario-conditioned; the small, generated cohort does not establish real-network generalization, DDoS mitigation capacity, or link saturation behavior.

## Artifacts

- [Frozen attempt-02 manifest and model](../evidence/ddos-flow-blocking/frozen-attempt-02/frozen.json)
- [One-time final score](../evidence/ddos-flow-blocking/frozen-attempt-02/final-results.json)
- [Pretest freeze verification](../evidence/ddos-flow-blocking/frozen-attempt-02/pretest-freeze-verification.json)
- [Focused regression output](../evidence/ddos-flow-blocking/regressions-attempt-02.txt)
- [Monitor demo record](ddos-flow-blocking-demo.md)
- [Post-fix runbook](ddos-flow-followup-runbook.md)
- [Exact gate approval request](ddos-flow-gate-approval-request.md)
