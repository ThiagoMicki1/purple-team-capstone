# DDoS flow detection and local blocking study plan

Add a network-flow detector alongside the existing HTTP request-text detectors. Test whether a frozen flow model can detect documented DDoS flood windows at the agreed benign-alert budget, then use an eligible model decision to block an ordinary request on one isolated recorder route. The experiment uses recorded flow summaries and a disposable lab. It measures classifier performance and policy behavior. Link capacity and upstream mitigation are separate deployment questions. [CISA DDoS response guidance](https://www.cisa.gov/sites/default/files/publications/understanding-and-responding-to-ddos-attacks_508c.pdf)

**Recorded flow summaries → bounded service windows → frozen model → monitor incident → separately approved temporary recorder block → monitor**

## Phase 1 — Freeze the scope and experiment design

- Inspect the existing lab gate and incident paths. Reuse the internal recorder and trusted decision patterns where they fit. Keep network-flow ingestion and model files separate from the existing request-text detectors. Use one enrolled disposable service and one recorder route for the proof. [Recorder example](../command-injection-file-access/operator-runbook.md#recorder-lifecycle) · [Existing gate controls](../../archive/original-workflow/original-workflow-gates.md)
- Define the supported DDoS flood labels, trusted flow-export schema, service identity, window boundary, aggregation and no-score behavior. Use coarse connection, packet and byte summaries observable at decision time. Specify whether the exporter reports completed flows or incremental observations. Keep payloads, raw addresses, dataset identifiers and absolute capture times out of learned features and published evidence. Use capture and episode identifiers only for provenance and grouping.
- Predeclare a fixed traffic-rate rule and one small tabular model, starting with logistic regression. Give both the same eligible windows. Define recall by window and by independently labeled episode, false-alert denominators, time to first alert, and warm scorer latency. Use the existing capstone pilot targets of precision at least 95%, recall at least 70%, benign-window false-alert rate at most 1%, and warm p95 at most 20 ms within the measured scope. Record timing to produce a window separately from scorer latency. Describe which experiment results can support a controlled lab blocking claim.

**Pass when.** The input contract, cutoff selection procedure, metrics, controls, and gate behavior are recorded before fitting, including expected behavior for a benign surge.

## Phase 2 — Audit and seal labeled flow data

- Audit CIC-DDoS2019 first and corrected CICIDS2017 as a candidate source or cross-capture test when compatible. Verify rights and attribution, version, labels, exporter field semantics, benign activity, and independent support before acquisition and scoring. Exclude other attack families from the DDoS positives. Document whether sources or captures overlap. Use only rights-cleared flow summaries as inert offline data. [CIC-DDoS2019 documentation](https://www.unb.ca/cic/datasets/ddos-2019.html) · [Corrected CICIDS2017 documentation](https://intrusion-detection.distrinet-research.be/WTMC2021/tools_datasets.html)
- Split whole independent episodes or captures across training, validation and test. Keep adjacent or overlapping windows from one episode together. Measure group support and check for label leakage through hosts, schedule, exporter, missing fields or file boundaries. Include ordinary benign windows and legitimate bursts. Target at least 20 independent positive groups and 100 benign groups in validation and test. If independent support cannot be established, record the shortfall and label any result exploratory.
- Keep this study's development inputs, private split details and test data in a separate approved location. Seal the fresh test before development. Preserve [the existing capstone holdout boundary](../../../AGENTS.md) and record this new cohort's own provenance.

**Pass when.** The documented cohort has compatible fields, defensible labels, disjoint groups, sufficient support and a recorded test seal. A large number of rows from one episode counts as one episode.

## Phase 3 — Train, freeze and evaluate

- Build a shared projection for offline scoring and the lab adapter. Fit the model on training data and select thresholds on validation alone under the stated benign-alert budget. Freeze and hash the model, preprocessing, thresholds, baseline, policy, code, schema and split metadata. Verify the freeze before releasing the authorized test set.
- Score each method on the same held-out windows. Report precision, recall, false alerts with denominators, per-episode performance, benign-burst outcomes, paired disagreements, latency, no-score counts and grouped uncertainty where support permits. Record the first final outcome and retain all failures. A cutoff change informed by the test requires new independent evaluation.
- Record a separate gate-eligibility verdict. A missed quality target or unsupported cohort keeps the model offline for this effort. Continue the defensive fixture, baseline and policy checks and package the results that are supported.

**Pass when.** The frozen comparison is reproducible on an eligible cohort. Move to model-driven blocking verification only if the candidate passes the predeclared pilot targets and the recorder-specific checks.

## Phase 4 — Verify the monitor and guarded recorder policy

- Accept scores only from the trusted internal adapter. Bind the decision to the enrolled service, lab, window, model and cutoff digests, scope and expiry. Validate provenance and reject invalid, duplicate, stale, wrong-scope or missing decisions for blocking. Use bounded state and a distinct redacted incident source. Test the mode and authorized override using the existing gate pattern.
- Start with alert-only monitoring. Exercise the real frozen scorer with inert recorded or synthetic flow summaries and ordinary requests in the isolated recorder test. Keep provenance and labels clear. Show that normal controls and unrelated routes continue, the eligible result alerts, and unavailability preserves forwarding and produces the intended health evidence.
- Define one narrow temporary HTTP rejection policy for the lab recorder. Its active state must expire, remain reversible and affect only the approved recorder scope. Use a distinct owner authorization for activation. Cover accidental restarts and overrunning the expiry in the tests.

**Pass when.** The monitored alert came from the real frozen model, and the scope, expiry, outage, redaction and operator-control tests pass. Simulated decisions may exercise policy failures and stay labeled as such.

## Phase 5 — Prove the approved block and recovery

- Present the exact service and route, approved fixture inputs, model and threshold identity, expiry, outage behavior and rollback for owner review. On approval, activate the temporary gate only in a disposable internal recorder project.
- Feed the eligible offline flow summary to the trusted scorer. Verify that a single ordinary control request on the targeted recorder route gets the expected rejection before it reaches the recorder, and that unrelated and below-threshold controls forward. Record exact expected and observed outcomes. Use ordinary, low-volume requests for the proof and keep recorded attack data offline.
- Verify expiry or retire the gate using the approved operator path. Show the same eligible model result in monitor mode, with forwarding and a redacted incident. Verify rollback and cleanup. Never use a real traffic flood to measure this gate. The supported result is a model-driven local policy block with verified recovery.

**Pass when.** Real frozen-score provenance, recorder rejection, forwarding controls, retirement, monitor incident and cleanup are linked in a reproducible run.

## Phase 6 — Package the result

- Save redacted outputs under `evidence/ddos-flow-blocking/`. Deliver the data audit, freeze and metrics, recorder decision records, regressions, exact operator commands, cleanup and a short demo. Report any technical hold and its evidence. Keep the DDoS detection result, lab blocking proof and mitigation scope clear in the submission summary.
- Update the project coverage matrix only to the scope supported by the measured comparison and monitor run. Record the block as a separate result. The flow contract can support a later port-scan detector under its own study.

**Pass when.** The evidence index lets an operator distinguish measured detection, verified local blocking and open work, and reproduce the supported checks.

## Continuation and approvals

Advance automatically when exit checks pass. Record actual outcomes, diagnose failures, retry within scope and pursue independent work while a decision waits. The implementation prompt authorizes routine local work with disposable fixtures and eligible offline data within the protocol. Use separate approval for activating the temporary gate, accessing any protected data, changing real infrastructure or publishing assets. Confirm that a prior approval covers the exact action before relying on it.
