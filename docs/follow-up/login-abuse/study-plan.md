# Login-abuse detection study plan

Add a detector that scores **patterns across authentication events** and raises redacted incidents in isolated monitor mode. The research question is whether scoring short event sequences improves alerting at a fixed benign-alert budget compared with the existing login rate-limit rule. Keep the current rate limiter as the enforcement control. The extension must preserve its behavior and the four existing ML detection categories.

The starting point is the Juice Shop fixture, its `PT-LOGIN-RATE-001` policy, and its trusted event path. The saved rate-limit event establishes that a policy decision occurred. First check whether the app already exposes the independent authentication outcomes needed for window scoring. [Existing login-abuse evidence](../coverage/coverage-matrix.md#matrix) · [Trusted event implementation](../../../lab/protection/ids.py) · [Authentication event guidance](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html#which-events-to-log)

## Phase 1 — Define scope, event contract, and pass criteria

- Inspect the approved login route, rate-limit settings, signed app-event path, incident lifecycle, and existing defensive test evidence. Record the exact app revision and test the narrow local entry point. Reuse the repository's trusted event and incident code when it fits. Keep the policy denial event and the ML alert distinguishable in the evidence.
- Define a bounded event schema with a trusted app/environment identity, event timestamp and ID, outcome, and only the pseudonymous correlation keys needed to form windows. Use the application's actual auth outcome or a verified substitute in the fixture. Exclude raw credentials, usernames, IP addresses, request bodies, session tokens, and client-selected routing metadata from model inputs and reports. Specify handling for duplicates, late events, missing outcomes, and rate-limited events. Record coverage and no-score counts rather than assuming unknown outcomes are ordinary failures.
- Predeclare the unit of evaluation and causal window boundary, the current fixed rule as the main baseline, and a small logistic regression model to compare. Choose the model and cutoff on validation only. Use this first lab pilot's target of at least 70% recall at no more than 1% benign-window false alerts, and reuse the offline 20 ms warm p95 budget if the timing scope is comparable. Record precision, uncertainty and denominators even when the point targets pass. Record a separate latency measure if the app integration adds overhead.

**Pass when.** The reviewed scope, event contract, reference rule, data protocol, metrics, and expected exits are written before fitting. The baseline can be evaluated on equivalent, eligible event input. Missing telemetry is recorded as a boundary on the claim.

## Phase 2 — Prepare and seal an eligible cohort

- Check public metadata for rights-cleared, de-identified login-event data with independently assigned labels, time ordering and compatible fields. Record version, license, label provenance, group support and overlap with prior work. Labels must support the claim being evaluated. Treat generic login anomalies as login-abuse indicators unless the evidence supports more specific labels.
- Use inert offline event records. Where an eligible public source is unavailable, use a separate, explicitly labeled synthetic lab benchmark with independently specified scenario labels. Cover representative benign retries and bursts as well as the predefined suspicious-event scenarios. Keep the scenario labels independent of the rate limiter, model predictions, and rule thresholds. Synthetic lab evidence supports a controlled result only.
- Split before fitting by whole scenario, session or other defensible independent group and preserve time order within each input group. Check for shared events and overlapping windows across splits. Freeze the test manifest and assignments outside the repo before model development. Aim for at least 30 positive groups and 100 benign groups in validation and test. Record the actual counts, group definitions, and detectable limits. If support is insufficient, report exploratory results and leave the relevant confirmatory result open.

**Pass when.** Machine-readable audit output records admissible fields, source rights, independent labels, group and row counts, split digests, and a sealed test set. Both methods receive the same eligible information. Model development uses the named new training and validation inputs. All existing protected corpora remain governed by [AGENTS.md](../../../AGENTS.md).

## Phase 3 — Train, freeze, and evaluate

- Build one shared feature extraction path for offline and runtime scoring. Start with simple counts and outcome proportions computed only from events available at decision time. Keep label fields, scenario IDs, future events, and rate-limit decisions out of model features. Compare against the documented limit rule at its existing policy point and report the model's validation-selected cutoff. If an equivalent fixed-rule alert-budget comparison is possible, predeclare it and record its cutoff.
- Fit on training groups and select the cutoff on validation under the frozen policy. Freeze and hash the code, input schema, preprocessing, model, cutoff, dependencies, baseline and split metadata. Verify reproducibility. Release only the authorized fresh test data after freeze verification and record access. The implementation prompt authorizes scoring newly generated disposable fixtures under this protocol. Observe any source-specific approval needed for other evaluation data.
- Report confusion counts, precision, recall, false alerts per eligible benign window and per independent group, missed alerts, per-scenario results, paired disagreements, time to first alert for detected cases, no-score counts, and warm p50/p95. Include group-aware uncertainty where support permits and explain the evaluation prevalence. Keep the first final result. A new cutoff influenced by final results requires a fresh independent test.

**Pass when.** Both methods have reproducible final results on the same eligible cases with hashes and documented limits. A valid result can favor either method. The ML alert integration proceeds only if the model meets the predeclared lab targets. Otherwise preserve the offline result and complete the remaining defensive and reporting work.

## Phase 4 — Integrate the monitor and verify the decision path

- Run the frozen model behind the internal event boundary in the disposable lab. Use approved ordinary test-account activity to verify the app event handoff, and predeclared recorded or synthetic event inputs offline or at the isolated monitor boundary to verify the alert. Keep the same feature projection, cutoff, and model identity in the report. All ML outcomes remain monitor-only.
- Verify event authenticity and scope, duplicate suppression, bounded window state, expiration, and safe behavior for malformed, delayed, or unavailable events. A detector outage preserves ordinary login and the existing rate limit. Keep measurements and incidents redacted. Include app revision, detector/version and digest, decision time, score, cutoff and alert source in the incident evidence.
- Show ordinary controls passing, one qualifying model decision creating a redacted incident, and repeat observations updating or deduplicating it. Exercise disablement or teardown. Verify the existing rate limiter and other detector paths retain their approved behavior using existing safe regressions.

**Pass when.** The recorded decision is from the frozen model and is traceable to the isolated monitor incident. Scope, privacy, benign traffic, duplicate handling, outage, and ordinary regression checks match expectations. A simulated result is labeled at the point it is recorded.

## Phase 5 — Package the extension

- Save redacted evidence under `evidence/login-abuse-ml/`. Deliver the dataset audit, freeze manifest, baseline/model results, threshold decision, regression outcomes, monitor evidence, and commands for an independent operator. Update the relevant project coverage and submission summary with the actual qualifying outcomes.
- Provide a short demo of the existing rate limiter, the model-versus-rule comparison, and the monitor incident if eligible. Keep synthetic, public-cohort, and isolated app results distinct. The approved scientific claim is detection of login-abuse patterns at the measured lab scope.

**Pass when.** The runbook, results table and evidence index let an operator verify the claim and the remaining limits. Add a fifth ML detection category only if the evidence supports it. Retain any unmeasured or failed requirements.

## Automatic continuation and authorization

Advance automatically after recorded phase checks pass. Diagnose failed checks and retry within scope. Continue independent work while a specific data, environment or approval dependency waits. Use the exact scope of any prior approvals and seek action-specific approval only when needed for source changes outside the disposable fixture, remote publication, use of private authentication data, or deployment outside the isolated lab. Keep all evaluation inputs inert. Keep the rate limiter and the existing capstone holdout rules active throughout.

## References

- [OWASP authentication logging](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html#which-events-to-log) and [credential-stuffing defenses](https://cheatsheetseries.owasp.org/cheatsheets/Credential_Stuffing_Prevention_Cheat_Sheet.html).
- [NIST authenticator requirements](https://pages.nist.gov/800-63-4/sp800-63b/authenticators/) and [ML security evaluation pitfalls](https://arxiv.org/abs/2010.09470).
