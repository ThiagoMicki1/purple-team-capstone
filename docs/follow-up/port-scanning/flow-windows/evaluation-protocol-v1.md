# Port-scan flow study protocol — CIDDS-002 v1

- **Status** Predeclared. Feature code, fitted model, validation cutoffs, and runtime hashes must be frozen before opening `week2.csv` for scoring.
- **Evidence class** Public emulated-flow capture, offline and inert.
- **Question** At the same validation benign-alert budget, does a small logistic model improve scan-episode recall over a fixed destination-port-cardinality rule?

## Labels and observations

- Source: the CIDDS-002 unidirectional NetFlow CSVs. One observation is a 10-second source-host window, matching the DDoS pipeline's flow-window cadence.
- Label `1`: at least one row in the window is labeled `attacker` and `attackType=scan`, with one unambiguous nonempty `AttackID`. Label `0`: rows are labeled `normal`. Victim, suspicious/unknown, other-attack, missing-ID, and multi-episode ambiguous windows are excluded. Labels come from dataset metadata, never from the feature cutoff or model score.
- Positive episode group: `AttackID`; all its windows stay in one split. Benign group: source host plus one-hour block; all its windows stay in one development split. IDs are HMAC-pseudonymized outside the repository.
- Development: week1 only. Split positive episodes 70/30 by a recorded OS-random HMAC order into train/validation. Assign benign source-hour groups by a separate HMAC order at the same ratio. The expected positive support from the source report is 14 train and 6 validation episodes; record actual support and any departures.
- Final test: the complete week2 capture, kept unopened until the feature code, training procedure, both cutoffs, frozen model, and configuration are hashed. All attack episodes and benign source-hour groups remain intact in test. The official report lists 23 week2 scan episodes; verify actual support only during final scoring.

## Feature and model contract

The processor groups rows by source host and 10-second start-time bucket. Raw source/destination identifiers, port values, exact timestamps, attack IDs/descriptions, capture filenames, and labels are used only for local grouping or ground truth and are discarded before writing derived rows. The allowlist is:

- flows per 10-second window;
- distinct destination-host count, capped at 1,024;
- distinct destination-port count, capped at 1,024;
- TCP, UDP, and ICMP fractions;
- SYN-without-ACK fraction;
- one-packet-flow fraction;
- mean flow duration in the source units; and
- bytes per packet.

Invalid, non-finite, negative, or out-of-range fields are counted and excluded or safely bounded as frozen by the feature code. A model row contains only the allowlisted numeric summary, binary label, coarse `scan`/`benign` evaluation stratum, relative episode-window index, and salted group digest.

- **Fixed rule:** alert when distinct destination-port count is at least a cutoff. Select the cutoff on validation only.
- **ML:** `StandardScaler` plus L2 logistic regression, `C=1`, fixed solver/seed, on the allowlisted features. Select its score cutoff on validation only.
- Select each operating point independently as the highest-recall cutoff with at most 1% false alerts per benign window; break ties by precision and then higher cutoff. No test-driven tuning.
- Preserve the existing DDoS lab screening thresholds for comparability only: precision at least 95%, recall at least 70%, benign-window false-alert rate at most 1%, and warm scoring p95 at most 20 ms. These are offline lab gates, not deployment approval.

## Reporting and one-shot test

Report window precision/recall, scan-episode recall, benign-window false-alert rate, benign source-hour groups alerted, per-stratum support, time from first labeled scan window to first alert (misses included as misses), warm in-process p95, and uncertainty intervals where support permits. The 43 source episodes and one scanner/testbed constrain all claims.

Before test access, run the focused parser/feature/model regressions and validation-only checks, verify week1 group separation, then freeze/hashes for the feature code, model, config, both cutoffs, source archive, dependency versions, and test-member identity. Mark test access before reading rows; score week2 once. Preserve any failure and do not rerun the same test after test outputs are inspected. No port-scan model is connected to the IDS or recorder in this phase.
