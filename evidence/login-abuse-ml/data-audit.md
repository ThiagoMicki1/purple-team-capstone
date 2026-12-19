# PT-LOGIN-RATE-001 data audit

Status: public source audit complete. The public cohort is underpowered for the predeclared confirmatory group minimum; it remains unscored. Audit performed 2026-12-04.

## Existing telemetry

- The pinned Juice Shop image has a five-minute, ten-failed-attempt per-account rule; successful logins do not consume the budget. The existing Phase 4 regression records ten 401s for one account, 401 for a separate account, then 429 for the limited account.
- `PT-LOGIN-RATE-001` is emitted only for the policy denial. The signed IDS schema has no authentication-outcome field, so the saved rate-limit event alone cannot support sequence scoring.
- Existing outage/recovery evidence shows the application rate limit continues to return 429 while the detector is stopped. It does not establish an ML decision.
- The new monitor path will use a separate exact schema and signed boundary. It will accept only inert benchmark or fixture outcomes; it will not change the pinned app or current rate-limiter behavior.

## Public cohort review

Selected candidate: DAS Group, *Login Data Set for Risk-Based Authentication*, v1.0.0; Zenodo record 6782156; GitHub release asset `rba-dataset.zip` (1,093,700,330 bytes). The dataset and repository state CC BY 4.0. Publisher documentation describes over 33 million login attempts and over 3.3 million users, with a pseudonymous account ID, timestamp, login-success outcome, and `Is Account Takeover` label identified by the service incident-response team. These are compatible with the frozen event unit and projection.

Limit: the publisher says the event feature values are synthetic and explicitly warns against production IDS use. This cohort can support a controlled lab comparison only. It cannot establish live login-abuse accuracy, production performance, or generalization to unsynthesized traffic. We will not use IP, location, ASN, user agent, RTT, or any password-like field. The raw archive and all development/test partitions stay outside Git.

Sources: [DAS Group dataset documentation](https://github.com/das-group/rba-dataset), [v1.0.0 release](https://github.com/das-group/rba-dataset/releases/tag/v1.0.0), [Zenodo v1.0.0 record](https://zenodo.org/records/6782156), and [CC BY 4.0 terms](https://creativecommons.org/licenses/by/4.0/).

## File-level audit and support gate

The downloaded release asset is 1,093,700,330 bytes, SHA-256 `ca1d974e97aebfb30878a613f4ca5c793860a98ba2acb5185c9bc610d7432a33`; its `rba-dataset.csv` member is 9,052,907,531 bytes. The streaming audit parsed 31,269,264 rows, 4,304,857 pseudonymous accounts, 18,727,822 failed outcomes, 12,541,442 successful outcomes, and 141 account-takeover labels across 138 accounts. It found zero missing/invalid outcomes or labels and zero timestamp reversals. Only the four predeclared fields plus a synthetic row ordinal were retained; IP, location, ASN, user agent, RTT, and attack-IP flags were not features or output.

The predeclared label-independent 20% whole-account sample produced 2,402,277 train rows (19 positive groups), 518,834 validation rows (1 positive, 129,531 benign groups), and 512,728 test rows (4 positive, 128,207 benign groups). Validation and test miss the 30-positive-group minimum, so no model was fitted and the sealed test rows were not read for scoring. The old split and its private manifests remain in the separate LocalAppData staging folder; only aggregate counts and partition digests are recorded here. No CapstonePhase2Staging file, original holdout, or raw Capstone source was accessed.

The public cohort supports a data-rights/schema audit and a controlled-synthetic provenance statement, but it cannot support the planned confirmatory comparison at the predeclared support level. The task-authorized synthetic scenario cohort is therefore prepared under a separate protocol. The RBA test partition remains sealed and unused.

## Controlled synthetic fallback — integrity review and evaluation

Protocol v2's first 2,400-group run passed its numeric support gate (train 416/1,310, validation 95/254, test 89/236 positive/benign groups), but its generator printed test scenario aggregates under a fixed public seed. No test row or scenario map was opened, and no model was fitted or scored. That run remains preserved outside the repository and nonconfirmatory; see [the integrity note](synthetic-test-integrity-note.md).

After the owner approved a replacement on 2026-12-04, [protocol v3](../../docs/login-abuse-ml-protocol-v3-synthetic.md) used a fresh 256-bit OS-generated test seed, kept outside source, logs, development inputs, and the repository. The seed digest is `601652443d7531a93acfb1b0b380d0355efa54da2a450c358bc875d2cfd19d63`. Pre-freeze output exposed only aggregate support and data hashes. Train: 1,670 groups (418 positive, 1,252 benign), 4,814 rows, SHA-256 `0af7f39040fe38fc192a5d3e32686f32bca2f1f5896d3fc15326febd3c3bc23c`. Validation: 382 groups (96 positive, 286 benign), 1,131 rows, SHA-256 `0c7e40dde0731ef6cbd95fce2d2a867e3b4dfe47722dcd480ad3ba749e3b8b40`. Test: 348 groups (87 positive, 261 benign), 994 rows, SHA-256 `26bfe57e69918acc8e0f4fa11f781c5a8ef6003a80f654d410f0366620f7ddae`. All support gates passed.

The trainer read only train and validation JSONL plus aggregate manifests. At 2026-12-05 03:30:07 UTC, it froze the model, preprocessing, baseline, cutoff, dependencies, code, development input hashes, test digest, and test-seed digest. `freeze-check.txt` verified those hashes at 03:30:19 UTC before the evaluator opened the test rows and scenario map. The test was scored once. Full metrics and the under-target disposition are in [the results report](../../docs/login-abuse-ml-results.md) and `final-results.json`.

No CapstonePhase2Staging entry, original public test, Juice Shop holdout, raw Capstone source, or private original split artifact was accessed. The RBA public test rows remain unopened and unscored.
