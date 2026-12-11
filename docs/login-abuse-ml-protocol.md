# PT-LOGIN-RATE-001 evaluation protocol

Frozen before fitting, 2026-12-04. Scope is the pinned Juice Shop login profile and an isolated, monitor-only IDS receiver. No application source change or enforcement change is authorized by this protocol.

## Telemetry and rule

The approved Juice Shop image is `purple-team/juice-shop-phase4-followup-tests:1f98d2496e17271a0b99e20f107ede94cb012397`, image `sha256:fbe3e2ed0d73e97cf9dcc62e5ffd6bbb5f4ffa6979f8db318a132a1860652045`. Its `lib/loginAbusePolicy.ts` keys attempts by an HMAC of the normalized account, uses a five-minute window, allows ten failed attempts, and skips successful requests. The next failed request is rate-limited. The existing signed IDS event reports only this denial; it does not carry independent per-attempt outcomes.

The benchmark event is one login attempt, scored at request arrival from strictly earlier events for the same pseudonymous account. Its fixed fields are event ID, trusted app/environment, source revision, UTC timestamp, outcome, and a 64-hex HMAC subject key. The current outcome is appended only after scoring. Raw credentials, email, IP, user agent, request body, and client-selected route are excluded. Reject invalid signatures, scope, schema, timestamps, and outcomes. Ignore an already-seen event ID; do not score late events into an earlier window. Missing or unknown outcomes receive no score and do not enter model state. An account with no prior event is scored with an all-zero history projection. Keep only prior events newer than `t-300s`, bound the number of active subjects and event IDs, and expire state.

## Data, label, and split

Candidate cohort: Login Data Set for Risk-Based Authentication, release `v1.0.0` (Zenodo record `6782156`), licensed CC BY 4.0. Use only the pseudonymous user ID for grouping, login timestamp for order, and login-success outcome for features; use `Is Account Takeover` only as the event label. The publisher attributes that label to incident-response identification. The event values are synthetic, so every cohort result is controlled lab evidence and makes no production or real-traffic claim. No restricted Capstone corpus or holdout is used.

Unit: a login event, with decisions based only on that account's prior five-minute history. For each `<prefix>:<user_id>`, take `int.from_bytes(SHA256(UTF-8(prefix + user_id)).digest()[:8], "big") % 10000`. For prefix `PT-LOGIN-RATE-001-v1-split`, buckets 0–6999 train, 7000–8499 validation, 8500–9999 test. Within each partition retain accounts whose independent `PT-LOGIN-RATE-001-v1-sample` bucket is below 2000/10000 (a label-independent 20% group sample). Preserve timestamp order within each account. No account or event window may cross partitions. The test partition is stored outside the repository and remains unopened until the frozen manifest verifies. Require at least 30 positive and 100 benign groups in validation and test; lower support is exploratory and holds confirmatory pass status open.

## Compared methods and features

Fixed baseline reproduces the observed rule: alert when an attempt arrives after ten failed attempts for the same account in the preceding 300 seconds. It consumes the same account, event-time, and outcome history as the detector. The actual app still enforces the rule; this benchmark is offline.

One scikit-learn logistic regression (`class_weight="balanced"`, `C=1`, `solver="liblinear"`, seed 17) uses one shared projection: prior attempts, failures, successes, failure fraction, consecutive failures, and seconds since the previous attempt in the five-minute window. Labels, user IDs, future events, IP, user agent, and rate-limit decisions are never features. Fit once on train. Select the lowest validation cutoff that maximizes recall while keeping benign-window false alerts at or below 1%; if validation has no qualifying cutoff, the model does not pass.

## Measures and acceptance

Report confusion counts, precision, recall, false alerts / benign windows and / benign account groups, sample and group support, missed alerts, paired disagreements, no-score counts, event-to-first-alert time, and warm p50/p95 scoring latency. Use 1,000 account-group bootstrap replicates for 95% intervals when both classes have sufficient groups. Record the observed label prevalence and that only one account-takeover label is available; no attack subtype claims are supported.

Pilot targets: at least 70% event recall at no more than 1% benign-window false alerts, and warm p95 projection-plus-model scoring at or below 20 ms on this host. Report app handoff overhead separately. Preserve the first final result. Integration proceeds only if both quality targets pass; all ML decisions remain monitor-only.
