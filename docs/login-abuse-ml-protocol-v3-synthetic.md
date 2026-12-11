# PT-LOGIN-RATE-001 protocol v3 — independently seeded synthetic cohort

Protocol revision 3 was frozen on 2026-12-04 after the v2 generator exposed test scenario aggregates under a fixed public seed. Preserve [protocol v1](login-abuse-ml-protocol.md), [protocol v2](login-abuse-ml-protocol-v2-synthetic.md), the public RBA underpowered audit, and the v2 synthetic cohort as nonconfirmatory evidence. No v2 model was fitted or scored.

## Data and seal

Generate 2,400 independent pseudonymous account groups. Assign whole groups using the SHA-256 bucket of `PT-LOGIN-RATE-001-v3-synthetic-split:<group_id>`: 0–6999 train, 7000–8499 validation, and 8500–9999 test. For each split, assign exactly 25% positive groups before generating events (nearest integer), shuffled by a split-specific RNG. Train and validation use development seed `20261204`; test uses a fresh 256-bit seed from the operating system CSPRNG on every run. Keep that seed in a named file outside the workspace, never in source, logs, the development manifest, or training inputs. Record its SHA-256 in the seal. Keep the sealed test rows and scenario map outside the repository.

Positive scenario types are sampled at 70% takeover after six rapid failures, 20% takeover after four failures, and 10% valid-credential takeover with no previous failure. Benign scenarios are sampled at 65% ordinary success, 25% one-to-three user-error retries then success, 9% four-to-five failures without success, and 1% seven rapid failures without success. A label marks only a scenario's predeclared takeover-onset event; it is assigned before any method runs. Scenario and group IDs are never model inputs. Pre-freeze output may include aggregate split support and hashes but must omit test scenario counts and per-event rows.

Groups are assigned ten-minute nonoverlapping time slots, and every partition is written in global event-time order. Require at least 30 positive and 100 benign groups in both validation and test. If support fails, do not score the test.

## Methods and measures

Use the six causal five-minute features, fixed 10-prior-failure rate-limit baseline, `StandardScaler` fitted on train only, and logistic regression (`C=1`, `class_weight="balanced"`, `solver="liblinear"`, `max_iter=1000`, `random_state=17`) from the prior protocols. Choose the lowest validation cutoff that maximizes recall under at most 1% benign-event false alerts. Report the v1 measures, 1,000 account-group bootstrap intervals when support permits, model size, and warm p50/p95 latency.

Freeze and hash the code, protocol, development inputs, test digest, model, preprocessing, baseline, cutoff, dependencies, and test-seed digest before evaluation. Verify them before opening either the test JSONL or its scenario map. The first final result is retained. All results are controlled lab evidence; no real-traffic or production accuracy claim is supported.

## Disposition and follow-up

Owner approved a fresh test fixture on 2026-12-04 after reviewing the v2 seal issue. The v2 fixture remains preserved and will not be used for confirmatory scoring. Monitor integration proceeds only if the new test meets all predeclared quality and latency targets.
