# Phase 4 final evaluation — 2026-12-03

## Authorization and freeze-before-open

The owner replied “continue” to the specific Phase 4 release question on 2026-12-03. Immediately before test access, `python -B scripts/freeze_cmdi_lfi.py verify` passed and the recorded frozen hashes matched: manifest `6091cd1a76a1f409ddfa728b889180b6dafd7f567f5927de9f9a43d31f6a8ef8`, contract `557dcd0417ab606f62ed2bc1584f97e62b5ca69ea97a9b072e5f91eea07f8749`. The final run opened only `%LOCALAPPDATA%/CapstoneCmdiLfiExtension/sealed-holdout/public-test-inputs.jsonl`, whose SHA-256 matched `78bb3d4cbf43b805fbc3b8a7b76f6afbf070154ba3e1aa18ebafc0fd5311aa4f`. It contained 44,920 rows across 11,686 groups. The evaluator wrote aggregate results only. No tuning followed the result; the original holdouts and staging were not accessed.

Frozen model: `cmdi-lfi-v2-b85d4c2e277d6ec3`. Cutoffs: CMDi `0.09768416422695433`; path traversal `0.2867923014352786`.

## Fresh public test

| Family | TP / FP / FN / TN | Positive support | Benign support | Precision | Recall | F1 | Benign FPR | 95% grouped-bootstrap intervals (2,000 valid draws) |
| --- | --- | --- | --- | ---: | ---: | ---: | ---: | --- |
| CMDi | 239 / 3 / 3 / 44,675 | 242 rows / 145 groups | 7,006 rows / 2,647 groups | 0.9876 | 0.9876 | 0.9876 | 0/7,006 = 0 | P 0.9714–1; R 0.9725–1; F1 0.9774–0.9974; FPR 0–0 |
| Path traversal | 1,589 / 0 / 8 / 43,323 | 1,597 rows / 525 groups | 7,006 rows / 2,647 groups | 1.0000 | 0.9950 | 0.9975 | 0/7,006 = 0 | P 1–1; R 0.9910–0.9981; F1 0.9955–0.9990; FPR 0–0 |

CMDi had three false positives, all among other-attack negatives; there were no other-family-only false positives. Path traversal had no false positives among other-family-only or other-attack negatives. Both families exceed the 20-positive-group and 100-benign-group minima and pass the quality thresholds. The dataset labels support path traversal, not LFI; neither the labels nor these scores prove exploit success or an application vulnerability.

## Runtime and ordinary app behavior

The frozen scorer ran with one worker and one native thread, 200 warm-ups and 1,000 timed batch-size-one calls. Public-test inference p50 was 0.493 ms and p95 was 0.646 ms. The full bundle was 1,042,575 bytes, within the 20 ms and 50 MiB limits.

The pinned Juice Shop image `sha256:547bd3fef4a6d7e25e131da68f454e6dc4a59d281f8793df6853e6796c9bbf58` at source revision `36870cbbdfe7864698e1adf644c7bf772f67ebb7` served 120 ordinary GET requests across storefront, catalog, search, product detail and reviews, using 24 independent capture groups. Every request returned HTTP 200 with the expected content type. A separate synthetic sign-in returned 200, and authenticated basket inspection returned 200. On the 120 profile-compatible benign requests, both frozen models flagged 0; the eligible benign denominator is 120 per family. Mean scores were 0.000301 CMDi and 0.001000 path traversal. Inference latency on the app capture was p50 0.352 ms and p95 0.496 ms. Positive app metrics are unmeasured.

The initial sign-in/basket attempt used only a cookie and received 401 for the basket. A focused diagnostic showed that the Juice Shop route requires a bearer token; the corrected run passed. The initial and corrected reports are retained. The raw ordinary request capture and synthetic credentials were kept out of project evidence; credentials were not recorded. The disposable Compose app/proxy containers and networks were removed after the capture.

Before final-set scoring, fixed-hash controls selected only from validation produced the expected decisions: CMDi score 0.431598 flagged CMDi only; path score 0.999979 flagged path traversal only; benign scores 0.002719/0.002724 flagged neither. No public-test row was used as an integration fixture.

## Phase disposition

**Phase 4 passed on the offline evaluation branch.** Both frozen classifiers meet public-corpus quality and runtime targets, and ordinary app traffic produced no model flags. Actual recorder-gate acceptance remains open: the existing trusted runtime profile path supports SQLi/XSS only, so a verified CMDi/path profile and real-model proxy integration must be prepared in Phase 5. Both models remain offline/monitoring-only until that integration is verified and each gate is separately authorized. No product patch or gate activation occurred.

## Evidence

- [Machine-readable public-test metrics](phase-4-final-evaluation.json) — SHA-256 `d21aa6f4f095c3b42aaed77c348e1e1136bde41083578132256dbbe892ebcf5b`
- [Ordinary app results](phase-4-app-behavior-rerun-01.json) — SHA-256 `f79c52bd4eb27fdaef193225f4afb588eeb4cacf74d0d824b194246d4254d3f9`
- [Preserved first app attempt](phase-4-app-behavior.json) — basket 401 before the bearer-header correction
- [Predeclared controls](phase-4-fixture-selection.json) and [frozen-score decisions](phase-4-fixture-decisions.json)
- Evaluator code: [evaluate_cmdi_lfi_holdout.py](../../scripts/evaluate_cmdi_lfi_holdout.py), SHA-256 `6e7075fe114de919ddcf419729b1f21eda1e6c9c1980c754fe86aee1bca1c013`
