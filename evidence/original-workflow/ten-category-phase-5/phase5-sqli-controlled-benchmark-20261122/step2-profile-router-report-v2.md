# Step 2 — Corrected per-profile development comparison and router freeze

**Step verdict: PASS for corrected development comparison and router freeze; acceptance remains open.**

The preceding profile run and freeze applied Juice Shop's 200 UTF-16-unit app cap to every profile. That preprocessing did not match the VAmPI and WordPress handoffs, which had no app-level cap established. The prior run and freeze are preserved but superseded. This rerun rebuilt a hash-only development/calibration manifest from the rights-cleared Mendeley v1 raw `Query` values, grouped related examples by the query-capped template before split assignment, kept exact/template conflicts out, and separately projected each app profile with its verified cap. No models were trained, no thresholds changed, and no final rows were opened.

| Profile | Router | Development TP/FN | Development FP/TN | Recall | FPR | Calibration TP/FN | Calibration FP/TN | p95 ms |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Juice Shop query | B | 16396/2001 | 9801/6006 | 89.12% | 62.00% | 4131/569 | 2429/1323 | 0.730 |
| VAmPI path | A | 18005/392 | 9844/5963 | 97.87% | 62.28% | 4598/102 | 2483/1269 | 2.532 |
| WordPress JSON title | B | 17982/415 | 9805/6002 | 97.74% | 62.03% | 4583/117 | 2431/1321 | 1.761 |

The frozen rule chooses B on Juice Shop query, A on VAmPI path, and B on WordPress JSON title. It selects the model with the most development detections at its unchanged threshold; ties use fewer development false alerts, then lower local p95. It does not use app or route text as classifier features. The fallback chooses one model only: decoded value available → B; otherwise valid request context → A; neither or unsupported profile → no-score.

| Profile | A-only positive | B-only positive | A-only benign alert | B-only benign alert | Selected-model benign staging |
|---|---:|---:|---:|---:|---|
| Juice Shop query | 891 | 892 | 256 | 222 | B: 0/9 |
| VAmPI path | 405 | 382 | 288 | 249 | A: 0/8 |
| WordPress JSON title | 6 | 7236 | 2 | 4564 | B: 0/2 |

Against B on all profiles, routing to A on VAmPI adds 23 net development detections (405 A-only vs 382 B-only positives) and 39 net development benign alerts. The VAmPI staging sample had A 0/8 vs B 3/8 false alerts, but its size is diagnostic only. On WordPress, B adds 7,230 net development detections versus A and 4,562 more benign alerts. On Juice Shop, B adds one net detection and has 34 fewer alerts than A. The selected route has development FPR 62.00%, 62.28%, and 62.03% across query, path, and JSON, respectively; calibration remains 64.74%, 66.18%, and 64.79%.

The source split contains 34,004 development and 8,352 calibration Mendeley rows plus 200/100 separate synthetic benign controls. The source audit supports 23/30 sampled malicious labels and 30/30 benign labels; it does not establish named-app outcomes. The synthetic source is shown separately: model A flagged 40/200 development controls in the query/path projections, and B flagged 0/200; both flagged 0/200 in WordPress. The previous WAMM final's 0/100 benign result remains a separate historical sample and was not reused.

## Frozen inputs and evidence

- Juice Shop: `q` decoded by the app, truncated to 200 UTF-16 units, then capped by the detector at 2,048 UTF-8 bytes.
- VAmPI: one decoded username path segment, no app truncation observed, detector cap 2,048 UTF-8 bytes.
- WordPress: decoded JSON `title`, no app title truncation established, detector cap 2,048 UTF-8 bytes.
- A request context is method/target/body capped at 32/2,048/8,192 UTF-8 bytes; B receives only the decoded value. All value rows scored; development no-score count is 0.
- On benign app staging, the existing tests verified empty/missing behavior. VAmPI and WordPress still use test-only adapters; the Juice Shop native mirror remains route-only.

**Remaining gap:** the chosen route is nowhere near the 1% development/calibration false-alert limit. The fresh final must be scored as frozen and may fail. All attack records remain offline. The data has no named-app row attribution, so profile results are projections, not verified app-specific model performance.

| Check | Expected | Actual | Evidence |
|---|---|---|---|
| `python -B evidence/original-workflow/ten-category-phase-5/phase5-sqli-controlled-benchmark-20261122/run_step2_profile_comparison_v2.py` | Use profile-correct preprocessing; compare unchanged A/B on same split rows; write hash-only dev/cal manifest; no final scoring. | PASS after two fail-fast schema corrections; final rerun exit 0, selected B/A/B, 42,656 manifest rows, 0 no-scores, raw values absent. | [Runner](run_step2_profile_comparison_v2.py), [comparison](step2-profile-comparison-inputcaps-v2.json), [manifest](step2-profile-devcal-manifest-v2.json) |
| `python -B evidence/original-workflow/ten-category-phase-5/phase5-sqli-controlled-benchmark-20261122/freeze_profile_router_v2.py` | Freeze profile map, model hashes, thresholds, input caps, fallback and source evidence before final construction. | PASS; assertion checks confirm one model per profile and missing/unsupported behavior; final remains unopened. | [Freeze](step2-profile-router-freeze-v2.json) |
| `python -B evidence/original-workflow/ten-category-phase-5/phase5-sqli-controlled-benchmark-20261122/verify_step4_final.py` | Preserve and revalidate previous failed benchmark integrity. | PASS: prior D result remains 120/120 TP and 13/100 FP; no prior rows used in the corrected development comparison. | [Prior final report](step4-benchmark-report.md) |
