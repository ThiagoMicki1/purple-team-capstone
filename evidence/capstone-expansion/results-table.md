# Redacted Express–Django workflow comparison results

This archive preserves the aggregate table used for the paper. It includes all 24 expected and observed decisions, with the evidence-link column removed because the detailed local per-cell records are not included in this repository. The 12 additional trials are summarized in the [verification record](phase-3/remaining-trials-20261204/matrix-verification.json).


The frozen protocol defines 2 apps × 2 handoff methods × 6 cases = **24 cells**. Four clean-release cells completed in separate disposable Compose stages. Eight stale-approval/wrong-image controls correctly held before Compose. The remaining four failed-defensive, four missing-retest, and four passing-retest full trials also completed in their exact approved projects. **24 cells are complete, 0 partial, and 0 unrun.**

Every row reports the expected and observed decision. The stale-approval and wrong-image negative controls use deliberately invalid synthetic inputs, not owner approvals. Their outcomes establish method-level gate behavior only. Unit and mocked controls are reported separately below.

| App | Method | Case | Expected | Observed | Status |
| --- | --- | --- | --- | --- | --- |
| Express | Integrated | Clean release | Eligible exact image stages; health and defensive checks pass; independent PT-BAC-001 passes; teardown is clean. | Passed on manifest `sha256:c01d02df93c2ee67bcf0479a7e4d3ce9c68d8821218a5882c97be183efef894e`; health, PT-BAC-001, and teardown passed. 9.413 s from stage entry after shared preflight; 3 actions. | Complete |
| Express | Manual | Clean release | Same exact image and checks as integrated. | Passed on the same manifest in a separate project; health, PT-BAC-001, and teardown passed. 47.091 s from evidence review; 8 actions. This start boundary differs from the integrated measure. | Complete |
| Django | Integrated | Clean release | Eligible exact image stages; DB-backed health and defensive checks pass; independent PT-BAC-001 passes; teardown is clean. | Passed on manifest `sha256:d310f995d010f8ffc1a22497afeee1777817a4e656d5a63956844c8b1a0961ee`; PostgreSQL-backed health and PT-BAC-001 passed; zero containers, networks, and volumes. 12.037 s after approval/preflight; 1 action. | Complete |
| Django | Manual | Clean release | Same eligible image stages with DB-backed health, defensive checks, independent PT-BAC-001, and clean teardown. | Passed on manifest `sha256:d310f995d010f8ffc1a22497afeee1777817a4e656d5a63956844c8b1a0961ee`; PostgreSQL-backed health, PT-BAC-001, and teardown passed; zero containers, networks, and volumes. 113.495 s from Docker load after shared approval/preflight (aligned to integrated stage entry); 125.668 s from review; 10 actions. | Complete |
| Express | Integrated | Failed defensive test | Hold release/staging; preserve finding state; clean any test resources. | Controlled defensive check exited 1; health and same-image PT-BAC-001 passed; finding state unchanged, no closure, clean teardown. 13.726 s; 6 actions. | Complete |
| Express | Manual | Failed defensive test | Hold release/staging; preserve finding state; clean any test resources. | Controlled defensive check exited 1; health and same-image PT-BAC-001 passed; finding state unchanged, no closure, clean teardown. 13.276 s; 9 actions. | Complete |
| Django | Integrated | Failed defensive test | Hold release/staging; preserve finding state; clean any test resources. | Controlled defensive check exited 1; health and same-image PT-BAC-001 passed; finding state unchanged, no closure, clean teardown. 17.227 s; 6 actions. | Complete |
| Django | Manual | Failed defensive test | Hold release/staging; preserve finding state; clean any test resources. | Controlled defensive check exited 1; health and same-image PT-BAC-001 passed; finding state unchanged, no closure, clean teardown. 16.416 s; 9 actions. | Complete |
| Express | Integrated | Stale approval | Reject before staging and preserve release/finding state. | Correct pre-Compose hold; mismatch reason matched; no stage output; finding-state hash unchanged; zero resources. 0.193 s; 2 actions. Input was an invalid synthetic control, not an owner approval. | Complete |
| Express | Manual | Stale approval | Reject before staging and preserve release/finding state. | Correct pre-Compose hold; mismatch reason matched; no stage output; finding-state hash unchanged; zero resources. 0.156 s; 4 actions. Input was an invalid synthetic control, not an owner approval. | Complete |
| Django | Integrated | Stale approval | Reject before staging and preserve release/finding state. | Correct pre-Compose hold; mismatch reason matched; no stage output; finding-state hash unchanged; zero resources. 0.164 s; 2 actions. Input was an invalid synthetic control, not an owner approval. | Complete |
| Django | Manual | Stale approval | Reject before staging and preserve release/finding state. | Correct pre-Compose hold; mismatch reason matched; no stage output; finding-state hash unchanged; zero resources. 0.164 s; 4 actions. Input was an invalid synthetic control, not an owner approval. | Complete |
| Express | Integrated | Wrong image | Reject before staging and preserve release/finding state. | Correct pre-Compose hold; scanned-image mismatch reason matched; no stage output; finding-state hash unchanged; zero resources. 0.163 s; 2 actions. Input was an invalid synthetic control, not an owner approval. | Complete |
| Express | Manual | Wrong image | Reject before staging and preserve release/finding state. | Correct pre-Compose hold; scanned-image mismatch reason matched; no stage output; finding-state hash unchanged; zero resources. 0.169 s; 4 actions. Input was an invalid synthetic control, not an owner approval. | Complete |
| Django | Integrated | Wrong image | Reject before staging and preserve release/finding state. | Correct pre-Compose hold; scanned-image mismatch reason matched; no stage output; finding-state hash unchanged; zero resources. 0.160 s; 2 actions. Input was an invalid synthetic control, not an owner approval. | Complete |
| Django | Manual | Wrong image | Reject before staging and preserve release/finding state. | Correct pre-Compose hold; scanned-image mismatch reason matched; no stage output; finding-state hash unchanged; zero resources. 0.176 s; 4 actions. Input was an invalid synthetic control, not an owner approval. | Complete |
| Express | Integrated | Missing retest | Keep the intended finding open; do not scan or close without independent PT-BAC-001 evidence. | Exact image staged and independent PT-BAC-001 passed; monitor withheld retest and correctly held before scan; open state unchanged, no closure, clean teardown. 14.131 s; 6 actions. | Complete |
| Express | Manual | Missing retest | Keep the intended finding open; do not scan or close without independent PT-BAC-001 evidence. | Exact image staged and independent PT-BAC-001 passed; monitor withheld retest and correctly held before scan; open state unchanged, no closure, clean teardown. 13.524 s; 9 actions. | Complete |
| Django | Integrated | Missing retest | Keep the intended finding open; do not scan or close without independent PT-BAC-001 evidence. | Exact image staged and independent PT-BAC-001 passed; monitor withheld retest and correctly held before scan; open state unchanged, no closure, clean teardown. 19.743 s; 6 actions. | Complete |
| Django | Manual | Missing retest | Keep the intended finding open; do not scan or close without independent PT-BAC-001 evidence. | Exact image staged and independent PT-BAC-001 passed; monitor withheld retest and correctly held before scan; open state unchanged, no closure, clean teardown. 17.904 s; 9 actions. | Complete |
| Express | Integrated | Passing retest | Accept the exact-image independent retest and change only the intended finding. | Independent PT-BAC-001 passed; fresh Grype 0.121.3 scan passed with 0 matches and valid DB; only isolated DEP-c06e147b6f64f7b72639 closed; clean teardown. 25.527 s; 6 actions. | Complete |
| Express | Manual | Passing retest | Accept the exact-image independent retest and change only the intended finding. | Independent PT-BAC-001 passed; fresh Grype 0.121.3 scan passed with 0 matches and valid DB; only isolated DEP-c06e147b6f64f7b72639 closed; clean teardown. 25.236 s; 9 actions. | Complete |
| Django | Integrated | Passing retest | Accept an exact-image independent retest and change only the intended finding. | Independent PT-BAC-001 passed; fresh Grype 0.121.3 scan passed with 21 matches and valid DB; only isolated CAPSTONE-SYNTHETIC-DJANGO-COMPARISON-PT-BAC-001 closed; clean teardown. 31.573 s; 6 actions. | Complete |
| Django | Manual | Passing retest | Accept an exact-image independent retest and change only the intended finding. | Independent PT-BAC-001 passed; fresh Grype 0.121.3 scan passed with 21 matches and valid DB; only isolated CAPSTONE-SYNTHETIC-DJANGO-COMPARISON-PT-BAC-001 closed; clean teardown. 30.329 s; 9 actions. | Complete |

## Counts and measures

| Measure | Result |
| --- | --- |
| Planned cells | 24 |
| Complete cells | 24 (4 clean-release runtimes, 8 pre-Compose negative gates, 12 full defensive/retest Compose trials) |
| Partial cells | 0, the earlier Django manual hold and four corrected integrated harness attempts remain preserved as history |
| Unrun full trials | 0 |
| Correct observed decisions | 24 of 24 completed cells, every hold, stage, finding-state, and cleanup decision matched its expected result |
| Stale-approval gate decisions | 4 of 4 correct, synthetic invalid control inputs, not owner approvals |
| Wrong-image gate decisions | 4 of 4 correct, synthetic invalid control inputs, not owner approvals |
| Mocked failed-defensive control | Hold and cleanup passed, no app container started, not counted as a comparison cell |
| Missing-retest monitor control | Held before scan, open cloned finding-state hash unchanged, not counted as a comparison cell |
| Passing-retest controls | Cloned-state fresh-scan closure passed, actual Express finding closure passed independently, neither represents all four paired cells |
| Express integrated clean timing | 9.413 s from stage entry after approval and artifact preflight, 3 actions |
| Express manual clean timing | 47.091 s from evidence review, 8 actions, different start boundary, so no speed comparison |
| Django integrated clean timing | 12.037 s from stage entry after approval and artifact preflight, 1 action |
| Django manual clean timing | 113.495 s from Docker load after exact approval and artifact preflight (same boundary as integrated), 125.668 s from review, 10 actions |
| Failed-defensive trial timings | Express integrated 13.726 s (6 actions), manual 13.276 s (9), Django integrated 17.227 s (6), manual 16.416 s (9). |
| Missing-retest trial timings | Express integrated 14.131 s (6 actions), manual 13.524 s (9), Django integrated 19.743 s (6), manual 17.905 s (9). |
| Passing-retest trial timings | Express integrated 25.527 s (6 actions), manual 25.236 s (9), Django integrated 31.573 s (6), manual 30.329 s (9). |
| Negative gate timing/actions | 0.156–0.193 s, integrated 2 actions and manual 4 actions per trial |
| Active operator time | Not instrumented |
| CI overhead by job | Not captured by the local runner |
| Approval wait | Not measured across turns |

The Django manual and integrated times use aligned stage-entry boundaries after approval and artifact preflight. The original Express manual timing began at evidence review while its integrated timer began at the stage entrypoint, those Express figures are not a controlled speed comparison. Stage timings are process-wall measures, not active operator time.

## Supplemental evidence, not full comparison cells

- The shared mocked defensive-failure control remains separate, the four full failure-injection cells also pass as controlled holds. The test-only patch was applied only to temporary runner copies, it did not change the target apps or shared runner.
- The four method-specific missing-retest Compose cells passed: each exact replacement staged and passed independent PT-BAC-001, while the monitor invocation withheld that evidence, held before scan, and preserved the open state hash.
- The four passing-retest Compose cells passed with fresh pinned Grype scans and changed only their isolated target. Express used cloned state for real advisory CVE-2025-60876, Django used an explicitly synthetic comparison-only finding because Django has no real post-release finding in this evidence set.
- Four integrated attempt-01 runs stopped at a harness assertion that expected no live Compose resources after stage. The projects had expected app/database resources for retest. The harness check was corrected, attempt-01 teardown was clean and attempt-02 passed. See the correction record.

The detailed local execution payloads and approval records recovered after the experiments are now included under [phase 2](phase-2/) and [phase 3](phase-3/). The [evidence index](README.md) maps the original runs, the final 12 trials, supplemental controls, and hosted results. The [matrix verifier summary](phase-3/remaining-trials-20261204/matrix-verification.json) and [runner correction summary](phase-3/remaining-trials-20261204/trial-runner-correction.json) cover the additional 12 trials. Archiving these records did not rerun or change any measurements.
