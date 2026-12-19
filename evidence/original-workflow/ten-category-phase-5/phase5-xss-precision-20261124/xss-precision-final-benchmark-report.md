# Controlled XSS precision improvement — final report — 2026-11-24

**Controlled XSS verdict: PASS. Overall Phase 5 status: OPEN.** The frozen decoded-query candidate passed the controlled Juice Shop-profile benchmark, produced a real model-driven IDS incident, and passed the isolated proxy-to-recorder, defensive CI, and gate lifecycle/rollback checks. This is not independent app validation: the public source has no per-row app attribution or observed execution result, and all scored rows were projected to the Juice Shop search profile.

## Step 1 — false-alert diagnosis

**Expected:** verify score/label alignment, identify why prior benign results differed, and exclude both failed finals and their related templates.

**Actual: PASS.** The original frozen model recorded 83/120 positives and 0/100 benign alerts at threshold `0.23780463217514838`. The lower-threshold attempt recorded 120/120 positives but 35/100 benign alerts at `0.12230724995156012`, including 20/20 technical-text controls. The false alerts clustered in the new source-derived control mix; score-to-label and threshold calculations were correct. Both failed final sets and related templates were excluded. Neither final's raw fixture was opened, and the original capstone holdouts/private splits were not opened.

The verified input contract is signed Juice Shop `GET /search?q=<encodeURIComponent(value)>`, empty body, one app decode, and a 2,048-byte UTF-8 target cap. The IDS scores empty values; missing, non-string, malformed, or over-cap values receive no score. Model features in the selected candidate contain only the decoded `q` value.

Evidence: [diagnosis](xss-step1-diagnosis.md), [redacted diagnosis JSON](xss-failure-diagnosis.json), and the [verified handoff contract](../phase5-xss-controlled-20261123/xss-input-handoff-verification-final.json).

## Step 2 — development data and candidate selection

**Expected:** build grouped fit/calibration/development-evaluation data with representative technical benign controls; compare the unchanged frozen model, its lower-threshold version, and dedicated candidates on identical development rows.

**Actual: PASS.** The audited public source is `fmereani/Cross-Site-Scripting-XSS`, revision `17241cafedba2833d8206934c06fcaa0184289e5`, dataset `XSSDataSets/Payloads.csv`, MIT license. Dataset SHA-256 is `e2066cf19015c5169330487bd86f0803042b3fe0da287ac39798852d52fab5cb`; license SHA-256 is `d25f0796d0e5586618091edd9e29e61a5f65f4dc9b68424211a5065992ad00b1`. The source contains 15,149 `Malicious`, 28,067 `Benign`, and one unknown/empty record. After filtering, 14,400 XSS and 22,022 benign exact-unique records remained; 19,052 benign and 14,197 XSS candidates remained after known overlap exclusions. The audit screened 43,217 rows, removed 4,322 privacy-pattern rows, 1,921 overlength rows, 548 exact duplicates and 3,019 related-template rows, and excluded known prior-final overlap. The labels are repository `Malicious`/`Benign`; the cited method describes manual labels, without per-row execution results or app attribution. No broader training-lineage independence is claimed.

The split contains 23,058 fit rows, 5,108 calibration rows, 5,333 development-evaluation rows, and a fresh 220-row final reserve. Split hashes are fit `dfe5c2db68bf8427ee88935b6ca220c6b1b4786cae063e45e315251c83da903b`, calibration `10ba7a8a1712892e50c3704b74aceb2d12fc23e5d1b62b267bf793719f7537cf`, and development evaluation `1cec4cdd13f01805d5653a04cc3ba833cb9803af235bfbe161b0002d0923eda3`; final manifest SHA-256 is `9278a6601a46c2c8ce08806da3ef7c296b6186996ccfb33aa00977d5b79af88e`. Fit, calibration, development evaluation, and final have disjoint exact values and template groups. A development-evaluation group unseen by threshold calibration was used to select/reject candidates. The final allocation was frozen as 120 positives (24 each in five predeclared pattern groups) and 100 benign controls (50 source-derived, 50 synthetic); the technical-text cohort is 36 controls. The two failed finals were explicitly excluded.

The selected model is a dedicated character TF-IDF model using decoded `q` only: char n-grams `(2,5)`, `min_df=2`, `max_features=100000`, sublinear TF-IDF; logistic regression `C=1`, `liblinear`, no class weights. The original request-context model and lower-threshold version remained unchanged comparators. Separate context and decoded models showed only one-way complementarity on development data: three context-only positive detections and zero decoded-only detections. A combined representation did not improve the selected decoded candidate and was slower.

Development evaluation metrics at each calibrated candidate threshold:

| Candidate | TP/FN | FP/TN | Precision | Recall | False-positive rate | Technical-text FP | p95 scoring latency |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Frozen request model, original threshold | 2,099/34 | 608/2,592 | 77.54% | 98.41% | 19.00% | 534/1,709 | 3.028 ms |
| Frozen request model, lower threshold | 2,128/5 | 1,969/1,231 | 51.94% | 99.77% | 61.53% | 1,708/1,709 | 2.854 ms |
| Dedicated request-context, `C=.25` | 2,118/15 | 30/3,170 | 98.60% | 99.30% | 0.94% | 29/1,709 | 2.466 ms |
| Dedicated request-context, `C=1` | 2,109/24 | 29/3,171 | 98.64% | 98.87% | 0.91% | 29/1,709 | 2.396 ms |
| Dedicated decoded `q`, `C=.25` | 2,100/33 | 21/3,179 | 99.01% | 98.45% | 0.66% | 21/1,709 | 2.836 ms |
| **Dedicated decoded `q`, `C=1` — selected** | **2,099/34** | **1/3,199** | **99.95%** | **98.41%** | **0.03%** | **1/1,709** | **2.814 ms** |
| Combined request context + decoded `q` | 2,095/38 | 1/3,199 | 99.95% | 98.22% | 0.03% | 1/1,709 | 5.335 ms |

No-score counts were zero for every candidate. For the selected model, the single development false alert was in source-derived technical text; synthetic benign controls were 0/148. Positive-group recalls were encoded/obfuscated `1,142/1,144` (99.83%), event-handler `62/72` (86.11%), JavaScript URI `59/59` (100%), markup/script `38/41` (92.68%), and other malicious `798/817` (97.67%). The decoded candidate reduced total development false alerts from 29 for the context `C=1` candidate to 1, with a 0.47 percentage-point recall reduction. Grouped p95s, source/input-group metrics, and all candidate results are in [development comparison](xss-precision-development-comparison.json), [calibration-margin comparison](xss-precision-development-margin90.json), and [redacted grouped-latency report](xss-precision-development-grouped-latency.json).

## Step 3 — frozen final benchmark

**Expected:** freeze candidate, preprocessing, threshold, and a fresh 120/100 manifest before final scoring; require at least 114/120 detections, no more than 1/100 benign alert, and at least 80% recall in each positive group with 20+ examples.

**Actual: PASS.** Freeze SHA-256 `82ac2adec8e48fed59b6c24907dce3709efba876f45a478014e41d05cc010e8b`; manifest SHA-256 `9278a6601a46c2c8ce08806da3ef7c296b6186996ccfb33aa00977d5b79af88e`; final fixture SHA-256 `8030d9980754b4adeec811a37343d4bd91e008bb49c3d1ada3bb56fe59250ff3`. Frozen model SHA-256 `700aec00d810ccdc9b6e7790566d91076c161ced1715033c088af244dcb31ef5`; vectorizer SHA-256 `ef172c210a8bd8b178c7c90342565edeaa9462a9682bf92ea2e12d32822ba7ed`; version `p5-xss-decoded-q-char-v1-20261124`; fingerprint `86664e7f60734b0d4e4bb1084ad9b7c8242bacc68c995f684febb399c3bedff5`; threshold `0.7574261506846934`. Threshold selection used grouped calibration only (minimum 98% overall recall, 90% in every positive group, maximum 1% false-alert rate); the candidate was chosen on development evaluation before the final was opened.

Scoring command shape: set `$evidence` to this evidence directory, `$finalFixture` to `$env:LOCALAPPDATA/Temp/phase5-xss-precision-20261124/xss-final-fixture.json`, and `$image` to `sha256:1a7e49ecb79dc567f6c9b989c8d356d2c1f94790e7f8461517222e9334e8092d`; then run `docker run --rm --network none --read-only --tmpfs /tmp --mount "type=bind,source=$evidence,target=/evidence" --mount "type=bind,source=$finalFixture,target=/fixture/xss-final-fixture.json,readonly" --entrypoint python $image -B /evidence/score_xss_precision_final.py --input /fixture/xss-final-fixture.json --output /evidence/xss-precision-offline-results.json`. The evidence directory supplies the frozen manifest and model files; the labeled fixture is mounted read-only outside the repository.

| Final metric | Result |
| --- | ---: |
| TP / FN | 116 / 4 |
| FP / TN | 0 / 100 |
| Precision | 100% (95% Wilson interval 96.79%–100%) |
| Recall | 96.67% (95% Wilson interval 91.74%–98.70%) |
| False-positive rate | 0% (95% Wilson upper bound 3.70%) |
| F1 / accuracy | 98.31% / 98.18% |
| No-score total / positive | 0 / 0 |
| Median / p95 / maximum latency | 0.705 / 3.445 / 5.972 ms |

Positive groups: encoded/obfuscated `24/24`, event-handler `22/24` (91.67%), JavaScript URI `24/24`, markup/script `22/24` (91.67%), other malicious `24/24`; every group passes 80%. Benign alerts were zero in all eight input groups, including technical text `0/18`, technical terms `0/10`, and documentation snippets `0/8` (combined technical cohort `0/36`). Source-derived controls were `0/50`; synthetic controls were `0/50`. Near-limit prose targets were 1,778–2,004 bytes. Per-group results and latency are in [final grouped summary](xss-precision-final-grouped-summary.json); recomputation is in [final verification](xss-precision-final-result-verification.json); the redacted scorer output is [here](xss-precision-offline-results.json).

Final scoring was offline, with the sealed fixture mounted read-only, no network, and a read-only container root. No labeled value was sent to Juice Shop, proxy, IDS, or gate. Public-source labels remain controlled labels, not app execution results. This passes the **controlled** benchmark and does not establish an independent app-held-out result.

## Step 4 — exact candidate staging

**Expected:** verify benign app handoff; prove a real candidate decision reaches IDS; prove active proxy block to a disposable recorder, benign/out-of-scope forwarding, monitor-only forwarding with alert, gate retirement, and cleanup.

**Actual: PASS in isolated staging.** Juice Shop revision `57ffbd0982e2f8d7583bccbbe690446b1d2c911c`, app image `sha256:f34f94e810c61d6b96330832101795174c038093123617c49aae81be3a208daf`, detector image `sha256:1a7e49ecb79dc567f6c9b989c8d356d2c1f94790e7f8461517222e9334e8092d`, NGINX image `sha256:0dcc88822d45581e65ae329f8be769762bf628d3b2bb7d2a077d4aa5c98b30e3`, Python checks image `sha256:05a994d2344eb364cc186910f4fc8786a38215f39f00d0acc25bff33a08f4177`. The candidate hash, threshold, and fingerprint match the final freeze.

Eight benign Socket.IO probe cases verified six scorer inputs (plain, apostrophe, Unicode, technical, empty, and exactly 2,048 target bytes); missing and over-limit values produced no score. Logs contained no raw values. An approved offline fixture scored `0.9894518339967318` and created one redacted `approved_offline_fixture` XSS incident. In the proxy test, the inert `escaped_script_code_example` scored `0.8851886545` (above threshold) and the active lab gate returned HTTP 403 before any recorder call. This is a deliberately selected benign false-positive control outside the frozen 100-row final set; it demonstrates the real model-to-gate path and is an explicit residual risk, not evidence of a malicious payload. Ordinary and out-of-scope controls each returned HTTP 200 and reached the disposable recorder. Monitor-only mode forwarded the same model-positive decision and recorded an IDS alert; the retired gate returned to manual/monitoring and forwarded it as well. Labeled XSS rows remained offline.

Evidence: [staging attestation](xss-staging-attestation.json), [input handoff](xss-staging-app-input-verification.json), [offline model incident](xss-staging-offline-ids-incident.json), [active proxy result](xss-gate-proxy-active.json), [monitor-only result](xss-gate-proxy-monitor-only.json), [retired-gate result](xss-gate-proxy-retired.json), [redacted incident proofs](xss-staging-redacted-incident-proofs.json), and [cleanup](xss-staging-cleanup-verification.json).

## Step 5 — CI, gate lifecycle, rollback, and cleanup

**Expected:** run affected regressions and defensive CI, verify gate retirement and rollback behavior, restore test-only state, and confirm cleanup.

**Actual: PASS.** `python -B -m unittest discover -s tests -p 'test*.py' -v` passed 26/26 tests after the lab IDS handler was made tolerant of optional router/candidate fields in the mocked server. The signed/offline score path also preserves the scoped `finding_id` in redacted incidents for correlation. The local defensive workflow ran `docker compose --env-file onboarding.env -p p5-xss-defensive-ci-rerun-20261124 -f compose.yaml -f compose.checks.yaml -f compose.isolated.yaml run --rm -T --pull never checks`; the report has `passed: true` and `proxy_blocking: false`. The local run omits GitHub's commit-pin check and artifact upload.

The generic gate lifecycle/rollback suite passed all 40 matrix records on the updated detector image, covering active/retired modes, ordinary and unsupported controls, release/fix/rollback, restart, outage, and recovery. Command: `& 'scripts/verify_gate.ps1' -Approval 'owner-approved-phase-4-lab' -EvidenceDirectory 'evidence/original-workflow/ten-category-phase-5/phase5-xss-precision-20261124/gate-lifecycle-final'`. The runner had a stale expected reason string (`eligible_high_confidence`) while the current controlled fixture contract emits `simulated_gate_block`; the test assertion was corrected and the suite rerun. The updated image was temporarily assigned the lifecycle test tag and the original tag was restored afterward (`sha256:444d5a13e9713bb8885cd6933d6b8c8e03ec23154bcb7da201999d5798093b29`). This did not alter product gate logic.

Evidence: [unit-test log](xss-affected-unittest.log), [defensive CI report](xss-affected-ci-rerun-report.json), [40-record gate matrix](gate-lifecycle-final/matrix.json), [gate lifecycle verdict](gate-lifecycle-final-verdict.json), [tag restoration](gate-lifecycle-final-image-after.json), and [cross-project cleanup verification](xss-precision-cleanup-verification.json). No containers, networks, or volumes remain for the XSS staging, CI, or gate lifecycle projects.

Harness diagnostics were preserved. The first local CI wrapper parse encountered Compose progress lines before the JSON report; the check report itself was `passed: true`, and the wrapper was rerun with JSON-only extraction. The first gate runner setup used a directory the verifier itself creates, so no gate tests ran; it was rerun in a fresh evidence directory. The subsequent run found the stale reason assertion described above, which was corrected before the passing 40-record rerun.

## Limits and remaining Phase 5 work

- The benchmark uses one public repository lineage and has no per-row app attribution or observed app outcome; data lineage independence from frozen training cannot be established.
- Evidence supports only the projected Juice Shop `xss_search` input profile. Broader independent app validation remains unverified.
- The manual harmless fixture selected for a real gate proof was a false positive. The frozen final's 0/100 result does not erase that additional observed lab false alert.
- Controlled SQLi remains PASS only under the user's DVWA scope-specific exception; its measured 19/100 benign alerts remain a numerical failure against the written 1/100 limit.
- Independent app validation and the original workflow live IDS pilot remain open. No live routing, production enforcement, publishing, or broader onboarding changed.
