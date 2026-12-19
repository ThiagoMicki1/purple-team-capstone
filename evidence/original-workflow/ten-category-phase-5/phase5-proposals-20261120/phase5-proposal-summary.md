# Phase 5 proposed SQLi/XSS signals and process-boundary check

**Review state:** proposals only. No new source patch has been applied to the shared Capstone checkout or a running app. The proposed regression tests have not been run; they wait for source-patch approval. No gate or live route was enabled.

## Proposed SQLi/XSS input path

The Juice Shop candidate is pinned to profile commit `36870cbbdfe7864698e1adf644c7bf772f67ebb7`. Its product-search route interpolates `q` into a SQL string, and its browser search component passes the query to `bypassSecurityTrustHtml`. The browser already sends that query over the `verifyLocalXssChallenge` socket event. The fragment route is client-side, so the NGINX request mirror cannot observe it. The relevant pinned upstream files are [`routes/search.ts`](https://github.com/juice-shop/juice-shop/blob/36870cbbdfe7864698e1adf644c7bf772f67ebb7/routes/search.ts), [`search-result.component.ts`](https://github.com/juice-shop/juice-shop/blob/36870cbbdfe7864698e1adf644c7bf772f67ebb7/frontend/src/app/search-result/search-result.component.ts), and [`registerWebsocketEvents.ts`](https://github.com/juice-shop/juice-shop/blob/36870cbbdfe7864698e1adf644c7bf772f67ebb7/lib/startup/registerWebsocketEvents.ts).

Diff bases: the Juice Shop review was pinned to upstream profile commit `36870cbbdfe7864698e1adf644c7bf772f67ebb7`. Its Phase 5 app patch is generated against temporary Phase 4-applied source baseline `cc12299` (`a99717f13de3da789a0aabe35f526c63388356a3` plus the Phase 4 follow-up and approved telemetry-health patches). The Capstone diff starts from the current `lab/protection/ids.py` content. The Paperless test diff starts at `4973be8499bc61dc4f791a609d0d31e9ac9ccd41`. These are isolated diff bases; none changes the shared source tree.

Proposed patch files:

- [`phase5-juice-shop-sqli-xss-signals.patch`](phase5-juice-shop-sqli-xss-signals.patch) adds best-effort scoring calls at the existing server search route and XSS socket handler, bounded/signed reporting, separate score-input health alerts, and focused app helper tests.
- [`phase5-capstone-score-input-telemetry.patch`](phase5-capstone-score-input-telemetry.patch) adds the signed `/score-input` handler, strict profile and target validation, model scoring, correlation IDs, timestamps, model scores, monitor-only records, redacted incident persistence, and receiver tests.

The app creates only these detector inputs:

- SQLi: `GET`, target `/rest/products/search?q=<encoded q>`, empty body. The value is the same query string (after Juice Shop's existing 200-character truncation) used by the route.
- XSS: `GET`, target `/search?q=<encoded q>`, empty body. The query comes from the existing browser socket signal; it records a browser input signal, not proof that code executed in a rendered DOM.

These use the frozen deployed feature schema `{method,target,body}` with UTF-8 bounds 32/2048/8192 bytes. The detector accepts only a signed app event with fixed app/environment/profile, exactly one `q` field, a fresh timestamp, and a matching 40-character source revision. The query body is transmitted over the existing private app-events path, but raw values do not enter stdout, incidents, or health logs. Score results stay monitor-only and bypass gate logic. The patch does not change proxy routing or the app response path.

No model was trained and no dataset or split was inspected or created. Matching the feature schema does not establish that the current frozen model is calibrated for these app signals. Dataset readiness and meaningful SQLi/XSS model coverage remain unresolved until approved checks and adequate evaluation data exist.

## OS command-injection reference

Paperless-ngx is the selected source reference at commit `4973be8499bc61dc4f791a609d0d31e9ac9ccd41`. Its PDF-thumbnail path is `documents.parsers.rasterize_pdf_page_to_png`, which builds an argument list for `pdftoppm` and passes it to the shared `documents.utils.run_subprocess`; that wrapper calls `subprocess.run(args=arguments, ...)` without enabling a shell. See [`parsers.py`](https://github.com/paperless-ngx/paperless-ngx/blob/4973be8499bc61dc4f791a609d0d31e9ac9ccd41/src/documents/parsers.py) and [`utils.py`](https://github.com/paperless-ngx/paperless-ngx/blob/4973be8499bc61dc4f791a609d0d31e9ac9ccd41/src/documents/utils.py).

[`phase5-paperless-process-boundary-test.patch`](phase5-paperless-process-boundary-test.patch) adds a test only. It calls the real parser function with filenames containing spaces and shell metacharacters while replacing `documents.utils.run` with a test double. It asserts the executable and paths remain separate argv items, `shell` is false by default, and no command runs. It does not alter Paperless runtime source. The existing Capstone `tests/test_phase3_process_adapter.py` covers the separate trusted signed IDS-event path for the isolated process adapter; its [recorded test-double result](../ten-category-phase-3/process-adapter-test-double.json) has a synthetic revision and redacts the attempted input. Together these remain staging/test-double evidence; they do not claim Paperless itself emits Purple Team events in production.

Paperless's `AGENTS.md` and contribution guide prohibit agent-submitted PRs and require disclosure of AI-generated content. No upstream PR or submission is planned.

## Upload and ClamAV rerun

Command: `powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File evidence/original-workflow/ten-category-phase-5/phase5-upload-rerun/run-clamav-upload-e2e.ps1`. The copied runner used Compose `--pull never --no-build`, a new isolated project, no gate, and no published host ports.

Expected: clean profile and memory uploads pass the real scanner path; raw unsupported EICAR bytes are rejected before writes; each rejection yields a trusted, revision-bound IDS event; all disposable Compose resources are removed.

Actual: **PASS.** The tested app revision was `1f98d2496e17271a0b99e20f107ede94cb012397`, image ID `sha256:fbe3e2ed0d73e97cf9dcc62e5ffd6bbb5f4ffa6979f8db318a132a1860652045`, and local scanner image `clamav/clamav@sha256:e852c9a5cb14d39edb1b6ceb0eb7cd1dc220daa0418ac0261087c55d22c00a55`. A clean profile image returned 302 and changed the profile; a clean memory image returned 200 and added one record. Raw EICAR bytes labeled as an image returned 415 on both routes; profile and memory state stayed unchanged. Both resulting events were trusted `unsafe_file_upload` events with the exact route, operation, app revision, `gate_mode=ids`, and `enforcement_outcome=app_denied`. The detector directly returned `stream: OK` for the clean JPEG and `Eicar-Test-Signature FOUND` for standalone EICAR. Cleanup left zero project containers, networks, or volumes.

ClamAV limitation: direct scanner probes returned `stream: OK` for EICAR inserted at five positions in JPEG byte streams (comment, APP1 metadata, image scan data, after SOI, and before EOI). The embedded variants were scanner-only; the app routes were exercised with clean JPEGs and raw unsupported EICAR bytes. This check therefore establishes file-policy rejection of unsupported raw bytes and scanner integration for clean uploads, but not embedded-signature detection. Only inert EICAR was used, not real malware.

Evidence: [rerun command](../phase5-upload-rerun/upload-rerun-command.txt), [app/scanner result](../phase5-upload-rerun/phase5-upload-clamav-rerun/clamav-upload-e2e.log), [image/config review](../phase5-upload-rerun/phase5-upload-clamav-rerun/compose-review.json), [trusted IDS incidents](../phase5-upload-rerun/phase5-upload-clamav-rerun/trusted-upload-incidents.json), [event attestation](../phase5-upload-rerun/phase5-upload-clamav-rerun/trusted-upload-attestation.txt), and [cleanup](../phase5-upload-rerun/phase5-upload-clamav-rerun/cleanup-check.txt).

## Approval boundary and remaining work

The three patch artifacts are review copies under isolated staging; they are not applied. After explicit patch approval, rerun the SQLi/XSS scoring-input tests, existing onboarding/detector/gate/incident regressions, the Paperless argv test double, and the trusted process-adapter event check. Then report each of the ten category verdicts and the overall Phase 5 result. No temporary enforcement, live routing, dataset work, training, or holdout access occurred. No money was spent.
