# Phase 5 SQLi controlled benchmark — Step 1 input-profile audit

**Result: PASS for input coverage and test-only handoff.** This verifies three user-input shapes with benign requests and distinguishes existing native integration from test-only adapters. It does not establish SQLi accuracy.

## Profiles and feature mapping

| App profile | App input contract and observed processing | Old request-context model | Frozen decoded-value model | Availability behavior |
| --- | --- | --- | --- | --- |
| Juice Shop product search | `GET /rest/products/search?q=...`; app decodes `req.query.q`, then truncates to 200 JavaScript UTF-16 code units. Seven nonempty benign variants reached the signed scorer exactly as expected; empty and missing query cases returned ordinary catalog responses. | `GET`, decoded `q` re-encoded as the query target, empty body; scorer caps are method 32, target 2,048, body 8,192 UTF-8 bytes. | Decoded `q` only, capped at 2,048 UTF-8 bytes; route/app/source IDs are metadata. Empty/missing values do not score. | Nonempty `q`: both usable. Empty `q`: context remains scoreable, scalar is no-score. Missing `q`: no scalar event; route-only fallback remains the only native signal. No value-only case was exercised. |
| VAmPI username lookup | Safe-mode `GET /users/v1/{username}`; Flask provides one percent-decoded path segment. No app truncation was observed; detector caps at 2,048 UTF-8 bytes. | `GET`, actual percent-encoded request target, empty body; target cap 2,048 bytes. | Decoded username only, capped at 2,048 UTF-8 bytes. | Nonempty username: both usable. Empty segment: context scores, value no-score. Missing route: neither scorer has a usable event. No value-only case was exercised. |
| WordPress catalog draft title | Temporary local JSON profile `POST /wp-json/wp/v2/posts`. The app decoded JSON `title` and `content`; the adapter selected `title` as the scalar. There is no app-side title cap established in this check. | `POST`, exact request target, and JSON request body; runtime caps apply at method 32, target 2,048, body 8,192 UTF-8 bytes. | Decoded `title` only, capped at 2,048 UTF-8 bytes; JSON field name, route, app ID, and revision remain metadata. | Nonempty title: both usable. Missing title with benign content: context scores, value no-score. A value without method/target/body cannot arise from a valid HTTP request; the adapter rejects incomplete context. Neither usable yields no score/no accepted event. |

Across profiles, a missing decoded scalar falls back to the old request-context decision in the comparison adapter. Where there is no valid app event and no allowlisted route, neither model receives a usable score. No profile has a valid value-only state without request context.

## Native versus test-only integration

- **Juice Shop:** the signed `score-input` overlay is test-only. The standard lab NGINX mirror still passes only the fixed route (`$score_route`) and disables mirrored body forwarding. `lab/protection/ids.py` scores `GET`, the route, and an empty body. The parameterized-search report contains 8 signed input events plus 9 route-only mirror events; 7 nonempty benign cases scored without alerts, while empty/missing values were no-score for the value model.
- **VAmPI:** the successful handoff uses a temporary signed test proxy. VAmPI has no native IDS adapter in the checked profile. It sent no labeled records to the app.
- **WordPress:** the staged JSON hook and scorer adapter live only in this evidence directory; no external sample-app file or shared IDS source was changed. The Compose network was internal with no host port, and the HTTP client ran inside it. The profile created two benign drafts (HTTP 201), received two signed detector receipts, and `wp post delete --force` removed both. A follow-up `post list --post__in=6,7` returned neither ID before all project containers, network, and volumes were removed.

The other local catalog samples (ASP.NET, FastAPI, Flask, Next.js, Spring Boot) expose only health/static catalog reads; the local WordPress sample’s JSON create endpoint was the only suitable form/JSON profile found. Their source revisions are recorded in the progress entry. No credentials were passed to a model or saved in evidence.

## Benign staging outcomes

- Juice Shop: 0/9 either-model alerts; the 7 nonempty cases were plain text, apostrophes, Unicode/technical text, and app truncation. The input-only model had no score for empty and missing `q`.
- VAmPI: old model 0/8 false alerts; Superviz 3/8 (ordinary, percent-encoded ordinary, and apostrophe profile); empty/missing value cases were no-score for Superviz. These counts are diagnostic, below acceptance support.
- WordPress: title-present context score `0.090287` (< `0.207082`) and value score `0.093139` (< `0.357865`), both no-alert. Title-missing context score `0.084980` (< `0.207082`); the value model returned no-score. Two draft records were deleted and verified absent.

## Commands and evidence

| Command/check | Expected | Actual | Evidence |
| --- | --- | --- | --- |
| Reuse `powershell -NoProfile -ExecutionPolicy Bypass -File evidence/original-workflow/ten-category-phase-5/phase5-sqli-superviz26-ids-staging-20261121/run_superviz26_ids_staging.ps1` | Safe benign Juice Shop requests; signed handoff; route-only control; cleanup. | Existing report PASS; 8 signed events, 9 route-only events, 0/9 alerts; 2 input-only no-score cases. | [Juice Shop comparison](../phase5-sqli-superviz26-ids-staging-20261121/parameterized-search-ids-comparison.json) · [HTTP results](../phase5-sqli-superviz26-ids-staging-20261121/parameterized-search-http-results.json). |
| Reuse `powershell -NoProfile -ExecutionPolicy Bypass -File evidence/original-workflow/ten-category-phase-5/phase5-sqli-vampi-second-app-20261122/run_vampi_second_app.ps1` | Safe VAmPI benign inputs, decoded username handoff, incident plumbing and cleanup. | Existing report PASS; 8 benign cases; old 0 alerts, Superviz 3 alerts; safe mode and cleanup verified. | [VAmPI staging report](../phase5-sqli-vampi-second-app-20261122/vampi-staging-report.json) · [identity](../phase5-sqli-vampi-second-app-20261122/staging-identity.json). |
| `powershell -NoProfile -ExecutionPolicy Bypass -File evidence/original-workflow/ten-category-phase-5/phase5-sqli-controlled-benchmark-20261122/run_wp_json_profile.ps1` | Isolated WordPress JSON title present/missing requests reach frozen scorers; no raw values in logs; create/delete drafts; remove all project resources. | PASS after targeted corrections. Two HTTP 201 drafts produced signed scorer receipts. Present title was scored by both models with no alert; missing title had context score and value no-score. Both drafts were force-deleted; follow-up ID query returned neither. External WordPress revision `952c5387e9099cab904034f4c64fffe1a9382c37`, image `sha256:86c6c5f08956d3cfef88c638e1f52d3fb8c8e3062c352f8cc4876437d6595246`; scorer image `sha256:e0537cf92a25197c96456f4c6ffee0579889ed3ac67de670fd10dd544dffce83`. | [runner](run_wp_json_profile.ps1) · [HTTP summary](wp-json-profile-http-report.json) · [signed scorer events](scorer-events.log) · [identity](wp-json-profile-identity.txt) · [delete and absence checks](wpcli-cleanup.log), (wpcli-cleanup-verify.log) · [teardown](compose-down.log). |
| `python -B evidence/original-workflow/ten-category-phase-5/phase5-sqli-controlled-benchmark-20261122/verify_step1_profiles.py` | Recheck profile status, fixed model IDs/threshold decisions, redaction, route-only native mirror, and cleanup evidence. | PASS; the assertions passed for reused Juice Shop/VAmPI reports, signed WordPress events, fixed model thresholds, native route-only behavior, and raw-value redaction. | [Verifier](verify_step1_profiles.py). |

Test-only WordPress files are `wp-json-profile-input.php`, `wp_profile_adapter.py`, `wp-json-profile.compose.yaml`, and `exercise_wp_json_profile.py`. They are not mounted into any retained app. Prior failed-run sanitized logs are kept as `attempt-verifier-failure-*` for audit. No dataset records, SQLi fixtures, XSS input, live routing, or gate enforcement were used in this step.

### Diagnosed harness checks

- A `--no-build` start initially lacked the Compose-generated web image. The runner now builds the tagged local image from the pinned sample Dockerfile.
- A host health GET could not reach a service on the internal-only Compose network. The check now runs its benign client inside that network; no host port is published.
- WordPress rejected an empty-content draft. The fixture now carries ordinary content while the scorer’s value feature remains only `title`.
- The first client report omitted revision metadata; the Compose client now receives the pinned app revision.
- WP-CLI does not accept `--yes` for `post delete`; `--force` is sufficient. The absence check now uses `post__in` and filters Compose lifecycle output from post IDs.
- Windows PowerShell unwrapped a single matching event; the verifier now array-wraps both present and missing-value events.

Every failed attempt was staging-only and ended with removal of its named containers, network, and database volumes. The last sanitized verifier-failure attempt is preserved in `attempt-verifier-failure-*`.
