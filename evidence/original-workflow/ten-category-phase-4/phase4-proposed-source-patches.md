# Phase 4 proposed source patches

**Status: applied in a disposable checkout and tested in the isolated lab.** This is the source-change review requested before application. The owner later approved the source patches. The checkout was restored from pinned Juice Shop 19.0.0 plus the Phase 3 snapshot; Phase 4 was committed as `73d3efefc38ecf11ec8d7be9d2ba986fa2617cce`, then a targeted upload-limit error fix was committed as `a99717f13de3da789a0aabe35f526c63388356a3`. The reviewable combined diff is [here](phase4-applied-source.patch). Nothing was deployed or routed to live traffic.

The proposed patch reuses Juice Shop's existing `isSameOriginRequest`, `reportPolicyDenial`, `file-type`, `multer` memory storage, and `express-rate-limit`; it reuses Capstone's signed app-event/IDS incident path. No dependency or model is proposed.

## 1. SSRF: profile image from URL

**Files:** `routes/profileImageUrlUpload.ts`; a small URL/response helper only if needed for unit testing; `lib/purpleTeamEvents.ts`; `lab/protection/ids.py`; focused server/API tests; `lab/checks/phase4_checks.py`.

**Proposed behavior:**

- Keep the existing authentication and same-origin guard.
- Parse the submitted URL before any transport call. Preserve the existing ordinary test host by accepting only HTTPS `cataas.com`, with no user info or alternate port. Reject all other hosts/schemes before fetch.
- Fetch with redirects disabled, a short timeout, and a 200 KB response bound. Accept only detected JPEG/PNG/GIF/WebP bytes; do not derive the extension from the URL.
- Persist only after the response is bounded and validated. On failure, do not save the caller's URL as a browser-side image fallback.
- Report a fixed `PT-SSRF-001` event for policy denials (`ssrf`, `/profile/image/url`, `profile.image_url_fetch`, `juice-shop-policy-v1`). The event contains no URL, hostname, or response data.

**Checks:** A fake transport proves disallowed hosts and redirects never reach a network call; allowed test content is saved only after validation; oversized, timed-out, and non-image responses leave the profile unchanged; telemetry failure does not alter the denial. Normal local profile-image upload and profile viewing remain working.

**Known limit:** Host allowlisting and redirect rejection do not pin DNS resolution. Do not claim full SSRF coverage until private/reserved-address resolution is denied at the actual outbound boundary, or keep the finding scoped to the allowlisted test host.

## 2. Unsafe file uploads

**Files:** `server.ts`; `routes/memory.ts`; `routes/profileImageFileUpload.ts`; `routes/fileUpload.ts`; `lib/purpleTeamEvents.ts`; `lab/protection/ids.py`; existing upload API tests plus focused policy tests; `lab/checks/phase4_checks.py`.

**Proposed behavior:**

- Reuse the existing 200 KB memory upload middleware for `/rest/memories` instead of writing a client-MIME-approved file to the public directory first.
- Inspect the file bytes with existing `file-type`, allow only JPEG and PNG for memory/profile images, and write only after the check passes using a server-generated name. Preserve the existing valid JPEG path and reject content that only claims to be an image.
- Remove the legacy ZIP extraction branch from `/file-upload`; retain the existing XML/YAML pre-parser rejection and harmless PDF no-op. A challenge being enabled must not activate extraction.
- Add fixed event tuples in `lib/purpleTeamEvents.ts` and `lab/protection/ids.py`: `PT-UPLOAD-001` for `/rest/memories` / `memory.image_upload`, `PT-UPLOAD-002` for `/profile/image/file` / `profile.image_file_upload`, and `PT-UPLOAD-003` for `/file-upload` / `legacy.upload_reject`. Denial and scanner-unavailable events omit filenames, file bytes, and caller-provided MIME strings.
- Inject a small scanner function through `req.app.locals.uploadScanner` for clean, denied, and unavailable outcomes; no new service is included. If no scanner is configured, return 503 and do not write a public file or memory record. A non-clean result also remains unserved. The tests supply a scanner double; this is not a production malware scanner.

**Checks:** Valid local JPEG/PNG behavior, MIME spoofing denial, size boundary, no-write on scanner deny/unavailable, no ZIP extraction, XML/YAML still rejected before parsing, ordinary image display, telemetry failure, and IDS event redaction.

**Known limit:** No real scanner is present in this profile. The test double proves the decision path only; malware scanning remains unverified. The fixed-format policy must not be described as antivirus coverage. A targeted correction makes over-limit files return 413, emit the fixed upload event, and leave the memory table unchanged.

## 3. Login abuse

**Files:** `server.ts`; `lab/nginx.ids.conf`; `lib/purpleTeamEvents.ts`; `lab/protection/ids.py`; focused login/rate-limit tests; `lab/checks/phase4_checks.py`.

**Proposed behavior:**

- Reuse `express-rate-limit` for a lab-only limit of 20 failed login attempts per trusted client IP in five minutes; successful logins do not consume the failed-attempt budget.
- Limit Express proxy trust to the single isolated NGINX hop and make NGINX overwrite `X-Forwarded-For` with its observed peer address. Do not use caller-supplied forwarded headers directly as a key.
- On a limit, preserve the fixed denial response and send a fixed `PT-LOGIN-RATE-001` event (`login_abuse`, `/rest/user/login`, `auth.login_rate_limit`, `juice-shop-policy-v1`) with no username, password, or client address.

**Checks:** Ordinary synthetic login success, a bounded sequence of failed synthetic attempts, a 429 after the limit, recovery after the window, spoofed forwarding headers not changing the client key, and trusted redacted incident evidence.

**Known limit:** A per-IP rule detects bursts from one trusted client; it does not establish detection of distributed credential stuffing. No ML or credential dataset is proposed.

## Approval and remaining gate

The source changes were applied only in the disposable Juice Shop checkout and used to build a test-only image. The isolated check stack had no published ports and no gate service. The Phase 4 gate remains open: SSRF DNS/private-address protection is not verified, no production upload scanner is configured, and the per-IP login rule does not detect distributed credential stuffing. Temporary enforcement and live routing remain separate approvals and were not enabled.
