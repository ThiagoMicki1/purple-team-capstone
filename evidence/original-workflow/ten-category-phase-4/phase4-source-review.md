# Phase 4 source and data preflight

**Status: review only; no Phase 4 source changes applied.** Phase 3 passed for its scoped category gate. The owner's `continue` starts Phase 4 work. Source changes still need the separate approval required by the ten-category plan and the owner's earlier instruction. Temporary enforcement and live routing are not in scope.

## Reference identity and recovery

The verified Phase 3 app image is `purple-team/juice-shop-phase3:eebf5f697b14502c00fa17b24972c28a4a94198c`, image ID `sha256:fc84eb88d18c27536114ed4e578150b9033a7f3e460babd9bad6daf8b87a865d`, with revision label `eebf5f697b14502c00fa17b24972c28a4a94198c`. The old temporary Git checkout is absent. An upstream fetch of recorded base `8f2e5ba71bd43d8cf03fb6a7f1e642a34e8bc497` returned `not our ref`; its status as a local Phase 2 revision is preserved rather than replaced silently.

A stopped container was created from the retained Phase 3 image. Copying all of `/juice-shop` hit a Windows symlink privilege error in `node_modules/.bin`; selective source-file copies succeeded. The container was removed. The recovered source snapshot has no `test` directory or `npm-shrinkwrap.json`, so it supports inspection only. No source or runtime code was changed and no tests ran. The recovery details and source hashes are in [source-checkout-recovery.json](source-checkout-recovery.json).

## Route findings

| Category | Existing boundary | Proposed testable control | Current gap |
| --- | --- | --- | --- |
| SSRF | `routes/profileImageUrlUpload.ts` fetches the caller's `imageUrl`, writes the response without a content/size bound, and on failure stores the caller URL for browser use. | Validate the URL before transport, restrict scheme/authority to the existing approved image host, reject redirects, enforce timeout and byte bounds, inspect returned image bytes before writing, and emit a fixed trusted denial event. Use an injected fake transport; do not contact an external or internal service in tests. | A hostname allowlist alone does not prove DNS/IP egress safety. Full SSRF coverage needs a validated resolver/egress boundary or a narrower claim. |
| Unsafe file uploads | `/rest/memories` uses `uploadToDisk` with a client-declared MIME allowlist and writes into the public image directory before validating the bytes. `/profile/image/file` already uses bounded memory and `file-type`, but allows any detected `image/*`. The deprecated `/file-upload` rejects XML/YAML before parsing but still contains a ZIP extraction branch when its challenge is enabled. | Validate actual bytes and strict raster formats before persistence, apply a size limit and server-generated path, and prove clean/deny/unavailable decisions with a scanner test double. Remove or safely retire the legacy ZIP extraction branch. Emit fixed redacted app events. | No upload scanner integration was found. The existing `/ftp/quarantine` handler serves files; it is not a scanner or private quarantine store. A missing scanner must not publish the upload. |
| Login abuse | `/rest/user/login` has no rate limiter. `express-rate-limit` is already a dependency and is used on password reset. The app globally trusts proxy headers; the existing reset limiter reads `X-Forwarded-For` directly. | Add a bounded login rule using the trusted client identity, emit a fixed event on limit, and verify ordinary logins plus synthetic failure bursts. Do not include account names or passwords in events. | Current proxy trust lets forwarded identity affect rate limits; the isolated proxy must overwrite the client IP header and app trust must be limited to its known hop before claiming per-client coverage. A per-IP rule is narrower than distributed credential-stuffing detection. |

Existing signed app-event/reporting and IDS incident policy code can carry fixed SSRF, upload, and login-rate events. The fixed-route model should not be extended for these categories: its approved input is GET plus one of five fixed paths and an empty body.

## Dataset readiness

The metadata audit is recorded in [data-readiness.json](data-readiness.json). Mendeley v2 labels SSRF but supplies method/URL/payload features that do not match this detector's fixed GET/empty-body input. The newer ModSec-WP record contains request/response fields and broad `bruteforce` / `RCE` labels, but does not match the deployed signal; the Zenodo landing page did not expose a license value, and the publisher warns about repeated near-identical requests. The file-upload corpus is an exploit-test corpus, not benign/attack traffic for this model. No app-matched public credential-stuffing sequence dataset was established.

**Readiness: blocked for new-category model development.** No model training is proposed and no new split was frozen. Before any future model training, resolve the signal mismatch, verify labels/provenance and privacy, audit duplicates/groups, and freeze fresh grouped train/validation/test splits. The original capstone holdouts and `%LOCALAPPDATA%/CapstonePhase2Staging` were not accessed.

## Phase 4 checks not run

No Phase 4 patch has been approved or applied, so the build, route checks, normal-flow checks, IDS events, scanner outcomes, outage/recovery checks, and Phase 1-3 regressions have not run for Phase 4. The Phase 3 app source image remains cached; its isolated Compose project cleanup was already verified in Phase 3 evidence. No temporary gate, live route, or external outbound request was created.
