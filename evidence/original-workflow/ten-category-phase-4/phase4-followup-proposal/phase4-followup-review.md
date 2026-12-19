# Phase 4 follow-up proposal — review only

Base candidate: `a99717f13de3da789a0aabe35f526c63388356a3`.

The full proposed source diff is [phase4-followup-proposed-source.patch](phase4-followup-proposed-source.patch), SHA-256 `DD6F2B12FB8CF5CC5F7F92A83477EA18A7CDE992BEE061DF50883B2134287B39`. It was prepared and checked in `C:\Users\Thiago Micki\AppData\Local\Temp\capstone-phase4-proposal-20261120`, a separate review worktree. The Phase 4 candidate checkout was not changed.

## Proposed changes

### SSRF destination validation

`lib/profileImageUrlPolicy.ts` resolves every address for the fixed `https://cataas.com` host, rejects empty or mixed public/private answer sets, checks IPv4 special-use ranges and allows IPv6 only from global-unicast space with special-use blocks denied. The actual HTTPS connection uses a custom `lookup` callback pinned to the validated address; the URL hostname remains in place for Host and TLS certificate/SNI checks. Redirects remain disabled, the request has a 3-second deadline, responses remain limited to 200 KB and image bytes are sniffed before persistence. The address ranges were checked against the [IANA IPv4](https://www.iana.org/assignments/iana-ipv4-special-registry) and [IANA IPv6](https://www.iana.org/assignments/iana-ipv6-special-registry) special-purpose registries.

### Local upload scanning

`lib/clamavScanner.ts` speaks ClamAV's local `INSTREAM` protocol over TCP, sends only bytes in 32 KB frames, accepts only the exact clean response, maps signature matches to deny, and treats missing host, timeout, connection failure, or malformed response as unavailable. `server.ts` wires it through the existing `app.locals.uploadScanner` hook using `CLAMAV_HOST`; the existing upload policy returns 503 when the scanner is unavailable and does not store the upload.

The local ClamAV probe found that the engine returned clean for EICAR bytes appended after a valid JPEG end marker. `lib/uploadPolicy.ts` now requires JPEG/PNG files to end exactly at their format terminator before scanning, and rejects trailing bytes with the existing fixed upload-policy event. The inert EICAR fixture was kept in memory; no signature file was written.

### Login abuse across sources

`lib/loginAbusePolicy.ts` adds a 10-failed-attempts-per-account, five-minute limiter before the existing 20-per-IP limiter. It normalizes the account identifier and stores only an HMAC key, using the existing event secret when strong enough and a per-process random key otherwise. Successful logins and missing/oversized account values do not consume the account budget. Both limits use the existing fixed `PT-LOGIN-RATE-001` reporting path; no account, password, or source address is added to the event.

## Checks run

| Command / check | Expected | Actual and evidence |
| --- | --- | --- |
| `npm run build:server` in the proposal worktree | Compile the candidate changes. | Passed. [Build log](phase4-followup-build.log) |
| `npx mocha -r ts-node/register -r source-map-support/register test/server/profileImageUrlPolicySpec.ts test/server/uploadPolicySpec.ts test/server/clamavScannerSpec.ts test/server/loginAbusePolicySpec.ts` | Reject private/mixed DNS answers before transport; prove the pinned address callback and DNS timeout; reject image bytes after the terminator; fail closed on scanner errors; limit a synthetic account across changing source values while preserving successful logins. | Passed: 17 tests. [Focused test log](phase4-followup-focused-tests.log) |
| Pull `clamav/clamav@sha256:e852c9a5cb14d39edb1b6ceb0eb7cd1dc220daa0418ac0261087c55d22c00a55`; run a temporary container with `127.0.0.1:13310:3310`; execute `node clamav-local-probe.cjs` from the proposal worktree. | A local free scanner returns clean for the harmless JPEG, detects the inert EICAR string, and rejects EICAR appended after a JPEG terminator before storage. | Passed with ClamAV 1.4.7 and database 28188. The probe reported `cleanJpegScan=clean`, `cleanJpegAccepted=true`, `inertEicarRejected=true`, and `trailingDataRejected=true`. The container was removed and its anonymous volumes were absent; the pinned image remains cached locally. [Scanner log](phase4-followup-clamav-local.log) · [Probe script](clamav-local-probe.cjs) · [Cleanup log](phase4-followup-cleanup.log) |
| `git diff --check` in the proposal worktree | No whitespace errors in the proposed patch. | Passed. Git emitted only line-ending normalization warnings for the proposal files. |

Exact scanner commands, run from `C:\Users\Thiago Micki\School\Capstone` unless a worktree directory is named:

```powershell
docker manifest inspect --verbose clamav/clamav:1.4.7
docker pull clamav/clamav@sha256:e852c9a5cb14d39edb1b6ceb0eb7cd1dc220daa0418ac0261087c55d22c00a55
docker run -d --name phase4-clamav-proposal-20261120 --publish 127.0.0.1:13310:3310 clamav/clamav@sha256:e852c9a5cb14d39edb1b6ceb0eb7cd1dc220daa0418ac0261087c55d22c00a55
docker exec phase4-clamav-proposal-20261120 clamd --version
```

Then from `C:\Users\Thiago Micki\AppData\Local\Temp\capstone-phase4-proposal-20261120`:

```powershell
node 'C:\Users\Thiago Micki\School\Capstone\evidence\original-workflow\ten-category-phase-4\phase4-followup-proposal\clamav-local-probe.cjs'
docker rm -fv phase4-clamav-proposal-20261120
```

## Remaining gaps and gate status

- The patch is review-only. The Phase 4 candidate checkout and test image still use the previous source. End-to-end app/IDS checks, upload write/no-write checks with the real scanner, signed-event verification for the new account limiter, and outage/recovery checks must run after approval and application.
- **Phase 4 remains NOT PASSED. Phase 5 has not started.** The owner's conditional authorization to begin Phase 5 applies after the actual Phase 4 exit checks pass.
- ClamAV was verified with a clean image and the inert EICAR signature, not real malware. Deployment requires a running, signature-updated daemon and `CLAMAV_HOST`; absent or failed scanning leaves uploads unavailable with 503. The local service listened only on loopback during the probe.
- Login state uses the existing per-process rate-limit store. The proposal aggregates source IPs reaching one app process; it does not aggregate attempts across multiple app replicas. The 10/5-minute threshold is a defensive starting point, not a calibrated operational threshold.
- The approved SSRF hostname was not contacted during these checks. Resolver and transport behavior used deterministic doubles. IANA special-purpose assignments can change, so the checked range table should be reviewed when the policy is maintained.
- No model was trained and no original capstone holdout, staging data, raw source data, or private split artifact was accessed.

## Review scope

The patch changes only the ten files listed by `git diff --stat` in the proposal worktree. It does not modify IDS/gate policy, enable temporary enforcement, or route live traffic. The proposal worktree is retained for review and follow-up.
