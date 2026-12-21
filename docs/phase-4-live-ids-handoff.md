# Phase 4 — Live IDS handoff packet

**Status: independent synthetic staging accepted; live IDS pilot pending.** Owner acceptance applies only to the Sample Catalog synthetic staging rehearsal. This packet does not authorize a live route change, deployment, data collection, or blocking. The independent operator outside Capstone owns any live pilot. The owner must separately approve the target, routing, data boundary, observation window, rollback owner, and numeric service budgets before the operator begins. Keep the pilot IDS-only.

## Verified release reference

| Identity | Value |
| --- | --- |
| Repository / branch | `ThiagoMicki1/juice-shop-purple-team`, `ci/juice-shop-phase1-hosted` |
| Approved defensive-fix commit | `9df9ee38fbd97ac6fb8bbfda9f13388d9a5abff4` (`fix: bind login query and render search text safely`) |
| CI-tested checkout / release candidate | `5960fe0d01019b794858f9d5af58c1f95ecfbf79`; the approved fix is an ancestor. This is a prelaunch reference, not evidence of a live deployment. |
| Successful push run | [44443853604](https://github.com/ThiagoMicki1/juice-shop-purple-team/actions/runs/44443853604) |
| Hosted image config digest | `sha256:669c171a88c7954c364ff2e697f44479856762be25690b686a0f33cc2ab9ea44` |
| Push image archive SHA-256 | `058acdb8830b804e4663eb66ae394e71cc07a3d67b0c1fc12471994ea5f723ce` |
| Hosted report SHA-256 | `6b122be011b26e92c9297e641bf63163924b786356984989026f8d20cbf10def` |

The report records both defensive checks successful, blocking disabled, proxy HTTP 200, and teardown successful. The tested image archive is in `evidence/original-workflow/juice-shop-gate-phase-3/hosted-push-44443853604/`. Docker Desktop assigned the imported image a different local Engine ID (`sha256:38dfc586129a950429ca01f04951bd6f923fb2cb0f15fcbf2e899adb0512dc60`); the archived config digest, rootfs layer IDs, revision label, and running-container reference were checked against the hosted image. Do not compare Engine IDs across different Docker hosts as if they were portable image digests.

The pinned reference app base is Juice Shop source revision `36870cbbdfe7864698e1adf644c7bf772f67ebb7` and image `docker.io/bkimminich/juice-shop@sha256:547bd3fef4a6d7e25e131da68f454e6dc4a59d281f8793df6853e6796c9bbf58`. The CI release candidate includes the approved source-fix ancestry and the workflow change. The hosted evidence is not a live deployment attestation; the operator must capture the exact SHA and image digest of their authorized target.

## Model and configuration identity

| Item | Frozen value |
| --- | --- |
| Model ID | `v1-17914f353edfc958` (shared SQLi/XSS candidate; IDS-only) |
| Frozen manifest | `evidence/phase-3/frozen.json`, SHA-256 `4dccb2db1743236d66ca7e191840c63bf04ad69fe87a1301a1f64443607bc137` |
| Model contract | SHA-256 `a739015d32e2e500f523de4e9118e6c6527fc459d1445a7e47222d34c9117246` |
| Model files | `shared.joblib`: `05a49b0bf0c70fa289b976010aa61b1c9ddf0902eb485c852f37dd229f5c2828`; `tfidf.joblib`: `bd9ec5824b779b263e4b6ac17891ef64e9b43a86063abc1c04a8fffe145180cd` |
| Runtime code | `offline_detector.py`: `683e282c5f34b2419279eafaa61aea193ea79865b9d30c383317cf5fb3e4bf68` |
| Requirements | `requirements-detector.lock`: `e60b311cb4bfcd42e1627036821f64565c64f0bc9d06c14cc5a7c24b730d0707` |
| Frozen model cutoffs | SQLi `0.20708153611682614`; XSS `0.23780463217514838`. These are the frozen lab validation cutoffs, not authorization to block. Final evaluation is pending. |

Reference Compose and proxy configuration hashes: `lab/compose.yaml` `d5bd89c497c4c8a279b3605323b3b09dd5f1b1020f02e1bad872dec6f22d6226`; `lab/compose.ids.yaml` `636f9ad39e1992cf6b31b72481a43c3568db12f4f160aa9601883f09959bd362`; `lab/nginx.ids.conf` `f2e94ca763769d73882871eff2fa7bf60c74043048cddc81b729669ef1314a25`; `lab/Detector.Dockerfile` `04841712e2b02dd9ba8d8682860b821307aadf6ccf9cbd04efff74b20513766e`.

**Archive version note — 2026-12-18.** In the current private-repository handoff, `lab/compose.yaml` still matches the reference hash above. The current `lab/compose.ids.yaml`, `lab/nginx.ids.conf`, and `lab/Detector.Dockerfile` have LF-normalized SHA-256 values `8b74afb20e936444d4589287e22411c2d1d3358094c1d540b10bec8326b376f5`, `12129f5b3789ea69c8e5d3f99e94e94255884f83dd1f8453a66ca80cfd1c37b5`, and `d021b24115ff8d94acb2d358e766e2842c2e832bb178bf375b888b0401516745`. They differ from the historical reference values above. The current files are retained for project continuation. This archive does not establish that they reproduce the earlier prelaunch reference.

The model bundle is available at `evidence/phase-3/default/shared/`. Do not retrain it, change thresholds, or use it for blocking as part of this handoff. If the operator cannot securely obtain these exact artifacts and verify every digest, stop and report that blocker.

## Reference operating configuration and checks

- The local IDS overlay mirrors the original request to the internal detector while the proxy forwards the request to the app. It does not block. No detector host port is published. The reference lab separates `origin` and `edge`; `origin` is internal. Its proxy port is loopback-only for local use. These lab network settings are not a substitute for the operator’s approved target topology.
- The scoring copy includes only `GET`, a fixed allowlisted path, and a blank body. Allowed reference paths: `/`, `/api/Products`, `/rest/products/search`, `/api/Products/1`, and `/rest/products/1/reviews`. Query strings, request bodies, headers, cookies, credentials, and client addresses are excluded from scoring and incident evidence.
- The detector readiness check is `GET /ready` on internal port `9000`. The pinned proxy mirror uses 100 ms DNS, connect, and send timeouts, a 200 ms read timeout, and zero retries. Detector timeout or unavailability leaves the original app request on its forwarding path and emits a redacted `monitoring_health_alert`.
- On the pinned Juice Shop reference, ordinary `GET /` and `GET /api/Products` returned HTTP 200 through the proxy. `/` is the reference health route; the external operator must use the authorized target’s existing health endpoint and record it before the pilot. Do not assume that the external target has a `/health` route.
- Check app/proxy health and detector readiness independently. Confirm the expected direct-origin reachability from approved vantage points, record the deployed app SHA and image digest, and confirm the proxy and model/config identities before and during the approved window.
- Reference IDS event and incident records contain fixed routes, model version, classification, source, and disposition. Reference container logs rotate at two 1 MB files each; the Compose incident volume is disposable lab storage. The owner must approve live retention and storage before any pilot.

## Operator sequence and rollback

1. Before touching the target, attach the owner’s written approvals for the named target/environment, route and field allowlist, cohort, observation window, data retention, operator, rollback owner, and all numeric budgets below. Record the target’s existing health endpoint and expected direct-origin access. If a field is unapproved or unknown, stop without changing routing.
2. Record baseline health, ordinary-request status/error counts, route mix, and p50/p95 from an agreed vantage point. Use ordinary authorized traffic only; no exploit payloads or live probes. Keep request contents and credentials out of evidence.
3. After separate routing approval, enable only the approved IDS mirror for the approved cohort while preserving normal forwarding. Confirm release SHA/image digest, model ID, config digests, `/ready`, app health, and proxy forwarding. Observe redacted decisions and incidents for the approved window. Do not enable gate or blocking rules.
4. Stop the pilot if an approved budget is breached, an unexpected block occurs, a health/readiness check fails per the approved stop rule, a digest or model ID differs, data exceeds the allowlist, or the approved window expires. Preserve only redacted evidence.
5. Roll back using the target’s pre-approved change procedure: restore the recorded prior proxy/routing configuration, validate its syntax and active revision, then verify the existing app health endpoint and ordinary requests from the same vantage point. Confirm IDS traffic is no longer routed through the pilot path, record recovery time and status/error counts, and retain the change/audit record. If service does not recover, invoke the owner-approved emergency route. Do not improvise host-specific commands or delete incidents/evidence.

## Proposed budgets — owner approval required

The project plan suggests **at most 20 ms added end-to-end p95 latency** under representative load and **restoration to monitoring within five minutes** during rollback. It also suggests **zero unintended blocks** in an acceptance suite. For this IDS-only pilot, expected blocking is zero; any block attributable to the pilot is an immediate stop condition. These are proposals, not owner-approved limits.

The project has no approved numeric limit for HTTP error-rate increase, availability floor, false-alert rate, pilot duration, cohort size, or minimum request/sample count. The owner must set and approve these before collection. Do not infer success from the local lab’s zero observed false alerts or from its latency measurements. If budgets or representative labels are unavailable, report the pilot as inconclusive and retain IDS-only operation.

## Redacted operator evidence template

Return this completed record with links to redacted telemetry and change records. Do not attach raw requests, query strings, bodies, cookies, credentials, client identifiers, secrets, or private user data.

```json
{
  "operator_alias": "",
  "approval_record_id": "",
  "target_environment_label": "",
  "pilot_window_utc": {"start": "", "end": ""},
  "cohort_and_routes": [],
  "approved_budgets": {
    "added_p95_ms": null,
    "http_error_delta": null,
    "availability_floor": null,
    "false_alert_rate": null,
    "rollback_seconds": null,
    "window_and_minimum_samples": ""
  },
  "release": {"source_sha": "", "image_digest": "", "runtime_attestation_ref": ""},
  "model": {"model_id": "", "frozen_manifest_sha256": "", "contract_sha256": ""},
  "configuration_sha256": {},
  "health": {
    "existing_app_health_path": "",
    "baseline_status": "",
    "pilot_status": "",
    "detector_ready_samples": 0,
    "proxy_health_summary": "",
    "direct_origin_expectation_and_result": ""
  },
  "traffic_summary": {
    "ordinary_request_count": 0,
    "route_counts": {},
    "baseline_p50_p95_ms": null,
    "pilot_p50_p95_ms": null,
    "baseline_http_errors": 0,
    "pilot_http_errors": 0,
    "labeled_benign_count": 0,
    "reviewed_false_alert_count": 0,
    "unexpected_block_count": 0
  },
  "incidents": [],
  "stop_conditions_or_deviations": [],
  "rollback": {
    "performed": false,
    "change_record_id": "",
    "recovery_seconds": null,
    "post_rollback_health": "",
    "post_rollback_forwarding": ""
  },
  "redaction_confirmed": true,
  "operator_verdict": "",
  "evidence_links": []
}
```

## Phase 4 status

The owner accepted the independent synthetic staging rehearsal. The live IDS pilot remains pending until the owner-approved budgets are recorded and returned operator evidence is checked against those budgets and the exact deployed release/model/config IDs. Live ML-driven blocking is pending Phase 5 readiness evidence and separate explicit approval. Current local and hosted evidence establishes reference behavior only; it does not establish a live pilot. No live routing, production traffic, or blocking was performed for this packet.

References: [operating runbook](original-workflow-runbook.md), [IDS configuration guide](original-workflow-ids.md), [Phase 3 local gate evidence](../evidence/original-workflow/juice-shop-gate-phase-3/phase3-final-verification.json), [verified push report](../evidence/original-workflow/juice-shop-gate-phase-3/hosted-push-44443853604/purple-team-5960fe0d01019b794858f9d5af58c1f95ecfbf79/purple-team-report.json), [frozen model manifest](../evidence/phase-3/frozen.json).
