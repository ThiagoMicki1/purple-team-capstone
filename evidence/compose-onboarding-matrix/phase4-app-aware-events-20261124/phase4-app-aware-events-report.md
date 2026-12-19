# Standard Compose onboarding — Phase 4 app-aware events

Date: 2026-11-24  
Verdict: **PASS for the isolated Express/Django signed-event contract.**

This proves that two test fixtures can send the existing trusted app-event contract and create a redacted, correctly scoped IDS incident. It does not validate an actual production app's authorization logic, establish general broken-access-control coverage, or enable a gate. Enforcement stayed off.

The outage probe observed event-delivery status `0`; the event attempted while the detector was down was not queued or replayed. After restart, a fresh denied request generated a new signed event and updated the same deduplicated finding. This route-level check did not assert an operator-visible outage alert.

## Checks and results

| Check | Expected | Actual |
| --- | --- | --- |
| Standard installer: inspect, first install, repeat install, and `check --ids` | Both fixtures use the same configured form profile; install is idempotent; handoff passes; blocking stays off. | PASS for Express and Django. File counts were `12/0` (first/repeat); configured input handoff and standard IDS check passed; `blocking_enabled=false`. |
| Owner and cross-owner requests through the local proxy | Owner read returns 200; cross-owner denial returns 403 and delivers a signed event. | PASS for both. Valid event delivery returned 204. |
| Event validation | Reject a bad signature and a correctly signed event with the wrong app scope; neither creates another incident. | PASS. Bad signature returned 403; wrong scope returned 400; incident count remained unchanged. |
| Incident and recovery | Record a redacted `PT-BAC-001` incident for the correct app ID, normalized route, operation, and source revision; after recovery, update the same incident. | PASS for both. Source was `trusted_app_event`, route `/rest/basket/:id`, and occurrence count reached 2. No principal, resource ID, authorization, cookie, payload, or body was retained. |
| Detector outage | Ordinary app traffic still forwards, app-side denial remains effective, and delivery reports unavailable; after restart, signed delivery recovers. | PASS for both. During outage: ordinary HTTP 200, denied HTTP 403, event-delivery status 0. After restart: event status 204 and the same incident count increased. |
| Rollback and cleanup | Remove generated files, fixture images, checkouts, containers, networks, and volumes. | PASS. Rollback removed 12 managed files per checkout and left each checkout clean. Final runs removed both app images and checkouts. Eight leftover scratch checkouts from failed runner attempts were verified to be Phase 4 fixtures and removed; final Docker inventory contained no test containers, networks, volumes, or app-image tags. |

## Tested identities

| Framework | Fixture source revision | Fixture image ID | Installer app ID |
| --- | --- | --- | --- |
| Express | `ec090909b5cdfaa2e1caaabc0052b165a320ed33` | `sha256:21f3572a129bdb6ef07bc99e9ed635292bb321faf093393be0e7dd30f44717eb` | `web-d073a30549233036` |
| Django | `2492aadf42f86dc5c99daec10bab0e2ffcb850f9` | `sha256:446b7d093692ec9cf9100cc1597c46acdf2b7602658385c27c288e5e0e6a2fe9` | `web-279aeb497dae2386` |

Both used configured IDS image `sha256:35b69258112f35dfc0afa2d0a4126c74cdf95b96ac0b5a9ba4aaa9f6d6a13472`, NGINX `sha256:0dcc88822d45581e65ae329f8be769762bf628d3b2bb7d2a077d4aa5c98b30e3`, and Python probe `sha256:05a994d2344eb364cc186910f4fc8786a38215f39f00d0acc25bff33a08f4177`. The shared profile was `POST /lookup`, form field `q`, maximum 2,048 bytes, SQLi detector. The app-event contract used the pre-existing fixed `PT-BAC-001` scope and private signed-event bridge.

The standard configured-input smoke also reported SQLi model alerts for the labeled benign cases `ordinary`, `apostrophe`, `technical`, and `client_metadata_ignored` in both fixtures. Those alerts stayed monitor-only. This is not a Phase 4 event-contract failure or an accuracy measurement; SQLi false-alert accuracy remains a separate open issue.

## Reproduction and evidence

```powershell
$env:PURPLE_PHASE4_EVIDENCE_DIR = 'evidence/compose-onboarding-matrix/phase4-app-aware-events-20261124/retry-7'
python -B evidence/compose-onboarding-matrix/phase4-app-aware-events-20261124/run_phase4_framework_events.py
python -B -m unittest discover -s tests -p 'test_phase2_app_events.py' -v
```

Expected runner result: `status=PASS`, both framework verdicts `PASS`. Actual result matched. The runner performs clean fixture builds, standard install/repeat/check, signed owner and denied requests, invalid-event checks, outage/recovery, rollback, and cleanup. It does not send labeled security examples to either app.

- [Structured final report and command ledger](retry-7/phase4-app-event-report.json)
- [Express installer and request evidence](retry-7/express-standard-check.txt) · [Express IDS incident evidence](retry-7/express-incidents-after-recovery.txt)
- [Django installer and request evidence](retry-7/django-standard-check.txt) · [Django IDS incident evidence](retry-7/django-incidents-after-recovery.txt)
- [Receiver regression output](retry-7/phase4-receiver-regressions.txt) · [In-memory Python compile](retry-7/phase4-source-compile.txt)
- [Temporary checkout cleanup record](retry-7/phase4-temp-checkout-cleanup.json)

The first attempts exposed runner-only issues (the installer's expected proxy service name and environment interpolation, multiline JSON parsing, and Windows read-only Git objects). Each was corrected in the evidence runner; the final isolated run and cleanup passed. No detector policy, production app, live route, or gate code changed.
