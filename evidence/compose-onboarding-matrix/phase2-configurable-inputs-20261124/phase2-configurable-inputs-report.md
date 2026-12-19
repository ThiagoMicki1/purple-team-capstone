# Standard Compose onboarding — Phase 2 configurable HTTP inputs

Date: 2026-11-24

## Verdict

**PASS for the Phase 2 configurable-profile scope.** The same trusted form-field configuration passed through the standard inspect/install/reinstall/check/rollback workflow on isolated Express and Django reference apps. The existing Juice Shop, VAmPI, and WordPress profile checks also passed against the unchanged pinned app and detector artifacts. Monitoring stayed enabled only in isolated Compose projects; blocking remained disabled.

This is an input-handoff and installer result. It does not establish detector accuracy or generic coverage for arbitrary applications.

## Implemented

- Added schema-versioned HTTP profiles for query, path, JSON, and form values in `lab/protection/input_profiles.py`. Profiles identify method, exact local route, approved field, input type, compatible detector, and optional UTF-8 byte cap. Query/path/form decode once; duplicate, missing, empty, malformed field data, and unsupported-content-type inputs do not score. Values above the configured cap truncate on a UTF-8 boundary. Signed handoff bodies above 8,192 bytes are rejected before extraction; that whole-body limit was not exercised end to end in this run.
- Added `--ids-input-profiles` to the standard installer. It installs read-only trusted configuration, the configured-profile scorer image, the edge-only benign probe, and a private app-event bridge. The app-side event is signed; request headers cannot select or override the profile. The shared helper is now included in all generated installs so their installed `onboard.py` can import cleanly; rollback removes it when the installer created it.
- Added `/score-profile` for the configured SQLi profile. It normalizes the approved field into the frozen request-context model's method/target/body input and emits redacted monitor-only decisions. A qualifying incident carries the expected `signal_profile` key used by the trusted incident recorder.
- Added safe test fixtures for Express and Django using the same `POST /lookup` form profile. These are test adapters; arbitrary apps still need a trusted app-side handoff.

## Config and artifact identities

| Item | Identity |
| --- | --- |
| Shared form config | `tests/compose-onboarding/shared/form-search-profiles.json`; SHA-256 `e0a8730c87e97612ab928b7c8b40236068134aaa1947199ceeed05f5a88877ebb` |
| Normalized runtime config | SHA-256 `2d419fc706ba95933daadd3378e7be08d0c8a321328a2a04889c8466024dd28c` |
| Configured IDS image | `purple-team/offline-ids:configured-input-profiles-v1-20261124`; image ID `sha256:35b69258112f35dfc0afa2d0a4126c74cdf95b96ac0b5a9ba4aaa9f6d6a13472` |
| Pinned local base image | `purple-team/offline-ids:v1-17914f353edfc958`; image ID `sha256:444d5a13e9713bb8885cd6933d6b8c8e03ec23154bcb7da201999d5798093b29` |
| Model and threshold | `v1-17914f353edfc958`; SQLi threshold `0.20708153611682614` |

The configured endpoint supports SQLi only and uses the old frozen request-context model. It does not use the frozen SQLi B/A/B router or the XSS detector. This generic request-context model receives the normalized method, route, and approved field/value representation; app/profile identifiers stay event metadata.

## Express and Django workflow result

Command:

```powershell
powershell -ExecutionPolicy Bypass -File evidence/compose-onboarding-matrix/phase2-configurable-inputs-20261124/run_phase2_configurable_inputs.ps1
```

The runner created clean temporary Git checkouts, then ran `inspect`, `install`, repeated `install`, IDS-off `check`, IDS-on `check --ids`, `rollback`, and post-rollback Git status for each framework. The second install added zero files. Ten app requests per framework returned HTTP 200 and received an HTTP 204 scorer acknowledgement. The out-of-scope health request returned HTTP 200 without a scoring correlation. No raw values were present in telemetry.

| Framework | App revision and image ID | Compose SHA-256 | Result |
| --- | --- | --- | --- |
| Express | revision `d9c716144dea9151fd86bb06d6e7941a9f57ddad`; image `purple-onboarding-express:phase2-input-profiles-20261124`; ID `sha256:bb0ee15dd7a7318cf0d17770320cca978a8ff14f8d2b7792216e01568e8b80f3` | `4772c894dc0e3d4ca4cb6dffeec05afc774985c9d5d6660622787186a6cc7217` | **PASS**; install/reinstall 12/0 files; IDS-off/on HTTP 200; rollback 12 files; Git clean; Compose cleanup passed. |
| Django | revision `db7314d4b5d931b5d8d99687ee9935cd56e141d1`; image `purple-onboarding-django:phase2-input-profiles-20261124`; ID `sha256:8108906fd06f1a57bd1a3f03aa854a2a717b0aca1ddcb8f264773757a89f8ee3` | `bdea06f447ec474f01a594debfd77beafc15dce5f9b32b22aea9e2c3cc6a91b1` | **PASS**; install/reinstall 12/0 files; IDS-off/on HTTP 200; rollback 12 files; Git clean; Compose cleanup passed. |

Input matrix in both apps: ordinary form, apostrophe, Unicode, technical text, a value longer than the field cap, empty, missing, repeated field, unsupported content type, and client-supplied routing metadata. The first six valid nonempty values were decoded and scored; the long value was capped at 2,048 bytes. Empty, missing, repeated, and unsupported content type were no-score decisions. Spoofed client headers did not change the trusted configured profile.

The frozen model flagged four of the six benign nonempty sample inputs in each framework (ordinary search, apostrophe, technical text, and the control sent with spoofed metadata headers). These were redacted `monitor_only` alerts; all app requests still returned HTTP 200. This small benign probe is not an accuracy estimate and no threshold was changed.

Evidence: [Express summary](express-summary.json), [Express handoff output](express-check-ids.txt), [Django summary](django-summary.json), [Django handoff output](django-check-ids.txt), [runner](run_phase2_configurable_inputs.ps1), [local detector build](configured-detector-build.txt), and [image ID](configured-detector-image-id.txt).

## Existing profiles and regressions

The clean-checkout regression runner was executed against all three existing profiles using the current installer. Its 33 recorded commands all exited 0, and the runner confirmed `raw_value_in_evidence=false`.

| Existing profile | App image ID | Detector image ID | Result |
| --- | --- | --- | --- |
| Juice Shop | `sha256:bc25927bf367e5163c87efc8c2f90b8c952f0f1d9b1dfe42c58f7809539bb70c` | Combined SQLi/XSS `sha256:b5819ce4e768312593904bfd8ee970f5eea69344f03a7b48c56e37a8c3be3866` | **PASS**; install/reinstall 12/0; IDS-off/on and approved offline-fixture checks HTTP 200; SQLi and XSS real decisions recorded; rollback 12; clean Git and Compose cleanup. |
| VAmPI | `sha256:02969bf9de186e73b80c882e716440c14039b8f8558b1c4834ab32c9605e6873` | SQLi-only router `sha256:731c3da16331e201f3d72c6a13685fb181376640c0ed4897a665d97edb9d51de` | **PASS**; install/reinstall 12/0; benign path check and approved offline-fixture check HTTP 200; real model-A incident; rollback 12; clean Git and Compose cleanup. |
| WordPress | `sha256:86c6c5f08956d3cfef88c638e1f52d3fb8c8e3062c352f8cc4876437d6595246` | SQLi-only router `sha256:731c3da16331e201f3d72c6a13685fb181376640c0ed4897a665d97edb9d51de` | **PASS**; install/reinstall 13/0; benign JSON check and approved offline-fixture check HTTP 200; drafts removed; real model-B incident; rollback 13; clean Git and Compose cleanup. |

Evidence: [three-profile runner summary](existing-three-profiles-evidence-rerun/phase1-fresh-runner-summary.json), [per-command ledger](existing-three-profiles-evidence-rerun/phase1-fresh-runner-commands.json), and [cleanup inventory](post-run-cleanup.json). The current installed helper adds one managed file to each existing install; the pinned detector and routing rules remain unchanged.

Regression command:

```powershell
python -B -m unittest discover -s tests -v
```

Actual: **42/42 tests passed**. A compile check passed for `scripts/onboard_compose.py`, `lab/protection/ids.py`, `lab/protection/input_profiles.py`, and `tests/test_onboard_compose.py`. See [unit output](unit-tests.txt) and [compile output](compile-check.txt).

## Diagnosed failures and corrections

- The first form handoff attempt returned 400 when a model decision alerted. The configured decision record used `input_profile`, while the common incident recorder groups on `signal_profile`; the missing key caused `KeyError`. The signed record now includes both names. The rerun delivered all ten scorer acknowledgements and redacted decisions.
- The first existing-profile regression found that installed `onboard.py` imported the new helper but the legacy install had not copied it. The installer now packages `input_profiles.py` in every install and tracks it for rollback. Install file counts and regression assertions were updated; the rerun passed for all three original profiles.
- BuildKit refreshed the image-list digest while preserving the detector layer and config digests. The installer was pinned to the final image ID shown above, and the Express/Django runner passed again against that exact ID.

## Remaining gaps and cleanup

- Query, path, JSON, and form extraction contracts are covered by unit tests. End-to-end testing of the new generic format was performed for form input only, on the two test adapters. Other framework/app integrations need their own trusted, signed hook and an isolated handoff check.
- The generic profile is SQLi-only, uses the old request-context model, and does not provide XSS or B/A/B router coverage. The three existing verified profiles continue to use their distinct pinned integrations.
- Several benign sample values triggered monitor-only SQLi alerts as listed above. No blocking was enabled and these observations do not claim a detector false-alert rate.
- The current Phase 1 portable image bundle was not rebuilt to include the new configured-profile detector image; this workflow requires building that image locally first.
- Each Compose check reported cleanup passed. The final inventory has no Purple Team containers, networks, or volumes. The failed initial compatibility checkout was rolled back and its Git status is clean; inert scratch checkouts are retained with the command evidence.

No original capstone holdouts, private split artifacts, live routing, production enforcement, or later phase were touched.
