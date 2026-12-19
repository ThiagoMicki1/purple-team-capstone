# Gate3 portable bundle refresh — 2026-11-25

**Verdict: PASS for the refreshed local bundle, clean-engine installer checks, and controlled Juice Shop SQLi/XSS lab gate checks.** The ten-category SQLi/XSS accuracy verdicts are unchanged. No publishing, live routing, or production enforcement occurred.

## Delivered archive and frozen identities

The new bundle is at `C:\Users\Thiago Micki\School\Purple Team Artifacts\purple-team-phase5-gate3-portable-20261125`. Its `images.tar` is 1,198,991,360 bytes, SHA-256 `6f65e747302f730c67d11bec25c96e2771e18b4b345c8804420ddc84b95ad5d5`. The bundle manifest SHA-256 is `795433278a3e132171d40e3db39f0b96b8d3a3e83d082197a49d3c112bf0f5fc`. The approved fixture file SHA-256 is `121f22f1fcc3a900b13f3ef18927f04362856094729901eafc7429fd3aebfdfc`; its 26-byte value fingerprint is `824a362b55d17e550c2f0b2c7e503861b45c9296fa805d97d1ab9a0ae546988d`.

The gate3 package script is copied from the existing packager; its audit shows exactly one pin replaced (the old combined Juice Shop image), with the other nine image pins unchanged ([pin comparison](packager-pin-diff.json)). The prior bundle remains available at `C:\Users\Thiago Micki\School\Purple Team Artifacts\purple-team-phase1-portable-20261124-rebuilt`; its archive hash remains `08761653cebce29514881a584ba29115a2d6f22838bfaf520b4949e9ee493b11`.

| Image reference | Pinned image ID |
| --- | --- |
| `purple-team/offline-ids:v1-17914f353edfc958` | `sha256:444d5a13e9713bb8885cd6933d6b8c8e03ec23154bcb7da201999d5798093b29` |
| `purple-team/offline-ids:juice-shop-sqli-xss-v1-20261124-gate3` | `sha256:0a780ec24886b1d1184c0b9705e7566b05cc2ed74c53116db1d5e9b6e3a28528` |
| `purple-team/offline-ids:sqli-profile-router-v2-20261124` | `sha256:731c3da16331e201f3d72c6a13685fb181376640c0ed4897a665d97edb9d51de` |
| `purple-team/juice-shop-phase5-sqli-parameterized-search:ab63d9bf0122` | `sha256:bc25927bf367e5163c87efc8f2f90b8c952f0f1d9b1dfe42c58f7809539bb70c` |
| `purple-team/vampi-sqli-safe:f16052dce83f` | `sha256:02969bf9de186e73b80c882e716440c14039b8f8558b1c4834ab32c9605e6873` |
| `purple-team/local/wordpress-catalog:phase5-sqli-json-profile-20261122` | `sha256:86c6c5f08956d3cfef88c638e1f52d3fb8c8e3062c352f8cc4876437d6595246` |
| `purple-team/local/wordpress-seed:lab` | `sha256:b1af92432bf5c5a306996ea27a9b22d35879e12690f976a3e69331249a18bd15` |
| `mariadb:11.8.5` | `sha256:345fa26d595e8c7fe298e0c4098ed400356f502458769c8902229b3437d6da2b` |
| `purple-team/local/nginx-pinned:0dcc88822d45` | `sha256:0dcc88822d45581e65ae329f8be769762bf628d3b2bb7d2a077d4aa5c98b30e3` |
| `purple-team/local/python-pinned:05a994d2344e` | `sha256:05a994d2344eb364cc186910f4fc8786a38215f39f00d0acc25bff33a08f4177` |

The fresh nested Engine began with zero images. The exact saved archive loaded, and pre-run and post-run image inspection matched all ten IDs. Final saved-bundle verification also confirmed ten archive references and the fixture checksum. See [final archive verification](final-saved-bundle-verification.json), [packager pin comparison](packager-pin-diff.json), [post-run loaded-image verification](clean-engine/post-run-image-verification.json), and the [evidence copy of the bundle manifest](new-bundle-artifact-manifest.json), whose SHA-256 matches the bundle-local manifest.

Frozen detector identity remained unchanged:

- Combined Juice Shop detector: gate3 image above; SQLi router `profile-router-sqli-v2`, SHA-256 `96153eb4570091d8ca8de05e0c721dc35770ecdd91ecafd6e16f9e2d895beac5`.
- SQLi Model A: SHA-256 `05a49b0bf0c70fa289b976010aa61b1c9ddf0902eb485c852f37dd229f5c2828`, threshold `0.20708153611682614`.
- SQLi Model B: SHA-256 `e8f8e610ae56f9d9169b1a8bff582ec9c22bf27738e0659408a3716839d76f76`, fingerprint `b6a234a6bab4b2b10c99a1f814a91e92e014c594eec6a2d24bece5c497421804`, threshold `0.35786529154200997`.
- XSS model: SHA-256 `700aec00d810ccdc9b6e7790566d91076c161ced1715033c088af244dcb31ef5`, fingerprint `86664e7f60734b0d4e4bb1084ad9b7c8242bacc68c995f684febb399c3bedff5`, threshold `0.7574261506846934`.

## Clean-engine standard installer checks

The isolated Docker-in-Docker engine used Docker Engine `29.10.1` and Compose `v5.8.0`. Its outer container used `--network none`; the bundle and repository were read-only mounts. The existing clean-runner script and normal `scripts/onboard_compose.py` entry points were reused.

| Profile | Tested app revision / image | Detector image | Install / repeat / rollback | Monitor-only result |
| --- | --- | --- | --- | --- |
| Juice Shop | `57ffbd0982e2f8d7583bccbbe690446b1d2c911c` / `sha256:bc25927bf367e5163c87efc8f2f90b8c952f0f1d9b1dfe42c58f7809539bb70c` | Combined gate3 `sha256:0a780ec24886b1d1184c0b9705e7566b05cc2ed74c53116db1d5e9b6e3a28528` | `12 / 0 / 12` files | IDS off/on, fixture check, ordinary searches, and outage/recovery passed. Real SQLi Model B decision scored `0.882592759733467` vs `0.35786529154200997`; redacted monitor-only incident `PT-SQLI-001`. Real XSS decision scored `0.8851886545276458` vs `0.7574261506846934`; redacted monitor-only incident `PT-XSS-001`. |
| VAmPI | `f16052dce83f05847133ec98f01c5193a41de7d8` / `sha256:02969bf9de186e73b80c882e716440c14039b8f8558b1c4834ab32c9605e6873` | SQLi-only `sha256:731c3da16331e201f3d72c6a13685fb181376640c0ed4897a665d97edb9d51de` | `12 / 0 / 12` files | IDS off/on and offline scorer fixture check passed. Real Model A decision scored `0.3046812171931422` vs `0.20708153611682614`; redacted monitor-only SQLi incident. Missing path input followed the no-score behavior. |
| WordPress catalog | `952c5387e9099cab904034f4c64fffe1a9382c37` / `sha256:86c6c5f08956d3cfef88c638e1f52d3fb8c8e3062c352f8cc4876437d6595246` | SQLi-only `sha256:731c3da16331e201f3d72c6a13685fb181376640c0ed4897a665d97edb9d51de` | `13 / 0 / 13` files | IDS off/on, offline scorer fixture, benign JSON title/missing/oversize behavior passed. Real Model B decision scored `0.882592759733467` vs `0.35786529154200997`; redacted monitor-only SQLi incident. All five temporary drafts were deleted. |

All checks returned HTTP 200 in monitor-only mode. Each profile rollback left zero managed files, containers, networks, or volumes; each disposable checkout's Git status was clean. The approved labeled SQLi fixture was mounted read-only into the detector scorer only and was never sent to an app or proxy during these installer checks. Per-command outputs and profile summaries are in [clean-runner evidence](clean-engine/run-evidence/) and [the redacted profile summary](profile-run-summary-redacted.json).

## SQLi and XSS lab-only gate checks

The exact packaged gate3 image was used with isolated overlays derived from the previously approved lab configuration. The SQLi Compose listing and XSS runtime identity record both identify image ID `sha256:0a780ec24886b1d1184c0b9705e7566b05cc2ed74c53116db1d5e9b6e3a28528` ([SQLi Compose listing](clean-engine/sqli-compose-ps.txt), [XSS runtime image ID](clean-engine/xss-detector-image-id.txt)). A separate disposable recorder route was enrolled for each finding. The real source tag `offline_model` and model decision were preserved.

| Finding | Active mode | Monitor-only replay | Benign and scope controls |
| --- | --- | --- | --- |
| SQLi `PT-SQLI-001` | Model B score `0.882592759733467` exceeded `0.35786529154200997`; HTTP 403 and zero recorder calls. Redacted incident recorded the original `offline_model` decision. | Same approved fixture value hash: HTTP 200, one recorder call, redacted monitor incident. | `15/15` benign/profile, missing/unsupported, client-profile-spoof, and out-of-scope controls forwarded as expected; ordinary Juice Shop search returned 200. |
| XSS `PT-XSS-001` | Model score `0.8851886545276458` exceeded `0.7574261506846934`; HTTP 403 and zero recorder calls. Redacted incident recorded source `offline_model`. | Same fixture: HTTP 200, one recorder call, redacted monitor incident. | `15/15` benign/profile, missing/unsupported, client-profile-spoof, and out-of-scope controls forwarded as expected; ordinary Juice Shop search returned 200. |

**XSS scope limit:** the approved 92-byte control was labeled benign and is already known to false-alert. Its actual model decision proves the frozen detector-to-IDS-to-gate plumbing, not an XSS-positive accuracy or prevention result. Fixture contents were not recorded; the evidence contains hashes and lengths only. SQLi fixture content likewise remained in the local package/offline harness; the controlled gate request went only through the isolated proxy to the disposable recorder, not to Juice Shop.

See the [final delivery aggregate](final-delivery-verification.json), [SQLi incident/gate verification](clean-engine/sqli-gate-incident-verification.json), [SQLi active and monitor request results](clean-engine/sqli-active-result.json) and [monitor result](clean-engine/sqli-monitor-result.json), [XSS incident/gate verification](clean-engine/xss-gate-incident-verification.json), [XSS active and monitor request results](clean-engine/xss-active-result.json) and [monitor result](clean-engine/xss-monitor-result.json), and the per-category [benign control results](clean-engine/sqli-active-benign-controls.json) and [XSS controls](clean-engine/xss-active-benign-controls.json).

## Verification corrections

The first incident-report verifier used exact floating-point threshold equality and assumed a scalar XSS score. The captured XSS event stores `scores.xss`; the verifier was corrected to compare numeric values within `1e-12` and read the XSS score field, then rerun. Both final SQLi and XSS incident verifications passed. The first packager invocation had an incorrect fixture path and stopped before producing an archive; it was rerun with the approved fixture from the previous verified bundle. Initial failed attempts are preserved in the evidence directory.

## Cleanup and remaining limits

Both gate Compose projects were brought down with volumes and orphans removed. The nested engine finished with zero containers and volumes and only built-in networks; the app profiles each had zero remaining Compose resources. Installer rollback removed all managed files. The outer isolated engine container and the two task-only runner images were removed. Inert runner files and lab overlays remain under this evidence directory to preserve reproducibility; they contain no active containers or fixture values. See [nested resource cleanup](clean-engine/resource-cleanup-verification.json) and [host cleanup](host-cleanup-verification.json).

The previous archive remains intact for rollback; the new archive was rehashed at its final local path after cleanup. No frozen model, threshold, router rule, production source, production route, or public artifact was changed. This report does not establish independent SQLi/XSS accuracy, live IDS pilot readiness, or production blocking.
