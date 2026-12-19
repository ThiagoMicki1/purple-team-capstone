# Standard Docker Compose onboarding — Phase 1 portable install

Date: 2026-11-24

## Verdict

**PASS — the rebuilt archive at `C:\Users\Thiago Micki\School\Purple Team Artifacts\purple-team-phase1-portable-20261124-rebuilt` is the exact package loaded into the isolated engine and used for the successful three-profile run.** This resolves the earlier relocated-bundle mismatch. The superseded archive remains unchanged at its original path for diagnosis; see the historical verification below and the [final delivery record](rebuilt-clean-runner/final-delivery-verification.json).

The approved SQLi fixture was mounted read-only into the detector for scoring only. It was never sent to an app or proxy. Juice Shop app traffic stayed benign. VAmPI and WordPress app traffic also stayed benign; their incident checks scored the approved offline fixture through the isolated detector interface. Blocking remained disabled.

## Earlier clean runner and package (historical archive)

The test used a separate Linux Docker Engine 29.10.0 with overlayfs, Python 3.14.4, PyYAML 6.0.3, and Docker Compose 5.7.0. Before loading the package, docker image ls was empty. The outer Docker-in-Docker runner container had network mode none; the inner Compose projects used only their internal bridges. No registry pull was required. The package included ten image references with ten verified image IDs.

The current platform's digest-only NGINX and Python references loaded by image ID without a local repository name, causing Compose to attempt an unavailable network pull. The package now carries local aliases for those two references and the installer checks their exact original image IDs before startup with `pull_policy: never`. The verified IDs are unchanged. A post-run review found the generated hosted workflow lacked the local aliases; it now pulls those two utility images by immutable digest, tags the aliases, and verifies the IDs before the Compose check. The generated workflow is parsed and checked locally; no remote workflow was triggered or published. The first regression attempt left injected `GIT_CONFIG_*` overrides in the test subprocess and failed Git fixture initialization; the capture script now removes those environment overrides. A subsequent regression assertion counted all four existing image-inspect commands instead of only the two new utility checks; the assertion was narrowed and the full suite passed. A cross-profile fixture attempt exposed a helper that was addressed relative to the trusted source checkout. The helper is now included in the generated managed files, mounted read-only into the detector, and removed by rollback. A third setup-only retry used a scratch path not mounted into the nested engine; the successful rerun used a mounted task scratch directory. Finally, a report variable collision was fixed so the successful run also writes the complete JSON summary and command ledger.

| Package item | Identity |
| --- | --- |
| Artifact manifest | SHA-256 42ec99a4f1313469dc1462905dfb0ff7a9ff50b75e896ffc6928af2a1dc20416 |
| images.tar | 1,198,976,000 bytes; SHA-256 e1d2e3d184a5cc8d77d7450ed2650817cdc860bb24ab3f1698193ca41a6e7a84 |
| Approved fixture JSON | SHA-256 121f22f1fcc3a900b13f3ef18927f04362856094729901eafc7429d3aebfdfc; value SHA-256 824a362b55d17e550c2f0b2c7e503861b45c9296fa805d97d1ab9a0ae546988d; 26 bytes |
| Pinned local NGINX alias | purple-team/local/nginx-pinned:0dcc88822d45 → sha256:0dcc88822d45581e65ae329f8be769762bf628d3b2bb7d2a077d4aa5c98b30e3 |
| Pinned local Python alias | purple-team/local/python-pinned:05a994d2344e → sha256:05a994d2344eb364cc186910f4fc8786a38215f39f00d0acc25bff33a08f4177 |

The historical portable manifest includes all runtime and supporting images: the build base, both detector images, three app images, the WordPress seed, MariaDB, NGINX, and Python. That earlier tar was local and uncommitted. The final rebuilt tar and approved fixture are now in the external delivery folder listed below; they were not committed or published. The original capstone holdouts and private splits were not opened or copied.

## Frozen artifacts

| Artifact | Version / profile | Identity and threshold |
| --- | --- | --- |
| SQLi router | profile-router-sqli-v2; Juice Shop B, VAmPI A, WordPress B | Router SHA-256 96153eb4570091d8ca8de05e0c721dc35770ecdd91ecafd6e16f9e2d895beac5 |
| SQLi model A | v1-17914f353edfc958 | Model SHA-256 05a49b0bf0c70fa289b976010aa61b1c9ddf0902eb485c852f37dd229f5c2828; vectorizer SHA-256 bd9ec5824b779b263e4b6ac17891ef64e9b43a86063abc1c04a8fffe145180cd; threshold 0.20708153611682614 |
| SQLi model B | sqli-superviz26-char-superviz26-v1-dev | Fingerprint b6a234a6bab4b2b10c99a1f814a91e92e014c594eec6a2d24bece5c497421804; model SHA-256 e8f8e610ae56f9d9169b1a8bff582ec9c22bf27738e0659408a3716839d76f76; vectorizer SHA-256 daf8b2330557e9ca4feb28a340417626bc4c9394f0b4474891ec28c7fce184cb; threshold 0.35786529154200997 |
| XSS model | p5-xss-decoded-q-char-v1-20261124; Juice Shop only | Fingerprint 86664e7f60734b0d4e4bb1084ad9b7c8242bacc68c995f684febb399c3bedff5; model SHA-256 700aec00d810ccdc9b6e7790566d91076c161ced1715033c088af244dcb31ef5; vectorizer SHA-256 ef172c210a8bd8b178c7c90342565edeaa9462a9682bf92ea2e12d32822ba7ed; threshold 0.7574261506846934 |

| Profile | App source revision / image ID | Detector image ID |
| --- | --- | --- |
| Juice Shop | 57ffbd0982e2f8d7583bccbbe690446b1d2c911c / sha256:bc25927bf367e5163c87efc8c2f90b8c952f0f1d9b1dfe42c58f7809539bb70c | Combined SQLi/XSS: sha256:b5819ce4e768312593904bfd8ee970f5eea69344f03a7b48c56e37a8c3be3866 |
| VAmPI | f16052dce83f05847133ec98f01c5193a41de7d8 / sha256:02969bf9de186e73b80c882e716440c14039b8f8558b1c4834ab32c9605e6873 | SQLi-only: sha256:731c3da16331e201f3d72c6a13685fb181376640c0ed4897a665d97edb9d51de |
| WordPress catalog | 952c5387e9099cab904034f4c64fffe1a9382c37 / sha256:86c6c5f08956d3cfef88c638e1f52d3fb8c8e3062c352f8cc4876437d6595246 | SQLi-only: sha256:731c3da16331e201f3d72c6a13685fb181376640c0ed4897a665d97edb9d51de |

## Earlier commands and results (historical archive)

The clean-engine preparation and complete per-command command/exit ledger are recorded in [image verification](clean-runner/fresh-runner-image-verification.json), [runner commands](clean-runner/phase1-fresh-runner-commands.json), and the [runner summary](clean-runner/phase1-fresh-runner-summary.json). The profile check outputs are preserved in the same clean-runner evidence directory.

| Command or check | Expected | Actual |
| --- | --- | --- |
| python -B -m py_compile scripts/onboard_compose.py lab/protection/offline_profile_fixture.py tests/test_onboard_compose.py | Edited code compiles. | PASS |
| Clear the injected GIT_CONFIG_* process environment, then python -B -m unittest discover -s tests -v | Existing onboarding, event, gate, profile, and regression tests pass. | PASS, 40/40 |
| python -B evidence/compose-onboarding-matrix/phase1-portable-20261124/run_final_local_regressions.py | The generated hosted workflow parses, pins NGINX/Python by digest, checks aliases before Compose, and all affected regressions pass. | PASS; YAML/template assertions, full 40/40 suite, and compile check passed. No hosted workflow was triggered. | [Captured commands/output/exits](final-local-regressions.json) · [runner script](run_final_local_regressions.py) |
| python -B evidence/compose-onboarding-matrix/phase1-portable-20261124/verify_relocated_bundle_and_cleanup.py | All recorded Temp paths and Docker resources are absent; moved bundle matches manifest hash and all ten image IDs. | Cleanup PASS: all seven Temp paths absent; no Purple Team containers, volumes, or networks. Artifact FAIL: expected tar SHA `e1d2e3d184a5cc8d77d7450ed2650817cdc860bb24ab3f1698193ca41a6e7a84`, actual `855af3ce734588a7e5d419abb6c9d65832c36e34eccc8d93666466760eebd860`; archive has 8 refs, 0/10 matching IDs, and omits NGINX/Python. Fixture file hash matches. | [Verification record](relocated-bundle-cleanup-verification.json) · [reproduction script](verify_relocated_bundle_and_cleanup.py) |
| Create a clean nested Docker Engine; record docker info and docker image ls before loading the bundle. | A separate Linux engine with no preloaded project images. | PASS, version 29.10.0; image list empty before load. |
| docker load --input <bundle>/images.tar, then inspect every manifest reference by image ID. | Every packaged image resolves locally to its manifest ID without pulls. | PASS, 10/10 references matched. |
| Run run_phase1_fresh_runner.py with fresh scratch/evidence directories. For each profile the harness runs inspect; install; repeat install; check; check --ids; offline fixture check; rollback; and Git status. | First install changes the clean checkout, second install changes zero files, app paths return HTTP 200, fixture incidents are real/redacted/monitor-only, and rollback leaves a clean checkout. | PASS for all three profiles, details below. |

### Earlier per-profile outcome (historical archive)

| Profile | Expected | Actual |
| --- | --- | --- |
| Juice Shop | Combined image; repeated install is idempotent; ordinary app checks pass; SQLi and XSS real model decisions alert; outage alert and recovery pass; rollback removes generated files. | PASS. Install/reinstall added 11/0 files. IDS-off, IDS-on, fixture, and recovered requests returned HTTP 200. Eight benign SQLi request cases covered six nonempty decoded handoffs plus empty/missing fallback; six benign XSS inputs scored and missing/over-limit inputs no-scored. No benign input alerted. Approved fixture decisions produced SQLi model B score 0.882592759733467 versus 0.35786529154200997 and XSS score 0.8851886545276458 versus 0.7574261506846934. Both incidents were redacted and monitor-only. Outage alert/recovery passed. Rollback removed 11 files; Git status and Compose resources were clean. |
| VAmPI | SQLi-only image; ordinary profile requests pass; real model A decision reaches IDS; rollback is complete. | PASS. Install/reinstall added 11/0 files. IDS-off and IDS-on checks returned HTTP 200. Seven benign matched-route cases exercised model A, including percent decoding, Unicode, apostrophe, long, and empty values; the missing route no-scored. The offline fixture produced a redacted incident for model A at 0.3046812171931422 versus 0.20708153611682614. The fixture was mounted only to the detector; raw-value-logged=false. Rollback removed 11 files; Git status and Compose resources were clean. |
| WordPress catalog | SQLi-only image; ordinary JSON profile requests pass; real model B decision reaches IDS; disposable drafts and Compose state are cleaned up. | PASS. Install/reinstall added 12/0 files. IDS-off and IDS-on checks returned HTTP 200. Four benign JSON decisions selected the expected B/A fallback, the >8,192-byte body no-scored, five benign drafts were created and removed. The offline fixture produced a redacted incident for model B at 0.882592759733467 versus 0.35786529154200997. The fixture was mounted only to the detector; raw-value-logged=false. Rollback removed 12 files; Git status and Compose resources were clean. |

No client raw value, credential, or offline fixture value appeared in the saved command output. The runner’s value scan passed, and each check reports cleanup.passed=true with no remaining containers, networks, or volumes.

## Final rebuilt archive and clean-runner verification — 2026-11-24

**Final Phase 1 verdict: PASS.** The new saved `images.tar` was loaded into an isolated Linux Docker Engine that had no project images before the load. All ten references resolved to their pinned IDs. The engine's image store was preserved across a clean-runner restart, and the same ten IDs were rechecked after all three profile runs. The exact delivered archive passed the final hash, size, reference, and fixture checks after runner cleanup.

The earlier historical archive checksum was `e1d2e3d184a5cc8d77d7450ed2650817cdc860bb24ab3f1698193ca41a6e7a84`. The user's earlier moved archive was `855af3ce734588a7e5d419abb6c9d65832c36e34eccc8d93666466760eebd860` with eight references and no matching IDs. That old folder was not overwritten. The rebuilt bundle below has its own manifest and new archive checksum `08761653cebce29514881a584ba29115a2d6f22838bfaf520b4949e9ee493b11`.

### Delivered bundle identity

- Directory: `C:\Users\Thiago Micki\School\Purple Team Artifacts\purple-team-phase1-portable-20261124-rebuilt`
- Archive: `images.tar`, 1,198,976,000 bytes, SHA-256 `08761653cebce29514881a584ba29115a2d6f22838bfaf520b4949e9ee493b11`
- Bundle manifest SHA-256: `cb0463357df6bb1957a036a51fec8506ca0a14a30bb228b23a4525d1a615736c`
- Approved fixture SHA-256: `121f22f1fcc3a900b13f3ef18927f04362856094729901eafc7429fd3aebfdfc` (unchanged; value-only fixture; offline scorer only)
- Final saved-bundle verification: [JSON](rebuilt-clean-runner/final-bundle-verification.json)
- Final checksum, image IDs, test and cleanup summary: [JSON](rebuilt-clean-runner/final-delivery-verification.json)
- Package-local manifest: `C:\Users\Thiago Micki\School\Purple Team Artifacts\purple-team-phase1-portable-20261124-rebuilt\artifact-manifest.json`

### Ten references verified after load

| Image reference | Docker image ID |
| --- | --- |
| `purple-team/offline-ids:v1-17914f353edfc958` | `sha256:444d5a13e9713bb8885cd6933d6b8c8e03ec23154bcb7da201999d5798093b29` |
| `purple-team/offline-ids:juice-shop-sqli-xss-v1-20261124` | `sha256:b5819ce4e768312593904bfd8ee970f5eea69344f03a7b48c56e37a8c3be3866` |
| `purple-team/offline-ids:sqli-profile-router-v2-20261124` | `sha256:731c3da16331e201f3d72c6a13685fb181376640c0ed4897a665d97edb9d51de` |
| `purple-team/juice-shop-phase5-sqli-parameterized-search:ab63d9bf0122` | `sha256:bc25927bf367e5163c87efc8c2f90b8c952f0f1d9b1dfe42c58f7809539bb70c` |
| `purple-team/vampi-sqli-safe:f16052dce83f` | `sha256:02969bf9de186e73b80c882e716440c14039b8f8558b1c4834ab32c9605e6873` |
| `purple-team/local/wordpress-catalog:phase5-sqli-json-profile-20261122` | `sha256:86c6c5f08956d3cfef88c638e1f52d3fb8c8e3062c352f8cc4876437d6595246` |
| `purple-team/local/wordpress-seed:lab` | `sha256:b1af92432bf5c5a306996ea27a9b22d35879e12690f976a3e69331249a18bd15` |
| `mariadb:11.8.5` | `sha256:345fa26d595e8c7fe298e0c4098ed400356f502458769c8902229b3437d6da2b` |
| `purple-team/local/nginx-pinned:0dcc88822d45` | `sha256:0dcc88822d45581e65ae329f8be769762bf628d3b2bb7d2a077d4aa5c98b30e3` |
| `purple-team/local/python-pinned:05a994d2344e` | `sha256:05a994d2344eb364cc186910f4fc8786a38215f39f00d0acc25bff33a08f4177` |

The [post-run image inspection](rebuilt-clean-runner/post-run-image-verification.json) has 10/10 exact ID matches. This includes the `nginx-pinned` and `python-pinned` utility aliases. The final package hash was rechecked after the profile cleanup.

### Clean-runner commands and results

| Command or check | Expected | Actual and evidence |
| --- | --- | --- |
| `python -B evidence/compose-onboarding-matrix/phase1-portable-20261124/preflight_pinned_images.py` | All source IDs match the pins, aliases are not overwritten, approved fixture matches. | PASS; 10 source IDs and fixture identity matched. [Preflight JSON](rebuild-image-preflight.json) |
| `powershell -ExecutionPolicy Bypass -File evidence/compose-onboarding-matrix/phase1-portable-20261124/package_portable_images.ps1 -OutputDirectory "C:\Users\Thiago Micki\School\Purple Team Artifacts\purple-team-phase1-portable-20261124-rebuilt" -ApprovedFixture "C:\Users\Thiago Micki\School\Purple Team Artifacts\purple-team-phase1-portable-20261124-bundle-final\approved-sqli-fixture.json" -ManifestOutput "C:\Users\Thiago Micki\School\Purple Team Artifacts\purple-team-phase1-portable-20261124-rebuilt\artifact-manifest.json"` | New output folder contains the pinned ten-image archive and a manifest for that exact archive. | PASS; output path and resulting hash/size are recorded above; the prior bundle remained intact. [Packager](package_portable_images.ps1) |
| `python -B verify_saved_portable_bundle.py --bundle <rebuilt folder> --report rebuilt-clean-runner/final-bundle-verification.json` | Archive hash/size, all ten references, and fixture checksum match the package manifest. | PASS after runner cleanup. SHA-256 `08761653cebce29514881a584ba29115a2d6f22838bfaf520b4949e9ee493b11`, 1,198,976,000 bytes, 10/10 references, fixture SHA-256 `121f22f1fcc3a900b13f3ef18927f04362856094729901eafc7429fd3aebfdfc`. |
| `docker load --input /bundle/images.tar` in the isolated engine | Empty engine accepts the exact saved archive without pulls; all refs inspect to pinned IDs. | PASS; Docker Engine 29.10.0 / overlayfs; 10/10 IDs matched before and after the checks. [Load ID record](rebuilt-clean-runner/image-verification.json) · [post-run IDs](rebuilt-clean-runner/post-run-image-verification.json) |
| `python3 -B /repo/evidence/compose-onboarding-matrix/phase1-portable-20261124/run_phase1_fresh_runner.py --repo /repo --scratch /work/scratch-final --fixture /bundle/approved-sqli-fixture.json --evidence /work/evidence-final` | Each clean checkout inspects, installs, reinstalls idempotently, runs IDS-off/on and real offline fixture checks, rolls back, and ends with clean Git and Compose state. | PASS; 36/36 commands exit 0; Juice Shop, VAmPI, and WordPress all PASS. Runner Python 3.14.10, PyYAML 6.0.3, Compose 5.7.1. [Command ledger](rebuilt-clean-runner/evidence-final/phase1-fresh-runner-commands.json) · [summary](rebuilt-clean-runner/evidence-final/phase1-fresh-runner-summary.json) · [per-command output](rebuilt-clean-runner/evidence-final/) |
| Final cleanup and `docker context show` | No app/proxy/detector containers, project volumes/networks, temporary runner images, or recorded Temp items remain; context restored. | PASS for runtime cleanup; default context; no Phase 1 containers, volumes, networks, or runner images; all seven previously recorded Temp items absent. Three inert checkout scratch directories remain in the evidence folder; automatic command policy rejected recursive deletion before execution, so they were retained with the logs. [Cleanup JSON](rebuilt-clean-runner/final-cleanup-verification.json) |

### Profile outcomes on the exact saved bundle

| Profile | App and detector image IDs | Expected / actual result |
| --- | --- | --- |
| Juice Shop | App revision `57ffbd0982e2f8d7583bccbbe690446b1d2c911c`; app `sha256:bc25927bf367e5163c87efc8c2f90b8c952f0f1d9b1dfe42c58f7809539bb70c`; combined SQLi/XSS detector `sha256:b5819ce4e768312593904bfd8ee970f5eea69344f03a7b48c56e37a8c3be3866`. | PASS. Install/reinstall `11/0`; IDS-off/on/fixture checks HTTP 200. Eight benign SQLi cases included six decoded handoffs and empty/missing fallback; six XSS inputs scored, missing/over-limit no-scored. No benign alerts. The approved offline fixture created redacted monitor-only SQLi B (`0.8825927597 / 0.3578652915`) and XSS (`0.8851886545 / 0.7574261507`) incidents. Outage health alert and recovery passed. Rollback removed 11 files; project cleanup passed. |
| VAmPI username path | App revision `f16052dce83f05847133ec98f01c5193a41de7d8`; app `sha256:02969bf9de186e73b80c882e716440c14039b8f8558b1c4834ab32c9605e6873`; SQLi-only detector `sha256:731c3da16331e201f3d72c6a13685fb181376640c0ed4897a665d97edb9d51de`. | PASS. Install/reinstall `11/0`; IDS-off/on/fixture checks HTTP 200. Seven matched-route benign cases used model A; ordinary and percent-encoded names returned 200; unknown apostrophe/Unicode/technical/long names returned app 404 without 500; missing route did not score. Offline fixture produced redacted monitor-only model A incident (`0.3046812172 / 0.2070815361`). Rollback removed 11 files; cleanup passed. |
| WordPress catalog JSON title | App revision `952c5387e9099cab904034f4c64fffe1a9382c37`; app `sha256:86c6c5f08956d3cfef88c638e1f52d3fb8c8e3062c352f8cc4876437d6595246`; SQLi-only detector `sha256:731c3da16331e201f3d72c6a13685fb181376640c0ed4897a665d97edb9d51de`. | PASS. Install/reinstall `12/0`; IDS-off/on/fixture checks HTTP 200. B scored present and 2,048-byte titles; empty/missing fields used A fallback; body over 8,192 bytes no-scored. Five benign drafts were created and removed. Offline fixture produced a redacted monitor-only model B incident (`0.8825927597 / 0.3578652915`). Rollback removed 12 files; cleanup passed. |

Incident IDs and full redacted event fields are in the profile-specific check output files. Fixture values remained read-only and scorer-only; raw values were absent from saved logs. Blocking remained disabled.

### Cleanup and remaining scope

Each app project ended with zero containers, project volumes, and networks; Git status was clean after rollback. The outer DIND runner, its socket and image-store volumes, and temporary `docker:29-dind`, `python:3.14-slim`, and runner images were removed. Docker context is `default`; the previously recorded seven Temp items remain absent. The runner scratch checkouts under `rebuilt-clean-runner/scratch*` are inert local evidence and were retained after the local policy rejected their recursive deletion; no running test resources remain.

There are no unresolved Phase 1 gate gaps. Phase 2 was not started. Independent SQLi/XSS accuracy, independent app validation, and the original live IDS pilot remain outside this Phase 1 verdict. Live routing, production blocking, and publishing were untouched; original capstone holdouts and private split artifacts remain sealed.
