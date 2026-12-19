# Independent operator — Phase 3 URL-first onboarding

**Verdict: PASS for the isolated local Compose URL-first flow.** This is the independent second-operator run of the documented URL-first setup. It verifies the Compose service challenge through generated NGINX, ordinary traffic forwarding, monitor-only IDS plumbing and recovery, and rollback. It does not prove public-domain ownership or public/live routing.

## Tested app and artifacts

- Compose revision: `840f4e199b66edc3085f7bf4e785438e41f2ceb6`
- App image ID: `sha256:043a3589784800aa41a32da8b2fced7c45152a5d2245657b22ba142f23b5f665`
- Reference server source SHA-256: `9d2cab3af5a7f9e23b0f0ac7d531b275654bc9a5b25cb741f97426746059a1c1`
- Reference Dockerfile SHA-256: `b227865f3c0a1d0ccaea893aa64ce410400622d8f6bb0cea7d904ca31cea57dc`
- Pinned base SQLi detector image ID: `sha256:444d5a13e9713bb8885cd6933d6b8c8e03ec23154bcb7da201999d5798093b29`
- Pinned NGINX image ID: `sha256:0dcc88822d45581e65ae329f8be769762bf628d3b2bb7d2a077d4aa5c98b30e3`
- Pinned Python probe image ID: `sha256:05a994d2344eb364cc186910f4fc8786a38215f39f00d0acc25bff33a08f4177`

The app URL supplied was `http://web:3000`, matching the isolated Compose service and internal port. The fresh random challenge was kept in the temporary checkout and Compose environment, then removed with the checkout. Evidence stores only its hash and byte count.

## Commands and outcomes

| Command/check | Expected | Actual | Evidence |
| --- | --- | --- | --- |
| `docker build --pull=false --tag <unique local image> <local reference-app context>` | Build only from the pinned local Python base and the local reference fixture. | PASS; app image ID recorded above. No network pull was requested. | [Build log](commands-retry/docker-build-app.txt) · [image ID](commands-retry/app-image-id.txt) |
| `python -B <installer> inspect ... --app-url http://web:3000 --ownership-path /.well-known/purple-team/verify.txt --ownership-file .purple-team-owner-token --ids-route /search --ids-route /health` | Validate the declared origin, owner challenge and exact route scope before install. | PASS; coverage returned per route. Each generic route reports method/path only; SQLi/XSS can alert on route text, while request-value coverage needs an app integration. | [Inspect output](commands-retry/inspect.txt) |
| Standard `install` followed by the same `install` again | Install the generated workflow and leave the repeated run unchanged. | PASS; first install added 11 files and the repeated install added 0. | [First install](commands-retry/install.txt) · [Repeat install](commands-retry/repeat-install.txt) |
| `python -B .purple-team/onboard.py check --ids --ids-alert-test` with the declared inert test route | Verify ownership and ordinary traffic through isolated NGINX; verify monitor-only incident plumbing, outage forwarding, detector recovery and cleanup. | PASS; challenge GET returned HTTP 200 and its SHA-256 matched; `/search` returned HTTP 200 with the expected ordinary response; detector readiness became ready; an `inert_test` monitor-only alert was recorded; outage health request forwarded HTTP 200; recovery returned ready with no further outage alert; `blocking_enabled=false`; temporary Compose resources were removed. | [Full redacted check](commands-retry/check-monitor-only.txt) · [structured report](retry-report.json) |
| `python -B .purple-team/onboard.py rollback` | Remove only generated files and restore a clean app checkout. | PASS; 11 files removed and `git status --porcelain` was empty. | [Rollback](commands-retry/rollback.txt) · [post-rollback status](commands-retry/git-status-after-rollback.txt) |
| Cleanup verification | Remove the test image, temporary checkout, and raw token material. | PASS; Compose cleanup passed, test image inspection confirmed it was absent, temporary checkout/token were removed, and no matching temporary root remained. | [Image removal](commands-retry/remove-test-image.txt) · [image absence](commands-retry/verify-test-image-removed.txt) · cleanup fields in [structured report](retry-report.json) |

## Coverage and limits

For `/search` and `/health`, the report says the proxy can inspect the HTTP method and fixed path. Route-only SQLi/XSS alerts are possible; the check does not demonstrate payload detection. Query, form, JSON, path-value and socket inputs remain unverified for this generic profile until an approved field mapping or signed app handoff is configured. The other eight categories are unsupported in this profile.

The alert was deliberately inert and proves monitor-only incident delivery, not model detection accuracy. The check stayed inside isolated Compose networks, published no host ports, and enabled no gate. The challenge proves control of the selected Compose service only; public-domain ownership and live traffic were not tested.

## Historical setup failure and documentation notes

The first independent attempt received HTTP 502 on the challenge route because the shared fixture changed from a token file to the `PURPLE_LAB_CHALLENGE` Compose environment contract before that run. That failed result is preserved in [the initial report](report.json); it used no public target and its Compose stack cleaned up. The corrected run used the current fixture contract and passed. No Purple Team source or docs were edited by the independent operator.

The current URL-first guide still describes serving a static challenge file, while the reference fixture now reads the token from `PURPLE_LAB_CHALLENGE`. The guide's sample also needs `--ids-test-route /health` and `check --ids-alert-test` to exercise outage/recovery. These are documentation gaps for the owner to reconcile.

### Owner correction before Phase 3 verdict

The owner-side guide was updated after this independent run. It now says the raw token is not recorded (while its digest and byte count are), permits the read-only app route used by the fixture, includes `--ids-test-route /health` and `check --ids --ids-alert-test`, and states that the verified URL is the internal Compose service URL. The observations above remain as run-time history; these documentation gaps were resolved before the overall Phase 3 verdict.
