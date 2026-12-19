# Corrected URL-first procedure: independent verification

**Verdict: PASS.** The corrected local procedure completed in a fresh temporary app checkout on the local Docker engine. No Purple Team source or documentation was changed.

## Tested artifacts

- Temporary Compose checkout revision: `6a3c1154844d860a78495f2e99388bed4b646e16`
- App image: `purple-team/url-first-doc-check:71c8cb3cf03e4976b72c3e972fd638cf`
- App image ID: `sha256:8e31f5048da6149bca4a53809989e16a110bbf56a35d6bd97c710e7328fc8889`
- App server SHA-256: `9d2cab3af5a7f9e23b0f0ac7d531b275654bc9a5b25cb741f97426746059a1c1`
- App Dockerfile SHA-256: `b227865f3c0a1d0ccaea893aa64ce410400622d8f6bb0cea7d904ca31cea57dc`
- Detector image ID: `sha256:444d5a13e9713bb8885cd6933d6b8c8e03ec23154bcb7da201999d5798093b29`
- Owner challenge: matched through the generated proxy, HTTP 200, 48 bytes. Only its SHA-256 (`84c7695d3d65aeab7d224499e9f18827978531cf91940b4049d619004b0fce62`) and length were saved; the token was not saved.

## Commands and results

The exact invocations below ran from the fresh temporary checkout. The challenge value remained only in the temporary owner-token file and temporary Compose environment; it is omitted here.

```powershell
python -B scripts/onboard_compose.py inspect --compose compose.yaml --status prelaunch --service web --port 3000 --health /health --app-url http://web:3000 --ownership-path /.well-known/purple-team/verify.txt --ownership-file .purple-team-owner-token --catalog-route /search --catalog-contains 'Ordinary reference result' --ids-route /search --ids-route /health --ids-test-route /health
python -B scripts/onboard_compose.py install --compose compose.yaml --status prelaunch --service web --port 3000 --health /health --app-url http://web:3000 --ownership-path /.well-known/purple-team/verify.txt --ownership-file .purple-team-owner-token --catalog-route /search --catalog-contains 'Ordinary reference result' --ids-route /search --ids-route /health --ids-test-route /health --confirm-lab-inputs
# Repeated the identical install command.
python -B .purple-team/onboard.py check --ids --ids-alert-test > .purple-team/url-first-check.json
python -B .purple-team/onboard.py rollback
```

| Check | Expected | Actual |
| --- | --- | --- |
| `inspect` | Identify local service, challenge route, and declared route coverage | Exit 0; app `web`, internal URL `http://web:3000`; challenge path `/.well-known/purple-team/verify.txt`; declared `/search` and `/health` coverage was monitor-only and route-only |
| First `install` | Install generated files | Exit 0; 11 files added |
| Repeat `install` | No duplicate changes | Exit 0; 0 files added |
| `check --ids --ids-alert-test` | Challenge, ordinary request, alert/recovery, and cleanup pass in monitor-only mode | Exit 0; challenge matched through proxy (HTTP 200); `/search` returned HTTP 200 with expected ordinary result; inert IDS incident was monitor-only; detector outage still forwarded HTTP 200 and emitted a health alert; recovery returned ready; check cleanup passed |
| `rollback` | Remove only generated files and leave checkout clean | Exit 0; 11 generated files removed, none retained; Git status empty afterward |

The `/search` and `/health` coverage report correctly says the generic profile inspects method and fixed path only. It does not claim payload-level detection. Enforcement was disabled (`blocking_enabled=false`).

## Cleanup

- Compose check reported no remaining containers, networks, or volumes.
- The temporary checkout, challenge file, and image-build context were removed.
- The test app image was removed; a subsequent image inspection confirmed it was absent.
- No test container or `purple-team/url-first-doc-check:*` image remained on the local engine.
- The redacted result and command outputs are in this folder: `final-doc-check-report.json`, `check-redacted.json`, and `commands/`.

Reproduce with `powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File evidence\compose-onboarding-matrix\phase3-url-first-20261124\final-doc-check-20261124\run-final-doc-check.ps1` from the repository root. Each run creates a fresh random challenge and a fresh temporary checkout.
