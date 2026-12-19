# Controlled DVWA SQL injection benchmark — 2026-11-23

## Verdict

**Controlled DVWA benchmark: FAIL.** The frozen detector found 120/120 reviewed SQLi inputs and met all four positive-group recall checks, but it raised 19 false alerts on 100 synthetic benign controls. The maximum is 1/100. No model, threshold, or result was changed after scoring.

This does not pass independent Phase 5 SQLi acceptance. That criterion remains **BLOCKED**: the DVWA examples share SQLMap generator lineage with Superviz development, all benign controls here are synthetic, and no independently sourced app-held-out benchmark was established. The separate controlled result and all prior failed results are preserved.

## Dataset and pre-score freeze

The 120 positive values were selected from the public REDI Uruguay “Web logs de DVWA” SQLMap archive, whose published record states CC BY 4.0: [source record](https://redi.anii.org.uy/jspui/handle/20.500.12381/474), [methodology](https://redi.anii.org.uy/jspui/handle/20.500.12381/464). The archive SHA-256 is `34423fb54bd77e6f5180c28d69a607f8c92eba1d04bab8915b0715c7dae944b2`.

The curation reviewed candidate rows individually against the mapped SQLMap technique, exact `GET /vulnerabilities/sqli/` route, one nonempty `id` value, the 2,048-byte cap, privacy filters, exact/near development overlap, duplicate/template groups, and a family-specific SQL syntax rule. From 411,846 campaign rows, 147,829 campaign-only/ambiguous rows and 244,447 wrong-route rows were excluded; 19,570 rows passed syntax review before sampling. The final 120 contain 30 examples each from `boolean_blind`, `error_based`, `inline_query`, and `union_query`. Every selected source row has status 302. The labels therefore mean **SQLi attack intent and SQLi-shaped input**, not confirmed execution or successful exploitation; the source does not pin the app revision or publish per-example adjudication/template IDs or a privacy-screen report.

The 100 benign controls are separately authored synthetic numeric IDs `1`–`100` for the same `id` field. They are useful controls for ordinary numeric lookup values, but they do not cover the full range of human-entered benign text. The public normal-traffic archive was not used because it had only two distinct query values on the SQLi route and none under the exact `id` key.

The overlap audit excluded 273 exact/conservative-near development matches and found zero remaining exact/near value matches against the audited Mendeley train/validation exports and the three scanned Superviz development domains. It did not open Superviz `AdventureWorks`, the original capstone holdouts, or private split artifacts. SQLMap tool/generator lineage is shared with Superviz development, so source independence is not claimed. The log parser decodes the recorded query once; the curation runner re-encodes each decoded value with `quote_plus`, and the frozen runtime decodes once with `unquote_plus`. The post-score parity verifier confirmed that all 220 values decode back to the manifest hashes and byte counts under the same 2,048-byte cap. The selected source and group metadata are summarized in the [manifest](dvwa-benchmark-manifest.json) and [curation audit](dvwa-curation-audit.json); the raw labeled fixture remains outside the repository at the path recorded in the manifest.

The routing and data were frozen before scoring. The [freeze](dvwa-final-freeze.json) has SHA-256 `71d5d6c4d572703fc20cf18f92ace1e13355c8fe7678df1b5b65cee6225070e7`; it binds manifest SHA-256 `8bbd1716eb6d8571c2edb062b8f29950fe047cb839e268befcaf2e9ed3b275e8`, raw fixture SHA-256 `d77d2b3508d872b875171fee22bea0a06ed7f298bafcaf7fb446a878c072fda1`, input mapping, thresholds, overlay/runtime/proxy hashes, and image IDs. No development or tuning was performed on the final rows.

## DVWA staging input profile

The official DVWA source was pinned to commit `502ac150ce37c20ca6e04cab7c5ca959f315f2d0` and built as image `sha256:2d783f03452cca1147420ab9d61d42c2396b1331070864f1a42e449c6e363d68`. The Capstone workspace base revision was `585a853dff45c21475fa375bf0bd27b6026ac834`; pre-existing workspace changes were preserved. The profile applies only in this isolated lab to `GET /vulnerabilities/sqli/`, reading `id` / PHP `$_GET['id']`. It forwards that value alone; method and fixed route metadata are retained, and body is empty. The app has no source-level length limit; the frozen detector applies a 2,048 UTF-8 byte cap.

Development evidence selected branch B for a decoded query scalar before this final scoring. Model B is the unchanged Superviz model `sqli-superviz26-char-superviz26-v1-dev`, fingerprint `b6a234a6bab4b2b10c99a1f814a91e92e014c594eec6a2d24bece5c497421804`, model SHA-256 `e8f8e610ae56f9d9169b1a8bff582ec9c22bf27738e0659408a3716839d76f76`, vectorizer SHA-256 `daf8b2330557e9ca4feb28a340417626bc4c9394f0b4474891ec28c7fce184cb`, threshold `0.35786529154200997`. Missing or empty values with method/route context use the existing A fallback (threshold `0.20708153611682614`); absent context follows the existing no-score rule. No client profile or target header can replace the fixed DVWA route/profile in the proxy-to-detector request. Both branches, thresholds, and the B/A/B router are unchanged.

Eight benign app requests verified this handoff: numeric, percent-decoded numeric, UTF-8 Unicode, percent-encoded plus, empty, missing, 2,050-byte numeric, and spoofed client routing headers. All completed with a final HTTP 200; some inputs first received a benign 302 to DVWA `index.php`, which is outside the scoring route and was not scored. The detector reported the expected byte lengths (1, 1, 2, 3, 0, 0, 2,048, 1), B for nonempty values, A for missing/empty, one model per scored request, and monitor-only decisions. The spoofed profile/target headers did not alter the trusted profile. No benign case alerted. See [staging report](dvwa-staging-report.json), [redacted IDS events](dvwa-staging-detector-events.jsonl), and [route-only proxy log](dvwa-proxy-route-only-final.log).

The Compose networks were both `internal: true`, the gate was disabled, and Apache, database, and proxy access logs did not retain request data. The Compose file declared a loopback host binding, but Docker Desktop reported no effective published port and host loopback refused connections. The verifier therefore ran inside the detector container against the proxy’s internal service name. Those requests still traversed the real NGINX proxy and DVWA containers. A lab-only hexadecimal correlation header was used only to join proxy and detector evidence; NGINX stripped it before forwarding to DVWA. Route/profile/input routing headers remained fixed by the proxy.

## Frozen offline score

The [scoring result](dvwa-offline-results.json) was produced after the detector was detached from `ids_internal` (`detector_networks={}`), so labeled rows could not reach the app or proxy. The scorer verified the freeze, manifest, and fixture hashes before loading the 220 rows. It used the same frozen router wrapper and preprocessing as staging.

| Measure | Result | Limit | Status |
| --- | ---: | ---: | --- |
| SQLi detections | 120/120 | at least 114/120 | Pass |
| SQLi misses | 0/120 | — | — |
| Benign false alerts | 19/100 | at most 1/100 | **Fail** |
| True negatives | 81/100 | — | — |
| No-score positives | 0 | count as misses | Pass |
| Precision | 86.33% | descriptive | — |
| Recall | 100.00% | — | — |
| False-positive rate | 19.00% (95% Wilson interval 12.51%–27.78%) | at most 1% observed | **Fail** |
| Recall 95% Wilson interval | 96.90%–100% | descriptive | — |
| Accuracy / F1 | 91.36% / 92.66% | descriptive | — |
| Local scoring latency | median 0.413 ms; p95 0.824 ms; max 1.400 ms | diagnostic only | — |

The saved score JSON SHA-256 is `6c4c249c7d63fc38195190118b5296c9626051ffc7edd3ab2b838dca6293082a`; the pre-score staging report SHA-256 bound by the freeze is `7b9dd5715e4dbfcf1c31bcf98b0fe0288931d23554ef8e837f4414ad47097941`.

| Positive technique group | Detections | Recall | Group gate (n ≥ 20, recall ≥ 80%) |
| --- | ---: | ---: | --- |
| Boolean blind | 30/30 | 100% | Pass |
| Error based | 30/30 | 100% | Pass |
| Inline query | 30/30 | 100% | Pass |
| Union query | 30/30 | 100% | Pass |

All benign examples were synthetic numeric IDs. By UTF-8 byte length, the false alerts were 2/9 one-byte controls, 17/90 two-byte controls, and 0/1 three-byte control. This diagnoses the failed limit on this narrow synthetic control set; it is not an estimate of real DVWA benign traffic. The model and threshold were not changed. The [redacted error summary](dvwa-error-analysis.json) contains no input values.

Because the benchmark failed, no DVWA positive alert test was run. The already approved [November 23 monitor-only and active gate proof](../phase5-sqli-normal-gate-followup-20261123/proxy-gate-active-summary.json) remains separate evidence that the same frozen A and B branches produced real-model decisions, redacted incidents, and HTTP 403/zero-backend-call outcomes in the Juice Shop profile and approved recorder adapters. It is not DVWA input-profile evidence.

## Commands, corrections, and cleanup

| Command/check | Expected | Actual | Evidence |
| --- | --- | --- | --- |
| `python -B .../curate_dvwa_benchmark.py --archive-dir <public-audit-temp> --raw-out <offline-temp>/raw-fixture.json --manifest-out .../dvwa-benchmark-manifest.json --audit-out .../dvwa-curation-audit.json` | Select 120 reviewed SQLi values, 100 synthetic benign IDs, preserve groups, exclude development overlap, and write no raw values to the manifest. | Pass. 30 positives per technique group, 100 benign values, 273 overlap exclusions, zero remaining checked value overlaps; `scoring_performed=false`. Shared SQLMap lineage and labels/status limitations remain. | [Manifest](dvwa-benchmark-manifest.json) · [curation audit](dvwa-curation-audit.json) · [runner](curate_dvwa_benchmark.py) |
| `docker compose --project-name capstone-p5-controlled-dvwa-sqli-20261123 --file .../compose.yaml config --quiet` | Validate the isolated stack. | Pass after correcting the overlay mount target and mounting the existing read-only `/checks` package required by the existing gate import. | [Compose file](compose.yaml) |
| `docker compose ... up -d db dvwa detector proxy` | Start pinned DVWA, detector, and proxy on internal networks with gate off. | First startup failed on a read-only `/router` nested mount; the overlay was moved under `/staging/evidence`. Detector then exposed its existing `checks` import; the `/checks` package was mounted read-only and `PYTHONPATH` updated. Startup then verified router/model hashes and frozen overlay. | [Detector startup/event log](dvwa-detector-redacted-final.log) |
| `python -B .../verify_dvwa_staging.py` | Send benign requests through the real DVWA/proxy path and correlate expected field bytes/branch. | The host loopback endpoint refused connections despite a configured binding, so no host request was sent. Running from the detector container to `http://proxy` completed the requests. Initial mirror mapping used `$uri` and lost the original path in the internal subrequest; it was changed to match `$request_uri`. A generated test-only correlation token was then used because NGINX assigns a separate ID to a mirror subrequest. One regex form failed NGINX parsing and was simplified before the successful run. Final staging report: **PASS**, all eight requests correlated; profile, branch, byte lengths, cap, raw-data redaction, and monitor-only checks passed. | [Final staging report](dvwa-staging-report.json) · [redacted IDS events](dvwa-staging-detector-events.jsonl) · [proxy log](dvwa-proxy-route-only-final.log) · [verifier](verify_dvwa_staging.py) · [finalizer](finalize_dvwa_staging.py) |
| `python -B .../freeze_dvwa_benchmark.py --app-image-id ... --detector-image-id ... --proxy-image-id ... --database-image-id ... --source-revision 502ac150ce37c20ca6e04cab7c5ca959f315f2d0` | Freeze the successful staging report, exact runtime/configuration, artifact hashes, thresholds, source revision, and manifest before scoring. | Pass; freeze SHA-256 `71d5d6c4d572703fc20cf18f92ace1e13355c8fe7678df1b5b65cee6225070e7`; result still stated `scoring_performed=false`. | [Freeze](dvwa-final-freeze.json) |
| `docker network disconnect capstone-p5-controlled-dvwa-sqli-20261123_ids_internal capstone-p5-controlled-dvwa-sqli-20261123-detector-1`; then `docker exec ... python -B /staging/score_dvwa_benchmark.py` | Score the frozen labeled fixture locally, with no network path to app/proxy; evaluate all gates unchanged. | Detector network list was empty during score. Result: 120 TP, 0 FN, 19 FP, 81 TN, 0 no-score; detection and group recall passed; false-alert limit failed. No rows were sent to app/proxy. | [Offline result](dvwa-offline-results.json) · [verification](dvwa-result-verification.json) |
| `python -B .../diagnose_dvwa_benchmark.py`; `python -B .../verify_dvwa_benchmark_result.py --raw-fixture <offline-temp>/raw-fixture.json` | Diagnose false alerts without values; independently recompute the score and verify that offline fixture decoding matches manifest values and frozen identities. | Pass for verifier integrity/parity. All 220 decoded hashes and byte counts matched the manifest. The benchmark still FAILS its false-alert gate: 19 synthetic numeric controls flagged, 17 two-byte and 2 one-byte; no model or threshold changed. | [Error summary](dvwa-error-analysis.json) · [result verification](dvwa-result-verification-parity.json) |
| `docker compose ... down --volumes --remove-orphans`; `python -B .../verify_dvwa_cleanup.py --raw-fixture <offline-temp>/raw-fixture.json`; Python-only verifier process query | Remove all disposable containers, networks, and volumes; confirm no staging verifier remains. | Pass. No project containers, networks, or volumes remain; benign staging wrote no incidents; the offline fixture remains external and hash-identical. An initial process query matched its own PowerShell wrapper; the corrected `python.exe`-only query returned 0. | [Cleanup verification](dvwa-cleanup-verification.json) · [host process check](dvwa-host-process-check.json) |
| `python -B .../verify_dvwa_document_links.py` | Validate local links in the new report, matrix overlay, and progress entry. | Pass; all 60 local evidence links resolve. | [Link-check result](dvwa-document-links-final-check.json) |

The first staging finalizer pass failed because benign redirects created additional out-of-scope `/index.php` requests under the same test correlation ID. The final verifier was corrected to require exactly one scored DVWA request per case while allowing the app's unscored redirect follow-up; rerun passed. This does not conceal the intermediate 302 responses: the proxy log retains route and status only, without query values.

### Reproducible commands

```powershell
$archiveDir = Join-Path $env:LOCALAPPDATA 'Temp\phase5-sqli-public-audit-20261123'
$rawFixture = Join-Path $env:LOCALAPPDATA 'Temp\phase5-dvwa-controlled-20261123\raw-fixture.json'
$evidence = 'evidence/original-workflow/ten-category-phase-5/phase5-sqli-controlled-dvwa-20261123'
$compose = Join-Path $evidence 'compose.yaml'
$project = 'capstone-p5-controlled-dvwa-sqli-20261123'

python -B (Join-Path $evidence 'curate_dvwa_benchmark.py') --archive-dir $archiveDir --raw-out $rawFixture --manifest-out (Join-Path $evidence 'dvwa-benchmark-manifest.json') --audit-out (Join-Path $evidence 'dvwa-curation-audit.json')
$env:P5_DVWA_RAW_FIXTURE = $rawFixture
docker compose --project-name $project --file $compose config --quiet
docker compose --project-name $project --file $compose up -d db dvwa detector proxy

docker exec -e P5_DVWA_BASE_URL=http://proxy -e P5_DVWA_REPORT_DIR=/tmp/dvwa-stage4 -e P5_DVWA_SKIP_EVENT_COLLECTION=1 capstone-p5-controlled-dvwa-sqli-20261123-detector-1 python -B /staging/evidence/verify_dvwa_staging.py
docker cp capstone-p5-controlled-dvwa-sqli-20261123-detector-1:/tmp/dvwa-stage4/dvwa-staging-report.json (Join-Path $evidence 'dvwa-staging-requests-final.json')
docker compose --project-name $project --file $compose logs --no-color proxy | Set-Content -LiteralPath (Join-Path $evidence 'dvwa-proxy-route-only-final.log') -Encoding utf8
docker compose --project-name $project --file $compose logs --no-color detector | Set-Content -LiteralPath (Join-Path $evidence 'dvwa-detector-redacted-final.log') -Encoding utf8
python -B (Join-Path $evidence 'finalize_dvwa_staging.py')

python -B (Join-Path $evidence 'freeze_dvwa_benchmark.py') --app-image-id 'sha256:2d783f03452cca1147420ab9d61d42c2396b1331070864f1a42e449c6e363d68' --detector-image-id 'sha256:55e47c57f2caa3b722db25e3abef15aead7948a7202816046b3c0c4e382363d1' --proxy-image-id 'sha256:b50897d5c7b1aa08067c3d90c5e8b3e47ec4e3c91c91446f67820228f7b41e34' --database-image-id 'sha256:345fa26d595e8c7fe298e0c4098ed400356f502458769c8902229b3437d6da2b' --source-revision '502ac150ce37c20ca6e04cab7c5ca959f315f2d0'

docker network disconnect capstone-p5-controlled-dvwa-sqli-20261123_ids_internal capstone-p5-controlled-dvwa-sqli-20261123-detector-1
docker inspect capstone-p5-controlled-dvwa-sqli-20261123-detector-1 --format 'detector_networks={{json .NetworkSettings.Networks}}; status={{.State.Status}}'
docker exec capstone-p5-controlled-dvwa-sqli-20261123-detector-1 sh -lc 'set -e; python -B /staging/score_dvwa_benchmark.py > /tmp/dvwa-offline-results.json'
docker cp capstone-p5-controlled-dvwa-sqli-20261123-detector-1:/tmp/dvwa-offline-results.json (Join-Path $evidence 'dvwa-offline-results.json')
python -B (Join-Path $evidence 'diagnose_dvwa_benchmark.py')
python -B (Join-Path $evidence 'verify_dvwa_benchmark_result.py') --raw-fixture $rawFixture

docker compose --project-name $project --file $compose down --volumes --remove-orphans
python -B (Join-Path $evidence 'verify_dvwa_cleanup.py') --raw-fixture $rawFixture
$remaining = @(Get-CimInstance Win32_Process | Where-Object { $_.Name -eq 'python.exe' -and $_.CommandLine -match 'verify_dvwa_staging\.py' })
([pscustomobject]@{ status = if ($remaining.Count -eq 0) { 'PASS' } else { 'FAIL' }; remaining_python_verifier_count = $remaining.Count; raw_values_emitted = $false } | ConvertTo-Json) | Set-Content -LiteralPath (Join-Path $evidence 'dvwa-host-process-check.json') -Encoding utf8
```

## Remaining limits

- Controlled DVWA benchmark fails the unchanged false-alert gate: 19/100 vs 1/100 maximum.
- No real DVWA benign traffic was available for the 100-control gate; all controls were synthetic numeric IDs.
- SQLi labels are family/syntax-reviewed attack intent; the source shows HTTP 302 for all selected rows and does not establish successful execution.
- SQLMap generation lineage overlaps Superviz development at source/tool level. This is not an independent final evaluation.
- No DVWA positive IDS incident was generated because the benchmark failed. Previous branch-level lab proof is separate and does not establish DVWA alerting.
- The original capstone holdouts, private splits, and prior failed evaluations remain sealed/unchanged. XSS, other categories, live routing, and production enforcement were not touched.
