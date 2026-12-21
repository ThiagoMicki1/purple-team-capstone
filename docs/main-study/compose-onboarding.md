# Docker Compose app onboarding

Ask the owner whether the app is **live**, **prelaunch**, or **unknown**. Ask which image, startup command, credentials, and data are approved for an isolated test copy. Live and prelaunch apps use the same local workflow. Confirm launch or deployment status before any later proposal involving live traffic.

From the application's Git root, use the installer in a trusted Purple Team checkout. The lab requires Python 3.12 with PyYAML 6.0.3, Docker Compose, and a local Linux Docker Engine 28 or later.

```powershell
python -m pip install PyYAML==6.0.3
$installer = 'C:/path/to/Capstone/scripts/onboard_compose.py'
python -B $installer inspect --compose compose.yaml --status prelaunch
```

Inspect lists candidates and identifies the HTTP service, internal TCP port, and health path when the configuration provides them. It considers declared ports, whether another service depends on a candidate, the optional service label `com.purple-team.http.health`, and simple HTTP health checks to a local endpoint. Ask the owner to confirm a missing or ambiguous detail. Supply confirmed values with `--service`, `--port`, or `--health`. A health path must be an ordinary GET path without a query or credentials.

## Secure CI recommendation and owner review

The normal inspect command also reviews secure CI support before any finding assessment. It reads Git metadata, Compose, the app entry point, tests, dependency manifests, and existing workflow bytes. It does not run repository code or contact GitHub. GitHub settings remain unknown until separately authorized and verified. The result reports whether the profile is supported, already covered, awaiting approval, installed, or unsupported; an unsupported CI profile does not block ordinary app onboarding.

Use --secure-ci-output to save the versioned proposal and diff outside the app checkout. The review directory contains proposal.json and proposal.diff; both are bound to the repository, base revision, input snapshot, and template hashes.

~~~powershell
$appRoot = (Get-Location).Path
$review = Join-Path $env:TEMP 'purple-team-secure-ci-review'
python -B $installer inspect --compose compose.yaml --status prelaunch --service web --port 3000 --health /health --defensive-service defensive --secure-ci-output $review
$summary = Get-Content (Join-Path $review 'proposal.json') -Raw | ConvertFrom-Json
$summary.proposal_digest
$summary.approval_scope
$summary.file_changes | Select-Object path, action, sha256
Get-Content (Join-Path $review 'proposal.diff') -Raw
~~~

Review the diff and approve only the displayed proposal_digest and approval_scope. Store the approval and install record in the external review directory. The approval's simulation field must be false for a real target:

~~~powershell
$proposalPath = Join-Path $review 'proposal.json'
$proposal = Get-Content $proposalPath -Raw | ConvertFrom-Json
$approval = @{
  schema_version = 'secure-ci-owner-approval/v1'
  decision = 'approve'
  approved_by = 'Owner name'
  approved_at_utc = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
  repository_id = $proposal.target.repository_id
  target_root = $proposal.target.root
  base_revision = $proposal.target.base_revision
  proposal_digest = $proposal.proposal_digest
  scope = $proposal.approval_scope
  simulation = $false
} | ConvertTo-Json -Depth 8
[IO.File]::WriteAllText((Join-Path $review 'approval.json'), $approval + [Environment]::NewLine, [Text.UTF8Encoding]::new($false))

$secureCi = Join-Path (Split-Path $installer) 'secure_ci_onboard.py'
$record = Join-Path $review 'install-record.json'
python -B $secureCi install --repo $appRoot --proposal $proposalPath --approval (Join-Path $review 'approval.json') --record $record
python -B $secureCi install --repo $appRoot --proposal $proposalPath --approval (Join-Path $review 'approval.json') --record $record --apply
python -B $secureCi rollback --repo $appRoot --record $record --apply
~~~

The first install command is a preview; the second writes only the approved additions. Reapplying the same record adds zero files. Rollback removes only recorded files whose hashes still match. If a proposal input, template, or reused workflow changes, rediscover and review a new digest. A proposal can be deferred while the regular isolated onboarding continues. Installing CI never applies an app source patch, changes repository settings, or activates a gate.

## Read-only HTTP input discovery

Run discovery from the app checkout with the installer in a trusted Purple Team checkout. Discovery reads only the owner-provided local OpenAPI document or reviewed route manifest and the exact route scope. It does not crawl the app, send requests, change installer files, or activate monitoring.

For an OpenAPI 3.x document, name each exact path template to inspect. Only local in-document schema references are resolved; remote references are never fetched.

```powershell
$appRoot = (Get-Location).Path
python -B $installer discover-inputs --project-root $appRoot `
  --openapi .\openapi.yaml --route-scope '/search' --route-scope '/items/{item_id}'
```

For an app without a suitable spec, provide an owner-reviewed JSON manifest inside the app project:

```json
{
  "schema_version": 1,
  "routes": [
    {
      "method": "POST",
      "route": "/lookup",
      "fields": [
        {"field": "q", "input_type": "form", "value_type": "string"}
      ]
    }
  ]
}
```

```powershell
python -B $installer discover-inputs --project-root $appRoot `
  --routes-manifest .\purple-team-routes.json
```

The JSON result is a proposal only. Each field remains `approval_status: pending`, includes its method, route, field, input type, source location, detector compatibility status, and known gaps, and cannot be passed to the installer as an active profile. Approve each field explicitly before a later setup step creates monitoring configuration. The current `--ids-input-profiles` manual option remains available and unchanged.

Discovery proposes query and path parameters plus top-level string fields in JSON and URL-encoded form bodies. It reports unresolved or external references, unsupported schemas, nested or repeated values, multipart bodies, and route/field collisions. The current runtime schema supports one profile per method and route, so multiple proposals for one route are marked ambiguous. Sensitive and credential-like fields are excluded using field names, OpenAPI `writeOnly`/`format`, and `x-sensitive`; the static step does not inspect examples or store sample values. Name and schema screening cannot detect a secret placed in an otherwise ordinary free-text field, which remains a review gap before approval.

Static discovery alone does not prove that an app sends the field to the scorer. The [Phase 1 report](../../evidence/compose-onboarding-matrix/phase1-input-discovery-20261125/phase1-input-discovery-report.md) records the proposal-only behavior. The following Phase 2 flow binds explicit per-field approval to the exact proposal file, then checks the selected profile through an isolated signed app handoff.

### Approve a field and verify it before monitoring

From the app checkout, capture the discovery JSON using a UTF-8 file without a byte-order mark. The manifest hash in the approval document must match the exact saved proposal. The approval includes the profile ID, detector, and byte cap; only an owner-approved field should appear in `approved_profiles`:

```powershell
$appRoot = (Get-Location).Path
$proposal = Join-Path $appRoot 'input-proposal.json'
$proposalText = (python -B $installer discover-inputs --project-root $appRoot `
  --routes-manifest .\purple-team-routes.json | Out-String).Trim()
[IO.File]::WriteAllText($proposal, $proposalText + "`n", [Text.UTF8Encoding]::new($false))
$proposalHash = (Get-FileHash $proposal -Algorithm SHA256).Hash.ToLowerInvariant()
$approval = @{
  schema_version = 1
  proposal_sha256 = $proposalHash
  approved_profiles = @(@{
    id = 'form_search_sqli'; method = 'POST'; route = '/lookup'; field = 'q'
    input_type = 'form'; detector = 'sqli'; max_bytes = 2048
  })
} | ConvertTo-Json -Depth 8
[IO.File]::WriteAllText((Join-Path $appRoot 'field-approvals.json'),
  $approval + "`n", [Text.UTF8Encoding]::new($false))
```

Compile the selected proposal into the existing `--ids-input-profiles` schema. The commands above save UTF-8 without a BOM. `approve-inputs` checks the proposal hash, requires an exact pending-field match, rejects sensitive/credential-like names, validates the existing runtime schema, and refuses to overwrite its output. It does not activate monitoring.

```powershell
python -B $installer approve-inputs --proposal .\input-proposal.json `
  --approvals .\field-approvals.json --output .\input-profiles.json
python -B $installer inspect --compose compose.yaml --status prelaunch `
  --ids-input-profiles .\input-profiles.json
python -B $installer install --compose compose.yaml --status prelaunch `
  --ids-input-profiles .\input-profiles.json --confirm-lab-inputs
python -B $installer install --compose compose.yaml --status prelaunch `
  --ids-input-profiles .\input-profiles.json --confirm-lab-inputs
python -B .purple-team/onboard.py check
python -B .purple-team/onboard.py check --ids
python -B .purple-team/onboard.py rollback
```

Discovery, approval, verification, and monitor-only use are separate states. A profile is only verified after the isolated `check --ids` confirms the signed app handoff and the input contract. Install writes trusted configuration; the IDS check starts a temporary isolated Compose project in monitor-only mode. Unapproved fields remain out of the generated config. The generic profile adapter requires a signed app-side handoff; it is not an automatic integration for arbitrary frameworks. The manual `--ids-input-profiles` option remains available.

The shared Express/Django reference profile is `POST /lookup`, URL-encoded form field `q`, SQLi detector, capped at 2,048 UTF-8 bytes. The same approved config passed both adapters. The check tests ordinary, apostrophe, Unicode, technical, ASCII and multibyte values at the cap, empty and missing values, repeated fields, unsupported content type, client routing-header overrides, and an out-of-scope health request. Empty, missing, repeated, and unsupported values produce redacted no-score decisions while the app returns HTTP 200. Client routing metadata does not override the trusted configured profile. Blocking remains disabled. This is input-handoff evidence, not a detector accuracy claim. The 8,202-byte body check is also recorded: Express returned HTTP 413 before handoff; Django returned HTTP 200 while the adapter reported scorer status 0 after the detector rejected the body with HTTP 400. Both produced no score, but the response behavior is not yet uniform. See the [Phase 2 report](../../evidence/compose-onboarding-matrix/phase2-discovery-verified-20261125/phase2-discovery-verified-report.md).

## Clean operator handoff

For the clean local rehearsal, use the versioned `purple-team-phase3-input-discovery-20261125-r3` bundle in `C:\Users\Thiago Micki\School\Purple Team Artifacts`. It carries the frozen detector and supported-app images, the safe Express and Django reference images, the Django database image, a pinned isolated clean-runner image, the installer source package, and the approved SQLi fixture. Verify the archive hashes and image IDs from `phase3-package-manifest.json` before loading or running it. Keep the prior `purple-team-phase5-gate3-portable-20261125` directory unchanged for rollback.

Extract `installer-source.zip` into a fresh source directory. From each clean reference-app checkout, use the same documented sequence above: discover the local reviewed route manifest, save the proposal as UTF-8 without a BOM, bind an explicit per-field approval to its SHA-256, compile with `approve-inputs`, inspect, install, repeat install, run `check` and `check --ids`, then run `rollback`. The clean-runner package includes the equivalent scripted rehearsal and starts with an empty isolated engine. The configured profile checks use ordinary requests; they never send labeled security fixtures to an app. For real offline-model incident delivery on the existing supported profiles, run `check --ids --approved-sqli-fixture <local-fixture>` on Juice Shop, VAmPI, or WordPress. The fixture is mounted read-only to the detector scorer, not the app or proxy.

The clean-runner flow checks monitor-only incidents, preserves the selected app/model identities, confirms the second install adds no files, and verifies rollback and test-resource cleanup. `blocking_enabled` must remain false. The generic form profile is SQLi-only and verified on the two packaged test adapters; it does not imply XSS coverage or automatic integration for other apps.

```powershell
python -B $installer install --compose compose.yaml --status prelaunch --confirm-lab-inputs
git add -N -- .purple-team .github/workflows/purple-team-compose.yml
git diff -- .purple-team .github/workflows/purple-team-compose.yml
python -B .purple-team/onboard.py check
python -B .purple-team/onboard.py rollback
```

Add `--defensive-service <service>` to inspect and install if the app has a reviewed one-shot Compose service that returns a meaningful exit status. Purple Team runs it inside the lab after the proxy health check. The installer writes a manifest, generated Compose file, proxy configuration, empty Compose environment, local check script, and a push and pull-request workflow. Repeating installation with the same inputs preserves every file. `rollback` removes only unchanged files the installer created; it retains matching files that existed before installation and refuses to remove anything if a managed file changed. Review conflicting generated files and the new input before replacing them.

## Prepare a supported lab input

- Use a standalone, committed Compose file with existing lab images, internal dependency services, and disposable test data. The launcher reuses reviewed service commands, explicit environment literals, dependency conditions, and named volumes. If a Compose file builds the app or mounts source code, supply a reviewed prebuilt image in a separate lab input. In hosted CI, a root `Dockerfile` is built from the checked-out app revision and its image ID is checked against the running container; without one, CI uses the prebuilt image. Dependency images must be available to the runner. The lab launch performs no image builds.
- Replace production URLs and host settings with declared local dependency service names. Supply only disposable credentials such as `purple-lab-example` and initialize empty project-scoped volumes. The installer rejects common credential and endpoint settings that fail these rules. The owner still needs to review what is embedded in images, commands, and data, which Compose inspection cannot establish.
- Omit host networking, public port mappings, external resources, Docker socket and other host binds, secret files, custom networking, and inherited or interpolated environment settings. Use `expose` for internal HTTP ports. A reviewed loopback mapping can provide a port hint, and the generated lab omits the host mapping.

The check verifies the committed Compose input and generated files, resolves the configuration with Docker Compose, then checks the created bridges before starting the app. The lab uses two project-scoped internal bridges in isolated gateway mode. The proxy is the only participant on both. The HTTP probe verifies it has no default IPv4 route and requests the health path through the proxy. Teardown removes the temporary project and its volumes even when a check fails. [Docker Compose configuration resolution](https://docs.docker.com/reference/cli/docker/compose/config/) · [Isolated gateway mode](https://docs.docker.com/engine/network/port-publishing/)

The JSON report records the tested Git checkout, Compose hash, expected and observed app image IDs, whether the IDs matched, HTTP status, isolated startup, proxy access, workflow installation, teardown, and app-provided check outcome. GitHub Actions uses the same command and checks that the checkout SHA matches the workflow SHA. The checkout SHA describes the lab input and the observed image ID identifies the container runtime artifact. The default check leaves IDS off; blocking remains disabled and `blocking_readiness` stays `not_assessed`.

The generated hosted workflow pulls the proxy and probe utilities by immutable upstream image digests, tags the local aliases expected by Compose, and verifies both image IDs before the lab check. For a network-isolated runner, use the portable image bundle below instead; its tar includes those utility images and the three app profiles' pinned dependencies.

For an app catalog or other read-only response, pass `--catalog-route <path>` and one or more `--catalog-contains <text>` options to `inspect` and `install`. The isolated edge probe checks that GET through the proxy returns 2xx and includes every expected string. The report records the route, HTTP status, matched strings, and response hash without storing the body. If `lab/Dockerfile.seed` exists, the hosted workflow builds it after the checked-out app image, passes that app image through `APP_IMAGE`, records the seed image ID, and then runs the ordinary onboarding check. The seed image can package a reviewed script without a host bind mount.

## Optional local IDS rehearsal

An app can provide a one-shot defensive check service in its lab Compose input. Pass its service name as `--defensive-service checks` to `inspect` and `install`; the generic check runs it after proxy health succeeds and fails if it returns a nonzero exit status.

IDS is opt-in and uses the pinned offline detector image. Build it once from the trusted Capstone checkout:

```powershell
docker build --file lab/Detector.Dockerfile --tag purple-team/offline-ids:v1-17914f353edfc958 .
```

From the app checkout, list each reviewed local path and optionally name one path for the controlled test. The paths are exact allowlist entries; they do not include request bodies or query strings.

```powershell
python -B $installer install --compose compose.yaml --status prelaunch `
  --defensive-service checks --ids-route / --ids-route /health `
  --ids-test-route /health --confirm-lab-inputs
python -B .purple-team/onboard.py check
python -B .purple-team/onboard.py check --ids
```

The first check stays IDS-off. `check --ids` opts into the offline monitor-only detector. To exercise the controlled lifecycle, run `python -B .purple-team/onboard.py check --ids --ids-alert-test`. The generated inert test overlay sends an ordinary request to the configured test route, verifies a redacted `monitor_only` incident, stops the detector and confirms the app still returns HTTP 200 while the proxy records a monitoring health alert, then restarts the detector and verifies readiness and incident persistence. The project-scoped detector state volume is removed during teardown. This controlled decision demonstrates the incident path; it does not measure detection quality or enable blocking.

### Verified Juice Shop SQLi and XSS profile

Juice Shop is the verified SQLi and XSS model profile. VAmPI and WordPress are verified for SQLi only under the Phase 2 profiles below; they do not establish XSS coverage. Juice Shop requires the local app image `purple-team/juice-shop-phase5-sqli-parameterized-search:ab63d9bf0122`, image ID `sha256:bc25927bf367e5163c87efc8c2f90b8c952f0f1d9b1dfe42c58f7809539bb70c`, from source revision `57ffbd0982e2f8d7583bccbbe690446b1d2c911c` with reviewed search-module patch `ab63d9bf0122683b9ecdf70b53e937b81e31716474b99175820d02b40c15478c`. This image preserves the signed `verifyLocalXssChallenge` app hook and parameterized search regression. The stock Juice Shop image does not include the hook and does not qualify for this profile. If a pinned app or detector artifact is unavailable, the check reports the coverage gap rather than claiming it.

Build the combined detector from the trusted Capstone checkout using local images and frozen artifacts:

```powershell
docker build --pull=false --file lab/Detector.Dockerfile `
  --tag purple-team/offline-ids:v1-17914f353edfc958 .
docker build --pull=false --file lab/Detector.JuiceShop.Dockerfile `
  --tag purple-team/offline-ids:juice-shop-sqli-xss-v1-20261124-gate3 .
```

From the Capstone source checkout, restore the previously approved scorer-only SQLi fixture to a local temporary file. This uses the existing local archive at `%TEMP%\capstone-superviz26-v2-21068333.zip` (SHA-256 `9f19d1bb675a81d3baacc66f7d783c00f626cd5ad2297b049cfefe93ce2a6cc5`); it does not download or send the data. The restore emits only the fixture hash and scoring metadata:

```powershell
$approvedSqliFixture = Join-Path $env:TEMP 'capstone-superviz26-sqli-monitor-fixture-20261121-v2.json'
python -B evidence\original-workflow\ten-category-phase-5\phase5-sqli-superviz26-ids-staging-20261121\restore_approved_fixture.py
```

In the same PowerShell session, from the Juice Shop app checkout, use the regular installer entry points with the explicit profile:

```powershell
python -B $installer inspect --compose compose.yaml --status prelaunch --ids-profile juice-shop
python -B $installer install --compose compose.yaml --status prelaunch `
  --ids-profile juice-shop --confirm-lab-inputs
python -B .purple-team/onboard.py check
python -B .purple-team/onboard.py check --ids
python -B .purple-team/onboard.py check --ids --ids-alert-test --approved-sqli-fixture $approvedSqliFixture
python -B .purple-team/onboard.py rollback
Remove-Item -LiteralPath $approvedSqliFixture
```

`check` exercises the pinned app through the proxy with IDS disabled, including ordinary, apostrophe, Unicode, empty, and missing product-search inputs. `check --ids` adds the isolated, monitor-only router and verifies the proxy-delivered decoded search value, the app's signed Socket.IO XSS value, each detector's startup hashes and thresholds, ordinary HTTP responses, input decoding/caps, empty and missing values, and raw-value redaction. The product-search mirror sends method, fixed route, original request target, and empty body to the SQLi router; it does not forward a separate raw-input header. Juice Shop's app hook sends signed, bounded SQLi/XSS values to the detector over a private bridge. It is enabled only by the IDS overlay; the base Compose path has no signing secret or event bridge. App log streaming is disabled during profile checks to prevent query values from entering container logs.

`check --ids --ids-alert-test` additionally scores approved offline fixtures with the frozen artifacts and requires real monitor-only SQLi and XSS incidents. It then stops the detector, checks that product search still returns 2xx and the proxy emits an outage alert, restarts the detector, and confirms successful scoring recovery. The SQLi alert fixture must be the previously approved offline value with SHA-256 `824a362b55d17e550c2f0b2c7e503861b45c9296fa805d97d1ab9a0ae546988d`; pass its local JSON file with `--approved-sqli-fixture <path>`. The installer validates the value fingerprint and mounts that file read-only into the detector only for this check. It never reaches the app or proxy, and output contains only the hash, byte count, score, and incident metadata. The fixture is an offline scorer input, not an app request or detection-quality test. Keep it in a protected local temp directory and remove it after the check. The XSS incident uses the existing escaped-code harmless fixture. All check runs remove their temporary containers, networks, and volumes. The monitor-only detector never blocks traffic.

The [milestone evidence](../archive/original-workflow/original-workflow-progress.md) covers pinned Juice Shop, Express, and Django with disposable PostgreSQL. Their example Compose inputs are in [the fixtures](../../tests/compose-onboarding).

### VAmPI and WordPress SQLi profiles

These profiles use the same installer, isolated NGINX proxy, and frozen SQLi router. Build the SQLi-only monitor image from the trusted Capstone checkout with local images; `--pull=false` prevents image downloads:

```powershell
docker build --pull=false --file lab/Detector.SqliProfiles.Dockerfile `
  --tag purple-team/offline-ids:sqli-profile-router-v2-20261124 .
$installer = 'C:/path/to/Capstone/scripts/onboard_compose.py'
```

The versioned sample inputs live at `tests/compose-onboarding/vampi/compose.yaml` and `tests/compose-onboarding/wordpress/compose.yaml`. In a clean checkout of either app input, run the regular inspect, install, check, and rollback entry points. Repeat install once before checking; an unchanged second install should add zero files.

```powershell
# From the VAmPI sample app root
python -B $installer inspect --compose compose.yaml --status prelaunch --ids-profile vampi
python -B $installer install --compose compose.yaml --status prelaunch `
  --ids-profile vampi --confirm-lab-inputs
python -B $installer install --compose compose.yaml --status prelaunch `
  --ids-profile vampi --confirm-lab-inputs
python -B .purple-team/onboard.py check
python -B .purple-team/onboard.py check --ids
python -B .purple-team/onboard.py rollback

# From the WordPress sample app root
python -B $installer inspect --compose compose.yaml --status prelaunch --ids-profile wordpress
python -B $installer install --compose compose.yaml --status prelaunch `
  --ids-profile wordpress --confirm-lab-inputs
python -B $installer install --compose compose.yaml --status prelaunch `
  --ids-profile wordpress --confirm-lab-inputs
python -B .purple-team/onboard.py check
python -B .purple-team/onboard.py check --ids
python -B .purple-team/onboard.py rollback
```

The default `check` runs through the isolated proxy with IDS off. `check --ids` opts in to the SQLi router in monitor-only mode; it confirms the router/model fingerprints at startup, forwards benign app requests, verifies the approved input handoff and model selection, checks redaction, and tears down the project. These checks use ordinary profile controls only. They do not test detection accuracy, create a model-driven positive, enable a gate, or block a request.

| App profile | Verified request input and router behavior | App-specific setup and limit | Coverage |
| --- | --- | --- | --- |
| VAmPI | `GET /users/v1/{username}`. The generated proxy supplies its fixed profile and original request target; a single percent-decoded path segment reaches the frozen router. Model A is selected. A decoded username is capped at 2,048 UTF-8 bytes. `/users/v1/` has an empty value and scores request context with A; a missing `/users/v1` route produces no scorer call. | Uses the pinned safe VAmPI image and the existing app route. No app source hook is mounted. Probe logs retain status, model, byte counts, and request ID only. | SQLi monitor-only profile verified. XSS is unsupported/unverified. |
| WordPress catalog | `POST /wp-json/wp/v2/posts` JSON body. A signed internal app hook sends the approved body to the detector; the router decodes the JSON title and caps it at 2,048 UTF-8 bytes. A normal title selects model B; empty or missing title falls back to model A using request context. | The read-only MU-plugin file is installed only by the IDS overlay. The checker first initializes the disposable `wordpress-files` volume from the pinned image so the app's existing `catalog-health.php` remains present. It skips profile scoring when the raw request body exceeds 8,192 bytes. `WP_ENVIRONMENT_TYPE=local` is set only in this isolated overlay so the temporary test application password works over the internal HTTP lab; it is not a production setting. | SQLi monitor-only profile verified. XSS is unsupported/unverified. |

The WordPress check creates five benign draft posts, confirms four signed scoring decisions and the 2,048-byte title cap, confirms the over-8,192-byte request has no scoring receipt, and deletes all five drafts. VAmPI checks ordinary, percent-encoded, apostrophe, Unicode, technical, long, empty, and missing path inputs. Neither check logs raw values or credentials. The pinned detector image and model artifacts are unchanged from Phase 1. See the [Phase 2 onboarding report](../../evidence/compose-onboarding-matrix/phase2-cross-app-20261124/phase2-onboarding-report.md) and [progress log](../archive/original-workflow/original-workflow-progress.md) for the observed revisions, images, commands, and outputs.

### Configurable HTTP field profiles

The standard installer accepts a trusted JSON profile file through `--ids-input-profiles`. This uses the same inspect, install, repeated-install, check, and rollback entry points as the pinned profiles. The configuration is mounted read-only into the app and detector; the app must send a signed handoff over the private `app-events` bridge. Client-supplied routing headers do not select a profile. The included Express and Django apps are isolated reference fixtures with app-side adapters, not automatic integrations for arbitrary apps.

Build the local configured-profile detector image from the trusted checkout; `--pull=false` uses the local pinned base image:

```powershell
docker build --pull=false --file lab/Detector.ConfiguredProfiles.Dockerfile `
  --tag purple-team/offline-ids:configured-input-profiles-v1-20261124 .
```

The shared form example at `tests/compose-onboarding/shared/form-search-profiles.json` is:

```json
{
  "schema_version": 1,
  "profiles": [{
    "id": "form_search_sqli",
    "method": "POST",
    "route": "/lookup",
    "field": "q",
    "input_type": "form",
    "detector": "sqli",
    "max_bytes": 2048
  }]
}
```

The schema supports `query`, `path`, `json`, and `form` inputs. A route is a fixed local path; a path profile may use one `/{field}` placeholder. `max_bytes` is 1–2,048 UTF-8 bytes; request bodies are bounded at 8,192 bytes. The extractor decodes the selected value once and sends only that configured field in the normalized request to the frozen request-context SQLi model. Missing, repeated, empty, malformed field data, and unsupported content types produce no-score decisions; values above the field cap are truncated on a UTF-8 boundary. Phase 2 verified the field cap with ASCII and multibyte values. For an 8,202-byte encoded form body, Express returns HTTP 413 before app handoff. The Django test adapter returns app HTTP 200 but maps the detector's HTTP 400 validation rejection to status `0`; the detector records a redacted rejection and scores nothing. Treat this adapter status difference as an outage-like signal for oversized requests. App, route, and field remain trusted routing metadata, though this request-context model still sees the normalized method, route, and field/value representation. This generic endpoint currently supports SQLi only and uses the old frozen request-context model; it does not use the B/A/B SQLi router or the XSS detector.

From a clean Express or Django fixture checkout, the regular workflow is:

```powershell
$installer = 'C:/path/to/Capstone/scripts/onboard_compose.py'
python -B $installer inspect --compose compose.yaml --status prelaunch `
  --ids-input-profiles input-profiles.json
python -B $installer install --compose compose.yaml --status prelaunch `
  --ids-input-profiles input-profiles.json --confirm-lab-inputs
python -B $installer install --compose compose.yaml --status prelaunch `
  --ids-input-profiles input-profiles.json --confirm-lab-inputs
python -B .purple-team/onboard.py check
python -B .purple-team/onboard.py check --ids
python -B .purple-team/onboard.py rollback
```

The check uses ordinary form inputs through the isolated proxy and checks decoding, apostrophes, Unicode, technical text, the 2,048-byte truncation boundary, empty/missing/repeated values, unsupported content type, spoofed routing headers, redacted IDS records, and an out-of-scope health route. Empty, missing, repeated, and unsupported controls receive a signed 204 acknowledgement with a redacted no-score decision; the app continues returning HTTP 200. The configured detector is monitor-only. The reference form run observed benign alerts on some ordinary inputs, so treat the detector output as a monitoring signal, not an accuracy claim or a blocking control. The existing Juice Shop, VAmPI, and WordPress profiles remain on their separate pinned detector integrations. See [Phase 2 configurable-profile evidence](../../evidence/compose-onboarding-matrix/phase2-configurable-inputs-20261124/phase2-configurable-inputs-report.md).

## URL-first setup with the local NGINX proxy

This flow starts from the owner's **internal Compose app URL**, verifies a one-time challenge for that service, then connects the app to the supported isolated NGINX proxy used by the standard Compose check. It does not fetch a public URL, publish a port, change DNS, or alter live routing. Ask whether the app is live, prelaunch, or unknown and use an approved isolated copy. The owner must publish a fresh random token at a fixed `/.well-known/purple-team/` path on that app. The raw token is read locally and never written to the manifest, report, or incident; the challenge SHA-256 and byte count are recorded.

From the app checkout, generate a token file without printing the value. Serve its exact bytes from the fixed challenge path using an owner-controlled static file or equivalent read-only app route. The route must not log the token. Do not add a newline. The disposable reference fixture serves the short-lived token from its temporary Compose environment; production app configuration is not created by this flow:

```powershell
$challenge = '.purple-team-owner-token'
python -B -c "from pathlib import Path; import secrets; Path('$challenge').write_text(secrets.token_urlsafe(36), encoding='ascii')"
```

Use the Compose service name and its internal HTTP port as the app URL. The installer verifies that they match the discovered origin. Declare only exact, owner-reviewed routes for the coverage report; it does not crawl or enumerate routes.

```powershell
$installer = 'C:/path/to/Capstone/scripts/onboard_compose.py'
python -B $installer inspect --compose compose.yaml --status prelaunch `
  --service web --port 3000 --health /health `
  --app-url http://web:3000 `
  --ownership-path /.well-known/purple-team/verify.txt `
  --ownership-file $challenge `
  --ids-route /search --ids-route /health --ids-test-route /health
python -B $installer install --compose compose.yaml --status prelaunch `
  --service web --port 3000 --health /health `
  --app-url http://web:3000 `
  --ownership-path /.well-known/purple-team/verify.txt `
  --ownership-file $challenge `
  --ids-route /search --ids-route /health --ids-test-route /health --confirm-lab-inputs
python -B $installer install --compose compose.yaml --status prelaunch `
  --service web --port 3000 --health /health `
  --app-url http://web:3000 `
  --ownership-path /.well-known/purple-team/verify.txt `
  --ownership-file $challenge `
  --ids-route /search --ids-route /health --ids-test-route /health --confirm-lab-inputs
python -B .purple-team/onboard.py check --ids --ids-alert-test > .purple-team/url-first-check.json
python -B .purple-team/onboard.py rollback
Remove-Item -LiteralPath $challenge
```

Inspect and install return `coverage.per_route`, listing the route, inspected fields, alert family and basis, monitor-only mode, and any required app integration. For generic routes, the current request-context detector sees the method and fixed path only; query, form, JSON, path-value, and socket values need an approved input profile or app-side signed handoff. A listed family is a possible route-only alert, not a claim of payload-level coverage. Juice Shop, VAmPI, WordPress, and configured field profiles report their verified input contracts separately. The `check --ids` report records the challenge result through the generated NGINX proxy; the origin stays internal and has no published port. The gate is not installed or enabled.

The isolated Phase 3 implementation and independent operator evidence are in the [URL-first Phase 3 report](../../evidence/compose-onboarding-matrix/phase3-url-first-20261124/phase3-url-first-report.md). That evidence covers the internal Compose URL and local NGINX sidecar only; use a separate owner-reviewed workflow before claiming public-domain verification or external proxy support.

The alert lifecycle check creates an inert incident, verifies that detector outage still forwards HTTP 200 and raises a redacted monitoring-health event, then restarts the detector and checks recovery. This proves the alert/availability path, not classifier accuracy. This challenge proves control of the selected Compose service in the isolated check. It does not prove public-domain ownership or test the app's public URL. A public-domain DNS challenge and any live proxy change require a separately reviewed owner workflow. Rollback removes only unchanged generated files; the token file remains the operator's responsibility and should be removed after the check.

## App-aware signed events across frameworks

The IDS receiver accepts signed app events over the installer's private `app-events` bridge. It validates the signature, configured app and environment, source revision, fixed finding, operation, route, decision, rule version, and event age before creating a redacted incident. Client-supplied routing metadata does not establish an app identity. Keep event signing credentials inside the app-to-detector bridge and never include request values or credentials in the event.

The Phase 4 Express and Django fixtures use one contract for the existing `PT-BAC-001` ownership-denial policy. In each fixture, the owner-read control returns HTTP 200; a synthetic cross-owner read returns HTTP 403 and sends the signed event. The receiver returns 204 for a valid event, 403 for an invalid signature, and 400 for an event outside the fixed app/route scope. The check verifies the resulting incident contains the correct app ID, normalized route, source revision, and policy metadata without principal, resource, authorization, cookie, payload, or body fields. A detector outage leaves the app denial at 403 and ordinary app traffic at 200. The fixture reports failed delivery, but does not queue or replay an event sent during the outage; a new denied request after recovery sends a fresh event. This route-level check did not test an operator-visible outage alert. These are test-fixture routes, not automatic instrumentation for arbitrary apps.

Run the isolated fixture proof and receiver regression from a clean checkout:

```powershell
$env:PURPLE_PHASE4_EVIDENCE_DIR = 'evidence/compose-onboarding-matrix/phase4-app-aware-events-20261124/retry-7'
python -B evidence/compose-onboarding-matrix/phase4-app-aware-events-20261124/run_phase4_framework_events.py
python -B -m unittest discover -s tests -p 'test_phase2_app_events.py' -v
```

The runner builds the local Express and Django fixtures, then uses the standard installer for inspect, install, repeat install, `check --ids`, and rollback. Expected outcome is `PASS` for both frameworks, valid owner/denial behavior, valid/invalid event validation, outage and recovery, and empty cleanup. Enforcement must remain disabled. See the [Phase 4 report](../../evidence/compose-onboarding-matrix/phase4-app-aware-events-20261124/phase4-app-aware-events-report.md) for the tested revisions, image IDs, output, and cleanup record. A real application still needs its own reviewed authorization check and private signed-event integration; a fixture PASS is not evidence of production protection or general category coverage.

## Portable package for the three verified profiles

Use the same pinned application and detector artifacts from the manifest. Juice Shop needs the combined SQLi/XSS image; VAmPI and WordPress use the SQLi-only image:

| Profile | App image ID | Detector image | Detector image ID | Coverage |
| --- | --- | --- | --- | --- |
| Juice Shop | sha256:bc25927bf367e5163c87efc8c2f90b8c952f0f1d9b1dfe42c58f7809539bb70c | purple-team/offline-ids:juice-shop-sqli-xss-v1-20261124-gate3 | sha256:0a780ec24886b1d1184c0b9705e7566b05cc2ed74c53116db1d5e9b6e3a28528 | SQLi and XSS |
| VAmPI | sha256:02969bf9de186e73b80c882e716440c14039b8f8558b1c4834ab32c9605e6873 | purple-team/offline-ids:sqli-profile-router-v2-20261124 | sha256:731c3da16331e201f3d72c6a13685fb181376640c0ed4897a665d97edb9d51de | SQLi only |
| WordPress catalog | sha256:86c6c5f08956d3cfef88c638e1f52d3fb8c8e3062c352f8cc4876437d6595246 | purple-team/offline-ids:sqli-profile-router-v2-20261124 | sha256:731c3da16331e201f3d72c6a13685fb181376640c0ed4897a665d97edb9d51de | SQLi only |

The current portable bundle was rebuilt and checked against the gate3 installer pin on 2026-11-25. Use the versioned `purple-team-phase5-gate3-portable-20261125` bundle below for a clean runner; the older Phase 1 archive remains available unchanged as a rollback copy. For rollback, first run the generated `python -B .purple-team/onboard.py rollback` in each installed app checkout. Restore the installer revision that matches the older bundle before loading that archive; the current gate3 installer correctly rejects the old combined image ID.

The package also contains the pinned detector build base, VAmPI and WordPress seed/database images, and the local NGINX/Python runner images. Those last two use local names resolved to their original pinned image IDs (sha256:0dcc88822d45581e65ae329f8be769762bf628d3b2bb7d2a077d4aa5c98b30e3 and sha256:05a994d2344eb364cc186910f4fc8786a38215f39f00d0acc25bff33a08f4177). The installer sets pull_policy: never for these package references and refuses to start when either image ID differs. This lets a fresh local engine use the package without contacting a registry.

The delivered bundle is `C:\Users\Thiago Micki\School\Purple Team Artifacts\purple-team-phase5-gate3-portable-20261125`. Its manifest contains all ten image IDs, frozen model/vectorizer hashes and thresholds, and fixture fingerprints. The `images.tar` is 1,198,991,360 bytes with SHA-256 `6f65e747302f730c67d11bec25c96e2771e18b4b345c8804420ddc84b95ad5d5`; final archive verification and the full clean-engine results are in the [November 25 portable report](../../evidence/compose-onboarding-matrix/phase5-portable-gate3-20261125/phase5-portable-report.md). The approved 26-byte SQLi fixture is packaged separately from source control; keep the bundle local and use the fixture only in the detector check.

To produce another versioned bundle, use a local engine that already has the ten pinned images and the approved fixture. The gate3 packager validates every image ID, temporarily creates local aliases for the two digest-only utility images, saves the image tar, and removes those aliases from the source engine:

<pre><code>
$fixture = 'C:\Users\Thiago Micki\School\Purple Team Artifacts\purple-team-phase1-portable-20261124-rebuilt\approved-sqli-fixture.json'
$bundle = Join-Path $env:TEMP 'purple-team-phase5-gate3-portable-next'
$manifest = Join-Path $bundle 'artifact-manifest.json'
.\evidence\compose-onboarding-matrix\phase5-portable-gate3-20261125\package_gate3_portable_images.ps1 -OutputDirectory $bundle -ApprovedFixture $fixture -ManifestOutput $manifest
Get-FileHash (Join-Path $bundle 'images.tar') -Algorithm SHA256
</code></pre>

Transfer that bundle to the isolated runner using the approved local process. On the runner, verify the tar hash against artifact-manifest.json, load it, and check both utility image IDs before installation:

<pre><code>
docker load --input (Join-Path $bundle 'images.tar')
docker image inspect purple-team/local/nginx-pinned:0dcc88822d45 --format '{{.Id}}'
docker image inspect purple-team/local/python-pinned:05a994d2344e --format '{{.Id}}'
</code></pre>

Use the normal inspect, install, repeated install, check, and rollback commands above from each clean app checkout. For actual SQLi incident delivery in VAmPI and WordPress, add the approved fixture check after the benign check --ids:

<pre><code>python -B .purple-team/onboard.py check --ids --approved-sqli-fixture $approvedSqliFixture</code></pre>

That command mounts the read-only fixture and a small scorer helper into the detector only; neither is sent to the app or proxy. The helper is included in the generated managed files and removed by rollback. For Juice Shop, use check --ids --ids-alert-test --approved-sqli-fixture $approvedSqliFixture to verify both model incidents plus detector outage alerting and recovery. All checks remain monitor-only. The [November 25 fresh-engine report](../../evidence/compose-onboarding-matrix/phase5-portable-gate3-20261125/phase5-portable-report.md) records the exact tested revisions and results.

## Phase 5 — selective blocking in an isolated lab

**Current verdict: PASS for the lab-only Juice Shop standard-installer integration and controlled recorder gate.** The first November 24 run found that the old combined image passed standard IDS checks but forwarded an eligible `offline_model` decision. That historical failure is retained in the [earlier Phase 5 report](../../evidence/compose-onboarding-matrix/phase5-selective-lab-20261124/phase5-selective-lab-report.md). The packaging gap was closed by a new immutable combined detector image and a rerun through the standard installer.

The current combined image is `purple-team/offline-ids:juice-shop-sqli-xss-v1-20261124-gate3`, ID `sha256:0a780ec24886b1d1184c0b9705e7566b05cc2ed74c53116db1d5e9b6e3a28528`. Its build copies the current detector event handler, gate implementation, and input profile module. The installer pins that exact image ID. The frozen router, SQLi models and thresholds, XSS model and threshold remain unchanged. Build from the trusted source checkout with local artifacts:

```powershell
docker build --pull=false --file lab/Detector.JuiceShop.Dockerfile `
  --tag purple-team/offline-ids:juice-shop-sqli-xss-v1-20261124-gate3 .
```

The clean disposable checkout installed 12 managed files and 0 on repeat. The standard `check --ids --ids-alert-test --approved-sqli-fixture ...` passed on the expected app and detector IDs. It verified benign Juice Shop input handoff, real monitor-only SQLi and XSS incidents from approved offline fixtures, a detector-outage health alert while ordinary traffic returned HTTP 200, recovery, and teardown. Blocking stays disabled in the standard installation.

For the controlled lab exercise only, an isolated overlay enrolled `PT-SQLI-001` on a disposable recorder route. The real branch B decision retained source `offline_model`: active mode returned HTTP 403 with zero recorder calls; monitor-only replay returned HTTP 200 with one recorder call and a redacted incident. Fifteen benign/profile cases returned HTTP 200 in both modes. This proves the combined image can participate in the lab gate path; it is not production enforcement or a detector-accuracy result.

The affected regression suite passed 44/44, installer rollback removed all 12 managed files, and the scratch checkout and test Compose resources were clean. See the [follow-up report](../../evidence/compose-onboarding-matrix/phase5-standard-installer-rerun-20261124/phase5-followup-report.md), [command ledger](../../evidence/compose-onboarding-matrix/phase5-standard-installer-rerun-20261124/phase5-followup-commands.md), and [artifact/result summary](../../evidence/compose-onboarding-matrix/phase5-standard-installer-rerun-20261124/phase5-followup-results-summary.json).

The current portable bundle for the installer pins gate3. The older Phase 1 bundle is retained unchanged for rollback. This integration PASS does not change the ten-category SQLi/XSS accuracy verdicts or close overall Phase 5 acceptance. The owner review checklist and service budgets for any future live pilot remain open; no live pilot was started. No live routing, publishing, production blocking, or Phase 6 work occurred.

## Phase 1 — read-only defensive assessment

After onboarding and the normal `check` command, run the assessment from the trusted Purple Team checkout. Phase 1 currently supports the included Express and Django reference apps:

```powershell
python -B scripts/assess_compose.py express --output evidence/defensive-assessment/express-assessment.json
python -B scripts/assess_compose.py django --output evidence/defensive-assessment/django-assessment.json
```

Each JSON report binds source results to the checkout revision and a SHA-256 of the exact app, test, Dockerfile, and Compose inputs. It also records the installed image ID. For app checks, the command builds a disposable image from the already-local pinned base with network access disabled, verifies the copied source hashes, runs the existing Express health regression and reviewed `PT-BAC-001` checks with synthetic identities, and removes the temporary image and build context. Express verifies root and owner success, cross-owner denial, and HTTP 401 for both missing and invalid bearer credentials; only status codes and a fixed policy ID are reported. Django verifies owner success and cross-owner denial. The Django database-backed health endpoint is not exercised by this check. No app source or traffic configuration is edited, and no app port is opened.

The report uses schema `purple-team-assessment/v2`. Every check has an app, revision, category, severity, affected location, evidence source, remediation, and one of four results: `scanner_candidate`, `confirmed_finding`, `successful_check`, or `not_run`. Candidate results require analyst review; the assessment never confirms a vulnerability or activates a gate. Raw source lines, secrets, credentials, and request values are omitted. A command exit code of zero means the report was written and the declared app/config files stayed unchanged; it does not mean that every category was scanned or that there were no candidates.

Static analysis uses the checked-in local Semgrep rules. Configuration validation uses `docker compose config`; secret scanning uses `detect-secrets` with network verification disabled. Image advisories run only when a valid local Grype database is available. No database refresh is attempted. Missing scanners, stale advisory data, and absent dependency manifests are reported as `not_run` with the available version/date. The current local assessment evidence is in the [Phase 1 report set](../../evidence/defensive-assessment-phase1-20261125/report-validation.json). Assessment coverage remains limited to these two reference apps; this workflow does not expand app onboarding.

### Propose tests for security coverage gaps

After the read-only assessment, generate a separate proposal report from its exact JSON report:

```powershell
python -B scripts/propose_defensive_tests.py express `
  --assessment-report evidence/assessment/express.json `
  --output evidence/assessment/express-test-proposals.json
```

Use `django` for the Django fixture. The command requires the assessment report’s app, checkout revision, and source snapshot to match the current checkout. It reads the declared input-route manifest, app source and test inventory, Compose defensive-check service, and assessment check results. Its report separates verified coverage, missing checks, and unknown behavior; a health check is recorded separately and never counts as proof that an authorization control works. Scanner candidates remain unconfirmed and are not converted into test proposals automatically.

Each proposal identifies the route/control, why it matters, existing coverage, expected behavior, and the existing check runner where it belongs. The proposal report includes source and test hashes plus before/after hashes for app, CI, and monitoring configuration. It creates no app requests, assertions, source edits, monitoring changes, or gate state changes. If behavior is not supported by a clear app policy or source contract, it is marked `unknown` and requires owner review before writing an assertion.

After approval of one specific check, add only that assertion to its named isolated runner and keep an ordinary success case. Run the documented assessment command on the exact checkout. Coverage becomes verified only when the revision-bound report contains a successful check with every expected status; a failed assertion or missing observation remains unverified. This workflow never activates or retires a gate. Phase 1 ends at the proposal; Phase 2 adds and verifies only the approved check.

## Phase 3 — CI and operator handoff

The existing `checks` job remains the isolated Juice Shop proxy and defensive regression job. The added `assessment` job builds the Express and Django fixture images from the checked-out revision, records their image IDs, runs the focused onboarding/IDS regression suite and both assessments, and validates the resulting reports. The approved Express authentication-negative check is exercised inside `assess_compose.py` and therefore runs through the same CI assessment entry point; the separate proposal command remains an operator review step and never changes a gate. GitHub Actions uploads the redacted reports as `assessment-<tested-sha>` for 14 days. Pull-request reports identify the checked-out merge revision; the report also binds each finding and app check to that same revision and the exact source/image hashes. The fixture Dockerfiles use the declared public `node:22-bookworm-slim` and `python:3.12-slim` tags; CI records each resolved image ID, so later pulls may produce different image fingerprints.

Run the assessment from a full Purple Team source checkout at the revision being assessed. The portable `installer-source.zip` contains the onboarding installer and guide; it does not contain `scripts/assess_compose.py` or `scripts/security_assessment_rules.yml`, so the ZIP by itself cannot run this workflow. The source checkout must contain the assessment script, rules, report validator, and regression runner. The CI job uses the checked-out revision directly.

For the shared Express/Django form profile, select the reviewed source-current app image before running `check --ids`. The `:local` tags are health-check images without the configured `/lookup` route; they return HTTP 404 for the form probes. In each clean app checkout, use the matching profile image and exact ID:

```powershell
# Express
$env:PURPLE_TEAM_APP_IMAGE = 'purple-onboarding-express:phase2-assessment-reviewed-20261125'
$env:PURPLE_TEAM_EXPECTED_IMAGE_ID = 'sha256:b198262b406b1613ac60b6d8e0e518dd39f437521f8648e5414951ec2bdc90b1'
python -B .purple-team/onboard.py check --ids
Remove-Item Env:PURPLE_TEAM_APP_IMAGE,Env:PURPLE_TEAM_EXPECTED_IMAGE_ID

# Django
$env:PURPLE_TEAM_APP_IMAGE = 'purple-onboarding-django:assessment-reviewed-20261125'
$env:PURPLE_TEAM_EXPECTED_IMAGE_ID = 'sha256:a5626236433f698bf01604a3e0bf2dc69e3b9e2b0a9e54785c777ccbb32624e4'
python -B .purple-team/onboard.py check --ids
Remove-Item Env:PURPLE_TEAM_APP_IMAGE,Env:PURPLE_TEAM_EXPECTED_IMAGE_ID
```

The cold-start handoff followed discovery, explicit field approval, inspect, install, repeat install, ordinary check, IDS input check, assessment, candidate review, rerun, report review, and rollback. The exact commands and outcomes are in the [operator ledger](../../evidence/defensive-assessment-phase3-20261125/operator/commands.md). `:local` form-probe failures are retained as diagnosis; the source-current image retries passed. A clean package-only install does not include the assessment runner, so use the full repository checkout for assessment and CI.

To reproduce the image and assessment portion locally from the trusted checkout, use the fixture Dockerfiles and pass the exact IDs from that build. The CI job runs these equivalent commands:

```powershell
docker build --pull --file tests/compose-onboarding/express/Dockerfile `
  --tag purple-onboarding-express:local tests/compose-onboarding/express
docker build --pull=false --file tests/compose-onboarding/express/Dockerfile.phase2 `
  --tag purple-onboarding-express:phase2-assessment-reviewed-20261125 tests/compose-onboarding/express
docker build --pull --file tests/compose-onboarding/django/Dockerfile `
  --tag purple-onboarding-django:local tests/compose-onboarding/django
docker build --pull=false --file tests/compose-onboarding/django/Dockerfile.phase2 `
  --tag purple-onboarding-django:assessment-reviewed-20261125 tests/compose-onboarding/django

$revision = (git rev-parse HEAD).Trim()
$expressImageId = (docker image inspect --format '{{.Id}}' purple-onboarding-express:phase2-assessment-reviewed-20261125).Trim()
$expressBaseId = (docker image inspect --format '{{.Id}}' purple-onboarding-express:local).Trim()
$djangoImageId = (docker image inspect --format '{{.Id}}' purple-onboarding-django:assessment-reviewed-20261125).Trim()
$djangoBaseId = (docker image inspect --format '{{.Id}}' purple-onboarding-django:local).Trim()
New-Item -ItemType Directory -Force "evidence/assessment/$revision" | Out-Null

python -B scripts/run_assessment_regressions.py
python -B scripts/assess_compose.py express --output "evidence/assessment/$revision/express.json" `
  --expected-image-id $expressImageId --expected-assessment-base-id $expressBaseId
python -B scripts/assess_compose.py django --output "evidence/assessment/$revision/django.json" `
  --expected-image-id $djangoImageId --expected-assessment-base-id $djangoBaseId
python -B scripts/verify_assessment_ci.py --revision $revision `
  --reports "evidence/assessment/$revision/express.json" "evidence/assessment/$revision/django.json"
```

`--expected-image-id` and `--expected-assessment-base-id` bind a fresh CI build to its measured local Docker IDs. Without them, the assessment uses the checked-in reviewed image pins. The CI validator requires the exact checkout revision, report schema and redaction flags, source/config immutability, image identity/source match, source-derived app check, regression results, and temporary image/context cleanup. A confirmed finding, failed required check, missing required scanner, failed cleanup, or malformed/mismatched report fails CI. A `scanner_candidate` is retained for analyst review and does not automatically confirm a vulnerability or activate/retire a gate. `not_run` is nonblocking only for the declared optional advisory/manifest checks; it remains an open evidence gap in the report.

Review the redacted artifact before taking action. To inspect the reviewed ownership check and its image binding without exposing source lines or input values:

```powershell
$report = Get-Content evidence/assessment/$revision/express.json -Raw | ConvertFrom-Json
$report.checks | Where-Object { $_.id -in @('PT-BAC-001-check', 'installed-image-source-binding') } |
  Select-Object id, result, affected_location, evidence_source, observed
```

For a candidate, compare its affected location and evidence with the checkout, propose a minimal fix, obtain source-patch approval, then rerun the assessment and relevant regression. Keep candidates open until that review is complete. A candidate-free CI report is evidence for the revision that ran; it is not proof about a deployed release. Store the workflow artifact SHA and report SHA with any review. The local Phase 3 runner used for verification is [run_local_ci.ps1](../../evidence/defensive-assessment-phase3-20261125/run_local_ci.ps1); its reports and test output are linked from the [Phase 3 progress entry](../archive/original-workflow/original-workflow-progress.md).
