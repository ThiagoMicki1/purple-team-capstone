# Purple Team agent onboarding

This guide preserves the pinned capstone onboarding and its defensive fixtures. For a developer-supplied HTTP service, use the [shared Compose onboarding entry point](../../main-study/compose-onboarding.md).

Start by asking the owner **“Is the app live?”** Record the answer as `live`, `prelaunch`, or `unknown` if they cannot confirm it. Collect the types of evidence they can provide, such as a deployment record linking a Git SHA to an immutable image digest, read-only health telemetry, and ordinary request summaries. Record availability only. Keep production endpoints, secrets, request bodies, and account data out of the lab and Git.

| Owner answer | Agent action |
| --- | --- |
| Live | Assess the isolated copy. Keep any live routing change pending separate owner approval. |
| Prelaunch | Assess the isolated copy. Wait for launch confirmation and separate routing approval for live monitoring. |
| Unknown | Assess the isolated copy. Ask the owner to confirm deployment status before any live action. |
| Unsupported profile | Stop installation and report the supported revision and the mismatch. |

The generated onboarding manifest (`.purple-team/onboarding.json` for generic Compose installs) binds its `app_id` to the reviewed Compose source hash and records the `isolated-lab` environment. Its ten-category coverage matrix distinguishes configured request signals from unsupported categories. Configured SQLi/XSS monitoring is still unverified until an independent app check and adequate runtime signal exist; the current mirror receives only fixed paths.

The supported profile is Juice Shop 19.0.0 at Git revision `36870cbbdfe7864698e1adf644c7bf772f67ebb7`. The pinned image runs `/nodejs/bin/node /juice-shop/build/app.js` on port 3000. Its health route is `GET /` (HTTP 200 through the lab proxy). For a deployed revision, ask the owner for a deployment or runtime record that identifies the **running** image digest and maps it to the source SHA. A build or PR check establishes the revision it tested. A runtime record establishes what is deployed.

## Install in an isolated checkout

Use a clean checkout of the supported source revision and a trusted local checkout of this capstone. The agent runs the following PowerShell block with `$source` set to the capstone root, `$target` set to the application checkout root, `$status` set to the owner's answer, and `$evidenceAvailable` set to an array of owner-confirmed evidence types (empty if none confirmed). Review the resulting Git diff with the owner. The files are repository-local and can be reapplied. If a destination differs, review it before changing any existing configuration.

```powershell
$next = @{
    live = 'Assess isolated copy. Live routing requires separate approval.'
    prelaunch = 'Assess isolated copy. Confirm launch and obtain separate routing approval.'
    unknown = 'Assess isolated copy. Confirm deployment status before any live action.'
}
if (-not $status -or -not $next.ContainsKey($status)) { throw 'Record live, prelaunch, or unknown first.' }
$revision = git -C $target rev-parse --verify HEAD
if ($LASTEXITCODE -ne 0 -or $revision -ne '36870cbbdfe7864698e1adf644c7bf772f67ebb7') {
    throw 'Unsupported profile. Phase 1 supports the pinned Juice Shop 19.0.0 checkout only.'
}
$paths = @(
    'lab/compose.yaml', 'lab/compose.checks.yaml', 'lab/compose.isolated.yaml',
    'lab/onboarding.env', 'lab/nginx.conf', 'lab/checks/checks.py',
    'lab/checks/approved-revisions.json', 'lab/checks/display_fixture.py',
    'lab/checks/inventory_fixture.py', '.github/workflows/defensive-checks.yml'
)
$missing = @()
foreach ($path in $paths) {
    $from = Join-Path $source $path
    $to = Join-Path $target $path
    $sourceHash = (Get-FileHash -LiteralPath $from -ErrorAction Stop).Hash
    if (-not (Test-Path -LiteralPath $to)) {
        $missing += $path
    } elseif ($sourceHash -ne (Get-FileHash -LiteralPath $to -ErrorAction Stop).Hash) {
        throw "Review existing configuration before installing: $path"
    }
}
foreach ($path in $missing) {
    $to = Join-Path $target $path
    New-Item -ItemType Directory -Force (Split-Path -Parent $to) | Out-Null
    Copy-Item -LiteralPath (Join-Path $source $path) -Destination $to -ErrorAction Stop
}
[ordered]@{
    profile = 'Juice Shop 19.0.0'
    source_revision = $revision
    live_status = $status
    app_entry_point = '/nodejs/bin/node /juice-shop/build/app.js'
    health_route = 'GET / -> HTTP 200'
    deployed_revision_evidence = 'Running image digest mapped to source SHA'
    owner_evidence_available = @($evidenceAvailable)
    next_action = $next[$status]
} | ConvertTo-Json | Set-Content -Encoding UTF8 -LiteralPath (Join-Path $target 'lab/onboarding.json')
"Installed $($missing.Count) files. $($next[$status])"
```

From the application checkout root, make the new files visible in the review diff with `git add -N -- lab .github/workflows/defensive-checks.yml`, then run `git diff -- lab .github/workflows/defensive-checks.yml`.

## Run the same checks locally and in CI

Use a Linux Docker Engine 28 or later with Compose that supports `!reset`. From the application's `lab` directory, run the commands below. Run teardown even if the checks fail.

```powershell
docker compose --env-file onboarding.env -p purple-team -f compose.yaml -f compose.checks.yaml -f compose.isolated.yaml run --rm -T checks
docker compose --env-file onboarding.env -p purple-team -f compose.yaml -f compose.checks.yaml -f compose.isolated.yaml down --volumes
```

The overlay removes the host port and keeps both bridge networks internal with no host gateway address. The pinned app seeds disposable sample records and lab-only accounts. It uses its container filesystem, with no host mounts or production credentials. The proxy and checks receive only their read-only lab configuration or fixture files. The explicit Compose env file avoids loading the app checkout's default `.env`.

The installed GitHub Actions workflow runs the same isolated commands on push and pull request. It checks out with read-only contents access and disables credential persistence. Download the redacted `defensive-<sha>` artifact from the workflow run. The artifact SHA identifies the tested checkout, which is GitHub’s merge commit for a pull-request run. The report separately identifies the pinned application source revision and each fixture source hash. Review all destination workflows before pushing onboarding changes, including any workflows already in the application repository.
