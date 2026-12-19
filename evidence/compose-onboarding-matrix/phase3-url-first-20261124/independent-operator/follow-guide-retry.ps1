$ErrorActionPreference = 'Stop'
$operatorRoot = (Resolve-Path $PSScriptRoot).Path
$repo = (Resolve-Path (Join-Path $operatorRoot '..\..\..\..')).Path
$runId = [guid]::NewGuid().ToString('N')
$scratchRoot = [IO.Path]::GetFullPath((Join-Path $env:TEMP "purple-phase3-independent-$runId"))
$checkout = Join-Path $scratchRoot 'checkout'
$imageContext = Join-Path $scratchRoot 'image-context'
$commandsDir = Join-Path $operatorRoot 'commands-retry'
$reference = Join-Path $repo 'evidence\compose-onboarding-matrix\phase3-url-first-20261124\reference-app'
$installer = Join-Path $repo 'scripts\onboard_compose.py'
$image = "purple-team/url-first-reference:independent-$runId"
$savedGit = @{}
$commandRows = [System.Collections.Generic.List[object]]::new()
$locationPushed = $false
$report = [ordered]@{ status = 'FAIL'; run_id = $runId; app_url = 'http://web:3000'; image = $image }

if (Test-Path -LiteralPath $scratchRoot) { throw 'Unique temporary checkout path already exists.' }
if (Test-Path -LiteralPath $commandsDir) { throw 'Choose a new commands-retry evidence directory.' }
New-Item -ItemType Directory -Path $checkout, $imageContext, $commandsDir | Out-Null

function Save-Command([string]$Name, [scriptblock]$Action, [switch]$AllowFailure) {
    $savedPreference = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $output = & $Action 2>&1 | Out-String
        $exitCode = $LASTEXITCODE
    } finally { $ErrorActionPreference = $savedPreference }
    [IO.File]::WriteAllText((Join-Path $commandsDir ($Name + '.txt')), $output,
                            [Text.UTF8Encoding]::new($false))
    $commandRows.Add([ordered]@{ name = $Name; exit_code = $exitCode })
    if ($exitCode -ne 0 -and -not $AllowFailure) { throw "Command $Name failed; see command evidence." }
    return $output.Trim()
}

foreach ($entry in @(Get-ChildItem Env: | Where-Object { $_.Name -like 'GIT_CONFIG_*' })) {
    $savedGit[$entry.Name] = $entry.Value
    Remove-Item ("Env:" + $entry.Name) -ErrorAction SilentlyContinue
}

try {
    $random = [byte[]]::new(36)
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($random) } finally { $rng.Dispose() }
    $token = [Convert]::ToBase64String($random).TrimEnd('=').Replace('+', '-').Replace('/', '_')
    $tokenPath = Join-Path $checkout '.purple-team-owner-token'
    [IO.File]::WriteAllText($tokenPath, $token, [Text.ASCIIEncoding]::new())
    Copy-Item -LiteralPath (Join-Path $reference 'server.py') -Destination $imageContext -Force
    Copy-Item -LiteralPath (Join-Path $reference 'Dockerfile') -Destination $imageContext -Force
    $compose = @"
services:
  web:
    image: $image
    expose: ["3000"]
    environment:
      PURPLE_LAB_CHALLENGE: $token
    labels:
      com.purple-team.http.health: /health
"@
    [IO.File]::WriteAllText((Join-Path $checkout 'compose.yaml'), $compose,
                            [Text.UTF8Encoding]::new($false))
    [void](Save-Command 'docker-build-app' { docker build --pull=false --tag $image $imageContext })
    $report.app_image_id = (Save-Command 'app-image-id' { docker image inspect --format '{{.Id}}' $image })
    Push-Location $checkout
    $locationPushed = $true
    [void](Save-Command 'git-init' { git init -q })
    [void](Save-Command 'git-add-compose' { git add -- compose.yaml })
    [void](Save-Command 'git-commit-compose' {
        git -c core.autocrlf=false -c user.name='Independent Purple Team Operator' `
            -c user.email='purple-team-independent@example.invalid' commit -q -m 'isolated URL-first app'
    })
    $report.app_compose_revision = (Save-Command 'git-revision' { git rev-parse HEAD })
    $common = @('--compose', 'compose.yaml', '--status', 'prelaunch', '--service', 'web', '--port', '3000',
                '--health', '/health', '--app-url', 'http://web:3000',
                '--ownership-path', '/.well-known/purple-team/verify.txt',
                '--ownership-file', '.purple-team-owner-token',
                '--catalog-route', '/search', '--catalog-contains', 'Ordinary reference result',
                '--ids-route', '/search', '--ids-route', '/health', '--ids-test-route', '/health')
    $report.inspect = (Save-Command 'inspect' { python -B $installer inspect @common } | ConvertFrom-Json)
    $report.install = (Save-Command 'install' { python -B $installer install @common --confirm-lab-inputs } | ConvertFrom-Json)
    $report.repeat_install = (Save-Command 'repeat-install' { python -B $installer install @common --confirm-lab-inputs } | ConvertFrom-Json)
    if ($report.install.files_added -lt 1 -or $report.repeat_install.files_added -ne 0) {
        throw 'Repeat installation did not preserve the existing managed files.'
    }
    Remove-Item -LiteralPath $tokenPath
    [void](Save-Command 'check-monitor-only' {
        python -B .purple-team/onboard.py check --ids --ids-alert-test > .purple-team/url-first-check.json
        if ($LASTEXITCODE -eq 0) { Get-Content -Raw .purple-team/url-first-check.json }
    })
    $check = Get-Content -Raw .purple-team/url-first-check.json | ConvertFrom-Json
    $report.check = $check
    if (-not $check.passed -or -not $check.owner_verification.passed -or
        -not $check.catalog_response.passed -or $check.blocking_enabled -or
        $check.monitoring_readiness -ne 'ready' -or $check.ids_incident.source -ne 'inert_test' -or
        $check.ids_recovery.readiness -ne 'ready' -or -not $check.cleanup.passed) {
        throw 'Owner proof, ordinary forwarding, monitor-only alert, recovery or isolated cleanup failed.'
    }
    $report.route_coverage = $check.coverage.per_route
    $report.detector_image_id = $check.detector_image_id
    $report.proxy_image_id = $check.runtime_images.proxy.image_id
    $report.python_probe_image_id = $check.runtime_images.probe.image_id
    $report.git_status_before_rollback = (Save-Command 'git-status-before-rollback' { git status --porcelain })
    $report.rollback = (Save-Command 'rollback' { python -B .purple-team/onboard.py rollback } | ConvertFrom-Json)
    Remove-Item -LiteralPath '.purple-team/url-first-check.json'
    $report.git_status_after_rollback = (Save-Command 'git-status-after-rollback' { git status --porcelain })
    if ($report.rollback.removed.Count -lt 1 -or $report.git_status_after_rollback) {
        throw 'Rollback did not return the checkout to clean status.'
    }
    $report.status = 'PASS'
} catch {
    $report.error = $_.Exception.Message
} finally {
    if ($locationPushed) { Pop-Location }
    [void](Save-Command 'remove-test-image' { docker image rm --force $image } -AllowFailure)
    $removeExit = $commandRows[$commandRows.Count - 1].exit_code
    [void](Save-Command 'verify-test-image-removed' { docker image inspect --format '{{.Id}}' $image } -AllowFailure)
    $inspectExit = $commandRows[$commandRows.Count - 1].exit_code
    $tempRoot = [IO.Path]::GetFullPath($env:TEMP).TrimEnd([IO.Path]::DirectorySeparatorChar) + [IO.Path]::DirectorySeparatorChar
    $resolvedScratch = [IO.Path]::GetFullPath($scratchRoot)
    if (-not $resolvedScratch.StartsWith($tempRoot, [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Refusing to clean a path outside the temporary root.'
    }
    $files = @(Get-ChildItem -LiteralPath $resolvedScratch -File -Force -Recurse)
    $dirs = @(Get-ChildItem -LiteralPath $resolvedScratch -Directory -Force -Recurse |
              Sort-Object { $_.FullName.Length } -Descending)
    foreach ($file in $files) { Remove-Item -LiteralPath $file.FullName -Force }
    foreach ($dir in $dirs) { Remove-Item -LiteralPath $dir.FullName -Force }
    Remove-Item -LiteralPath $resolvedScratch -Force
    $report.cleanup = [ordered]@{ temp_checkout_and_token_removed = (-not (Test-Path -LiteralPath $resolvedScratch));
        test_image_removed = ($removeExit -eq 0 -and $inspectExit -ne 0);
        compose_cleanup_passed = [bool]$report.check.cleanup.passed }
    $report.cleanup.passed = $report.cleanup.temp_checkout_and_token_removed -and
                             $report.cleanup.test_image_removed -and $report.cleanup.compose_cleanup_passed
    if (-not $report.cleanup.passed) { $report.status = 'FAIL' }
    $report.commands = $commandRows
    $report | ConvertTo-Json -Depth 16 | Set-Content -LiteralPath (Join-Path $operatorRoot 'retry-report.json') -Encoding utf8
    foreach ($key in $savedGit.Keys) { Set-Item ("Env:" + $key) $savedGit[$key] }
}
if ($report.status -ne 'PASS') { throw "Independent operator retry failed; see retry-report.json. $($report.error)" }
@{ status = $report.status; revision = $report.app_compose_revision; app_image_id = $report.app_image_id;
   owner_verification = $report.check.owner_verification.passed; ordinary_search = $report.check.catalog_response.passed;
   monitor_only = -not $report.check.blocking_enabled; recovery = $report.check.ids_recovery.readiness;
   rollback_clean = -not [bool]$report.git_status_after_rollback; cleanup = $report.cleanup } |
    ConvertTo-Json -Compress
