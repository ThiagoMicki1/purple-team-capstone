param([ValidateSet('primary', 'independent')][string]$RunLabel = 'primary')
$ErrorActionPreference = 'Stop'

$repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..\..')).Path
$reference = Join-Path $PSScriptRoot 'reference-app'
$runId = [guid]::NewGuid().ToString('N')
$evidence = Join-Path $PSScriptRoot "$RunLabel-$runId"
$scratchRoot = [IO.Path]::GetFullPath((Join-Path $env:TEMP ("purple-phase3-url-first-$runId")))
$checkout = Join-Path $scratchRoot 'checkout'
$buildContext = Join-Path $scratchRoot 'image-context'
$tokenFileName = '.purple-team-owner-token'
$challenge = Join-Path $checkout $tokenFileName
$image = "purple-team/url-first-reference:phase3-$runId"
$installer = Join-Path $repo 'scripts\onboard_compose.py'
$logs = Join-Path $evidence 'commands'
$commands = [System.Collections.Generic.List[object]]::new()
$gitEnvironment = @{}
$locationPushed = $false
$report = [ordered]@{ status = 'FAIL'; run_id = $runId; image = $image; commands = $commands }

if (Test-Path -LiteralPath $evidence) { throw "Evidence directory already exists: $evidence" }
if (Test-Path -LiteralPath $scratchRoot) { throw 'Unique scratch directory already exists.' }
New-Item -ItemType Directory -Path $evidence, $logs, $checkout, $buildContext -Force | Out-Null
foreach ($entry in @(Get-ChildItem Env: | Where-Object { $_.Name -like 'GIT_CONFIG_*' })) {
    $gitEnvironment[$entry.Name] = $entry.Value
    Remove-Item ("Env:" + $entry.Name) -ErrorAction SilentlyContinue
}

function Save-Command([string]$Name, [scriptblock]$Action, [switch]$AllowFailure) {
    $savedPreference = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $output = & $Action 2>&1 | Out-String
        $exitCode = $LASTEXITCODE
    } finally { $ErrorActionPreference = $savedPreference }
    [IO.File]::WriteAllText((Join-Path $logs ($Name + '.txt')), $output,
                            [Text.UTF8Encoding]::new($false))
    $commands.Add([ordered]@{ name = $Name; exit_code = $exitCode })
    if ($exitCode -ne 0 -and -not $AllowFailure) { throw "Command $Name failed; see its saved log." }
    return $output.Trim()
}

try {
    $random = [byte[]]::new(36)
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($random) } finally { $rng.Dispose() }
    $token = 'purple-lab-' + [Convert]::ToBase64String($random).TrimEnd('=').Replace('+', '-').Replace('/', '_')
    [IO.File]::WriteAllText($challenge, $token, [Text.ASCIIEncoding]::new())
    Copy-Item -LiteralPath (Join-Path $reference 'server.py') -Destination $buildContext
    Copy-Item -LiteralPath (Join-Path $reference 'Dockerfile') -Destination $buildContext

    $compose = @"
services:
  web:
    image: $image
    expose: ["3000"]
    labels:
      com.purple-team.http.health: /health
    environment:
      PURPLE_LAB_CHALLENGE: $token
"@
    [IO.File]::WriteAllText((Join-Path $checkout 'compose.yaml'), $compose,
                            [Text.UTF8Encoding]::new($false))
    [void](Save-Command 'docker-build-app' { docker build --pull=false --tag $image $buildContext })
    $report.app_image_id = (Save-Command 'app-image-id' { docker image inspect --format '{{.Id}}' $image })
    $report.app_server_sha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $reference 'server.py')).Hash.ToLowerInvariant()
    $report.app_dockerfile_sha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $reference 'Dockerfile')).Hash.ToLowerInvariant()

    Push-Location $checkout
    $locationPushed = $true
    [void](Save-Command 'git-init' { git init -q })
    [void](Save-Command 'git-add-compose' { git add -- compose.yaml })
    [void](Save-Command 'git-commit-compose' { git -c core.autocrlf=false -c user.name='Purple Team Operator' -c user.email='purple-team-local@example.invalid' commit -q -m 'isolated URL-first app' })
    $report.app_compose_revision = (Save-Command 'git-revision' { git rev-parse HEAD })

    $common = @('--compose', 'compose.yaml', '--status', 'prelaunch', '--service', 'web', '--port', '3000',
                '--health', '/health', '--app-url', 'http://web:3000',
                '--ownership-path', '/.well-known/purple-team/verify.txt', '--ownership-file', $tokenFileName,
                '--catalog-route', '/search', '--catalog-contains', 'Ordinary reference result',
                '--ids-route', '/health', '--ids-route', '/search', '--ids-test-route', '/health')
    $report.inspect = (Save-Command 'inspect' { python -B $installer inspect @common } | ConvertFrom-Json)
    $report.install_first = (Save-Command 'install-first' { python -B $installer install @common --confirm-lab-inputs } | ConvertFrom-Json)
    $report.install_repeat = (Save-Command 'install-repeat' { python -B $installer install @common --confirm-lab-inputs } | ConvertFrom-Json)
    if ($report.install_first.files_added -lt 1 -or $report.install_repeat.files_added -ne 0) {
        throw 'Install was not idempotent.'
    }
    Remove-Item -LiteralPath $challenge
    $check = Save-Command 'check-monitor-only' { python -B .purple-team/onboard.py check --ids --ids-alert-test } | ConvertFrom-Json
    $report.check = $check
    if (-not $check.passed -or -not $check.owner_verification.passed -or
        -not $check.catalog_response.passed -or $check.blocking_enabled -or
        -not $check.ids_recovery.readiness -or -not $check.cleanup.passed) {
        throw 'Proxy, ownership, ordinary traffic, monitor-only, recovery, or cleanup check failed.'
    }
    $report.route_coverage = $check.coverage.per_route
    $report.detector_image_id = $check.detector_image_id
    $report.nginx_image_id = $check.runtime_images.proxy.image_id
    $report.ids_image_id = $check.runtime_images.probe.image_id
    $report.checkout_status_before_rollback = (Save-Command 'git-status-before-rollback' { git status --porcelain })
    $report.rollback = (Save-Command 'rollback' { python -B .purple-team/onboard.py rollback } | ConvertFrom-Json)
    $report.checkout_status_after_rollback = (Save-Command 'git-status-after-rollback' { git status --porcelain })
    if ($report.rollback.removed.Count -lt 1 -or $report.checkout_status_after_rollback) {
        throw 'Rollback did not restore the clean app checkout.'
    }
    $report.status = 'PASS'
} catch {
    $report.error = $_.Exception.Message
} finally {
    if ($locationPushed) { Pop-Location }
    Remove-Item -LiteralPath $challenge -ErrorAction SilentlyContinue
    [void](Save-Command 'remove-test-app-image' { docker image rm --force $image } -AllowFailure)
    $removeImageExit = $commands[$commands.Count - 1].exit_code
    [void](Save-Command 'verify-test-app-image-removed' { docker image inspect --format '{{.Id}}' $image } -AllowFailure)
    $imageInspectExit = $commands[$commands.Count - 1].exit_code
    $report.cleanup = [ordered]@{ test_image_removed = ($removeImageExit -eq 0 -and $imageInspectExit -ne 0); scratch_removed = $false }
    if (Test-Path -LiteralPath $scratchRoot) {
        $tempRoot = [IO.Path]::GetFullPath($env:TEMP).TrimEnd([IO.Path]::DirectorySeparatorChar) + [IO.Path]::DirectorySeparatorChar
        $resolvedScratch = [IO.Path]::GetFullPath($scratchRoot)
        if (-not $resolvedScratch.StartsWith($tempRoot, [StringComparison]::OrdinalIgnoreCase)) {
            throw 'Refusing to remove a scratch path outside the temporary directory.'
        }
        Remove-Item -LiteralPath $resolvedScratch -Recurse -Force
        $report.cleanup.scratch_removed = -not (Test-Path -LiteralPath $resolvedScratch)
    } else { $report.cleanup.scratch_removed = $true }
    foreach ($name in $gitEnvironment.Keys) { Set-Item ("Env:" + $name) $gitEnvironment[$name] }
    $report.cleanup.passed = $report.cleanup.test_image_removed -and $report.cleanup.scratch_removed
    if (-not $report.cleanup.passed) { $report.status = 'FAIL' }
    $reportPath = Join-Path $evidence 'url-first-lab-report.json'
    $report | ConvertTo-Json -Depth 16 | Set-Content -LiteralPath $reportPath -Encoding utf8
    if ($report.status -eq 'PASS') {
        [ordered]@{ status = $report.status; report = $reportPath; app_image_id = $report.app_image_id;
                    revision = $report.app_compose_revision; owner_verification = $report.check.owner_verification.passed;
                    monitor_only = -not $report.check.blocking_enabled; cleanup = $report.cleanup } |
            ConvertTo-Json -Compress
    }
}
if ($report.status -ne 'PASS') { throw "URL-first lab did not pass; see $reportPath" }
