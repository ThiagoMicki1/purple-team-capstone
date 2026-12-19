$ErrorActionPreference = 'Stop'
$operatorRoot = (Resolve-Path $PSScriptRoot).Path
$repo = (Resolve-Path (Join-Path $operatorRoot '..\..\..\..')).Path
$checkout = Join-Path $operatorRoot 'checkout'
$imageContext = Join-Path $operatorRoot 'image-context'
$commandsDir = Join-Path $operatorRoot 'commands'
$reference = Join-Path $repo 'evidence\compose-onboarding-matrix\phase3-url-first-20261124\reference-app'
$installer = Join-Path $repo 'scripts\onboard_compose.py'
$tokenPath = Join-Path $checkout '.purple-team-owner-token'
$image = 'purple-team/url-first-reference:independent-operator'
$savedGit = @{}
$commandRows = [System.Collections.Generic.List[object]]::new()
$locationPushed = $false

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

Get-ChildItem Env: | Where-Object { $_.Name -like 'GIT_CONFIG_*' } | ForEach-Object {
    $savedGit[$_.Name] = $_.Value
}
foreach ($key in @($savedGit.Keys)) { Remove-Item ("Env:" + $key) -ErrorAction SilentlyContinue }

$report = [ordered]@{ status = 'FAIL'; app_url = 'http://web:3000'; image = $image }
try {
    $random = [byte[]]::new(36)
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($random) } finally { $rng.Dispose() }
    $challenge = [Convert]::ToBase64String($random).TrimEnd('=').Replace('+', '-').Replace('/', '_')
    [IO.File]::WriteAllText($tokenPath, $challenge, [Text.ASCIIEncoding]::new())
    Copy-Item -LiteralPath (Join-Path $reference 'server.py') -Destination $imageContext -Force
    Copy-Item -LiteralPath (Join-Path $reference 'Dockerfile') -Destination $imageContext -Force
    Copy-Item -LiteralPath $tokenPath -Destination (Join-Path $imageContext 'owner-token.txt') -Force
    $compose = @"
services:
  web:
    image: $image
    expose: ["3000"]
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
    Remove-Item -LiteralPath (Join-Path $imageContext 'owner-token.txt')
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
        throw 'Owner proof, forwarding, IDS monitor-only, alert, recovery or Compose cleanup failed.'
    }
    $report.route_coverage = $check.coverage.per_route
    $report.detector_image_id = $check.detector_image_id
    $report.proxy_image_id = $check.runtime_images.proxy.image_id
    $report.python_probe_image_id = $check.runtime_images.probe.image_id
    $report.git_status_before_rollback = (Save-Command 'git-status-before-rollback' { git status --porcelain })
    $report.rollback = (Save-Command 'rollback' { python -B .purple-team/onboard.py rollback } | ConvertFrom-Json)
    $report.git_status_after_rollback = (Save-Command 'git-status-after-rollback' { git status --porcelain })
    if ($report.rollback.removed.Count -lt 1 -or $report.git_status_after_rollback) {
        throw 'Rollback did not return the checkout to clean status.'
    }
    $report.status = 'PASS'
} catch {
    $report.error = $_.Exception.Message
} finally {
    if ($locationPushed) { Pop-Location }
    Remove-Item -LiteralPath $tokenPath -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath (Join-Path $imageContext 'owner-token.txt') -ErrorAction SilentlyContinue
    [void](Save-Command 'remove-test-image' { docker image rm --force $image } -AllowFailure)
    $removeExit = $commandRows[$commandRows.Count - 1].exit_code
    [void](Save-Command 'verify-test-image-removed' { docker image inspect --format '{{.Id}}' $image } -AllowFailure)
    $inspectExit = $commandRows[$commandRows.Count - 1].exit_code
    $report.cleanup = [ordered]@{ raw_token_files_removed =
        (-not (Test-Path -LiteralPath $tokenPath) -and -not (Test-Path -LiteralPath (Join-Path $imageContext 'owner-token.txt')));
        test_image_removed = ($removeExit -eq 0 -and $inspectExit -ne 0);
        compose_cleanup_passed = [bool]$report.check.cleanup.passed }
    $report.cleanup.passed = $report.cleanup.raw_token_files_removed -and
                             $report.cleanup.test_image_removed -and $report.cleanup.compose_cleanup_passed
    if (-not $report.cleanup.passed) { $report.status = 'FAIL' }
    $report.commands = $commandRows
    $report | ConvertTo-Json -Depth 16 | Set-Content -LiteralPath (Join-Path $operatorRoot 'report.json') -Encoding utf8
    foreach ($key in $savedGit.Keys) { Set-Item ("Env:" + $key) $savedGit[$key] }
}
if ($report.status -ne 'PASS') { throw "Independent operator flow failed; see report.json. $($report.error)" }
@{ status = $report.status; revision = $report.app_compose_revision; image_id = $report.app_image_id;
   owner_verification = $report.check.owner_verification.passed; traffic = $report.check.catalog_response.passed;
   monitor_only = -not $report.check.blocking_enabled; recovery = $report.check.ids_recovery.readiness;
   rollback_clean = -not [bool]$report.git_status_after_rollback; cleanup = $report.cleanup } |
    ConvertTo-Json -Compress
