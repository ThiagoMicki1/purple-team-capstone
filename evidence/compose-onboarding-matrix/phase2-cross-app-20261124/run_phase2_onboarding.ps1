$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..\..')).Path
$evidence = $PSScriptRoot
$temporaryRoot = Join-Path $env:TEMP ('purple-phase2-onboarding-' + [guid]::NewGuid().ToString('N'))
$installer = Join-Path $repo 'scripts\onboard_compose.py'
$gitSaved = @{}
$gitVars = Get-ChildItem Env: | Where-Object { $_.Name -like 'GIT_CONFIG_*' }
foreach ($item in $gitVars) {
    $gitSaved[$item.Name] = $item.Value
    [Environment]::SetEnvironmentVariable($item.Name, $null, 'Process')
}

function Save-CommandResult([string]$name, [scriptblock]$action) {
    $output = & $action 2>&1 | Out-String
    $exitCode = $LASTEXITCODE
    [IO.File]::WriteAllText((Join-Path $evidence ($name + '.txt')), $output, [Text.UTF8Encoding]::new($false))
    if ($exitCode -ne 0) { throw "Command $name failed; see its saved output." }
    return $output.Trim()
}

function Run-Profile([string]$profile, [string]$fixture) {
    $work = Join-Path $temporaryRoot $profile
    New-Item -ItemType Directory -Path $work -Force | Out-Null
    Copy-Item -LiteralPath (Join-Path $repo $fixture) -Destination (Join-Path $work 'compose.yaml')
    Push-Location $work
    try {
        Save-CommandResult "$profile-git-init" { git init -q }
        Save-CommandResult "$profile-git-commit" { git -c core.autocrlf=false add compose.yaml; git -c user.name='Purple Team Test' -c user.email='purple-team-local@example.invalid' commit -q -m 'isolated fixture' }
        $inspectText = Save-CommandResult "$profile-inspect" { python -B $installer inspect --compose compose.yaml --status prelaunch --ids-profile $profile }
        $inspect = $inspectText | ConvertFrom-Json
        if ($inspect.service -ne $(if ($profile -eq 'vampi') { 'vampi' } else { 'web' })) { throw "$profile service discovery differed." }

        $firstText = Save-CommandResult "$profile-install-first" { python -B $installer install --compose compose.yaml --status prelaunch --ids-profile $profile --confirm-lab-inputs }
        $secondText = Save-CommandResult "$profile-install-second" { python -B $installer install --compose compose.yaml --status prelaunch --ids-profile $profile --confirm-lab-inputs }
        $first = $firstText | ConvertFrom-Json
        $second = $secondText | ConvertFrom-Json
        if ($first.files_added -lt 1 -or $second.files_added -ne 0) { throw "$profile install was not idempotent." }

        $offText = Save-CommandResult "$profile-check-ids-off" { python -B .purple-team/onboard.py check }
        $off = $offText | ConvertFrom-Json
        if (-not $off.passed -or $off.http_status -lt 200 -or $off.http_status -ge 300) { throw "$profile IDS-off check failed." }

        $idsText = Save-CommandResult "$profile-check-ids" { python -B .purple-team/onboard.py check --ids }
        $ids = $idsText | ConvertFrom-Json
        if (-not $ids.passed -or $ids.monitoring_mode -ne 'offline_model' -or $ids.blocking_enabled) { throw "$profile IDS check failed." }
        if ($ids.input_handoff.status -ne 'PASS' -or -not $ids.cleanup.passed) { throw "$profile handoff or cleanup did not pass." }

        $rollbackText = Save-CommandResult "$profile-rollback" { python -B .purple-team/onboard.py rollback }
        $rollback = $rollbackText | ConvertFrom-Json
        if ($rollback.removed.Count -lt 1) { throw "$profile rollback removed no managed files." }
        $status = Save-CommandResult "$profile-post-rollback-git-status" { git status --porcelain }
        if ($status -ne '') { throw "$profile checkout was not clean after rollback." }

        $summary = [ordered]@{
            profile = $profile
            verdict = 'PASS'
            compose_sha256 = $inspect.compose_sha256
            first_install_files_added = $first.files_added
            second_install_files_added = $second.files_added
            ids_off_http_status = $off.http_status
            ids_on_http_status = $ids.http_status
            app_source_revision = $ids.app_source_revision
            app_image = $ids.app_image
            running_app_image_id = $ids.running_image_id
            detector_image_id = $ids.detector_image_id
            detector_identity = $ids.detector_startup_identity
            input_handoff = $ids.input_handoff
            decisions = $ids.detector_decision_summary
            blocking_enabled = $ids.blocking_enabled
            cleanup = $ids.cleanup
            rollback_removed_files = $rollback.removed.Count
            checkout_clean = $true
        }
        $summary | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath (Join-Path $evidence "$profile-summary.json") -Encoding utf8
    } finally {
        Pop-Location
    }
}

New-Item -ItemType Directory -Path $temporaryRoot -Force | Out-Null
try {
    Run-Profile 'vampi' 'tests\compose-onboarding\vampi\compose.yaml'
    Run-Profile 'wordpress' 'tests\compose-onboarding\wordpress\compose.yaml'
} finally {
    foreach ($name in $gitSaved.Keys) { [Environment]::SetEnvironmentVariable($name, $gitSaved[$name], 'Process') }
    $root = [IO.Path]::GetFullPath($env:TEMP).TrimEnd('\') + '\'
    $target = [IO.Path]::GetFullPath($temporaryRoot)
    if ($target.StartsWith($root, [StringComparison]::OrdinalIgnoreCase) -and (Test-Path -LiteralPath $target)) {
        Remove-Item -LiteralPath $target -Recurse -Force
    }
}
Write-Output 'Phase 2 VAmPI and WordPress onboarding checks completed.'
