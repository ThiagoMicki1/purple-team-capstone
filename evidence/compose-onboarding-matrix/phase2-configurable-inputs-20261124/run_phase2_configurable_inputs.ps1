$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..\..')).Path
$evidence = $PSScriptRoot
$temporaryRoot = Join-Path $env:TEMP ('purple-phase2-configurable-inputs-' + [guid]::NewGuid().ToString('N'))
$installer = Join-Path $repo 'scripts\onboard_compose.py'
$profileSource = Join-Path $repo 'tests\compose-onboarding\shared\form-search-profiles.json'
$gitSaved = @(Get-ChildItem Env: | Where-Object { $_.Name -like 'GIT_CONFIG_*' })
$phase2ImageIds = @{
    detector = 'sha256:35b69258112f35dfc0afa2d0a4126c74cdf95b96ac0b5a9ba4aaa9f6d6a13472'
    express = 'sha256:bb0ee15dd7a7318cf0d17770320cca978a8ff14f8d2b7792216e01568e8b80f3'
    django = 'sha256:8108906fd06f1a57bd1a3f03aa854a2a717b0aca1ddcb8f264773757a89f8ee3'
}

foreach ($item in $gitSaved) { Remove-Item -LiteralPath "Env:$($item.Name)" }

function Save-CommandResult([string]$name, [scriptblock]$action) {
    $savedPreference = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $output = & $action 2>&1 | Out-String
        $exitCode = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $savedPreference
    }
    [IO.File]::WriteAllText((Join-Path $evidence ($name + '.txt')), $output,
                            [Text.UTF8Encoding]::new($false))
    if ($exitCode -ne 0) { throw "Command $name failed; see its saved output." }
    return $output.Trim()
}

function Run-Framework([string]$name, [string]$composeSource, [string]$appSource, [string]$image) {
    $work = Join-Path $temporaryRoot $name
    New-Item -ItemType Directory -Path $work -Force | Out-Null
    Copy-Item -Path (Join-Path $appSource '*') -Destination $work -Recurse -Force
    Copy-Item -LiteralPath $composeSource -Destination (Join-Path $work 'compose.yaml') -Force
    $composeText = Get-Content -LiteralPath (Join-Path $work 'compose.yaml') -Raw
    $composeText = $composeText -replace 'purple-onboarding-(express|django):local', $image
    [IO.File]::WriteAllText((Join-Path $work 'compose.yaml'), $composeText,
                            [Text.UTF8Encoding]::new($false))
    Copy-Item -LiteralPath $profileSource -Destination (Join-Path $work 'input-profiles.json') -Force
    Push-Location $work
    try {
        Save-CommandResult "$name-git-init" { git init -q }
        Save-CommandResult "$name-git-add" { git add --all }
        Save-CommandResult "$name-git-commit" {
            git -c core.autocrlf=false -c user.name='Purple Team Test' `
                -c user.email='purple-team-local@example.invalid' commit -q -m 'isolated input profile fixture'
        }
        $revision = Save-CommandResult "$name-source-revision" { git rev-parse HEAD }
        $inspectText = Save-CommandResult "$name-inspect" {
            python -B $installer inspect --compose compose.yaml --status prelaunch `
                --ids-input-profiles input-profiles.json
        }
        $inspect = $inspectText | ConvertFrom-Json
        if ($inspect.coverage.input_profiles.schema_version -ne 1 -or
            $inspect.coverage.input_profiles.profiles[0].field -ne 'q') {
            throw "$name inspect did not report the configured form profile."
        }
        $firstText = Save-CommandResult "$name-install-first" {
            python -B $installer install --compose compose.yaml --status prelaunch `
                --ids-input-profiles input-profiles.json --confirm-lab-inputs
        }
        $secondText = Save-CommandResult "$name-install-second" {
            python -B $installer install --compose compose.yaml --status prelaunch `
                --ids-input-profiles input-profiles.json --confirm-lab-inputs
        }
        $first = $firstText | ConvertFrom-Json
        $second = $secondText | ConvertFrom-Json
        if ($first.files_added -lt 1 -or $second.files_added -ne 0) {
            throw "$name installer was not idempotent."
        }
        $offText = Save-CommandResult "$name-check-ids-off" { python -B .purple-team/onboard.py check }
        $off = $offText | ConvertFrom-Json
        if (-not $off.passed -or $off.http_status -lt 200 -or $off.http_status -ge 300) {
            throw "$name IDS-off app path check failed."
        }
        $idsText = Save-CommandResult "$name-check-ids" { python -B .purple-team/onboard.py check --ids }
        $ids = $idsText | ConvertFrom-Json
        if (-not $ids.passed -or $ids.blocking_enabled -or
            $ids.input_handoff.status -ne 'PASS' -or -not $ids.cleanup.passed) {
            throw "$name configured input handoff or isolated cleanup failed."
        }
        if ($ids.detector_image_id -ne $phase2ImageIds.detector) {
            throw "$name detector image ID differed from the tested local build."
        }
        $rollbackText = Save-CommandResult "$name-rollback" { python -B .purple-team/onboard.py rollback }
        $rollback = $rollbackText | ConvertFrom-Json
        if ($rollback.removed.Count -lt 1) { throw "$name rollback removed no installer files." }
        $gitStatus = Save-CommandResult "$name-post-rollback-git-status" { git status --porcelain }
        if ($gitStatus -ne '') { throw "$name temporary app checkout was not clean after rollback." }
        $summary = [ordered]@{
            framework = $name
            verdict = 'PASS'
            source_revision = $revision
            compose_sha256 = $inspect.compose_sha256
            app_image = $image
            app_image_id = $ids.running_image_id
            expected_local_app_image_id = $phase2ImageIds[$name]
            detector_image_id = $ids.detector_image_id
            first_install_files_added = $first.files_added
            repeated_install_files_added = $second.files_added
            ids_off_http_status = $off.http_status
            ids_on_http_status = $ids.http_status
            input_handoff = $ids.input_handoff
            decision_summary = $ids.detector_decision_summary
            monitor_only = -not $ids.blocking_enabled
            rollback_removed_files = $rollback.removed.Count
            checkout_clean = $true
            cleanup = $ids.cleanup
        }
        $summary | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath (Join-Path $evidence "$name-summary.json") -Encoding utf8
    } finally {
        Pop-Location
    }
}

New-Item -ItemType Directory -Path $temporaryRoot -Force | Out-Null
try {
    Run-Framework 'express' `
        (Join-Path $repo 'tests\compose-onboarding\express\compose.yaml') `
        (Join-Path $repo 'tests\compose-onboarding\express') `
        'purple-onboarding-express:phase2-input-profiles-20261124'
    Run-Framework 'django' `
        (Join-Path $repo 'tests\compose-onboarding\django\compose.yaml') `
        (Join-Path $repo 'tests\compose-onboarding\django') `
        'purple-onboarding-django:phase2-input-profiles-20261124'
} finally {
    foreach ($item in $gitSaved) { Set-Item -LiteralPath "Env:$($item.Name)" -Value $item.Value }
    $tempRoot = [IO.Path]::GetFullPath($env:TEMP).TrimEnd('\') + '\'
    $target = [IO.Path]::GetFullPath($temporaryRoot)
    if ($target.StartsWith($tempRoot, [StringComparison]::OrdinalIgnoreCase) -and
        (Test-Path -LiteralPath $target)) {
        Remove-Item -LiteralPath $target -Recurse -Force
    }
}
Write-Output 'Phase 2 configured input profile checks completed.'
