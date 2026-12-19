$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..\..')).Path
$evidence = $PSScriptRoot
$temporaryRoot = Join-Path $env:TEMP ('purple-phase2-discovery-' + [guid]::NewGuid().ToString('N'))
$installer = Join-Path $repo 'scripts\onboard_compose.py'
$gitSaved = @(Get-ChildItem Env: | Where-Object { $_.Name -like 'GIT_CONFIG_*' })
$ledger = [System.Collections.Generic.List[object]]::new()
$imageIds = @{
    detector = 'sha256:35b69258112f35dfc0afa2d0a4126c74cdf95b96ac0b5a9ba4aaa9f6d6a13472'
    express = 'sha256:bb0ee15dd7a7318cf0d17770320cca978a8ff14f8d2b7792216e01568e8b80f3'
    django = 'sha256:8108906fd06f1a57bd1a3f03aa854a2a717b0aca1ddcb8f264773757a89f8ee3'
}

foreach ($item in $gitSaved) { Remove-Item -LiteralPath "Env:$($item.Name)" }

function Save-CommandResult([string]$name, [string]$expected, [scriptblock]$action) {
    $savedPreference = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $output = & $action 2>&1 | Out-String
        $exitCode = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $savedPreference
    }
    $relativeOutput = $name + '.txt'
    [IO.File]::WriteAllText((Join-Path $evidence $relativeOutput), $output,
                            [Text.UTF8Encoding]::new($false))
    $ledger.Add([ordered]@{ name = $name; expected = $expected; exit_code = $exitCode;
                           evidence = $relativeOutput })
    if ($exitCode -ne 0) { throw "Command $name failed; see its saved output." }
    return $output.Trim()
}

function Save-Json([string]$path, $value) {
    [IO.File]::WriteAllText((Join-Path $evidence $path),
        ($value | ConvertTo-Json -Depth 20), [Text.UTF8Encoding]::new($false))
}

function Invoke-ProfileProbe([string[]]$composeArgs, [string]$mode, [string]$expectedHttp,
                             [string]$expectedScorer, [string]$expectedCorrelation, [string]$name) {
    $result = Save-CommandResult $name "HTTP $expectedHttp with scorer $expectedScorer and correlation=$expectedCorrelation" {
        docker @composeArgs run --rm --no-deps -T `
            -e "PHASE2_PROBE_MODE=$mode" -e "PHASE2_EXPECTED_HTTP=$expectedHttp" `
            -e "PHASE2_EXPECTED_SCORER=$expectedScorer" -e "PHASE2_EXPECTED_CORRELATION=$expectedCorrelation" `
            configured-input-profile-probe
    }
    $jsonLine = $result -split "`r?`n" | Where-Object { $_.TrimStart().StartsWith('{') } | Select-Object -Last 1
    if (-not $jsonLine) { throw "$name probe emitted no JSON result." }
    return $jsonLine | ConvertFrom-Json
}

function Run-Framework([string]$name, [string]$image) {
    $work = Join-Path $temporaryRoot $name
    New-Item -ItemType Directory -Path $work -Force | Out-Null
    $source = Join-Path $repo "tests\compose-onboarding\$name"
    Copy-Item -Path (Join-Path $source '*') -Destination $work -Recurse -Force
    $composePath = Join-Path $work 'compose.yaml'
    $composeText = (Get-Content -LiteralPath $composePath -Raw) -replace 'purple-onboarding-(express|django):local', $image
    [IO.File]::WriteAllText($composePath, $composeText, [Text.UTF8Encoding]::new($false))
    Copy-Item -LiteralPath $script:approvedProfilePath `
        -Destination (Join-Path $work 'input-profiles.json') -Force

    Push-Location $work
    $composeArgs = @('compose', '--env-file', '.purple-team/lab.env', '-p',
                     ('phase2-' + $name + '-' + [guid]::NewGuid().ToString('N').Substring(0, 8)),
                     '-f', '.purple-team/compose.json', '-f', '.purple-team/compose.ids.json')
    try {
        Save-CommandResult "$name-git-init" 'Temporary adapter checkout initializes' { git init -q } | Out-Null
        Save-CommandResult "$name-git-add" 'Only fixture inputs are committed to the temporary checkout' { git add --all } | Out-Null
        Save-CommandResult "$name-git-commit" 'Temporary checkout has a deterministic local commit' {
            git -c core.autocrlf=false -c user.name='Purple Team Test' `
                -c user.email='purple-team-local@example.invalid' commit -q -m 'phase 2 verified input profile'
        } | Out-Null
        $revision = Save-CommandResult "$name-source-revision" 'A 40-character test checkout revision is recorded' { git rev-parse HEAD }
        $inspectText = Save-CommandResult "$name-inspect" 'Inspect identifies only the approved q form profile' {
            python -B $installer inspect --compose compose.yaml --status prelaunch --ids-input-profiles input-profiles.json
        }
        $inspect = $inspectText | ConvertFrom-Json
        $profiles = $inspect.coverage.input_profiles.profiles
        if ($profiles.Count -ne 1 -or $profiles[0].field -ne 'q' -or
            $profiles[0].route -ne '/lookup' -or $profiles[0].input_type -ne 'form' -or
            $profiles[0].detector -ne 'sqli') { throw "$name inspect exposed an unapproved profile." }

        $firstText = Save-CommandResult "$name-install-first" 'First install adds managed monitor-only files' {
            python -B $installer install --compose compose.yaml --status prelaunch `
                --ids-input-profiles input-profiles.json --confirm-lab-inputs
        }
        $secondText = Save-CommandResult "$name-install-repeat" 'Second install is idempotent and adds zero files' {
            python -B $installer install --compose compose.yaml --status prelaunch `
                --ids-input-profiles input-profiles.json --confirm-lab-inputs
        }
        $first = $firstText | ConvertFrom-Json
        $second = $secondText | ConvertFrom-Json
        if ($first.files_added -lt 1 -or $second.files_added -ne 0) { throw "$name repeated install was not idempotent." }
        $offText = Save-CommandResult "$name-check-ids-off" 'The ordinary app path returns HTTP 200 with IDS off' {
            python -B .purple-team/onboard.py check
        }
        $off = $offText | ConvertFrom-Json
        if (-not $off.passed -or $off.http_status -lt 200 -or $off.http_status -ge 300) {
            throw "$name IDS-off check did not pass."
        }
        $idsText = Save-CommandResult "$name-check-ids" 'All configured field controls are acknowledged in monitor-only mode' {
            python -B .purple-team/onboard.py check --ids
        }
        $ids = $idsText | ConvertFrom-Json
        if (-not $ids.passed -or $ids.blocking_enabled -or $ids.input_handoff.status -ne 'PASS' -or
            -not $ids.cleanup.passed -or $ids.detector_image_id -ne $imageIds.detector -or
            $ids.running_image_id -ne $imageIds[$name]) {
            throw "$name configured handoff or monitor-only check failed."
        }
        if ($ids.input_handoff.decisions.Count -ne 11) { throw "$name did not verify all 11 expected requests." }
        $thresholdMismatch = $false
        foreach ($decision in $ids.detector_decision_summary) {
            if ($decision.models_scored -eq 1 -and
                [math]::Abs([double]$decision.threshold - [double]0.20708153611682614) -gt 1e-12) {
                $thresholdMismatch = $true
            }
        }
        if ($thresholdMismatch) { throw "$name configured profile threshold changed." }

        $oldSecret = $env:PURPLE_TEAM_EVENT_SECRET
        $oldRevision = $env:PURPLE_TEAM_SOURCE_REVISION
        $randomBytes = New-Object byte[] 32
        $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
        try {
            $rng.GetBytes($randomBytes)
            $env:PURPLE_TEAM_EVENT_SECRET = [BitConverter]::ToString($randomBytes).Replace('-', '').ToLowerInvariant()
        } finally {
            $rng.Dispose()
        }
        $env:PURPLE_TEAM_SOURCE_REVISION = $revision
        $outage = $null
        $recovery = $null
        $bodyLimit = $null
        $composeWasStarted = $false
        try {
            Copy-Item -LiteralPath (Join-Path $evidence 'phase2-handoff-probe.py') `
                -Destination (Join-Path $work '.purple-team\configured_input_profile_probe.py') -Force
            $composeWasStarted = $true
            Save-CommandResult "$name-outage-compose-up" 'Isolated installer Compose stack starts without published ports' {
                docker @composeArgs up -d web purple-proxy detector
            } | Out-Null
            $ready = $false
            for ($attempt = 0; $attempt -lt 30; $attempt++) {
                $savedPreference = $ErrorActionPreference
                $ErrorActionPreference = 'Continue'
                try {
                    $readyOutput = & docker @composeArgs exec -T detector python -c `
                        "import urllib.request; urllib.request.urlopen('http://127.0.0.1:9000/ready', timeout=1).close()" 2>&1 | Out-String
                    $readyExit = $LASTEXITCODE
                } finally { $ErrorActionPreference = $savedPreference }
                if ($readyExit -eq 0) { $ready = $true; break }
                Start-Sleep -Seconds 1
            }
            [IO.File]::WriteAllText((Join-Path $evidence "$name-outage-detector-ready.txt"),
                $readyOutput, [Text.UTF8Encoding]::new($false))
            if (-not $ready) { throw "$name detector did not become ready in the isolated stack." }
            $activeControl = Invoke-ProfileProbe $composeArgs 'live' '200' '204' 'true' "$name-outage-active-control"
            Save-CommandResult "$name-outage-stop-detector" 'Detector stops inside the isolated Compose project' {
                docker @composeArgs stop detector
            } | Out-Null
            $outage = Invoke-ProfileProbe $composeArgs 'outage' '200' '0' 'true' "$name-outage-forward-control"
            Save-CommandResult "$name-outage-start-detector" 'Detector restarts after the outage control' {
                docker @composeArgs start detector
            } | Out-Null
            $recovered = $false
            for ($attempt = 0; $attempt -lt 30; $attempt++) {
                $savedPreference = $ErrorActionPreference
                $ErrorActionPreference = 'Continue'
                try {
                    $readyOutput = & docker @composeArgs exec -T detector python -c `
                        "import urllib.request; urllib.request.urlopen('http://127.0.0.1:9000/ready', timeout=1).close()" 2>&1 | Out-String
                    $readyExit = $LASTEXITCODE
                } finally { $ErrorActionPreference = $savedPreference }
                if ($readyExit -eq 0) { $recovered = $true; break }
                Start-Sleep -Seconds 1
            }
            [IO.File]::WriteAllText((Join-Path $evidence "$name-recovery-detector-ready.txt"),
                $readyOutput, [Text.UTF8Encoding]::new($false))
            if (-not $recovered) { throw "$name detector did not recover." }
            $recovery = Invoke-ProfileProbe $composeArgs 'recovery' '200' '204' 'true' "$name-recovery-forward-control"

            if ($name -eq 'express') {
                $bodyLimit = Invoke-ProfileProbe $composeArgs 'body' '413' 'none' 'false' "$name-body-limit-control"
            } else {
                $bodyLimit = Invoke-ProfileProbe $composeArgs 'body' '200' '0' 'true' "$name-body-limit-control"
            }
            if ($name -eq 'express' -and ($bodyLimit.http_status -ne 413 -or $bodyLimit.correlated)) {
                throw 'Express did not enforce its expected 8 KiB body parser limit.'
            }
            if ($name -eq 'django' -and ($bodyLimit.http_status -ne 200 -or
                $bodyLimit.scorer_status -ne '0' -or -not $bodyLimit.correlated)) {
                throw 'Django oversized-body behavior differed from the app adapter contract.'
            }
            $logs = Save-CommandResult "$name-redacted-detector-logs" 'Detector output contains metadata only' {
                docker @composeArgs logs --no-log-prefix --no-color detector
            }
            if ($logs.Contains('ordinary recovery control') -or $logs.Contains(('x' * 80))) {
                throw "$name detector logs contain a test value."
            }
            if ($name -eq 'django' -and
                (-not $logs.Contains('configured_input_rejected') -or
                 -not $logs.Contains('configured_input_validation'))) {
                throw 'Django oversized body did not produce a redacted detector validation rejection.'
            }
            Save-CommandResult "$name-outage-compose-down" 'The isolated outage stack and volumes are removed' {
                docker @composeArgs down --volumes --remove-orphans
            } | Out-Null
            $composeWasStarted = $false
        } finally {
            if ($composeWasStarted) {
                $savedPreference = $ErrorActionPreference
                $ErrorActionPreference = 'Continue'
                try { $cleanupOutput = & docker @composeArgs down --volumes --remove-orphans 2>&1 | Out-String }
                finally { $ErrorActionPreference = $savedPreference }
                [IO.File]::WriteAllText((Join-Path $evidence "$name-outage-compose-down-recovery.txt"),
                    $cleanupOutput, [Text.UTF8Encoding]::new($false))
            }
            Copy-Item -LiteralPath (Join-Path $repo 'lab\checks\configured_input_profile_probe.py') `
                -Destination (Join-Path $work '.purple-team\configured_input_profile_probe.py') -Force
            if ($oldSecret) { $env:PURPLE_TEAM_EVENT_SECRET = $oldSecret } else { Remove-Item Env:PURPLE_TEAM_EVENT_SECRET -ErrorAction SilentlyContinue }
            if ($oldRevision) { $env:PURPLE_TEAM_SOURCE_REVISION = $oldRevision } else { Remove-Item Env:PURPLE_TEAM_SOURCE_REVISION -ErrorAction SilentlyContinue }
        }
        $containers = @(docker ps -aq --filter "label=com.docker.compose.project=$($composeArgs[4])")
        $networks = @(docker network ls -q --filter "label=com.docker.compose.project=$($composeArgs[4])")
        $volumes = @(docker volume ls -q --filter "label=com.docker.compose.project=$($composeArgs[4])")
        if ($containers.Count -or $networks.Count -or $volumes.Count) { throw "$name isolated outage resources remain after cleanup." }

        $rollbackText = Save-CommandResult "$name-rollback" 'Rollback removes the generated installer files' {
            python -B .purple-team/onboard.py rollback
        }
        $rollback = $rollbackText | ConvertFrom-Json
        $gitStatus = Save-CommandResult "$name-post-rollback-git-status" 'Temporary checkout is clean after rollback' {
            git status --porcelain
        }
        if ($rollback.removed.Count -lt 1 -or $gitStatus -ne '') { throw "$name rollback or checkout cleanup failed." }
        $summary = [ordered]@{
            framework = $name; verdict = 'PASS'; source_revision = $revision
            app_image = $image; app_image_id = $ids.running_image_id
            expected_app_image_id = $imageIds[$name]; detector_image_id = $ids.detector_image_id
            install_files_added = $first.files_added; repeat_install_files_added = $second.files_added
            ids_off_http_status = $off.http_status; ids_on_http_status = $ids.http_status
            input_handoff = $ids.input_handoff; blocking_enabled = $ids.blocking_enabled
            outage = $outage; recovery = $recovery; body_limit = $bodyLimit
            body_limit_behavior = if ($name -eq 'express') { 'HTTP 413 before app handoff' } else { 'app HTTP 200; adapter reports status 0 after detector HTTP 400 rejection; no accepted score' }
            active_control = $activeControl; rollback_removed_files = $rollback.removed.Count
            checkout_clean = $true; compose_resources_remaining = @{ containers = $containers; networks = $networks; volumes = $volumes }
        }
        Save-Json "$name-runtime-summary.json" $summary
        return $summary
    } finally {
        Pop-Location
    }
}

New-Item -ItemType Directory -Path $temporaryRoot -Force | Out-Null
try {
    $proposalPath = Join-Path $evidence 'express-proposals.json'
    $expressArgs = @('discover-inputs', '--project-root', 'tests/compose-onboarding/express',
                     '--routes-manifest', 'discovery-routes.json')
    $expressFirst = Save-CommandResult 'express-discovery-first' 'One pending q field proposal is returned without changing config' {
        python -B $installer @expressArgs
    }
    $expressSecond = Save-CommandResult 'express-discovery-repeat' 'Repeated discovery output is identical' {
        python -B $installer @expressArgs
    }
    [IO.File]::WriteAllText($proposalPath, $expressFirst + "`n", [Text.UTF8Encoding]::new($false))
    $expressReport = $expressFirst | ConvertFrom-Json
    if ($expressFirst -ne $expressSecond -or $expressReport.profiles.Count -ne 1 -or
        $expressReport.profiles[0].field -ne 'q' -or $expressReport.profiles[0].approval_status -ne 'pending' -or
        $expressReport.installable_as_monitoring_config -or $expressReport.traffic_sent) {
        throw 'Express discovery was not deterministic proposal-only output.'
    }
    $proposalHash = (Get-FileHash -LiteralPath $proposalPath -Algorithm SHA256).Hash.ToLowerInvariant()
    $djangoArgs = @('discover-inputs', '--project-root', 'tests/compose-onboarding/django',
                    '--routes-manifest', 'discovery-routes.json')
    $djangoProposal = Save-CommandResult 'django-discovery' 'Django proposal matches Express byte for byte' {
        python -B $installer @djangoArgs
    }
    if ($djangoProposal -ne $expressFirst) { throw 'Express and Django discovery proposals differed.' }
    [IO.File]::WriteAllText((Join-Path $evidence 'django-proposals.json'), $djangoProposal + "`n",
                            [Text.UTF8Encoding]::new($false))

    $approval = [ordered]@{
        schema_version = 1; proposal_sha256 = $proposalHash
        approved_profiles = @([ordered]@{
            id = 'form_search_sqli'; method = 'POST'; route = '/lookup'; field = 'q'
            input_type = 'form'; detector = 'sqli'; max_bytes = 2048
        })
    }
    $approvalPath = Join-Path $evidence 'approved-form-field-q.json'
    [IO.File]::WriteAllText($approvalPath, ($approval | ConvertTo-Json -Depth 8) + "`n",
                            [Text.UTF8Encoding]::new($false))
    $script:approvedProfilePath = Join-Path $evidence ('approved-form-profiles-' + [guid]::NewGuid().ToString('N') + '.json')
    Save-CommandResult 'approve-q-profile' 'Only explicitly approved q proposal is compiled to the existing schema' {
        python -B $installer approve-inputs --proposal $proposalPath --approvals $approvalPath --output $script:approvedProfilePath
    } | Out-Null
    $approvedConfig = Get-Content -LiteralPath $script:approvedProfilePath -Raw | ConvertFrom-Json
    if ($approvedConfig.profiles.Count -ne 1 -or $approvedConfig.profiles[0].field -ne 'q') {
        throw 'Approval conversion activated a field outside the approved q profile.'
    }
    $openApi = Save-CommandResult 'openapi-discovery-unchanged' 'Sensitive/unverified OpenAPI proposals remain proposal-only' {
        python -B $installer discover-inputs --project-root tests/fixtures/input-discovery `
            --openapi openapi-v3.yaml --route-scope '/items/{item_id}' --route-scope /search `
            --route-scope /submit --route-scope /private
    }
    $openApiReport = $openApi | ConvertFrom-Json
    if ($openApiReport.installable_as_monitoring_config -or
        $openApiReport.excluded_fields.field -notcontains 'credentials' -or
        $approvedConfig.profiles.field -contains 'credentials' -or
        $approvedConfig.profiles.field -contains 'title' -or
        $approvedConfig.profiles.field -contains 'item_id') {
        throw 'An unapproved or sensitive proposal was activated.'
    }
    [IO.File]::WriteAllText((Join-Path $evidence 'openapi-proposals.json'), $openApi + "`n",
                            [Text.UTF8Encoding]::new($false))

    $express = Run-Framework 'express' 'purple-onboarding-express:phase2-input-profiles-20261124'
    $django = Run-Framework 'django' 'purple-onboarding-django:phase2-input-profiles-20261124'
    Save-Json 'phase2-discovery-verified-results.json' ([ordered]@{
        verdict = 'PASS'; phase = 2; proposal_sha256 = $proposalHash
        approval_sha256 = (Get-FileHash -LiteralPath $approvalPath -Algorithm SHA256).Hash.ToLowerInvariant()
        runtime_profile = [IO.Path]::GetFileName($script:approvedProfilePath)
        runtime_profile_sha256 = (Get-FileHash -LiteralPath $script:approvedProfilePath -Algorithm SHA256).Hash.ToLowerInvariant()
        approved_profile_ids = @('form_search_sqli'); unapproved_fields_active = @()
        express = $express; django = $django
        cleanup = 'PASS; both Compose outage projects and temporary checkout removed'
    })
} finally {
    foreach ($item in $gitSaved) { Set-Item -LiteralPath "Env:$($item.Name)" -Value $item.Value }
    [IO.File]::WriteAllText((Join-Path $evidence 'phase2-command-ledger.json'),
        ($ledger | ConvertTo-Json -Depth 8), [Text.UTF8Encoding]::new($false))
    $tempRoot = [IO.Path]::GetFullPath($env:TEMP).TrimEnd('\') + '\'
    $target = [IO.Path]::GetFullPath($temporaryRoot)
    if ($target.StartsWith($tempRoot, [StringComparison]::OrdinalIgnoreCase) -and (Test-Path -LiteralPath $target)) {
        Remove-Item -LiteralPath $target -Recurse -Force
    }
}
Write-Output 'Phase 2 discovery-to-verified-monitoring checks completed.'
