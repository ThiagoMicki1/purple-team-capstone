$ErrorActionPreference = 'Continue'
$project = 'pt-sqli-wp-profile-20261122'
$wpRoot = 'C:\Users\Thiago Micki\School\Purple Team Test Apps\wordpress-catalog'
$profileDir = $PSScriptRoot
$composeFile = Join-Path $profileDir 'wp-json-profile.compose.yaml'
$appRevision = (git -C $wpRoot rev-parse HEAD).Trim()
$secretBytes = New-Object byte[] 32
$rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
$rng.GetBytes($secretBytes)
$rng.Dispose()
$env:PURPLE_TEST_SECRET = [Convert]::ToBase64String($secretBytes)
$env:PURPLE_APP_SOURCE_REVISION = $appRevision
$compose = @('-p', $project, '--project-directory', $wpRoot,
    '-f', (Join-Path $wpRoot 'compose.yaml'), '-f', $composeFile)
$failure = $null

try {
    & docker compose @compose config --quiet
    if ($LASTEXITCODE -ne 0) { throw 'Compose configuration validation failed.' }

    $upOutput = & docker compose @compose up --build -d --wait db web sqli-scorer 2>&1
    $upExit = $LASTEXITCODE
    $upOutput | Set-Content (Join-Path $profileDir 'compose-up.log')
    if ($upExit -ne 0) { throw 'Isolated services did not become ready.' }

    $seedOutput = & docker compose @compose run --rm --no-deps seed 2>&1
    if ($LASTEXITCODE -ne 0) { throw 'WordPress disposable seed did not complete.' }
    $seedOutput | Set-Content (Join-Path $profileDir 'wordpress-seed.log')

    $appPasswordOutput = & docker compose @compose run --rm --no-deps --entrypoint wp seed --allow-root user application-password create catalog-admin phase5-sqli-json --porcelain 2>&1
    if ($LASTEXITCODE -ne 0) { throw 'Could not create the disposable local application password.' }
    $passwordText = $appPasswordOutput -join "`n"
    $passwordMatch = [regex]::Match($passwordText, '(?i)(?:[A-Za-z0-9]{4}(?:\s+[A-Za-z0-9]{4}){5}|[A-Za-z0-9]{24})')
    if (-not $passwordMatch.Success) {
        $appPasswordOutput.Count | Set-Content (Join-Path $profileDir 'wpcli-password-output-lines.txt')
        throw 'WP-CLI output contained no recognized temporary password token; its value was not saved.'
    }
    $appPassword = $passwordMatch.Value

    $env:WP_PROFILE_PASSWORD = $appPassword
    Set-Content (Join-Path $profileDir 'wp-json-profile-http-report.json') '{}'
    $clientOutput = & docker compose @compose run --rm --no-deps wp-profile-client 2>&1
    $clientExit = $LASTEXITCODE
    $clientOutput | Set-Content (Join-Path $profileDir 'http-exercise.log')
    if ($clientExit -ne 0) { throw 'Benign JSON profile exercise failed.' }
    $reportPath = Join-Path $profileDir 'wp-json-profile-http-report.json'
    $profileReport = Get-Content -LiteralPath $reportPath -Raw | ConvertFrom-Json
    $draftIds = @($profileReport.created_draft_ids)
    if ($profileReport.status -ne 'PASS' -or $draftIds.Count -ne 2 -or @($draftIds | Where-Object { $_ -notmatch '^\d+$' }).Count -ne 0) {
        throw 'The JSON profile report did not contain two disposable drafts.'
    }
    $idArgs = @($draftIds | ForEach-Object { [string]$_ })
    $deleteOutput = & docker compose @compose run --rm --no-deps --entrypoint wp seed --allow-root post delete @idArgs --force 2>&1
    $deleteExit = $LASTEXITCODE
    $deleteOutput | Set-Content (Join-Path $profileDir 'wpcli-cleanup.log')
    if ($deleteExit -ne 0) { throw 'WP-CLI draft cleanup failed.' }
    $idList = $idArgs -join ','
    $remaining = & docker compose @compose run --rm --no-deps --entrypoint wp seed --allow-root post list --post_type=post "--post__in=$idList" --format=ids 2>&1
    $remainingExit = $LASTEXITCODE
    $remaining | Set-Content (Join-Path $profileDir 'wpcli-cleanup-verify.log')
    $remainingIds = @($remaining | Where-Object { ([string]$_).Trim() -match '^\d+$' })
    if ($remainingExit -ne 0 -or $remainingIds.Count -ne 0) { throw 'A created draft remained after cleanup.' }
    $profileReport.cleanup = 'PASS: WP-CLI force-deleted two draft IDs; follow-up list returned none.'
    $profileReport | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $reportPath
    $scorerLog = & docker compose @compose logs --no-color --no-log-prefix sqli-scorer 2>&1 | Out-String
    $scorerLog | Set-Content (Join-Path $profileDir 'scorer-events.log')
    $events = @($scorerLog -split "`r?`n" | Where-Object { $_ -match '^\s*\{' } | ForEach-Object { $_ | ConvertFrom-Json })
    if ($events.Count -ne 2 -or @($events | Where-Object { $_.event -ne 'profile_handoff' }).Count -ne 0) {
        throw 'Expected two sanitized scorer handoff records.'
    }
    $present = @($events | Where-Object value_present)
    $missing = @($events | Where-Object { -not $_.value_present })
    if ($present.Count -ne 1 -or $missing.Count -ne 1 -or -not $present[0].context_present -or $null -eq $present[0].value_score -or -not $missing[0].context_present -or -not $missing[0].value_no_score) {
        throw 'The paired context/value availability checks did not match the profile contract.'
    }
    $title = 'Catalog notes: C++ and café review'
    $logText = @('compose-up.log','wordpress-seed.log','http-exercise.log','scorer-events.log','wpcli-cleanup.log','wpcli-cleanup-verify.log') | ForEach-Object { Get-Content (Join-Path $profileDir $_) -Raw -ErrorAction SilentlyContinue }
    $joinedLogs = $logText -join [Environment]::NewLine
    if ($joinedLogs.Contains($title) -or $joinedLogs.Contains('Ordinary catalog draft for a normal input-profile check.')) { throw 'A raw benign value appeared in lab logs.' }

    $webId = (& docker compose @compose ps -q web).Trim()
    $webImage = (& docker inspect --format '{{.Image}}' $webId).Trim()
    @("wordpress_revision=$appRevision", "web_image_id=$webImage", "scorer_image_id=$((& docker image inspect --format '{{.Id}}' purple-team/offline-ids-phase5-score-input:244fafd667a43063be9a981ea3bfb7aa1a973a68).Trim())") |
        Set-Content (Join-Path $profileDir 'wp-json-profile-identity.txt')
}
catch {
    $failure = $_.Exception.Message
    $failure | Set-Content (Join-Path $profileDir 'run-failure.txt')
}
finally {
    $appPassword = $null
    Remove-Item Env:\WP_PROFILE_PASSWORD -ErrorAction SilentlyContinue
    $downOutput = & docker compose @compose down -v --remove-orphans 2>&1
    $downExit = $LASTEXITCODE
    $downOutput | Set-Content (Join-Path $profileDir 'compose-down.log')
    if ($downExit -ne 0 -and -not $failure) { $failure = 'Compose cleanup failed.' }
    Remove-Item Env:\PURPLE_TEST_SECRET,Env:\PURPLE_APP_SOURCE_REVISION,Env:\WP_PROFILE_PORT,Env:\WP_PROFILE_URL,Env:\WP_PROFILE_USER,Env:\WP_PROFILE_REPORT -ErrorAction SilentlyContinue
    $remaining = & docker ps -aq --filter "label=com.docker.compose.project=$project"
    if ($remaining -and -not $failure) { $failure = 'Project containers remained after cleanup.' }
    $volumes = & docker volume ls -q --filter "label=com.docker.compose.project=$project"
    if ($volumes -and -not $failure) { $failure = 'Project volumes remained after cleanup.' }
    if ($failure) { $failure | Set-Content (Join-Path $profileDir 'run-failure.txt') }
}

if ($failure) { throw $failure }
Remove-Item (Join-Path $profileDir 'run-failure.txt') -ErrorAction SilentlyContinue
Write-Output 'PASS: WordPress JSON title handoff, no-title fallback, and disposable cleanup verified.'
