param([Parameter(Mandatory)][string]$EvidenceDirectory)
$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory -Path $EvidenceDirectory | Out-Null
$out = (Resolve-Path -LiteralPath $EvidenceDirectory).Path
$project = "purple-phase5-incidents-$PID"
$compose = @('-p', $project, '--env-file', 'lab/onboarding.env',
    '-f', 'lab/compose.yaml', '-f', 'lab/compose.checks.yaml', '-f',
    'lab/compose.isolated.yaml', '-f', 'lab/compose.ids.yaml', '-f', 'lab/compose.gate.yaml')
$previousRelease = $env:PURPLE_LAB_RELEASE
$env:PURPLE_LAB_RELEASE = 'previous'
function Invoke-Compose {
    $ErrorActionPreference = 'Continue'
    & docker compose @compose @args
    if ($LASTEXITCODE -ne 0) { throw "Compose failed: $args ($LASTEXITCODE)" }
}
try {
    Invoke-Compose config --quiet
    Invoke-Compose up -d --pull never --wait --wait-timeout 45 proxy detector fixture-release
    Invoke-Compose exec -T proxy nginx -t | Set-Content -LiteralPath (Join-Path $out 'nginx-config-check.txt')
    foreach ($finding in 'PT-SQLI-001', 'PT-XSS-001') {
        Invoke-Compose exec -T detector python -B /protection/ids.py gate enable $finding owner-approved-phase-4-lab | Out-Null
    }
    Invoke-Compose exec -T detector python -B /protection/ids.py gate signal PT-SQLI-001 uncertain | Out-Null
    Invoke-Compose exec -T detector python -B /protection/ids.py gate signal PT-XSS-001 eligible | Out-Null
    $driver = Get-Content -Raw lab/protection/verify_ids.py
    $routes = $driver | docker compose @compose run --pull never --rm -T checks python - gate inventory display ordinary | Out-String
    if ($LASTEXITCODE -ne 0) { throw 'Controlled route check failed' }
    Set-Content -LiteralPath (Join-Path $out 'controlled-routes.json') -Value $routes -Encoding UTF8
    $routeResult = ConvertFrom-Json -InputObject $routes
    if ($routeResult.inventory.status -ne 200 -or $routeResult.display.status -ne 403 -or $routeResult.ordinary.status -ne 200) {
        throw 'Unexpected controlled route result'
    }
    $raw = (Invoke-Compose exec -T detector python -B /protection/ids.py list | Out-String).Trim()
    Set-Content -LiteralPath (Join-Path $out 'incident-list-open.json') -Value $raw -Encoding UTF8
    $incidents = ConvertFrom-Json -InputObject $raw
    $incident = @($incidents | Where-Object {
        $_.status -eq 'open' -and $_.evidence.route -eq '/purple-fixtures/inventory' -and
        $_.evidence.reason -eq 'uncertain' -and $_.evidence.disposition -eq 'forwarded'
    }) | Select-Object -First 1
    if (-not $incident) { throw 'Forwarded uncertain event did not create an open incident' }
    if ($incident.evidence.finding_id -ne 'PT-SQLI-001' -or $incident.evidence.source -ne 'controlled_lab') {
        throw 'Incident scope did not match the controlled SQLi finding'
    }
    $incident | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $out 'forwarded-incident.json') -Encoding UTF8
    $id = $incident.id
    foreach ($step in @(@('acknowledge','acknowledged'), @('investigate','investigated'), @('document','documented'), @('close','closed'))) {
        $stepName = $step[0]
        $expectedStatus = $step[1]
        $result = (Invoke-Compose exec -T detector python -B /protection/ids.py $stepName $id | Out-String).Trim()
        $parsed = ConvertFrom-Json -InputObject $result
        if ($parsed.status -ne $expectedStatus) { throw "Incident $stepName did not reach $expectedStatus" }
        Set-Content -LiteralPath (Join-Path $out "incident-$stepName.json") -Value $result -Encoding UTF8
    }
    $closed = (Invoke-Compose exec -T detector python -B /protection/ids.py list | Out-String).Trim()
    Set-Content -LiteralPath (Join-Path $out 'incident-list-closed.json') -Value $closed -Encoding UTF8
    $status = (Invoke-Compose exec -T detector python -B /protection/ids.py gate status | Out-String).Trim()
    Set-Content -LiteralPath (Join-Path $out 'gate-status.json') -Value $status -Encoding UTF8
    $gateState = ConvertFrom-Json -InputObject $status
    if ($gateState.'PT-SQLI-001' -ne 'active' -or $gateState.'PT-XSS-001' -ne 'active') { throw 'Both scoped lab findings were not active' }
    'Forwarded-event incident was investigated and closed; both gates remained independently active.'
} finally {
    Invoke-Compose down --volumes
    $env:PURPLE_LAB_RELEASE = $previousRelease
}
