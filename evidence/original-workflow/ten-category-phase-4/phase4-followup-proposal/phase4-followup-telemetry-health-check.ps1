$ErrorActionPreference = 'Stop'
$repo = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..\..\..'))
$sourceRevision = '1f98d2496e17271a0b99e20f107ede94cb012397'
$appImage = 'purple-team/juice-shop-phase4-followup-tests:' + $sourceRevision
$project = 'capstone-p4-telemetry-1f98d24'
$evidence = Join-Path $PSScriptRoot 'telemetry-patched-outage'
New-Item -ItemType Directory -Path $evidence -Force | Out-Null
Set-Location $repo

$existing = docker ps -a --filter "label=com.docker.compose.project=$project" --format '{{.ID}}'
if ($existing) { throw "Compose project already exists: $project" }

$env:PURPLE_TEAM_SOURCE_REVISION = $sourceRevision
$env:PURPLE_TEAM_APP_IMAGE = $appImage
$env:PURPLE_TEAM_APP_IMAGE_ID = (docker image inspect --format '{{.Id}}' $appImage).Trim()
$env:PURPLE_TEAM_APP_ID = 'capstone-juice-shop'
$env:PURPLE_TEAM_ENVIRONMENT = 'isolated-lab'
$secretBytes = [byte[]]::new(32)
$rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
$rng.GetBytes($secretBytes)
$env:PURPLE_TEAM_EVENT_SECRET = [BitConverter]::ToString($secretBytes).Replace('-', '').ToLowerInvariant()
[Array]::Clear($secretBytes, 0, $secretBytes.Length)
$rng.Dispose()

$compose = @(
  'compose', '--project-name', $project,
  '-f', 'lab/compose.yaml', '-f', 'lab/compose.ids.yaml',
  '-f', 'lab/compose.phase4.yaml', '-f', 'lab/compose.isolated.yaml',
  '-f', 'lab/compose.checks.yaml'
)

function Invoke-DockerLogged {
  param([string] $Name, [string[]] $Arguments)
  $previousPreference = $ErrorActionPreference
  try {
    $ErrorActionPreference = 'Continue'
    $output = & docker @Arguments 2>&1
    $exitCode = $LASTEXITCODE
    $outputText = @($output | ForEach-Object { $_.ToString() })
  }
  finally {
    $ErrorActionPreference = $previousPreference
  }
  $outputText | Set-Content -LiteralPath (Join-Path $evidence ($Name + '.log'))
  if ($exitCode -ne 0) { throw "Docker command failed with exit code $exitCode`: $($Arguments -join ' ')" }
  return $outputText
}

function Get-DetectorHealth {
  $previousPreference = $ErrorActionPreference
  try {
    $ErrorActionPreference = 'Continue'
    $status = docker inspect --format '{{.State.Health.Status}}' $detector 2>$null
    $exitCode = $LASTEXITCODE
  }
  finally {
    $ErrorActionPreference = $previousPreference
  }
  if ($exitCode -ne 0) { return 'unavailable' }
  return $status
}

$started = $false
try {
  $configRaw = Invoke-DockerLogged 'phase4-followup-telemetry-config-review' ($compose + @('config', '--format', 'json'))
  $config = ($configRaw -join "`n") | ConvertFrom-Json
  if ($config.services.PSObject.Properties.Name -contains 'gate' -or
      $config.services.proxy.ports -or $config.services.app.ports) {
    throw 'Telemetry check unexpectedly includes a gate or published app/proxy port'
  }
  Invoke-DockerLogged 'phase4-followup-telemetry-config' ($compose + @('config', '-q')) | Out-Null

  Invoke-DockerLogged 'phase4-followup-telemetry-up' ($compose + @('up', '-d', 'app', 'proxy', 'detector')) | Out-Null
  $started = $true

  $detector = (& docker @compose ps -q detector).Trim()
  for ($attempt = 0; $attempt -lt 45; $attempt++) {
    if ((Get-DetectorHealth) -eq 'healthy') { break }
    Start-Sleep -Seconds 1
  }
  if ((Get-DetectorHealth) -ne 'healthy') {
    throw 'Detector did not become healthy'
  }

  Invoke-DockerLogged 'phase4-followup-telemetry-detector-stop' ($compose + @('stop', 'detector')) | Out-Null
  Invoke-DockerLogged 'phase4-followup-telemetry-outage-smoke' ($compose + @('run', '--rm', '--no-deps', '-T', 'checks', 'python', '-B', '/checks/phase4_checks.py', 'ssrf')) | Out-Null

  $app = (& docker @compose ps -q app).Trim()
  $appLog = Invoke-DockerLogged 'phase4-followup-telemetry-app-log-during-outage' @('logs', $app)
  $appLogText = $appLog -join "`n"
  if (-not $appLogText) {
    'No app log records were emitted during the detector outage.' |
      Set-Content -LiteralPath (Join-Path $evidence 'phase4-followup-telemetry-app-log-during-outage-observation.txt')
  }
  $forbidden = @('email', 'password', 'request_body', 'token', 'cookie', 'image_url', 'filename')
  $alertRecords = @($appLog | ForEach-Object {
      try { ConvertFrom-Json -InputObject $_ } catch { $null }
    } | Where-Object { $_.event -eq 'monitoring_health_alert' })
  $healthAlert = $alertRecords.Count -eq 1 -and
    $alertRecords[0].source -eq 'app_event_delivery' -and
    $alertRecords[0].source_revision -eq $sourceRevision -and
    $alertRecords[0].reason -eq 'detector_unavailable' -and
    $alertRecords[0].enforcement_outcome -eq 'app_policy_preserved' -and
    @($alertRecords[0].PSObject.Properties.Name | Where-Object { $_ -in $forbidden }).Count -eq 0

  Invoke-DockerLogged 'phase4-followup-telemetry-detector-start' ($compose + @('start', 'detector')) | Out-Null
  for ($attempt = 0; $attempt -lt 45; $attempt++) {
    if ((Get-DetectorHealth) -eq 'healthy') { break }
    Start-Sleep -Seconds 1
  }
  if ((Get-DetectorHealth) -ne 'healthy') {
    throw 'Detector did not recover'
  }
  Invoke-DockerLogged 'phase4-followup-telemetry-recovery-smoke' ($compose + @('run', '--rm', '--no-deps', '-T', 'checks', 'python', '-B', '/checks/phase4_checks.py', 'ssrf')) | Out-Null
  $recoveryLog = Invoke-DockerLogged 'phase4-followup-telemetry-app-log-after-recovery' @('logs', $app)
  $recoveryRecords = @($recoveryLog | ForEach-Object {
      try { ConvertFrom-Json -InputObject $_ } catch { $null }
    } | Where-Object { $_.event -eq 'monitoring_health_recovery' })
  $healthRecovery = $recoveryRecords.Count -eq 1 -and
    $recoveryRecords[0].source -eq 'app_event_delivery' -and
    $recoveryRecords[0].source_revision -eq $sourceRevision -and
    $recoveryRecords[0].reason -eq 'delivery_restored' -and
    @($recoveryRecords[0].PSObject.Properties.Name | Where-Object { $_ -in $forbidden }).Count -eq 0

  $incidentLines = Invoke-DockerLogged 'phase4-followup-telemetry-recovery-incidents-command' @('exec', $detector, 'python', '-B', '/protection/ids.py', 'list')
  $incidentText = $incidentLines -join "`n"
  $incidentText | Set-Content -LiteralPath (Join-Path $evidence 'phase4-followup-telemetry-recovery-incidents.json')
  $incidents = ConvertFrom-Json -InputObject $incidentText
  $trustedRecovery = @($incidents | Where-Object {
      $_.evidence.finding_id -eq 'PT-SSRF-001' -and
      $_.evidence.source -eq 'trusted_app_event' -and
      $_.evidence.source_revision -eq $sourceRevision
    }).Count -gt 0

  [ordered]@{
    source_revision = $sourceRevision
    image_id = $env:PURPLE_TEAM_APP_IMAGE_ID
    gate_enabled = $false
    outage_denial_passed = $true
    distinct_health_alert_observed = $healthAlert
    recovery_trusted_event_observed = $trustedRecovery
    recovery_health_log_observed = $healthRecovery
    verdict = if ($healthAlert -and $trustedRecovery -and $healthRecovery) { 'pass' } else { 'fail: missing outage/recovery health evidence' }
  } | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $evidence 'phase4-followup-telemetry-health-check.json')
  Get-Content (Join-Path $evidence 'phase4-followup-telemetry-health-check.json')
}
finally {
  if ($started) {
    Invoke-DockerLogged 'phase4-followup-telemetry-down' ($compose + @('down', '--volumes', '--remove-orphans')) | Out-Null
  }
  Remove-Item Env:PURPLE_TEAM_EVENT_SECRET, Env:PURPLE_TEAM_SOURCE_REVISION,
    Env:PURPLE_TEAM_APP_IMAGE, Env:PURPLE_TEAM_APP_IMAGE_ID,
    Env:PURPLE_TEAM_APP_ID, Env:PURPLE_TEAM_ENVIRONMENT -ErrorAction SilentlyContinue
}
