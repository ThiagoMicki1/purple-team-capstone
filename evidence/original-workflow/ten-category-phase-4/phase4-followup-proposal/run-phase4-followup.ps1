$ErrorActionPreference = 'Stop'
$repo = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..\..\..'))
$sourceRevision = '1f98d2496e17271a0b99e20f107ede94cb012397'
$appImage = 'purple-team/juice-shop-phase4-followup-tests:' + $sourceRevision
$project = 'capstone-phase4-followup-1f98d24'
$stackStarted = $false
$evidence = Join-Path $PSScriptRoot 'telemetry-patched-phase4-runtime'
New-Item -ItemType Directory -Path $evidence -Force | Out-Null
Set-Location $repo

$existingContainers = docker ps -a --filter "label=com.docker.compose.project=$project" --format '{{.ID}}'
$existingNetworks = docker network ls --filter "label=com.docker.compose.project=$project" --format '{{.ID}}'
$existingVolumes = docker volume ls --filter "label=com.docker.compose.project=$project" --format '{{.Name}}'
if ($existingContainers -or $existingNetworks -or $existingVolumes) { throw "Compose project already exists: $project" }

$env:PURPLE_TEAM_SOURCE_REVISION = $sourceRevision
$env:PURPLE_TEAM_APP_IMAGE = $appImage
$env:PURPLE_TEAM_APP_IMAGE_ID = (docker image inspect --format '{{.Id}}' $appImage).Trim()
$env:PURPLE_TEAM_APP_ID = 'capstone-juice-shop'
$env:PURPLE_TEAM_ENVIRONMENT = 'isolated-lab'
$randomSecret = [byte[]]::new(32)
$rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
$rng.GetBytes($randomSecret)
$env:PURPLE_TEAM_EVENT_SECRET = [BitConverter]::ToString($randomSecret).Replace('-', '').ToLowerInvariant()
[Array]::Clear($randomSecret, 0, $randomSecret.Length)
$rng.Dispose()

$composePrefix = @(
  'compose', '--project-name', $project,
  '-f', 'lab/compose.yaml',
  '-f', 'lab/compose.ids.yaml',
  '-f', 'lab/compose.phase4.yaml',
  '-f', 'lab/compose.isolated.yaml',
  '-f', 'lab/compose.checks.yaml'
)

function Invoke-ComposeLogged {
  param([string] $Name, [string[]] $Arguments)
  $log = Join-Path $evidence ("phase4-followup-runtime-" + $Name + ".log")
  $command = 'docker ' + (($composePrefix + $Arguments) -join ' ')
  ('Command: ' + $command) | Set-Content -LiteralPath $log
  $previousPreference = $ErrorActionPreference
  try {
    $ErrorActionPreference = 'Continue'
    $output = & docker @composePrefix @Arguments 2>&1
    $exitCode = $LASTEXITCODE
    $outputText = @($output | ForEach-Object { $_.ToString() })
    $outputText | Add-Content -LiteralPath $log
    $outputText | Write-Output
  }
  finally {
    $ErrorActionPreference = $previousPreference
  }
  if ($exitCode -ne 0) { throw "Compose command failed with exit code $exitCode`: $command" }
}

function Wait-Detector {
  $container = (& docker @composePrefix ps -q detector).Trim()
  if (-not $container) { throw 'Detector container is missing' }
  for ($attempt = 0; $attempt -lt 45; $attempt++) {
    $health = docker inspect --format '{{.State.Health.Status}}' $container 2>$null
    if ($health -eq 'healthy') { return }
    Start-Sleep -Seconds 1
  }
  throw 'Detector did not become healthy'
}

function Save-IncidentAttestation {
  $container = (& docker @composePrefix ps -q detector).Trim()
  $raw = & docker exec $container python -B /protection/ids.py list
  if ($LASTEXITCODE -ne 0) { throw 'Could not read detector incidents' }
  $rawText = $raw -join "`n"
  $idsPath = Join-Path $evidence 'phase4-followup-incidents.json'
  $rawText | Set-Content -LiteralPath $idsPath
  $incidents = ConvertFrom-Json -InputObject $rawText
  $expected = @{
    'PT-SSRF-001' = @('ssrf', '/profile/image/url', 'profile.image_url_fetch')
    'PT-UPLOAD-001' = @('unsafe_file_upload', '/rest/memories', 'memory.image_upload')
    'PT-UPLOAD-002' = @('unsafe_file_upload', '/profile/image/file', 'profile.image_file_upload')
    'PT-UPLOAD-003' = @('unsafe_file_upload', '/file-upload', 'legacy.upload_reject')
    'PT-LOGIN-RATE-001' = @('login_abuse', '/rest/user/login', 'auth.login_rate_limit')
  }
  $forbidden = @('email', 'password', 'filename', 'client_ip', 'request_body', 'image_url')
  $findingResults = [ordered]@{}
  foreach ($finding in $expected.Keys) {
    $records = @($incidents | Where-Object { $_.evidence.finding_id -eq $finding })
    if (-not $records) { throw "Missing trusted incident for $finding" }
    foreach ($record in $records) {
      $event = $record.evidence
      if ($record.status -ne 'open' -or $event.source -ne 'trusted_app_event' -or
          $event.source_revision -ne $sourceRevision -or $event.route -ne $expected[$finding][1] -or
          $event.operation -ne $expected[$finding][2] -or $event.gate_mode -ne 'ids') {
        throw "Incident attestation mismatch for $finding"
      }
      if ($expected[$finding][0] -notin $event.categories) { throw "Incident category mismatch for $finding" }
      if (@($event.PSObject.Properties.Name | Where-Object { $_ -in $forbidden }).Count -gt 0) {
        throw "Sensitive field found in incident evidence for $finding"
      }
    }
    $findingResults[$finding] = [ordered]@{
      occurrences = ($records | Measure-Object -Property occurrences -Sum).Sum
      trusted = $true
      revision_bound = $true
      redacted = $true
    }
  }
  [ordered]@{
    source_revision = $sourceRevision
    gate_enabled = $false
    findings = $findingResults
  } | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $evidence 'phase4-followup-incident-attestation.json')
}

$runError = $null
try {
  $configRaw = & docker @composePrefix config --format json
  if ($LASTEXITCODE -ne 0) { throw 'Compose config failed' }
  $config = ($configRaw -join "`n") | ConvertFrom-Json
  $serviceNames = @($config.services.PSObject.Properties.Name)
  if ($serviceNames -contains 'gate' -or $config.services.proxy.ports -or $config.services.app.ports) {
    throw 'Isolated Phase 4 config unexpectedly includes a gate or host-published app/proxy port'
  }
  'gate_service=none; app_ports=none; proxy_ports=none; project=capstone-phase4-followup-1f98d24' |
    Set-Content -LiteralPath (Join-Path $evidence 'phase4-followup-compose-review.txt')
  $config = $null
  $configRaw = $null
  Invoke-ComposeLogged 'config' @('config', '-q')

  $stackStarted = $true
  Invoke-ComposeLogged 'up' @('up', '-d', '--build', 'app', 'proxy', 'detector')
  Invoke-ComposeLogged 'phase3-regression' @('run', '--rm', '--no-deps', '-T', 'checks', 'python', '-B', '/checks/checks.py')
  Invoke-ComposeLogged 'ssrf-smoke' @('run', '--rm', '--no-deps', '-T', 'checks', 'python', '-B', '/checks/phase4_checks.py', 'ssrf')
  Invoke-ComposeLogged 'full-routes' @('run', '--rm', '--no-deps', '-T', 'checks', 'python', '-B', '/checks/phase4_checks.py')
  Invoke-ComposeLogged 'login-account' @('run', '--rm', '--no-deps', '-T', 'checks', 'python', '-B', '/checks/phase4_checks.py', 'login-account')
  Wait-Detector

  Invoke-ComposeLogged 'detector-stop' @('stop', 'detector')
  Invoke-ComposeLogged 'events-outage' @('run', '--rm', '--no-deps', '-T', 'checks', 'python', '-B', '/checks/phase4_checks.py', 'policy-events')
  Invoke-ComposeLogged 'app-restart-before-outage-login' @('restart', 'app')
  Invoke-ComposeLogged 'account-outage' @('run', '--rm', '--no-deps', '-T', 'checks', 'python', '-B', '/checks/phase4_checks.py', 'login-account')
  Invoke-ComposeLogged 'app-restart-before-ip-outage-login' @('restart', 'app')
  Invoke-ComposeLogged 'ip-outage' @('run', '--rm', '--no-deps', '-T', 'checks', 'python', '-B', '/checks/phase4_checks.py', 'login-rate')

  Invoke-ComposeLogged 'detector-start' @('start', 'detector')
  Wait-Detector
  Invoke-ComposeLogged 'app-restart-before-recovery' @('restart', 'app')
  Invoke-ComposeLogged 'events-recovery' @('run', '--rm', '--no-deps', '-T', 'checks', 'python', '-B', '/checks/phase4_checks.py', 'policy-events')
  Invoke-ComposeLogged 'app-restart-before-account-recovery' @('restart', 'app')
  Invoke-ComposeLogged 'account-recovery' @('run', '--rm', '--no-deps', '-T', 'checks', 'python', '-B', '/checks/phase4_checks.py', 'login-account')
  Invoke-ComposeLogged 'app-restart-before-ip-recovery' @('restart', 'app')
  Invoke-ComposeLogged 'ip-recovery' @('run', '--rm', '--no-deps', '-T', 'checks', 'python', '-B', '/checks/phase4_checks.py', 'login-rate')
  Save-IncidentAttestation
}
catch {
  $runError = $_
}
finally {
  if ($stackStarted) {
    try {
      Invoke-ComposeLogged 'down' @('down', '--volumes', '--remove-orphans')
      $remainingContainers = docker ps -a --filter "label=com.docker.compose.project=$project" --format '{{.ID}}'
      $remainingNetworks = docker network ls --filter "label=com.docker.compose.project=$project" --format '{{.ID}}'
      $remainingVolumes = docker volume ls --filter "label=com.docker.compose.project=$project" --format '{{.Name}}'
      if ($remainingContainers -or $remainingNetworks -or $remainingVolumes) {
        throw 'Project-owned objects remain after Compose cleanup'
      }
      'project_containers=0; project_networks=0; project_volumes=0' |
        Set-Content -LiteralPath (Join-Path $evidence 'phase4-followup-cleanup-check.txt')
    }
    catch {
      $cleanupError = $_
      ('Cleanup failed: ' + $cleanupError.Exception.Message) |
        Set-Content -LiteralPath (Join-Path $evidence 'phase4-followup-cleanup-error.txt')
      if (-not $runError) { $runError = $cleanupError }
    }
  }
  Remove-Item Env:PURPLE_TEAM_EVENT_SECRET -ErrorAction SilentlyContinue
  Remove-Item Env:PURPLE_TEAM_SOURCE_REVISION -ErrorAction SilentlyContinue
  Remove-Item Env:PURPLE_TEAM_APP_IMAGE -ErrorAction SilentlyContinue
  Remove-Item Env:PURPLE_TEAM_APP_IMAGE_ID -ErrorAction SilentlyContinue
  Remove-Item Env:PURPLE_TEAM_APP_ID -ErrorAction SilentlyContinue
  Remove-Item Env:PURPLE_TEAM_ENVIRONMENT -ErrorAction SilentlyContinue
}
if ($runError) { throw $runError }
Write-Output 'Phase 4 isolated runtime checks completed and the stack was cleaned up.'
