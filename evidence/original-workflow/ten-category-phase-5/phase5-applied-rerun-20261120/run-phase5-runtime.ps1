$ErrorActionPreference = 'Stop'
$repo = 'C:\Users\Thiago Micki\School\Capstone'
$evidence = Join-Path $repo 'evidence\original-workflow\ten-category-phase-5\phase5-applied-rerun-20261120'
$sourceRevision = '57ffbd0982e2f8d7583bccbbe690446b1d2c911c'
$appImage = 'purple-team/juice-shop-phase5-sqli-xss:' + $sourceRevision
$detectorImage = 'purple-team/offline-ids-phase5-score-input:244fafd667a43063be9a981ea3bfb7aa1a973a68'
$project = 'capstone-p5-sqli-xss-57ffbd0'
$stackStarted = $false
Set-Location $repo

$env:PURPLE_TEAM_SOURCE_REVISION = $sourceRevision
$env:PURPLE_TEAM_APP_IMAGE = $appImage
$env:PURPLE_TEAM_DETECTOR_IMAGE = $detectorImage
$env:PURPLE_TEAM_APP_ID = 'capstone-juice-shop'
$env:PURPLE_TEAM_ENVIRONMENT = 'isolated-lab'
$bytes = [byte[]]::new(32)
$rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
$rng.GetBytes($bytes)
$env:PURPLE_TEAM_EVENT_SECRET = [BitConverter]::ToString($bytes).Replace('-', '').ToLowerInvariant()
[Array]::Clear($bytes, 0, $bytes.Length)
$rng.Dispose()
$env:PURPLE_TEAM_APP_IMAGE_ID = (& docker image inspect --format '{{.Id}}' $appImage).Trim()

$composePrefix = @(
  'compose', '--project-name', $project,
  '-f', 'lab/compose.yaml',
  '-f', 'lab/compose.ids.yaml',
  '-f', 'lab/compose.phase4.yaml',
  '-f', 'lab/compose.isolated.yaml',
  '-f', 'lab/compose.checks.yaml',
  '-f', 'evidence/original-workflow/ten-category-phase-5/phase5-applied-rerun-20261120/phase5-runtime-compose-overlay.yaml'
)

function Invoke-ComposeLogged {
  param([string] $Name, [string[]] $Arguments)
  $log = Join-Path $evidence ("phase5-runtime-" + $Name + '.log')
  $command = 'docker ' + (($composePrefix + $Arguments) -join ' ')
  ('Command: ' + $command) | Set-Content -LiteralPath $log
  $previousPreference = $ErrorActionPreference
  try {
    $ErrorActionPreference = 'Continue'
    $output = & docker @composePrefix @Arguments 2>&1
    $exitCode = $LASTEXITCODE
    @($output | ForEach-Object { $_.ToString() }) | Add-Content -LiteralPath $log
  } finally {
    $ErrorActionPreference = $previousPreference
  }
  if ($exitCode -ne 0) { throw "Compose command failed with exit code $exitCode`: $command" }
  Write-Host ("Completed " + $Name)
}

function Wait-Detector {
  $container = (& docker @composePrefix ps -q detector).Trim()
  if (-not $container) { throw 'Detector container is missing' }
  for ($attempt = 0; $attempt -lt 60; $attempt++) {
    $health = docker inspect --format '{{.State.Health.Status}}' $container 2>$null
    if ($health -eq 'healthy') { return }
    Start-Sleep -Seconds 1
  }
  throw 'Detector did not become healthy'
}

$runError = $null
try {
  $existingContainers = docker ps -a --filter "label=com.docker.compose.project=$project" --format '{{.ID}}'
  $existingNetworks = docker network ls --filter "label=com.docker.compose.project=$project" --format '{{.ID}}'
  $existingVolumes = docker volume ls --filter "label=com.docker.compose.project=$project" --format '{{.Name}}'
  if ($existingContainers -or $existingNetworks -or $existingVolumes) { throw "Compose project already exists: $project" }

  $configLines = & docker @composePrefix config --format json
  $configExit = $LASTEXITCODE
  if ($configExit -ne 0) { throw 'Compose config failed' }
  $config = ($configLines -join "`n") | ConvertFrom-Json
  $services = @($config.services.PSObject.Properties.Name)
  if ($services -contains 'gate' -or $config.services.app.ports -or $config.services.proxy.ports) {
    throw 'Phase 5 config includes a gate or host-published app/proxy port'
  }
  $internalEventNetwork = @($config.networks.PSObject.Properties | Where-Object { $_.Name -eq 'app-events' -and $_.Value.internal })
  if (-not $internalEventNetwork) { throw 'App-events network is not internal' }
  if ($config.services.app.image -ne $appImage -or $config.services.detector.image -ne $detectorImage) {
    throw 'Compose did not resolve the expected local candidate images'
  }
  @(
    "project=$project",
    "app_image=$appImage",
    "app_image_id=$env:PURPLE_TEAM_APP_IMAGE_ID",
    "source_revision=$sourceRevision",
    "detector_image=$detectorImage",
    'gate_service=none',
    'app_host_ports=none',
    'proxy_host_ports=none',
    'app_events_network_internal=true',
    'pull_policy=never; build=disabled'
  ) | Set-Content -LiteralPath (Join-Path $evidence 'phase5-runtime-config-review.txt')
  $config = $null
  $configLines = $null
  Invoke-ComposeLogged 'config' @('config', '-q')

  $stackStarted = $true
  Invoke-ComposeLogged 'up' @('up', '-d', '--no-build', '--pull', 'never', 'app', 'detector')
  Wait-Detector
  $appContainer = (& docker @composePrefix ps -q app).Trim()
  if (-not $appContainer) { throw 'App container is missing' }
  $running = docker inspect --format '{{.State.Running}}' $appContainer
  if ($running -ne 'true') { throw 'App container is not running' }

  $probe = Join-Path $evidence 'phase5-score-input-runtime-probe.cjs'
  & docker cp $probe ($appContainer + ':/tmp/phase5-score-input-runtime-probe.cjs') | Out-Null
  if ($LASTEXITCODE -ne 0) { throw 'Could not copy the local probe into the app container' }
  Invoke-ComposeLogged 'probe' @('exec', '-T', 'app', 'node', '/tmp/phase5-score-input-runtime-probe.cjs')

  $detectorOutput = & docker @composePrefix logs --no-color detector 2>&1
  $detectorLog = Join-Path $evidence 'phase5-runtime-detector.log'
  [System.IO.File]::WriteAllText($detectorLog, (@($detectorOutput | ForEach-Object { $_.ToString() }) -join "`r`n"), [System.Text.UTF8Encoding]::new($false))
  $logText = [System.IO.File]::ReadAllText($detectorLog)
  if ($logText.Contains('phase5-sqli-probe') -or $logText.Contains('phase5-xss-probe')) {
    throw 'A raw marker appeared in detector logs'
  }
  $scoreEvents = @()
  foreach ($line in [System.IO.File]::ReadAllLines($detectorLog)) {
    $match = [regex]::Match($line, '\{.*\}')
    if (-not $match.Success) { continue }
    try { $record = $match.Value | ConvertFrom-Json } catch { continue }
    if ($record.source -eq 'signed_app_input') { $scoreEvents += $record }
  }
  if ($scoreEvents.Count -ne 4) { throw "Expected 4 signed score-input records, found $($scoreEvents.Count)" }
  $expectedProfiles = @('sqli_search', 'sqli_search', 'xss_search', 'xss_search')
  for ($i = 0; $i -lt 4; $i++) {
    $record = $scoreEvents[$i]
    if ($record.signal_profile -ne $expectedProfiles[$i] -or
        $record.source_revision -ne $sourceRevision -or
        $record.app_id -ne $env:PURPLE_TEAM_APP_ID -or
        $record.environment -ne $env:PURPLE_TEAM_ENVIRONMENT -or
        $record.enforcement_outcome -ne 'monitor_only' -or
        $record.correlation_id -notmatch '^[0-9a-f]{32}$' -or
        $null -eq $record.scores -or
        ($record.PSObject.Properties.Name -contains 'target')) {
      throw "Score-input attestation mismatch for record $i"
    }
  }
  if (@($scoreEvents.correlation_id | Select-Object -Unique).Count -ne 4) { throw 'Correlation IDs were not unique' }

  $incidents = & docker @composePrefix exec -T detector python -B /protection/ids.py list
  if ($LASTEXITCODE -ne 0) { throw 'Could not read detector incident state' }
  $incidentText = @($incidents | ForEach-Object { $_.ToString() }) -join "`n"
  if ($incidentText.Contains('phase5-sqli-probe') -or $incidentText.Contains('phase5-xss-probe')) {
    throw 'A raw marker appeared in incident state'
  }
  [System.IO.File]::WriteAllText((Join-Path $evidence 'phase5-runtime-incidents.json'), $incidentText, [System.Text.UTF8Encoding]::new($false))

  $appOutput = & docker @composePrefix logs --no-color app 2>&1
  $scoreHealth = @($appOutput | ForEach-Object { $_.ToString() } | Where-Object { $_ -match '"route":"/score-input"' })
  if (@($scoreHealth | Where-Object { $_ -match 'monitoring_health_alert' }).Count -gt 0) {
    throw 'App emitted a score-input delivery outage alert during the healthy run'
  }
  if ($scoreHealth.Count -eq 0) { $scoreHealth = @('score_input_delivery_health_events=none') }
  $scoreHealth | Set-Content -LiteralPath (Join-Path $evidence 'phase5-runtime-score-input-health.log')

  $caseNames = @('sqli_ordinary_control', 'sqli_inert_false_condition', 'xss_ordinary_control', 'xss_inert_markup_probe')
  $attestedEvents = @()
  for ($i = 0; $i -lt 4; $i++) {
    $record = $scoreEvents[$i]
    $attestedEvents += [ordered]@{
      probe_case = $caseNames[$i]
      signal_profile = $record.signal_profile
      signal_category = $record.signal_category
      event = $record.event
      categories = @($record.categories)
      model_version = $record.model_version
      scores = $record.scores
      enforcement_outcome = $record.enforcement_outcome
      source_revision = $record.source_revision
      correlation_id = $record.correlation_id
      route = $record.route
      raw_target_recorded = $false
    }
  }
  [ordered]@{
    source_revision = $sourceRevision
    app_image = $appImage
    app_image_id = $env:PURPLE_TEAM_APP_IMAGE_ID
    detector_image = $detectorImage
    gate_enabled = $false
    host_ports = $false
    event_count = $scoreEvents.Count
    raw_markers_in_detector_log = $false
    raw_markers_in_incident_state = $false
    model_output_is_smoke_only = $true
    events = $attestedEvents
  } | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath (Join-Path $evidence 'phase5-score-input-runtime-attestation.json')
  Write-Host 'Runtime scoring-input smoke passed: 4 signed, redacted, monitor-only records.'
} catch {
  $runError = $_
  $_ | Out-String | Set-Content -LiteralPath (Join-Path $evidence 'phase5-runtime-error.log')
} finally {
  if ($stackStarted) {
    try {
      Invoke-ComposeLogged 'down' @('down', '--volumes', '--remove-orphans')
      $remainingContainers = docker ps -a --filter "label=com.docker.compose.project=$project" --format '{{.ID}}'
      $remainingNetworks = docker network ls --filter "label=com.docker.compose.project=$project" --format '{{.ID}}'
      $remainingVolumes = docker volume ls --filter "label=com.docker.compose.project=$project" --format '{{.Name}}'
      if ($remainingContainers -or $remainingNetworks -or $remainingVolumes) { throw 'Project resources remain after cleanup' }
      'project_containers=0; project_networks=0; project_volumes=0' | Set-Content -LiteralPath (Join-Path $evidence 'phase5-runtime-cleanup-check.txt')
    } catch {
      $_ | Out-String | Set-Content -LiteralPath (Join-Path $evidence 'phase5-runtime-cleanup-error.log')
      if (-not $runError) { $runError = $_ }
    }
  }
  Remove-Item Env:PURPLE_TEAM_SOURCE_REVISION -ErrorAction SilentlyContinue
  Remove-Item Env:PURPLE_TEAM_APP_IMAGE -ErrorAction SilentlyContinue
  Remove-Item Env:PURPLE_TEAM_DETECTOR_IMAGE -ErrorAction SilentlyContinue
  Remove-Item Env:PURPLE_TEAM_APP_ID -ErrorAction SilentlyContinue
  Remove-Item Env:PURPLE_TEAM_ENVIRONMENT -ErrorAction SilentlyContinue
  Remove-Item Env:PURPLE_TEAM_EVENT_SECRET -ErrorAction SilentlyContinue
  Remove-Item Env:PURPLE_TEAM_APP_IMAGE_ID -ErrorAction SilentlyContinue
}
if ($runError) { throw $runError }
