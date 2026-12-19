$ErrorActionPreference = 'Stop'
$repo = 'C:\Users\Thiago Micki\School\Capstone'
$evidence = Join-Path $repo 'evidence\original-workflow\ten-category-phase-5\phase5-sqli-ids-staging-20261121'
$project = 'capstone-p5-sqli-ids-20261121'
$sourceRevision = '57ffbd0982e2f8d7583bccbbe690446b1d2c911c'
$appImage = 'purple-team/juice-shop-phase5-sqli-xss:' + $sourceRevision
$detectorImage = 'purple-team/offline-ids-phase5-score-input:244fafd667a43063be9a981ea3bfb7aa1a973a68'
$started = $false
$runError = $null
$summary = $null
$cleanup = $false
Set-Location $repo

$env:PURPLE_TEAM_SOURCE_REVISION = $sourceRevision
$env:PURPLE_TEAM_APP_IMAGE = $appImage
$env:PURPLE_TEAM_DETECTOR_IMAGE = $detectorImage
$env:PURPLE_TEAM_APP_ID = 'capstone-juice-shop'
$env:PURPLE_TEAM_ENVIRONMENT = 'isolated-lab'
$secretBytes = [byte[]]::new(32)
$rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
$rng.GetBytes($secretBytes)
$env:PURPLE_TEAM_EVENT_SECRET = [BitConverter]::ToString($secretBytes).Replace('-', '').ToLowerInvariant()
[Array]::Clear($secretBytes, 0, $secretBytes.Length)
$rng.Dispose()
$env:PURPLE_TEAM_APP_IMAGE_ID = (& docker image inspect --format '{{.Id}}' $appImage).Trim()
$detectorImageId = (& docker image inspect --format '{{.Id}}' $detectorImage).Trim()

$composePrefix = @(
  'compose', '--project-name', $project,
  '-f', 'lab/compose.yaml',
  '-f', 'lab/compose.ids.yaml',
  '-f', 'lab/compose.phase4.yaml',
  '-f', 'lab/compose.isolated.yaml',
  '-f', 'lab/compose.checks.yaml',
  '-f', 'evidence/original-workflow/ten-category-phase-5/phase5-applied-rerun-20261120/phase5-runtime-compose-overlay.yaml',
  '-f', 'evidence/original-workflow/ten-category-phase-5/phase5-sqli-ids-staging-20261121/comparison-compose-overlay.yaml'
)

function Invoke-ComposeLogged {
  param([string] $Name, [string[]] $Arguments)
  $log = Join-Path $evidence ("comparison-" + $Name + '.log')
  ('Command: docker ' + (($composePrefix + $Arguments) -join ' ')) | Set-Content -LiteralPath $log
  $previousPreference = $ErrorActionPreference
  try {
    $ErrorActionPreference = 'Continue'
    $output = & docker @composePrefix @Arguments 2>&1
    $exitCode = $LASTEXITCODE
    @($output | ForEach-Object { $_.ToString() }) | Add-Content -LiteralPath $log
  } finally {
    $ErrorActionPreference = $previousPreference
  }
  if ($exitCode -ne 0) { throw "Compose command failed with exit code $exitCode for $Name" }
  return @($output | ForEach-Object { $_.ToString() })
}

function Wait-Detector {
  $container = (& docker @composePrefix ps -q detector).Trim()
  if (-not $container) { throw 'Detector container is missing' }
  for ($attempt = 0; $attempt -lt 60; $attempt++) {
    $health = docker inspect --format '{{.State.Health.Status}}' $container 2>$null
    if ($health -eq 'healthy') { return }
    Start-Sleep -Seconds 1
  }
  throw 'Comparison IDS did not become healthy'
}

try {
  $existingContainers = docker ps -a --filter "label=com.docker.compose.project=$project" --format '{{.ID}}'
  $existingNetworks = docker network ls --filter "label=com.docker.compose.project=$project" --format '{{.ID}}'
  $existingVolumes = docker volume ls --filter "label=com.docker.compose.project=$project" --format '{{.Name}}'
  if ($existingContainers -or $existingNetworks -or $existingVolumes) { throw "Compose project already exists: $project" }

  $configLines = & docker @composePrefix config --format json
  if ($LASTEXITCODE -ne 0) { throw 'Compose config failed' }
  $config = ($configLines -join [Environment]::NewLine) | ConvertFrom-Json
  $services = @($config.services.PSObject.Properties.Name)
  if ($services -contains 'gate' -or $config.services.app.ports -or $config.services.proxy.ports) {
    throw 'Comparison config has a gate or host-published app/proxy port'
  }
  if ($config.services.app.image -ne $appImage -or $config.services.detector.image -ne $detectorImage) {
    throw 'Compose resolved an unexpected local image'
  }
  if (-not $config.networks.edge.internal) { throw 'Staging edge network is not internal' }
  @(
    "project=$project",
    "app_image=$appImage",
    "app_image_id=$env:PURPLE_TEAM_APP_IMAGE_ID",
    "source_revision=$sourceRevision",
    "detector_image=$detectorImage",
    "detector_image_id=$detectorImageId",
    'gate_service=none',
    'app_host_ports=none',
    'proxy_host_ports=none',
    'edge_network_internal=true',
    'pull_policy=never; build=disabled'
  ) | Set-Content -LiteralPath (Join-Path $evidence 'comparison-config-review.txt')
  $null = Invoke-ComposeLogged 'config' @('config', '-q')

  $started = $true
  $null = Invoke-ComposeLogged 'up' @('up', '-d', '--no-build', '--pull', 'never', 'app', 'proxy', 'detector')
  Wait-Detector
  $probeOutput = Invoke-ComposeLogged 'benign-probe' @('run', '-T', '--rm', '--no-deps', '--pull', 'never', 'checks')
  $probeLine = $probeOutput | Where-Object { $_ -match '"cases"\s*:' } | Select-Object -Last 1
  if (-not $probeLine) { throw 'Search probe did not emit its summary' }
  $probeJsonMatch = [regex]::Match($probeLine, '\{.*\}')
  if (-not $probeJsonMatch.Success) { throw 'Could not parse search probe summary' }
  $probe = $probeJsonMatch.Value | ConvertFrom-Json
  $cases = @($probe.cases)
  $expectedLabels = @('plain', 'apostrophe', 'escaped_apostrophe', 'unicode', 'empty_q', 'missing_q')
  if ($cases.Count -ne $expectedLabels.Count) { throw "Expected $($expectedLabels.Count) searches, received $($cases.Count)" }
  for ($i = 0; $i -lt $cases.Count; $i++) {
    if ($cases[$i].case -ne $expectedLabels[$i]) { throw "Search case order mismatch at index $i" }
  }

  $detectorOutput = & docker @composePrefix logs --no-color detector 2>&1
  if ($LASTEXITCODE -ne 0) { throw 'Could not read IDS output' }
  $detectorText = @($detectorOutput | ForEach-Object { $_.ToString() }) -join [Environment]::NewLine
  $events = @()
  foreach ($line in ($detectorText -split [Environment]::NewLine)) {
    $match = [regex]::Match($line, '\{.*\}')
    if (-not $match.Success) { continue }
    try { $events += ,($match.Value | ConvertFrom-Json) } catch {}
  }
  $signedEvents = @($events | Where-Object { $_.source -eq 'signed_app_input' -and $_.route -eq '/rest/products/search' })
  $routeEvents = @($events | Where-Object { $_.source -eq 'route_only_mirror' -and $_.route -eq '/rest/products/search' })
  if ($signedEvents.Count -ne 4) { throw "Expected 4 signed decoded-value events, got $($signedEvents.Count)" }
  if ($routeEvents.Count -ne 6) { throw "Expected 6 route-only mirror events, got $($routeEvents.Count)" }
  if (@($signedEvents.correlation_id | Select-Object -Unique).Count -ne $signedEvents.Count) {
    throw 'Signed input correlation IDs were not unique'
  }
  $eventContractSummary = @($signedEvents | ForEach-Object {
    [ordered]@{
      old_model_version = $_.comparison.old_frozen.model_version
      old_threshold = $_.comparison.old_frozen.threshold
      input_threshold = $_.comparison.input_only.threshold
      candidate_fingerprint = $_.comparison.input_only.model_fingerprint
    }
  })
  $eventContractSummary | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $evidence 'comparison-observed-model-contracts.json')

  $expectedValues = @('Notebook', "O'Brien", "O''Brien", ('caf' + [char]0x00E9))
  $sha = [System.Security.Cryptography.SHA256]::Create()
  $expectedHashes = @()
  foreach ($value in $expectedValues) {
    $digest = $sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($value))
    $expectedHashes += [BitConverter]::ToString($digest).Replace('-', '').ToLowerInvariant()
  }
  $sha.Dispose()

  $inputIndex = 0
  $perCase = @()
  for ($i = 0; $i -lt $cases.Count; $i++) {
    $case = $cases[$i]
    $routeEvent = $routeEvents[$i]
    if ($case.value_forwarded_by_app) {
      $event = $signedEvents[$inputIndex]
      $handoffMatches = $event.handoff_digest -eq $expectedHashes[$inputIndex]
      if (-not $handoffMatches) {
        [ordered]@{
          case = $case.case
          expected_sha256 = $expectedHashes[$inputIndex]
          actual_sha256 = $event.handoff_digest
          expected_utf8_bytes = [System.Text.Encoding]::UTF8.GetByteCount($expectedValues[$inputIndex])
          received_utf8_bytes = $event.comparison.input_only.input_value_bytes
        } | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $evidence 'handoff-debug.json')
        throw "Decoded input handoff mismatch for case $($case.case)"
      }
      if ([math]::Abs([double]$event.comparison.old_frozen.threshold - 0.20708153611682614) -gt 0.000000000000001 -or
          [math]::Abs([double]$event.comparison.input_only.threshold - 0.5692707254805902) -gt 0.000000000000001 -or
          $event.comparison.input_only.model_fingerprint -ne '0f846003ef78f75fdf808ecbc5bf7f8c3c3065e51ca7526ddcb4dfe6e7d895a6') {
        throw "Model or threshold mismatch for $($case.case): old=$($event.comparison.old_frozen.threshold); input=$($event.comparison.input_only.threshold); fingerprint=$($event.comparison.input_only.model_fingerprint)"
      }
      $old = [bool]$event.comparison.old_frozen.alert
      $new = [bool]$event.comparison.input_only.alert
      $either = [bool]$event.comparison.either.alert
      $overlap = [string]$event.comparison.overlap
      $newScored = [bool]$event.comparison.input_only.scored
      $inputIndex++
    } else {
      $handoffMatches = $false
      $old = [bool]$routeEvent.comparison.old_frozen.alert
      $new = $null
      $either = [bool]$routeEvent.comparison.either.alert
      $overlap = [string]$routeEvent.comparison.overlap
      $newScored = [bool]$routeEvent.comparison.input_only.scored
      if (-not $routeEvent.comparison.either.missing_value_fallback) {
        throw "Missing-value case did not fall back to old decision: $($case.case)"
      }
    }
    if ($either -ne ($old -or ($new -eq $true))) { throw "OR decision mismatch for case $($case.case)" }
    $perCase += [ordered]@{
      case = $case.case
      http_status = [int]$case.http_status
      response_bytes = [int]$case.response_bytes
      old_alert = $old
      input_only_scored = $newScored
      input_only_alert = $new
      either_alert = $either
      overlap = $overlap
      decoded_handoff_matches_expected = $handoffMatches
    }
  }

  $oldFalseAlerts = @($perCase | Where-Object { $_.old_alert }).Count
  $newFalseAlerts = @($perCase | Where-Object { $_.input_only_alert -eq $true }).Count
  $eitherFalseAlerts = @($perCase | Where-Object { $_.either_alert }).Count
  $noInputScores = @($perCase | Where-Object { -not $_.input_only_scored }).Count
  $oldOnly = @($perCase | Where-Object { $_.overlap -eq 'old_only' }).Count
  $newOnly = @($perCase | Where-Object { $_.overlap -eq 'new_only' }).Count
  $both = @($perCase | Where-Object { $_.overlap -eq 'both' }).Count
  $rawInputInDetectorLog = $false
  foreach ($value in $expectedValues) {
    if ($value -and $detectorText.Contains($value)) { $rawInputInDetectorLog = $true }
  }
  if ($rawInputInDetectorLog) { throw 'Raw benign search text appeared in IDS output' }

  $report = [ordered]@{
    status = 'PASS'
    scope = 'SQLi-only; isolated local staging; IDS monitor-only'
    source_revision = $sourceRevision
    app_image = $appImage
    app_image_id = $env:PURPLE_TEAM_APP_IMAGE_ID
    detector_image = $detectorImage
    detector_image_id = $detectorImageId
    comparison_receiver_sha256 = (Get-FileHash (Join-Path $evidence 'ids_compare.py') -Algorithm SHA256).Hash.ToLowerInvariant()
    candidate_fingerprint = '0f846003ef78f75fdf808ecbc5bf7f8c3c3065e51ca7526ddcb4dfe6e7d895a6'
    old_threshold = 0.20708153611682614
    input_only_threshold = 0.5692707254805902
    legacy_mirror = 'GET /score receives route only; old model sees GET + route + empty body there'
    signed_input = 'Juice Shop decoded criteria is encoded into one q target, HMAC signed; old sees GET+target+empty body; input-only sees decoded q value'
    route_only_events = $routeEvents.Count
    signed_input_events = $signedEvents.Count
    new_model_no_score_cases = $noInputScores
    false_alerts_on_benign_requests = [ordered]@{
      old_frozen = $oldFalseAlerts
      input_only = $newFalseAlerts
      either = $eitherFalseAlerts
    }
    unique_alert_counts = [ordered]@{ old_only = $oldOnly; new_only = $newOnly; both = $both }
    raw_search_values_in_ids_log = $false
    cases = $perCase
  }
  $summary = $report
  $probeSummary = [ordered]@{ cases = $cases }
  $probeSummary | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $evidence 'juice-shop-search-http-results.json')
} catch {
  $runError = $_
  $_ | Out-String | Set-Content -LiteralPath (Join-Path $evidence 'comparison-error.log')
} finally {
  if ($started) {
    try {
      $null = Invoke-ComposeLogged 'down' @('down', '--volumes', '--remove-orphans')
      $remainingContainers = docker ps -a --filter "label=com.docker.compose.project=$project" --format '{{.ID}}'
      $remainingNetworks = docker network ls --filter "label=com.docker.compose.project=$project" --format '{{.ID}}'
      $remainingVolumes = docker volume ls --filter "label=com.docker.compose.project=$project" --format '{{.Name}}'
      if ($remainingContainers -or $remainingNetworks -or $remainingVolumes) { throw 'Staging resources remain after cleanup' }
      $cleanup = $true
    } catch {
      $_ | Out-String | Set-Content -LiteralPath (Join-Path $evidence 'comparison-cleanup-error.log')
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
if (-not $summary) { throw 'Staging comparison summary was not created' }
$summary.cleanup_verified = $cleanup
if (-not $cleanup) { throw 'Staging cleanup was not verified' }
$summary | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath (Join-Path $evidence 'juice-shop-ids-comparison.json')
Write-Host 'PASS: six benign searches observed, four decoded values verified, two missing-value fallbacks, no raw IDS inputs, staging cleaned.'



