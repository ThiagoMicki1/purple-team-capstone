$ErrorActionPreference = 'Stop'
$repo = 'C:\Users\Thiago Micki\School\Capstone'
$evidence = Join-Path $repo 'evidence\original-workflow\ten-category-phase-5\phase5-sqli-recovery-20261121'
$project = 'capstone-p5-sqli-contract-20261121'
$baseRevision = '57ffbd0982e2f8d7583bccbbe690446b1d2c911c'
$detectorImage = 'purple-team/offline-ids-phase5-score-input:244fafd667a43063be9a981ea3bfb7aa1a973a68'
$expectedSearchHash = 'ab63d9bf0122683b9ecdf70b53e937b81e31716474b99175820d02b40c15478c'
$started = $false
$cleanup = $false
$runError = $null
$report = $null
Set-Location $repo

$searchPath = Join-Path $evidence 'app\build\routes\search.js'
$searchHash = (Get-FileHash -LiteralPath $searchPath -Algorithm SHA256).Hash.ToLowerInvariant()
if ($searchHash -ne $expectedSearchHash) { throw 'Patched search module hash changed' }
$patchId = $searchHash.Substring(0, 12)
$sourceRevision = $baseRevision
$appImage = "purple-team/juice-shop-phase5-sqli-parameterized-search:$patchId"
$baseImage = "purple-team/juice-shop-phase5-sqli-xss:$baseRevision"
$appBaseImageId = (& docker image inspect --format '{{.Id}}' $baseImage).Trim()
if (-not $appBaseImageId) { throw 'Expected local base app image is missing' }

$buildLog = Join-Path $evidence 'image-build.log'
"Command: docker build --pull=false --platform linux/amd64 -t $appImage -f $evidence\Dockerfile $evidence" |
  Set-Content -LiteralPath $buildLog
$previousPreference = $ErrorActionPreference
try {
  $ErrorActionPreference = 'Continue'
  $buildOutput = & docker build --pull=false --platform linux/amd64 -t $appImage -f (Join-Path $evidence 'Dockerfile') $evidence 2>&1
  $buildExit = $LASTEXITCODE
} finally {
  $ErrorActionPreference = $previousPreference
}
@($buildOutput | ForEach-Object { $_.ToString() }) | Add-Content -LiteralPath $buildLog
if ($buildExit -ne 0) { throw "Patched local image build failed with exit code $buildExit" }
$appImageId = (& docker image inspect --format '{{.Id}}' $appImage).Trim()
$detectorImageId = (& docker image inspect --format '{{.Id}}' $detectorImage).Trim()
if (-not $appImageId -or -not $detectorImageId) { throw 'Built app or local detector image is missing' }

$env:PURPLE_TEAM_SOURCE_REVISION = $sourceRevision
$env:PURPLE_TEAM_APP_IMAGE = $appImage
$env:PURPLE_TEAM_DETECTOR_IMAGE = $detectorImage
$env:PURPLE_TEAM_APP_ID = 'capstone-juice-shop'
$env:PURPLE_TEAM_ENVIRONMENT = 'isolated-lab'
$env:PURPLE_TEAM_APP_IMAGE_ID = $appImageId
$secretBytes = [byte[]]::new(32)
$rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
$rng.GetBytes($secretBytes)
$env:PURPLE_TEAM_EVENT_SECRET = [BitConverter]::ToString($secretBytes).Replace('-', '').ToLowerInvariant()
[Array]::Clear($secretBytes, 0, $secretBytes.Length)
$rng.Dispose()

$composePrefix = @(
  'compose', '--project-name', $project,
  '-f', 'lab/compose.yaml',
  '-f', 'lab/compose.ids.yaml',
  '-f', 'lab/compose.phase4.yaml',
  '-f', 'lab/compose.isolated.yaml',
  '-f', 'lab/compose.checks.yaml',
  '-f', 'evidence/original-workflow/ten-category-phase-5/phase5-applied-rerun-20261120/phase5-runtime-compose-overlay.yaml',
  '-f', 'evidence/original-workflow/ten-category-phase-5/phase5-sqli-ids-staging-20261121/comparison-compose-overlay.yaml',
  '-f', 'evidence/original-workflow/ten-category-phase-5/phase5-sqli-recovery-20261121/compose-overlay.yaml'
)

function Invoke-ComposeLogged {
  param([string] $Name, [string[]] $Arguments)
  $log = Join-Path $evidence ("compose-" + $Name + '.log')
  ('Command: docker ' + (($composePrefix + $Arguments) -join ' ')) | Set-Content -LiteralPath $log
  $priorPreference = $ErrorActionPreference
  try {
    $ErrorActionPreference = 'Continue'
    $output = & docker @composePrefix @Arguments 2>&1
    $exitCode = $LASTEXITCODE
    @($output | ForEach-Object { $_.ToString() }) | Add-Content -LiteralPath $log
  } finally {
    $ErrorActionPreference = $priorPreference
  }
  if ($exitCode -ne 0) { throw "Compose command failed with exit code $exitCode for $Name" }
  return @($output | ForEach-Object { $_.ToString() })
}

try {
  foreach ($resource in @(
    (docker ps -a --filter "label=com.docker.compose.project=$project" --format '{{.ID}}'),
    (docker network ls --filter "label=com.docker.compose.project=$project" --format '{{.ID}}'),
    (docker volume ls --filter "label=com.docker.compose.project=$project" --format '{{.Name}}')
  )) { if ($resource) { throw "Compose project already has resources: $project" } }

  $configLines = & docker @composePrefix config --format json
  if ($LASTEXITCODE -ne 0) { throw 'Compose config failed' }
  $config = ($configLines -join [Environment]::NewLine) | ConvertFrom-Json
  if ($config.services.app.image -ne $appImage -or $config.services.detector.image -ne $detectorImage -or
      $config.services.app.ports -or $config.services.proxy.ports -or
      @($config.services.PSObject.Properties.Name) -contains 'gate' -or -not $config.networks.edge.internal) {
    throw 'Compose configuration has an unexpected image, a published port/gate, or a non-isolated edge network'
  }
  @(
    "project=$project",
    "base_app_image=$baseImage",
    "base_app_image_id=$appBaseImageId",
    "patched_app_image=$appImage",
    "patched_app_image_id=$appImageId",
    "patched_app_source_revision=$sourceRevision",
    "local_patch_id=sqli-param-$patchId",
    "search_module_sha256=$searchHash",
    "detector_image=$detectorImage",
    "detector_image_id=$detectorImageId",
    'gate_service=none', 'host_published_app_or_proxy_ports=none',
    'edge_network_internal=true', 'pull_policy=never; compose_build=disabled'
  ) | Set-Content -LiteralPath (Join-Path $evidence 'compose-config-review.txt')
  $null = Invoke-ComposeLogged 'config' @('config', '-q')

  $started = $true
  $null = Invoke-ComposeLogged 'up' @('up', '-d', '--no-build', '--pull', 'never', 'app', 'proxy', 'detector')
  $detector = (& docker @composePrefix ps -q detector).Trim()
  if (-not $detector) { throw 'Detector container is missing' }
  $healthy = $false
  for ($attempt = 0; $attempt -lt 60; $attempt++) {
    if ((docker inspect --format '{{.State.Health.Status}}' $detector 2>$null) -eq 'healthy') { $healthy = $true; break }
    Start-Sleep -Seconds 1
  }
  if (-not $healthy) { throw 'Comparison IDS did not become healthy' }

  $probeOutput = Invoke-ComposeLogged 'regression' @('run', '-T', '--rm', '--no-deps', '--pull', 'never', 'checks')
  $probeLine = $probeOutput | Where-Object { $_ -match '"cases"\s*:' } | Select-Object -Last 1
  if (-not $probeLine) { throw 'Benign search regression emitted no result' }
  $jsonMatch = [regex]::Match($probeLine, '\{.*\}')
  if (-not $jsonMatch.Success) { throw 'Could not parse benign search regression result' }
  $probe = $jsonMatch.Value | ConvertFrom-Json
  $expectedNames = @('plain', 'apostrophe', 'escaped_apostrophe', 'unicode', 'cpp_technical', 'http_technical', 'truncated_q', 'empty_q', 'missing_q')
  if ($probe.status -ne 'PASS' -or $probe.source_revision -ne $sourceRevision -or
      $probe.image_id -ne $appImageId -or $probe.cases.Count -ne $expectedNames.Count) {
    throw 'App regression result or revision attestation is incorrect'
  }
  for ($i = 0; $i -lt $expectedNames.Count; $i++) {
    if ($probe.cases[$i].case -ne $expectedNames[$i] -or [int]$probe.cases[$i].http_status -ne 200 -or
        -not $probe.cases[$i].json_response) { throw "Benign search case failed: $($expectedNames[$i])" }
  }

  $detectorOutput = & docker @composePrefix logs --no-color detector 2>&1
  if ($LASTEXITCODE -ne 0) { throw 'Could not read comparison IDS output' }
  $detectorText = @($detectorOutput | ForEach-Object { $_.ToString() }) -join [Environment]::NewLine
  $events = @()
  foreach ($line in ($detectorText -split [Environment]::NewLine)) {
    $match = [regex]::Match($line, '\{.*\}')
    if (-not $match.Success) { continue }
    try { $events += ,($match.Value | ConvertFrom-Json) } catch {}
  }
  $signedEvents = @($events | Where-Object { $_.source -eq 'signed_app_input' -and $_.route -eq '/rest/products/search' } | Sort-Object timestamp)
  $routeEvents = @($events | Where-Object { $_.source -eq 'route_only_mirror' -and $_.route -eq '/rest/products/search' } | Sort-Object timestamp)
  if ($signedEvents.Count -ne 7 -or $routeEvents.Count -ne 9) {
    throw "Expected 7 signed inputs and 9 route mirrors; got $($signedEvents.Count) and $($routeEvents.Count)"
  }

  $expectedValues = @('Notebook', "O'Brien", "O''Brien", ('caf' + [char]0x00E9), 'C++ compiler', 'HTTP 204 API', ('A' * 200))
  $sha = [System.Security.Cryptography.SHA256]::Create()
  $expectedDigests = @()
  foreach ($value in $expectedValues) {
    $expectedDigests += [BitConverter]::ToString($sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($value))).Replace('-', '').ToLowerInvariant()
  }
  $sha.Dispose()
  foreach ($i in 0..6) {
    if ($signedEvents[$i].handoff_digest -ne $expectedDigests[$i]) { throw "Decoded app-input handoff mismatch at signed case $i" }
    if ([math]::Abs([double]$signedEvents[$i].comparison.old_frozen.threshold - 0.20708153611682614) -gt 1e-15 -or
        [math]::Abs([double]$signedEvents[$i].comparison.input_only.threshold - 0.5692707254805902) -gt 1e-15 -or
        $signedEvents[$i].comparison.input_only.model_fingerprint -ne '0f846003ef78f75fdf808ecbc5bf7f8c3c3065e51ca7526ddcb4dfe6e7d895a6') {
      throw 'A detector threshold or model artifact changed'
    }
  }
  if ([int]$signedEvents[6].comparison.input_only.input_value_bytes -ne 200) {
    throw 'App-truncated query did not reach the input-only scorer as 200 UTF-8 bytes'
  }

  $perCase = @()
  for ($i = 0; $i -lt 9; $i++) {
    $route = $routeEvents[$i]
    if ($i -lt 7) {
      $event = $signedEvents[$i]
      $old = [bool]$event.comparison.old_frozen.alert
      $new = [bool]$event.comparison.input_only.alert
      $either = [bool]$event.comparison.either.alert
      $scored = [bool]$event.comparison.input_only.scored
      $overlap = [string]$event.comparison.overlap
      $handoff = $true
    } else {
      $old = [bool]$route.comparison.old_frozen.alert
      $new = $null
      $either = [bool]$route.comparison.either.alert
      $scored = [bool]$route.comparison.input_only.scored
      $overlap = [string]$route.comparison.overlap
      $handoff = $false
      if (-not $route.comparison.either.missing_value_fallback) { throw 'Empty/missing input did not use old-model fallback' }
    }
    if ($either -ne ($old -or ($new -eq $true))) { throw "Combined decision mismatch at case $i" }
    $perCase += [ordered]@{
      case = $probe.cases[$i].case; http_status = [int]$probe.cases[$i].http_status
      old_alert = $old; input_only_scored = $scored; input_only_alert = $new
      either_alert = $either; overlap = $overlap; decoded_handoff_matches_expected = $handoff
    }
  }
  foreach ($value in $expectedValues) { if ($detectorText.Contains($value)) { throw 'Raw benign search text appeared in IDS output' } }

  $report = [ordered]@{
    status = 'PASS'
    scope = 'Parameterized-query benign regression and fixed-model IDS handoff; isolated monitor-only staging'
    source_revision = $sourceRevision
    app_image = $appImage; app_image_id = $appImageId; base_app_image_id = $appBaseImageId
    local_patch_id = "sqli-param-$patchId"
    search_module_sha256 = $searchHash
    detector_image = $detectorImage; detector_image_id = $detectorImageId
    frozen_model = 'v1-17914f353edfc958'; old_threshold = 0.20708153611682614
    input_only_fingerprint = '0f846003ef78f75fdf808ecbc5bf7f8c3c3065e51ca7526ddcb4dfe6e7d895a6'
    input_only_threshold = 0.5692707254805902
    truncated_app_input_chars = [int]$probe.cases[6].app_value_chars_after_limit
    truncated_input_only_value_bytes = [int]$signedEvents[6].comparison.input_only.input_value_bytes
    input_contract = [ordered]@{
      app_feature = 'decoded req.query.q after the app 200-JavaScript-code-unit limit'
      old_model_fields = @('method=GET', 'target=decoded q re-encoded as query target', 'body=empty')
      input_only_feature = 'decoded q value only, UTF-8 capped at 2048 bytes'
      metadata_only = @('app_id', 'environment', 'route', 'signal_profile', 'source_revision')
      excluded = @('parameter name', 'headers', 'credentials', 'cookies', 'response')
    }
    signed_input_events = $signedEvents.Count; route_only_events = $routeEvents.Count
    input_only_no_score_cases = 2
    benign_alert_counts = [ordered]@{
      old_frozen = @($perCase | Where-Object old_alert).Count
      input_only = @($perCase | Where-Object { $_.input_only_alert -eq $true }).Count
      either = @($perCase | Where-Object either_alert).Count
    }
    unique_alert_counts = [ordered]@{
      old_only = @($perCase | Where-Object overlap -eq 'old_only').Count
      new_only = @($perCase | Where-Object overlap -eq 'new_only').Count
      both = @($perCase | Where-Object overlap -eq 'both').Count
    }
    raw_search_values_in_ids_log = $false
    cases = $perCase
  }
  $probe | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $evidence 'parameterized-search-http-results.json')
} catch {
  $runError = $_
  $_ | Out-String | Set-Content -LiteralPath (Join-Path $evidence 'staging-error.log')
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
      $_ | Out-String | Set-Content -LiteralPath (Join-Path $evidence 'cleanup-error.log')
      if (-not $runError) { $runError = $_ }
    }
  }
  Remove-Item Env:PURPLE_TEAM_SOURCE_REVISION -ErrorAction SilentlyContinue
  Remove-Item Env:PURPLE_TEAM_APP_IMAGE -ErrorAction SilentlyContinue
  Remove-Item Env:PURPLE_TEAM_DETECTOR_IMAGE -ErrorAction SilentlyContinue
  Remove-Item Env:PURPLE_TEAM_APP_ID -ErrorAction SilentlyContinue
  Remove-Item Env:PURPLE_TEAM_ENVIRONMENT -ErrorAction SilentlyContinue
  Remove-Item Env:PURPLE_TEAM_APP_IMAGE_ID -ErrorAction SilentlyContinue
  Remove-Item Env:PURPLE_TEAM_EVENT_SECRET -ErrorAction SilentlyContinue
}
if ($runError) { throw $runError }
if (-not $report -or -not $cleanup) { throw 'Regression result or cleanup evidence is missing' }
$report.cleanup_verified = $cleanup
$report | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath (Join-Path $evidence 'parameterized-search-ids-comparison.json')
Write-Host 'PASS: all nine benign searches returned JSON 200, decoded and truncated input handoff matched, thresholds stayed fixed, no raw input logged, and staging was cleaned.'

