$ErrorActionPreference = 'Stop'
$repo = 'C:\Users\Thiago Micki\School\Capstone'
$evidence = Join-Path $repo 'evidence\original-workflow\ten-category-phase-5\phase5-sqli-ids-staging-20261121'
$project = 'capstone-p5-sqli-inert-20261121'
$sourceRevision = '57ffbd0982e2f8d7583bccbbe690446b1d2c911c'
$appImage = 'purple-team/juice-shop-phase5-sqli-xss:' + $sourceRevision
$detectorImage = 'purple-team/offline-ids-phase5-score-input:244fafd667a43063be9a981ea3bfb7aa1a973a68'
$started = $false
$runError = $null
$probe = $null
$alert = $null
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
  '-f', 'evidence/original-workflow/ten-category-phase-5/phase5-sqli-ids-staging-20261121/stub-compose-overlay.yaml'
)

function Invoke-ComposeLogged {
  param([string] $Name, [string[]] $Arguments)
  $log = Join-Path $evidence ("inert-" + $Name + '.log')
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
    throw 'Inert-check config has a gate or host-published app/proxy port'
  }
  if ($config.services.app.image -ne $appImage -or $config.services.detector.image -ne $detectorImage) {
    throw 'Compose resolved an unexpected local image'
  }
  if ($config.services.detector.command -join ' ' -ne 'serve-inert') { throw 'IDS test double is not enabled' }
  if (-not $config.networks.edge.internal) { throw 'Staging edge network is not internal' }
  @(
    "project=$project",
    "app_image=$appImage",
    "app_image_id=$env:PURPLE_TEAM_APP_IMAGE_ID",
    "source_revision=$sourceRevision",
    "detector_image=$detectorImage",
    "detector_image_id=$detectorImageId",
    'detector_mode=serve-inert; forced positive on allowlisted route',
    'gate_service=none',
    'app_host_ports=none',
    'proxy_host_ports=none',
    'edge_network_internal=true',
    'pull_policy=never; build=disabled'
  ) | Set-Content -LiteralPath (Join-Path $evidence 'inert-config-review.txt')
  $null = Invoke-ComposeLogged 'config' @('config', '-q')

  $started = $true
  $null = Invoke-ComposeLogged 'up' @('up', '-d', '--no-build', '--pull', 'never', 'app', 'proxy', 'detector')
  $container = (& docker @composePrefix ps -q detector).Trim()
  if (-not $container) { throw 'Inert IDS container is missing' }
  $healthy = $false
  for ($attempt = 0; $attempt -lt 60; $attempt++) {
    if ((docker inspect --format '{{.State.Health.Status}}' $container 2>$null) -eq 'healthy') { $healthy = $true; break }
    Start-Sleep -Seconds 1
  }
  if (-not $healthy) { throw 'Inert IDS did not become healthy' }

  $probeOutput = Invoke-ComposeLogged 'probe' @('run', '-T', '--rm', '--no-deps', '--pull', 'never', 'checks')
  $probeLine = $probeOutput | Where-Object { $_ -match '"case"\s*:' } | Select-Object -Last 1
  if (-not $probeLine) { throw 'Inert probe did not emit its result' }
  $probe = ($probeLine | ConvertFrom-Json)
  if ($probe.case -ne 'ordinary_search_with_inert_detector' -or [int]$probe.http_status -ne 200) {
    throw 'Ordinary Juice Shop request failed through inert IDS'
  }

  $detectorOutput = & docker @composePrefix logs --no-color detector 2>&1
  if ($LASTEXITCODE -ne 0) { throw 'Could not read inert IDS output' }
  $detectorText = @($detectorOutput | ForEach-Object { $_.ToString() }) -join [Environment]::NewLine
  $records = @()
  foreach ($line in ($detectorText -split [Environment]::NewLine)) {
    $match = [regex]::Match($line, '\{.*\}')
    if (-not $match.Success) { continue }
    try { $records += ,($match.Value | ConvertFrom-Json) } catch {}
  }
  $alerts = @($records | Where-Object {
    $_.event -eq 'detector_alert' -and $_.route -eq '/rest/products/search' -and
    $_.source -eq 'inert_test' -and $_.disposition -eq 'monitor_only' -and
    @($_.categories) -contains 'sqli'
  })
  if ($alerts.Count -ne 1) { throw "Expected one redacted SQLi IDS alert, observed $($alerts.Count)" }
  if ($detectorText.Contains('Notebook')) { throw 'Raw benign search input appeared in IDS output' }
  $alert = $alerts[0]
  [ordered]@{
    status = 'PASS'
    scope = 'SQLi-only isolated IDS output delivery via existing inert test double; no blocking'
    source_revision = $sourceRevision
    app_image = $appImage
    app_image_id = $env:PURPLE_TEAM_APP_IMAGE_ID
    detector_image = $detectorImage
    detector_image_id = $detectorImageId
    detector_mode = 'serve-inert; forced positive decision on allowlisted search route'
    ordinary_request = [ordered]@{ status = [int]$probe.http_status; response_bytes = [int]$probe.response_bytes }
    alert = [ordered]@{
      event = $alert.event
      route = $alert.route
      categories = @($alert.categories)
      source = $alert.source
      disposition = $alert.disposition
      enforcement_outcome = $alert.enforcement_outcome
      finding_id = $alert.finding_id
      raw_search_input_logged = $false
    }
    gate_service = 'none'
    host_ports = 'none'
  } | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $evidence 'juice-shop-inert-alert-check.json')
} catch {
  $runError = $_
  $_ | Out-String | Set-Content -LiteralPath (Join-Path $evidence 'inert-error.log')
} finally {
  if ($started) {
    try {
      $null = Invoke-ComposeLogged 'down' @('down', '--volumes', '--remove-orphans')
      $remainingContainers = docker ps -a --filter "label=com.docker.compose.project=$project" --format '{{.ID}}'
      $remainingNetworks = docker network ls --filter "label=com.docker.compose.project=$project" --format '{{.ID}}'
      $remainingVolumes = docker volume ls --filter "label=com.docker.compose.project=$project" --format '{{.Name}}'
      if ($remainingContainers -or $remainingNetworks -or $remainingVolumes) { throw 'Inert staging resources remain after cleanup' }
      $cleanup = $true
    } catch {
      $_ | Out-String | Set-Content -LiteralPath (Join-Path $evidence 'inert-cleanup-error.log')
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
if (-not $alert -or -not $cleanup) { throw 'Inert alert result or cleanup verification is missing' }
$reportPath = Join-Path $evidence 'juice-shop-inert-alert-check.json'
$report = Get-Content -Raw -LiteralPath $reportPath | ConvertFrom-Json
$report | Add-Member -NotePropertyName cleanup_verified -NotePropertyValue $cleanup
$report | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $reportPath
Write-Host 'PASS: normal Juice Shop request returned 200, stubbed SQLi alert reached IDS output, no gate, staging cleaned.'
