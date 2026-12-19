$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..\..\..')).Path
$evidence = $PSScriptRoot
$project = 'capstone-p5-xss-benign-input-20261123'
$revision = '57ffbd0982e2f8d7583bccbbe690446b1d2c911c'
$appImage = "purple-team/juice-shop-phase5-sqli-xss:$revision"
$detectorImage = 'purple-team/offline-ids-phase5-score-input:244fafd667a43063be9a981ea3bfb7aa1a973a68'
Set-Location $repo
$env:PURPLE_TEAM_SOURCE_REVISION = $revision
$env:PURPLE_TEAM_APP_IMAGE = $appImage
$env:PURPLE_TEAM_DETECTOR_IMAGE = $detectorImage
$env:PURPLE_TEAM_APP_ID = 'capstone-juice-shop'
$env:PURPLE_TEAM_ENVIRONMENT = 'isolated-lab'
$secret = [byte[]]::new(32)
$rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
$rng.GetBytes($secret)
$env:PURPLE_TEAM_EVENT_SECRET = [BitConverter]::ToString($secret).Replace('-', '').ToLowerInvariant()
[Array]::Clear($secret, 0, $secret.Length)
$rng.Dispose()
$appImageId = (& docker image inspect --format '{{.Id}}' $appImage).Trim()
$detectorImageId = (& docker image inspect --format '{{.Id}}' $detectorImage).Trim()
$env:PURPLE_TEAM_APP_IMAGE_ID = $appImageId
$compose = @(
  'compose', '--project-name', $project,
  '-f', 'lab/compose.yaml',
  '-f', 'lab/compose.ids.yaml',
  '-f', 'lab/compose.phase4.yaml',
  '-f', 'lab/compose.isolated.yaml',
  '-f', 'lab/compose.checks.yaml',
  '-f', 'evidence/original-workflow/ten-category-phase-5/phase5-applied-rerun-20261120/phase5-runtime-compose-overlay.yaml'
)
$started = $false
try {
  $existing = docker ps -a --filter "label=com.docker.compose.project=$project" --format '{{.ID}}'
  if ($existing) { throw 'Input staging project already exists; refusing to reuse it' }
  $config = (& docker @compose config --format json | ConvertFrom-Json)
  if ($LASTEXITCODE -ne 0 -or $config.services.gate -or $config.services.app.ports -or
      $config.services.proxy.ports -or $config.services.app.image -ne $appImage -or
      $config.services.detector.image -ne $detectorImage) {
    throw 'Isolated input-path stack contract failed'
  }
  if (-not $config.networks.'app-events'.internal) {
    throw 'The app-to-detector network is not internal'
  }
  & docker @compose config --quiet
  if ($LASTEXITCODE -ne 0) { throw 'Compose config validation failed' }
  & docker @compose up -d --no-build --pull never app detector
  if ($LASTEXITCODE -ne 0) { throw 'Compose startup failed' }
  $started = $true
  $detector = (& docker @compose ps -q detector).Trim()
  $app = (& docker @compose ps -q app).Trim()
  for ($i = 0; $i -lt 60 -and (docker inspect --format '{{.State.Health.Status}}' $detector) -ne 'healthy'; $i++) {
    Start-Sleep -Seconds 1
  }
  if ((docker inspect --format '{{.State.Health.Status}}' $detector) -ne 'healthy') {
    throw 'Detector did not become healthy'
  }
  docker cp (Join-Path $evidence 'phase5-xss-benign-input-probe.cjs') "${app}:/tmp/phase5-xss-benign-input-probe.cjs" | Out-Null
  if ($LASTEXITCODE -ne 0) { throw 'Could not copy the benign probe' }
  & docker @compose exec -T app node /tmp/phase5-xss-benign-input-probe.cjs 2>&1 |
    Set-Content -Encoding utf8 (Join-Path $evidence 'xss-benign-staging-probe.log')
  if ($LASTEXITCODE -ne 0) { throw 'Benign socket input probe failed' }
  & docker @compose logs --no-color detector 2>&1 |
    Set-Content -Encoding utf8 (Join-Path $evidence 'xss-benign-staging-detector.log')
  & docker @compose logs --no-color app 2>&1 |
    Set-Content -Encoding utf8 (Join-Path $evidence 'xss-benign-staging-app.log')
  $report = [ordered]@{
    verdict = 'PASS_INPUT_HANDOFF_STAGING'
    project = $project
    app_revision = $revision
    app_image_id = $appImageId
    detector_image_id = $detectorImageId
    gate_service = $false
    host_ports = $false
    build_or_pull = $false
    app_events_network_internal = $true
    probe_cases = @('plain', 'apostrophe', 'unicode', 'technical', 'empty', 'missing', 'at_target_limit', 'over_target_limit')
    expected_scored_cases = 6
    expected_no_event_cases = @('missing', 'over_target_limit')
    target_limit_utf8_bytes = 2048
    raw_values_logged = $false
  }
  $report | ConvertTo-Json -Depth 5 | Set-Content -Encoding utf8 (Join-Path $evidence 'xss-benign-staging-image-attestation.json')
} catch {
  $_ | Out-String | Set-Content -Encoding utf8 (Join-Path $evidence 'xss-benign-staging-error.log')
  throw
} finally {
  if ($started) {
    & docker @compose down --volumes --remove-orphans 2>&1 |
      Set-Content -Encoding utf8 (Join-Path $evidence 'xss-benign-staging-down.log')
  }
  Remove-Item Env:PURPLE_TEAM_SOURCE_REVISION,Env:PURPLE_TEAM_APP_IMAGE,Env:PURPLE_TEAM_DETECTOR_IMAGE,
    Env:PURPLE_TEAM_APP_ID,Env:PURPLE_TEAM_ENVIRONMENT,Env:PURPLE_TEAM_EVENT_SECRET,
    Env:PURPLE_TEAM_APP_IMAGE_ID -ErrorAction SilentlyContinue
}
Get-Content (Join-Path $evidence 'xss-benign-staging-probe.log')
Get-Content (Join-Path $evidence 'xss-benign-staging-image-attestation.json')
