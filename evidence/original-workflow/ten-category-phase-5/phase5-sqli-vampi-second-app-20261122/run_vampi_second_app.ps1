$ErrorActionPreference = 'Stop'

$stage = Split-Path -Parent $MyInvocation.MyCommand.Path
$repoRoot = (Resolve-Path -LiteralPath (Join-Path $stage '..\..\..\..')).Path
$vampiCheckout = Join-Path $env:TEMP 'phase5-vampi-f16052dce83f05847133ec98f01c5193a41de7d8'
$vampiTag = 'purple-team/vampi-sqli-safe:f16052dce83f'
$detectorTag = 'purple-team/offline-ids-phase5-score-input:244fafd667a43063be9a981ea3bfb7aa1a973a68'
$project = 'capstone-p5-sqli-vampi-second-app'
$compose = Join-Path $stage 'compose.yaml'
$fixture = Join-Path $env:TEMP ('capstone-p5-vampi-positive-' + [guid]::NewGuid().ToString('N') + '.json')
$composeStarted = $false
$cleaned = $false

if ((git -C $vampiCheckout rev-parse HEAD).Trim() -ne 'f16052dce83f05847133ec98f01c5193a41de7d8') {
  throw 'Pinned VAmPI checkout revision mismatch'
}
$env:P5_VAMPI_IMAGE = $vampiTag
$env:P5_STAGE_DIR = $stage.Replace('\', '/')
$env:P5_REPO_ROOT = $repoRoot.Replace('\', '/')
$env:P5_FIXTURE_PATH = $fixture.Replace('\', '/')
$secretBytes = New-Object byte[] 32
$rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
$rng.GetBytes($secretBytes)
$rng.Dispose()
$env:P5_EVENT_SECRET = [Convert]::ToBase64String($secretBytes)

try {
  & python -B (Join-Path $stage 'prepare_positive_fixture.py') $fixture
  if ($LASTEXITCODE -ne 0) { throw 'Approved offline fixture preparation failed' }

  $buildPreference = $ErrorActionPreference
  $ErrorActionPreference = 'Continue'
  & docker build --pull=false --progress=plain --tag $vampiTag --file (Join-Path $vampiCheckout 'Dockerfile') $vampiCheckout 2>&1 |
    Tee-Object -FilePath (Join-Path $stage 'vampi-image-build.log')
  $buildExit = $LASTEXITCODE
  $ErrorActionPreference = $buildPreference
  if ($buildExit -ne 0) { throw 'Pinned VAmPI image build failed' }

  & docker compose --project-name $project --file $compose config --quiet
  if ($LASTEXITCODE -ne 0) { throw 'Isolated Compose configuration is invalid' }

  $composeStarted = $true
  $composePreference = $ErrorActionPreference
  $ErrorActionPreference = 'Continue'
  & docker compose --project-name $project --file $compose up -d vampi detector
  $upExit = $LASTEXITCODE
  $ErrorActionPreference = $composePreference
  if ($upExit -ne 0) { throw 'Isolated VAmPI/IDS startup failed' }

  $networkIds = @(& docker network ls -q --filter "label=com.docker.compose.project=$project")
  if ($networkIds.Count -ne 2) { throw "Expected two app/IDS networks before the proxy run; found $($networkIds.Count)" }
  foreach ($networkId in $networkIds) {
    $network = (& docker network inspect $networkId | ConvertFrom-Json)[0]
    if (-not $network.Internal) { throw "Network $($network.Name) is not internal" }
  }
  $containerIds = @(& docker compose --project-name $project --file $compose ps -q vampi detector)
  if ($containerIds.Count -ne 2) { throw 'Expected the VAmPI and IDS containers to be running' }
  foreach ($containerId in $containerIds) {
    $container = (& docker inspect $containerId | ConvertFrom-Json)[0]
    if ($container.HostConfig.PortBindings -and $container.HostConfig.PortBindings.Count -gt 0) {
      throw "Container $($container.Name) has a published port"
    }
  }

  $composePreference = $ErrorActionPreference
  $ErrorActionPreference = 'Continue'
  & docker compose --project-name $project --file $compose run --rm --no-deps proxy
  $proxyExit = $LASTEXITCODE
  $ErrorActionPreference = $composePreference
  if ($proxyExit -ne 0) { throw 'VAmPI benign handoff or IDS alert verification failed' }

  $networkIds = @(& docker network ls -q --filter "label=com.docker.compose.project=$project")
  if ($networkIds.Count -ne 3) { throw "Expected three isolated networks after the proxy run; found $($networkIds.Count)" }
  foreach ($networkId in $networkIds) {
    $network = (& docker network inspect $networkId | ConvertFrom-Json)[0]
    if (-not $network.Internal) { throw "Network $($network.Name) is not internal" }
  }

  & python -B (Join-Path $stage 'score_second_app_offline.py')
  if ($LASTEXITCODE -ne 0) { throw 'Offline frozen-model comparison failed' }

  $appId = (& docker image inspect $vampiTag --format '{{.Id}}').Trim()
  $detectorId = (& docker image inspect $detectorTag --format '{{.Id}}').Trim()
  $appDockerfileHash = (Get-FileHash -LiteralPath (Join-Path $vampiCheckout 'Dockerfile') -Algorithm SHA256).Hash.ToLowerInvariant()
  $licenseHash = (Get-FileHash -LiteralPath (Join-Path $vampiCheckout 'LICENSE') -Algorithm SHA256).Hash.ToLowerInvariant()
  $identity = [ordered]@{
    status = 'PASS'
    app_source_revision = 'f16052dce83f05847133ec98f01c5193a41de7d8'
    app_license = 'MIT'
    app_license_sha256 = $licenseHash
    app_dockerfile_sha256 = $appDockerfileHash
    app_image_tag = $vampiTag
    app_image_id = $appId
    app_configuration = 'vulnerable=0; debug=False; no host ports; internal networks'
    detector_image_tag = $detectorTag
    detector_image_id = $detectorId
    old_model_version = 'v1-17914f353edfc958'
    old_threshold = 0.20708153611682614
    old_model_sha256 = '05a49b0bf0c70fa289b976010aa61b1c9ddf0902eb485c852f37dd229f5c2828'
    old_vectorizer_sha256 = 'bd9ec5824b779b263e4b6ac17891ef64e9b43a86063abc1c04a8fffe145180cd'
    superviz_fingerprint = 'b6a234a6bab4b2b10c99a1f814a91e92e014c594eec6a2d24bece5c497421804'
    superviz_threshold = 0.35786529154200997
    superviz_model_sha256 = 'e8f8e610ae56f9d9169b1a8bff582ec9c22bf27738e0659408a3716839d76f76'
    superviz_vectorizer_sha256 = 'daf8b2330557e9ca4feb28a340417626bc4c9394f0b4474891ec28c7fce184cb'
    networks_internal = $true
    published_ports = $false
    evidence = @('vampi-staging-report.json', 'offline-comparison.json')
  }

  $composePreference = $ErrorActionPreference
  $ErrorActionPreference = 'Continue'
  & docker compose --project-name $project --file $compose down --volumes --remove-orphans
  $downExit = $LASTEXITCODE
  $ErrorActionPreference = $composePreference
  if ($downExit -ne 0) { throw 'Isolated Compose cleanup failed' }
  $composeStarted = $false
  $remainingContainers = @(& docker ps -aq --filter "label=com.docker.compose.project=$project")
  $remainingNetworks = @(& docker network ls -q --filter "label=com.docker.compose.project=$project")
  $remainingVolumes = @(& docker volume ls -q --filter "label=com.docker.compose.project=$project")
  if ($remainingContainers.Count -or $remainingNetworks.Count -or $remainingVolumes.Count) {
    throw 'Isolated staging cleanup left Docker resources behind'
  }
  $identity.cleanup_verified = $true
  $identity.source_and_adapter_hashes = [ordered]@{
    ids_compare_vampi = (Get-FileHash -LiteralPath (Join-Path $stage 'ids_compare_vampi.py') -Algorithm SHA256).Hash.ToLowerInvariant()
    vampi_proxy = (Get-FileHash -LiteralPath (Join-Path $stage 'vampi_proxy.py') -Algorithm SHA256).Hash.ToLowerInvariant()
    compose = (Get-FileHash -LiteralPath $compose -Algorithm SHA256).Hash.ToLowerInvariant()
    offline_comparison = (Get-FileHash -LiteralPath (Join-Path $stage 'offline-comparison.json') -Algorithm SHA256).Hash.ToLowerInvariant()
    staging_report = (Get-FileHash -LiteralPath (Join-Path $stage 'vampi-staging-report.json') -Algorithm SHA256).Hash.ToLowerInvariant()
  }
  $identity | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $stage 'staging-identity.json') -Encoding utf8
  $cleaned = $true
  Write-Host 'PASS: VAmPI second-app staging, frozen model checks, offline comparison, and cleanup.'
}
finally {
  if ($composeStarted) {
    $cleanupPreference = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    & docker compose --project-name $project --file $compose down --volumes --remove-orphans 2>&1 |
      Tee-Object -FilePath (Join-Path $stage 'compose-down.log')
    $ErrorActionPreference = $cleanupPreference
  }
  if (Test-Path -LiteralPath $fixture) { Remove-Item -LiteralPath $fixture -Force }
  Remove-Item Env:P5_EVENT_SECRET -ErrorAction SilentlyContinue
  Remove-Item Env:P5_FIXTURE_PATH -ErrorAction SilentlyContinue
  Remove-Item Env:P5_STAGE_DIR -ErrorAction SilentlyContinue
  Remove-Item Env:P5_REPO_ROOT -ErrorAction SilentlyContinue
  Remove-Item Env:P5_VAMPI_IMAGE -ErrorAction SilentlyContinue
}
