$ErrorActionPreference = 'Stop'
$repo = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..\..\..'))
$sourceRevision = '1f98d2496e17271a0b99e20f107ede94cb012397'
$appImage = 'purple-team/juice-shop-phase4-followup-tests:' + $sourceRevision
$scannerImage = 'clamav/clamav@sha256:e852c9a5cb14d39edb1b6ceb0eb7cd1dc220daa0418ac0261087c55d22c00a55'
$project = 'capstone-p5-clamav-20261120'
$evidence = Join-Path $PSScriptRoot 'phase5-upload-clamav-rerun'
New-Item -ItemType Directory -Path $evidence -Force | Out-Null
Set-Location $repo

$existing = docker ps -a --filter "label=com.docker.compose.project=$project" --format '{{.ID}}'
$existingNetworks = docker network ls --filter "label=com.docker.compose.project=$project" --format '{{.ID}}'
$existingVolumes = docker volume ls --filter "label=com.docker.compose.project=$project" --format '{{.Name}}'
if ($existing -or $existingNetworks -or $existingVolumes) { throw "Compose project already exists: $project" }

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
  '-f', 'lab/compose.checks.yaml',
  '-f', 'evidence/original-workflow/ten-category-phase-4/phase4-followup-proposal/phase4-clamav-compose.override.yaml'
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

function Wait-ClamAv {
  $app = (& docker @compose ps -q app).Trim()
  if (-not $app) { throw 'App container is missing for the ClamAV readiness check' }
  $probe = "const net=require('node:net');let data='';const s=net.createConnection({host:'clamav',port:3310});s.setTimeout(1000);s.on('connect',()=>s.write(Buffer.from([122,80,73,78,71,0])));s.on('data',d=>{data+=d.toString();if(data.includes('PONG')){s.end();process.exit(0)}});s.on('error',()=>process.exit(1));s.on('timeout',()=>process.exit(1));"
  for ($attempt = 0; $attempt -lt 90; $attempt++) {
    $previousPreference = $ErrorActionPreference
    try {
      $ErrorActionPreference = 'Continue'
      & docker exec $app node -e $probe 2>&1 | Out-Null
      $exitCode = $LASTEXITCODE
    }
    finally {
      $ErrorActionPreference = $previousPreference
    }
    if ($exitCode -eq 0) { return }
    Start-Sleep -Seconds 1
  }
  throw 'ClamAV did not answer PING from the app container'
}

$started = $false
try {
  $configRaw = Invoke-DockerLogged 'compose-config-review' ($compose + @('config', '--format', 'json'))
  $config = ($configRaw -join "`n") | ConvertFrom-Json
  $serviceNames = @($config.services.PSObject.Properties.Name)
  if ($serviceNames -contains 'gate' -or $config.services.proxy.ports -or
      $config.services.app.ports -or $config.services.clamav.ports -or
      $config.services.app.environment.NODE_ENV -ne 'production' -or
      $config.services.app.environment.CLAMAV_HOST -ne 'clamav' -or
      $config.services.clamav.image -ne $scannerImage) {
    throw 'ClamAV upload config lacks the pinned scanner or includes a gate/host-published port'
  }
  Invoke-DockerLogged 'compose-config' ($compose + @('config', '-q')) | Out-Null
  [ordered]@{
    gate_service = $false
    app_published_ports = if ($null -eq $config.services.app.ports) { 0 } else { @($config.services.app.ports).Count }
    proxy_published_ports = if ($null -eq $config.services.proxy.ports) { 0 } else { @($config.services.proxy.ports).Count }
    scanner_published_ports = if ($null -eq $config.services.clamav.ports) { 0 } else { @($config.services.clamav.ports).Count }
    app_mode = $config.services.app.environment.NODE_ENV
    scanner_image = $scannerImage
    source_revision = $sourceRevision
    app_image_id = $env:PURPLE_TEAM_APP_IMAGE_ID
  } | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $evidence 'compose-review.json')
  $config = $null
  $configRaw = $null

  Invoke-DockerLogged 'compose-up' ($compose + @('up', '-d', '--pull', 'never', '--no-build', 'app', 'proxy', 'detector', 'clamav')) | Out-Null
  $started = $true
  $detector = (& docker @compose ps -q detector).Trim()
  for ($attempt = 0; $attempt -lt 45; $attempt++) {
    if ((Get-DetectorHealth) -eq 'healthy') { break }
    Start-Sleep -Seconds 1
  }
  if ((Get-DetectorHealth) -ne 'healthy') { throw 'Detector did not become healthy' }
  Wait-ClamAv

  $fixture = (Join-Path $env:TEMP 'capstone-ten-category-phase4-juice-shop-20261119\test\files\validProfileImage.jpg').Replace('\', '/')
  $probe = (Join-Path $PSScriptRoot 'clamav-upload-e2e.py').Replace('\', '/')
  $fixtureMount = $fixture + ':/fixtures/validProfileImage.jpg:ro'
  $probeMount = $probe + ':/evidence/clamav-upload-e2e.py:ro'
  Invoke-DockerLogged 'clamav-upload-e2e' ($compose + @('run', '--pull', 'never', '--rm', '--no-deps', '-T', '--volume', $fixtureMount, '--volume', $probeMount, 'checks', 'python', '-B', '/evidence/clamav-upload-e2e.py')) | Out-Null

  $incidentLines = Invoke-DockerLogged 'trusted-upload-incidents-command' @('exec', $detector, 'python', '-B', '/protection/ids.py', 'list')
  $incidentText = $incidentLines -join "`n"
  $incidentText | Set-Content -LiteralPath (Join-Path $evidence 'trusted-upload-incidents.json')
  $incidents = ConvertFrom-Json -InputObject $incidentText
  $expected = @{
    'PT-UPLOAD-001' = @('unsafe_file_upload', '/rest/memories', 'memory.image_upload')
    'PT-UPLOAD-002' = @('unsafe_file_upload', '/profile/image/file', 'profile.image_file_upload')
  }
  foreach ($finding in $expected.Keys) {
    $records = @($incidents | Where-Object { $_.evidence.finding_id -eq $finding })
    if (-not $records) { throw "Missing trusted upload-policy denial event for $finding" }
    foreach ($record in $records) {
      $event = $record.evidence
      if ($event.source -ne 'trusted_app_event' -or $event.source_revision -ne $sourceRevision -or
          $event.route -ne $expected[$finding][1] -or $event.operation -ne $expected[$finding][2] -or
          $expected[$finding][0] -notin $event.categories -or $event.gate_mode -ne 'ids') {
        throw "Upload-policy denial attestation mismatch for $finding"
      }
    }
  }
  'Both invalid-upload route denials produced trusted, revision-bound IDS events.' |
    Set-Content -LiteralPath (Join-Path $evidence 'trusted-upload-attestation.txt')
}
finally {
  if ($started) {
    Invoke-DockerLogged 'compose-down' ($compose + @('down', '--volumes', '--remove-orphans')) | Out-Null
    $leftContainers = docker ps -a --filter "label=com.docker.compose.project=$project" --format '{{.ID}}'
    $leftNetworks = docker network ls --filter "label=com.docker.compose.project=$project" --format '{{.ID}}'
    $leftVolumes = docker volume ls --filter "label=com.docker.compose.project=$project" --format '{{.Name}}'
    if ($leftContainers -or $leftNetworks -or $leftVolumes) { throw 'ClamAV upload project cleanup left resources' }
    'project_containers=0; project_networks=0; project_volumes=0' |
      Set-Content -LiteralPath (Join-Path $evidence 'cleanup-check.txt')
  }
  Remove-Item Env:PURPLE_TEAM_EVENT_SECRET, Env:PURPLE_TEAM_SOURCE_REVISION,
    Env:PURPLE_TEAM_APP_IMAGE, Env:PURPLE_TEAM_APP_IMAGE_ID,
    Env:PURPLE_TEAM_APP_ID, Env:PURPLE_TEAM_ENVIRONMENT -ErrorAction SilentlyContinue
}
Write-Output 'Real local ClamAV upload path verified; project cleaned up.'
