$ErrorActionPreference = 'Stop'
$repo = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..\..\..\..'))
$sourceRevision = '57ffbd0982e2f8d7583bccbbe690446b1d2c911c'
$appImage = 'purple-team/juice-shop-phase5-sqli-xss:' + $sourceRevision
$detectorImage = 'purple-team/offline-ids-phase5-observe:e96c73b86ba0'
$scannerImage = 'clamav/clamav@sha256:e852c9a5cb14d39edb1b6ceb0eb7cd1dc220daa0418ac0261087c55d22c00a55'
$project = 'capstone-p5-owner-upload-20261120'
$evidence = $PSScriptRoot
New-Item -ItemType Directory -Path $evidence -Force | Out-Null
Set-Location $repo

$existing = docker ps -a --filter "label=com.docker.compose.project=$project" --format '{{.ID}}'
$existingNetworks = docker network ls --filter "label=com.docker.compose.project=$project" --format '{{.ID}}'
$existingVolumes = docker volume ls --filter "label=com.docker.compose.project=$project" --format '{{.Name}}'
if ($existing -or $existingNetworks -or $existingVolumes) { throw "Compose project already exists: $project" }

$env:PURPLE_TEAM_SOURCE_REVISION = $sourceRevision
$env:PURPLE_TEAM_APP_IMAGE = $appImage
$env:PURPLE_TEAM_APP_IMAGE_ID = (docker image inspect --format '{{.Id}}' $appImage).Trim()
$env:PURPLE_TEAM_DETECTOR_IMAGE = $detectorImage
$env:PURPLE_TEAM_DETECTOR_IMAGE_ID = (docker image inspect --format '{{.Id}}' $detectorImage).Trim()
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
  '-f', 'evidence/original-workflow/ten-category-phase-5/phase5-applied-rerun-20261120/phase5-runtime-compose-overlay.yaml',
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
  if ($serviceNames -contains 'gate' -or $config.services.app.image -ne $appImage -or
      $config.services.proxy.ports -or
      $config.services.app.ports -or $config.services.clamav.ports -or
      $config.services.detector.image -ne $detectorImage -or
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
    detector_image = $detectorImage
    detector_image_id = $env:PURPLE_TEAM_DETECTOR_IMAGE_ID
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

  $app = (& docker @compose ps -q app).Trim()
  $uploadPath = '/juice-shop/frontend/dist/frontend/assets/public/images/uploads'
  $snapshotProbe = "const fs=require('node:fs');const crypto=require('node:crypto');const p='$uploadPath';console.log(JSON.stringify(fs.readdirSync(p).sort().map(n=>{const b=fs.readFileSync(p+'/'+n);return {name:n,size:b.length,sha256:crypto.createHash('sha256').update(b).digest('hex')}})))"
  $beforeRaw = & docker exec $app node -e $snapshotProbe
  if ($LASTEXITCODE -ne 0) { throw 'Could not snapshot upload directory before route checks' }
  $beforeRaw | Set-Content -LiteralPath (Join-Path $evidence 'upload-files-before.json')
  $beforeFiles = ConvertFrom-Json -InputObject ($beforeRaw -join "`n")

  $fixture = 'C:/p5s20261120/js/test/files/validProfileImage.jpg'
  $probe = (Join-Path $PSScriptRoot 'clamav-upload-e2e.py').Replace('\', '/')
  $fixtureMount = $fixture + ':/fixtures/validProfileImage.jpg:ro'
  $probeMount = $probe + ':/evidence/clamav-upload-e2e.py:ro'
  Invoke-DockerLogged 'clamav-upload-e2e' ($compose + @('run', '--pull', 'never', '--rm', '--no-deps', '-T', '--volume', $fixtureMount, '--volume', $probeMount, 'checks', 'python', '-B', '/evidence/clamav-upload-e2e.py')) | Out-Null

  $afterRaw = & docker exec $app node -e $snapshotProbe
  if ($LASTEXITCODE -ne 0) { throw 'Could not snapshot upload directory after route checks' }
  $afterRaw | Set-Content -LiteralPath (Join-Path $evidence 'upload-files-after.json')
  $afterFiles = ConvertFrom-Json -InputObject ($afterRaw -join "`n")
  $beforeNames = @($beforeFiles | ForEach-Object { $_.name })
  $afterNames = @($afterFiles | ForEach-Object { $_.name })
  $addedFiles = @($afterFiles | Where-Object { $_.name -notin $beforeNames })
  $removedFiles = @($beforeFiles | Where-Object { $_.name -notin $afterNames })
  if ($addedFiles.Count -ne 2 -or $removedFiles.Count -ne 0) {
    throw "Expected exactly two clean accepted upload files and no removals; got added=$($addedFiles.Count), removed=$($removedFiles.Count)"
  }
  $addedFiles | ConvertTo-Json -Depth 3 | Set-Content -LiteralPath (Join-Path $evidence 'upload-accepted-file-delta.json')
  'Exactly two new upload files exist after two clean accepts and two policy rejections.' |
    Set-Content -LiteralPath (Join-Path $evidence 'upload-file-delta-attestation.txt')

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
    Env:PURPLE_TEAM_DETECTOR_IMAGE, Env:PURPLE_TEAM_DETECTOR_IMAGE_ID,
    Env:PURPLE_TEAM_APP_ID, Env:PURPLE_TEAM_ENVIRONMENT -ErrorAction SilentlyContinue
}
Write-Output 'Real local ClamAV upload path verified; project cleaned up.'
