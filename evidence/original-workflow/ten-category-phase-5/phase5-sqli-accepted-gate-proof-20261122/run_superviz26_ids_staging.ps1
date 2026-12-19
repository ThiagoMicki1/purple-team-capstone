$ErrorActionPreference = 'Stop'
$repo = 'C:\Users\Thiago Micki\School\Capstone'
$evidence = Join-Path $repo 'evidence\original-workflow\ten-category-phase-5\phase5-sqli-accepted-gate-proof-20261122'
$project = 'capstone-p5-sqli-accepted-gate-proof-20261122'
$baseRevision = '57ffbd0982e2f8d7583bccbbe690446b1d2c911c'
$detectorImage = 'purple-team/offline-ids-phase5-score-input:244fafd667a43063be9a981ea3bfb7aa1a973a68'
$expectedSearchHash = 'ab63d9bf0122683b9ecdf70b53e937b81e31716474b99175820d02b40c15478c'
$started = $false
$cleanup = $false
$runError = $null
$report = $null
$fixturePath = $null
$positiveIncident = $null
Set-Location $repo

$searchPath = Join-Path $repo 'evidence\original-workflow\ten-category-phase-5\phase5-sqli-recovery-20261121\app\build\routes\search.js'
$searchHash = (Get-FileHash -LiteralPath $searchPath -Algorithm SHA256).Hash.ToLowerInvariant()
if ($searchHash -ne $expectedSearchHash) { throw 'Patched search module hash changed' }
$patchId = $searchHash.Substring(0, 12)
$sourceRevision = $baseRevision
$appImage = "purple-team/juice-shop-phase5-sqli-parameterized-search:$patchId"
$appImageId = (& docker image inspect --format '{{.Id}}' $appImage).Trim()
$detectorImageId = (& docker image inspect --format '{{.Id}}' $detectorImage).Trim()
if (-not $appImageId -or -not $detectorImageId) { throw 'Built app or local detector image is missing' }
if ($appImageId -ne 'sha256:e17045a4da7f5aea32e13d3671440e4f9ed966a27b6566273913e213ba0203b2' -or
    $detectorImageId -ne 'sha256:e0537cf92a25197c96456f4c6ffee0579889ed3ac67de670fd10dd544dffce83') {
  throw 'A staging image differs from the previously verified local image'
}

$env:PURPLE_TEAM_SOURCE_REVISION = $sourceRevision
$env:PURPLE_TEAM_APP_IMAGE = $appImage
$env:PURPLE_TEAM_DETECTOR_IMAGE = $detectorImage
$env:PURPLE_TEAM_APP_ID = 'capstone-juice-shop'
$env:PURPLE_TEAM_ENVIRONMENT = 'isolated-lab'
$env:PURPLE_TEAM_APP_IMAGE_ID = $appImageId
$packageContract = Get-Content -Raw -LiteralPath (Join-Path $evidence 'candidate-package-v1\contract.json') | ConvertFrom-Json
$packageModelHash = (Get-FileHash -LiteralPath (Join-Path $evidence 'candidate-package-v1\model.joblib') -Algorithm SHA256).Hash.ToLowerInvariant()
$packageVectorizerHash = (Get-FileHash -LiteralPath (Join-Path $evidence 'candidate-package-v1\vectorizer.joblib') -Algorithm SHA256).Hash.ToLowerInvariant()
$packageContractHash = (Get-FileHash -LiteralPath (Join-Path $evidence 'candidate-package-v1\contract.json') -Algorithm SHA256).Hash.ToLowerInvariant()
if ($packageContract.model_fingerprint -ne 'b6a234a6bab4b2b10c99a1f814a91e92e014c594eec6a2d24bece5c497421804' -or
    [double]$packageContract.threshold -ne 0.35786529154200997 -or
    $packageContract.model_sha256 -ne $packageModelHash -or $packageContract.vectorizer_sha256 -ne $packageVectorizerHash) {
  throw 'Candidate package contract or artifact hash mismatch'
}
  $development = Get-Content -Raw -LiteralPath (Join-Path $evidence 'rebuild-v2\superviz26-development-comparison.json') | ConvertFrom-Json
$fixtureProof = $development.staging_fixture
$fixturePath = [string]$fixtureProof.temporary_path
if ([IO.Path]::GetFileName($fixturePath) -ne 'capstone-superviz26-sqli-monitor-fixture-20261121-v2.json' -or
    -not (Test-Path -LiteralPath $fixturePath)) { throw 'Approved temporary offline fixture is missing or outside the expected name' }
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
  '-f', 'evidence/original-workflow/ten-category-phase-5/phase5-sqli-accepted-gate-proof-20261122/comparison-compose-overlay.yaml',
  '-f', 'evidence/original-workflow/ten-category-phase-5/phase5-sqli-parameterized-search-20261121/compose-overlay.yaml'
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

  $fixtureValue = [string](Get-Content -Raw -LiteralPath $fixturePath | ConvertFrom-Json).value
  $sha = [System.Security.Cryptography.SHA256]::Create()
  $fixtureDigest = [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($fixtureValue))).Replace('-', '').ToLowerInvariant()
  $sha.Dispose()
  if ($fixtureDigest -ne $fixtureProof.value_sha256 -or -not $fixtureProof.candidate_decision -or
      $fixtureProof.old_frozen_decision -or [double]$fixtureProof.candidate_score -lt [double]$fixtureProof.candidate_threshold -or
      [double]$fixtureProof.candidate_threshold -ne 0.35786529154200997) {
    throw 'Offline fixture did not match the frozen Superviz model decision and threshold'
  }
  "Command: docker cp <approved offline fixture> ${detector}:/tmp/p5-sqli-fixture.json" |
    Set-Content -LiteralPath (Join-Path $evidence 'fixture-transfer.log')
  $copyResult = & docker cp $fixturePath "${detector}:/tmp/p5-sqli-fixture.json" 2>&1
  if ($LASTEXITCODE -ne 0) { throw 'Could not stage the offline fixture inside the isolated detector container' }
  @($copyResult | ForEach-Object { $_.ToString() }) | Add-Content -LiteralPath (Join-Path $evidence 'fixture-transfer.log')
  $scoreOutput = Invoke-ComposeLogged 'score-offline-fixture' @('exec', '-T', 'detector', 'python', '-B',
    '/staging/score_offline_fixture.py', '/tmp/p5-sqli-fixture.json')
  $scoreLine = $scoreOutput | Where-Object { $_ -match '"correlation_id"\s*:' } | Select-Object -Last 1
  if (-not $scoreLine) { throw 'Offline scorer did not emit a redacted result summary' }
  $scoreProof = $scoreLine | ConvertFrom-Json
  if ($scoreProof.status -ne 'PASS' -or $scoreProof.fixture_sha256 -ne $fixtureProof.value_sha256 -or
      [int]$scoreProof.fixture_bytes -ne [int]$fixtureProof.value_bytes -or [int]$scoreProof.target_bytes -gt 2048) {
    throw 'Offline scorer input differs from the approved fixture manifest'
  }
  $incidentOutput = Invoke-ComposeLogged 'verify-positive-incident' @('exec', '-T', 'detector', 'python', '-B',
    '/staging/verify_candidate_incident.py', [string]$scoreProof.correlation_id, '/tmp/p5-sqli-fixture.json')
  $incidentLine = $incidentOutput | Where-Object { $_ -match '"incident_id"\s*:' } | Select-Object -Last 1
  if (-not $incidentLine) { throw 'Redacted candidate incident was not found in IDS state' }
  $positiveIncident = $incidentLine | ConvertFrom-Json
  if ($positiveIncident.status -ne 'PASS' -or $positiveIncident.candidate_fingerprint -ne
      'b6a234a6bab4b2b10c99a1f814a91e92e014c594eec6a2d24bece5c497421804' -or
      [double]$positiveIncident.candidate_threshold -ne 0.35786529154200997 -or
      -not $positiveIncident.candidate_alert -or $positiveIncident.old_frozen_alert -or
      $positiveIncident.overlap -ne 'new_only' -or $positiveIncident.raw_fixture_in_incident) {
    throw 'Candidate did not produce the expected redacted monitor-only incident'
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
  if ($signedEvents.Count -ne 8 -or $routeEvents.Count -ne 9) {
    throw "Expected 7 benign signed inputs, 1 offline scored fixture, and 9 route mirrors; got $($signedEvents.Count) and $($routeEvents.Count)"
  }

  $expectedValues = @('Notebook', "O'Brien", "O''Brien", ('caf' + [char]0x00E9), 'C++ compiler', 'HTTP 204 API', ('A' * 200))
  $sha = [System.Security.Cryptography.SHA256]::Create()
  $expectedDigests = @()
  foreach ($value in $expectedValues) {
    $expectedDigests += [BitConverter]::ToString($sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($value))).Replace('-', '').ToLowerInvariant()
  }
  $sha.Dispose()
  $inputEventsByDigest = @{}
  foreach ($event in $signedEvents) {
    if ($event.correlation_id -eq $scoreProof.correlation_id) { continue }
    $digest = [string]$event.handoff_digest
    if (-not $digest -or $inputEventsByDigest.ContainsKey($digest)) {
      throw 'Signed benign handoff has a missing or duplicate value digest'
    }
    $inputEventsByDigest[$digest] = $event
  }
  if ($inputEventsByDigest.Count -ne 7 -or
      @($expectedDigests | Where-Object { -not $inputEventsByDigest.ContainsKey($_) }).Count -ne 0) {
    throw 'Signed benign handoff digests do not match the seven expected controls'
  }
  foreach ($i in 0..6) {
    $event = $inputEventsByDigest[$expectedDigests[$i]]
    if ([math]::Abs([double]$event.comparison.old_frozen.threshold - 0.20708153611682614) -gt 1e-15 -or
        [math]::Abs([double]$event.comparison.input_only.threshold - 0.35786529154200997) -gt 1e-15 -or
        $event.comparison.input_only.model_fingerprint -ne 'b6a234a6bab4b2b10c99a1f814a91e92e014c594eec6a2d24bece5c497421804') {
      throw 'A detector threshold or model artifact changed'
    }
  }
  if ([int]$inputEventsByDigest[$expectedDigests[6]].comparison.input_only.input_value_bytes -ne 200) {
    throw 'App-truncated query did not reach the input-only scorer as 200 UTF-8 bytes'
  }

  $perCase = @()
  for ($i = 0; $i -lt 9; $i++) {
    $route = $routeEvents[$i]
    if ($i -lt 7) {
      $event = $inputEventsByDigest[$expectedDigests[$i]]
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
  if ($detectorText.Contains($fixtureValue)) { throw 'Raw offline SQLi fixture appeared in IDS output' }
  $positiveEvents = @($signedEvents | Where-Object { $_.correlation_id -eq $scoreProof.correlation_id })
  if ($positiveEvents.Count -ne 1) { throw 'Scored fixture event is missing from IDS output' }
  $positiveEvent = $positiveEvents[0]
  $idsCandidateScore = [double]$positiveEvent.comparison.input_only.score
  if ($positiveEvent.event -ne 'detector_alert' -or @($positiveEvent.categories) -notcontains 'sqli' -or
      $positiveEvent.disposition -ne 'monitor_only' -or $positiveEvent.comparison.input_only.alert -ne $true -or
      $positiveEvent.comparison.input_only.model_fingerprint -ne 'b6a234a6bab4b2b10c99a1f814a91e92e014c594eec6a2d24bece5c497421804' -or
      [double]$positiveEvent.comparison.input_only.threshold -ne 0.35786529154200997 -or
      [math]::Abs($idsCandidateScore - [double]$fixtureProof.candidate_score) -gt 1e-12 -or
      $positiveEvent.comparison.old_frozen.alert -ne $false -or $positiveEvent.comparison.overlap -ne 'new_only' -or
      $positiveEvent.raw_target_recorded -ne $false) {
    throw 'Logged candidate-positive event does not match the tested model decision'
  }
  if ($positiveIncident.raw_target_recorded -or $positiveIncident.raw_fixture_in_incident) {
    throw 'The candidate incident was not proven redacted'
  }

  $report = [ordered]@{
    status = 'PASS'
    scope = 'Superviz SQLi candidate package; benign app handoff and real-model monitor-only incident in isolated staging'
    source_revision = $sourceRevision
    app_image = $appImage; app_image_id = $appImageId
    local_patch_id = "sqli-param-$patchId"
    search_module_sha256 = $searchHash
    detector_image = $detectorImage; detector_image_id = $detectorImageId
    frozen_model = 'v1-17914f353edfc958'; old_threshold = 0.20708153611682614
    candidate_fingerprint = 'b6a234a6bab4b2b10c99a1f814a91e92e014c594eec6a2d24bece5c497421804'
    candidate_threshold = 0.35786529154200997
    candidate_model_sha256 = $packageModelHash
    candidate_vectorizer_sha256 = $packageVectorizerHash
    candidate_contract_sha256 = $packageContractHash
    truncated_app_input_chars = [int]$probe.cases[6].app_value_chars_after_limit
    truncated_input_only_value_bytes = [int]$inputEventsByDigest[$expectedDigests[6]].comparison.input_only.input_value_bytes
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
    raw_offline_fixture_in_ids_log = $false
    candidate_positive_fixture = [ordered]@{
      fixture_sha256 = $scoreProof.fixture_sha256; fixture_bytes = [int]$scoreProof.fixture_bytes
      source_domain = $fixtureProof.domain_profile; source_group_sha256 = $fixtureProof.group_sha256
      development_model_score = [double]$fixtureProof.candidate_score
      ids_scorer_score = $idsCandidateScore
      candidate_threshold = [double]$fixtureProof.candidate_threshold
      offline_scoring_destination = 'isolated IDS scorer only'
      incident = $positiveIncident
    }
    cases = $perCase
  }
  $probe | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $evidence 'parameterized-search-http-results.json')
  $positiveIncident | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $evidence 'candidate-positive-incident.json')
  $scoreProof | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $evidence 'candidate-positive-scorer-result.json')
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
  if ($fixturePath -and (Test-Path -LiteralPath $fixturePath)) {
    try {
      $remainingValue = [string](Get-Content -Raw -LiteralPath $fixturePath | ConvertFrom-Json).value
      $fixtureCleanupSha = [System.Security.Cryptography.SHA256]::Create()
      $remainingDigest = [BitConverter]::ToString($fixtureCleanupSha.ComputeHash([Text.Encoding]::UTF8.GetBytes($remainingValue))).Replace('-', '').ToLowerInvariant()
      $fixtureCleanupSha.Dispose()
      if ($remainingDigest -ne $fixtureProof.value_sha256) { throw 'Temporary fixture hash changed; refusing removal' }
      Remove-Item -LiteralPath $fixturePath -Force
      if (Test-Path -LiteralPath $fixturePath) { throw 'Temporary offline fixture remains' }
    } catch {
      $_ | Out-String | Set-Content -LiteralPath (Join-Path $evidence 'fixture-cleanup-error.log')
      if (-not $runError) { $runError = $_ }
    }
  }
}
if ($runError) { throw $runError }
if (-not $report -or -not $cleanup) { throw 'Regression result or cleanup evidence is missing' }
$report.cleanup_verified = $cleanup
$report | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath (Join-Path $evidence 'parameterized-search-ids-comparison.json')
Write-Host 'PASS: all nine benign searches returned JSON 200, decoded and truncated input handoff matched, thresholds stayed fixed, no raw input logged, and staging was cleaned.'

