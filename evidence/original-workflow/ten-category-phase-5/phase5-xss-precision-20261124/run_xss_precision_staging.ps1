$ErrorActionPreference = 'Stop'
$evidence = $PSScriptRoot
$repo = (Resolve-Path (Join-Path $evidence '..\..\..\..')).Path
$project = 'capstone-p5-xss-precision-20261124'
$revision = '57ffbd0982e2f8d7583bccbbe690446b1d2c911c'
$appImage = "purple-team/juice-shop-phase5-sqli-xss:$revision"
$finalFixture = Join-Path $env:LOCALAPPDATA 'Temp/phase5-xss-precision-20261124/xss-final-fixture.json'
$compose = @(
  'compose', '--project-name', $project,
  '-f', 'lab/compose.yaml',
  '-f', 'lab/compose.ids.yaml',
  '-f', 'lab/compose.phase4.yaml',
  '-f', 'lab/compose.isolated.yaml',
  '-f', 'lab/compose.checks.yaml',
  '-f', 'lab/compose.gate.yaml',
  '-f', 'evidence/original-workflow/ten-category-phase-5/phase5-sqli-normal-gate-followup-20261123/compose.overlay.yaml',
  '-f', 'evidence/original-workflow/ten-category-phase-5/phase5-xss-precision-20261124/compose.overlay.yaml'
)
$started = $false
$completed = $false
$secretBytes = [byte[]]::new(32)
$rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
$rng.GetBytes($secretBytes)
$secret = [BitConverter]::ToString($secretBytes).Replace('-', '').ToLowerInvariant()
[Array]::Clear($secretBytes, 0, $secretBytes.Length)
$rng.Dispose()

function Save-Json($Path, $Value) {
  $Value | ConvertTo-Json -Depth 12 | Set-Content -Encoding utf8 $Path
}

function Invoke-Compose([string[]]$Extra) {
  $all = $script:compose + $Extra
  $output = & docker @all 2>&1
  $exit = $LASTEXITCODE
  if ($exit -ne 0) {
    if ($Extra -contains '/xss-checks.py') {
      @($output | ForEach-Object { [string]$_ }) |
        Set-Content -Encoding utf8 (Join-Path $script:evidence 'xss-staging-command-failure.log')
    }
    throw "docker compose command failed: $($Extra -join ' ') (exit $exit)"
  }
  return (@($output | ForEach-Object { [string]$_ }) -join "`n")
}

function Wait-Detector {
  $id = (Invoke-Compose @('ps', '-q', 'detector')).Trim()
  if (-not $id) { throw 'detector container is missing' }
  for ($i = 0; $i -lt 60; $i++) {
    $health = (& docker inspect --format '{{.State.Health.Status}}' $id).Trim()
    if ($health -eq 'healthy') { return $id }
    Start-Sleep -Seconds 1
  }
  throw 'detector health check timed out'
}

function Wait-App([string]$Container) {
  $probe = "fetch('http://127.0.0.1:3000/').then(r=>process.exit(r.status<500?0:1)).catch(()=>process.exit(1))"
  for ($i = 0; $i -lt 90; $i++) {
    & docker exec $Container node -e $probe *> $null
    if ($LASTEXITCODE -eq 0) { return }
    Start-Sleep -Seconds 1
  }
  throw 'Juice Shop readiness timed out'
}

function Parse-JsonOutput([string]$Text) {
  try { return ($Text | ConvertFrom-Json) } catch { }
  foreach ($line in ($Text -split "`r?`n" | Where-Object { $_.Trim() } | Select-Object -Last 10)) {
    try { return ($line | ConvertFrom-Json) } catch { }
  }
  throw 'command returned no parseable JSON result'
}

Set-Location $repo
$env:PURPLE_TEAM_SOURCE_REVISION = $revision
$env:PURPLE_TEAM_APP_IMAGE = $appImage
$env:PURPLE_TEAM_APP_ID = 'capstone-juice-shop'
$env:PURPLE_TEAM_ENVIRONMENT = 'isolated-lab'
$env:PURPLE_TEAM_APP_IMAGE_ID = 'sha256:f34f94e810c61d6b96330832101795174c038093123617c49aae81be3a208daf'
$env:PURPLE_TEAM_EVENT_SECRET = $secret
$env:PURPLE_TEAM_XSS_FINAL_FIXTURE = $finalFixture
$env:PURPLE_TEAM_XSS_LAB_GATE_ENABLED = '0'

try {
  if (-not (Test-Path -LiteralPath $finalFixture -PathType Leaf)) { throw 'controlled final fixture is unavailable' }
  $existing = & docker ps -a --filter "label=com.docker.compose.project=$project" --format '{{.ID}}'
  if ($existing) { throw 'refusing to reuse an existing staging project' }
  $appId = (& docker image inspect --format '{{.Id}}' $appImage).Trim()
  if ($appId -ne $env:PURPLE_TEAM_APP_IMAGE_ID) { throw 'pinned app image ID mismatch' }
  $baseDetectorId = (& docker image inspect --format '{{.Id}}' 'purple-team/offline-ids:v1-17914f353edfc958').Trim()
  $nginxId = (& docker image inspect --format '{{.Id}}' 'docker.io/library/nginx@sha256:0dcc88822d45581e65ae329f8be769762bf628d3b2bb7d2a077d4aa5c98b30e3').Trim()
  $pythonId = (& docker image inspect --format '{{.Id}}' 'docker.io/library/python@sha256:05a994d2344eb364cc186910f4fc8786a38215f39f00d0acc25bff33a08f4177').Trim()

  $null = Invoke-Compose @('config', '--quiet')
  $config = Parse-JsonOutput (Invoke-Compose @('config', '--format', 'json'))
  $offlineNetworks = @($config.services.'offline-checks'.networks.PSObject.Properties | ForEach-Object { $_.Name })
  $offlineFixtureMount = @($config.services.'offline-checks'.volumes | Where-Object { $_.target -eq '/offline/xss-final-fixture.json' }).Count -eq 1
  $proxyFixtureMount = @($config.services.checks.volumes | Where-Object { $_.target -eq '/offline/xss-final-fixture.json' }).Count -eq 0
  if ($config.services.proxy.ports -or $config.services.app.ports -or
      -not $config.networks.'xss-offline'.internal -or
      ($offlineNetworks -join ',') -ne 'xss-offline' -or
      -not $offlineFixtureMount -or -not $proxyFixtureMount -or
      $config.services.detector.environment.PURPLE_TEAM_XSS_LAB_GATE_ENABLED -ne '0') {
    throw 'Compose isolation/default-enforcement assertion failed'
  }
  Save-Json (Join-Path $evidence 'xss-staging-isolation-verification.json') @{
    status = 'PASS'; project = $project; host_ports = $false; app_id_image = $appId
    base_detector_image = $baseDetectorId; nginx_image = $nginxId; checks_python_image = $pythonId
    offline_fixture_network = 'xss-offline'; offline_checks_have_proxy_or_recorder_network = $false
    gate_default = 'off'; compose_config_valid = $true
  }

  Invoke-Compose @('up', '-d', '--build', '--pull', 'never', 'app', 'proxy', 'detector', 'fixture-release') |
    Set-Content -Encoding utf8 (Join-Path $evidence 'xss-staging-compose-up.log')
  $started = $true
  $detectorContainer = Wait-Detector
  $appContainer = (Invoke-Compose @('ps', '-q', 'app')).Trim()
  if (-not $appContainer) { throw 'app container is missing' }
  Wait-App $appContainer
  $null = Invoke-Compose @('exec', '-T', 'proxy', 'nginx', '-t') |
    Set-Content -Encoding utf8 (Join-Path $evidence 'xss-staging-nginx-config-test.log')
  $detectorImage = (& docker image inspect --format '{{.Id}}' 'purple-team/offline-ids:xss-precision-20261124').Trim()
  $appRunning = Parse-JsonOutput (Invoke-Compose @('exec', '-T', 'detector', 'python', '-B', '/protection/ids.py', 'gate', 'app-running'))
  if ($appRunning.source_revision -ne $revision -or $appRunning.image_id -ne $appId) {
    throw 'running app attestation does not match the pin'
  }

  $gateState = Parse-JsonOutput (Invoke-Compose @('exec', '-T', 'detector', 'python', '-B', '/protection/ids.py', 'gate', 'status'))
  if ($gateState.'PT-XSS-001' -ne 'ids') { throw 'fresh lab gate did not start in ids mode' }
  $controlProbe = Parse-JsonOutput (Invoke-Compose @('exec', '-T', 'detector', 'python', '-B', '/xss-lab-fixtures.py'))
  if ($controlProbe.model_version -ne 'p5-xss-decoded-q-char-v1-20261124' -or
      $controlProbe.model_fingerprint -ne '86664e7f60734b0d4e4bb1084ad9b7c8242bacc68c995f684febb399c3bedff5' -or
      $controlProbe.threshold -ne 0.7574261506846934 -or
      $controlProbe.selected_positive_case_id -ne 'escaped_script_code_example' -or
      (@($controlProbe.controls | Where-Object { $_.case_id -eq 'ordinary_search' -and -not $_.flag }).Count -ne 1)) {
    throw 'safe synthetic control probe did not match the frozen model'
  }
  Save-Json (Join-Path $evidence 'xss-staging-safe-control-probe.json') $controlProbe

  $probeSource = Join-Path $evidence '..\phase5-xss-controlled-20261123\phase5-xss-benign-input-probe.cjs'
  & docker cp $probeSource "${appContainer}:/tmp/phase5-xss-benign-input-probe.cjs" | Out-Null
  if ($LASTEXITCODE -ne 0) { throw 'benign Juice Shop probe copy failed' }
  $probeLog = Invoke-Compose @('exec', '-T', 'app', 'node', '/tmp/phase5-xss-benign-input-probe.cjs')
  $probeLog | Set-Content -Encoding utf8 (Join-Path $evidence 'xss-staging-app-input-probe.log')
  $caseLines = @($probeLog -split "`r?`n" | Where-Object { $_ -match '^case_sent=' })
  if ($caseLines.Count -ne 8 -or $caseLines -notcontains 'case_sent=plain' -or
      $caseLines -notcontains 'case_sent=empty' -or $caseLines -notcontains 'case_sent=missing' -or
      $caseLines -notcontains 'case_sent=at_target_limit' -or $caseLines -notcontains 'case_sent=over_target_limit') {
    throw 'benign Juice Shop input probe did not cover all contract cases'
  }
  Start-Sleep -Milliseconds 900
  $eventLog = Invoke-Compose @('logs', '--no-color', '--no-log-prefix', 'detector')
  $rawSentinels = @('ordinary product search', "O'Brien notebook", 'café crème', 'C++ API UTF-8', ('a' * 2038))
  foreach ($sentinel in $rawSentinels) {
    if ($eventLog.Contains($sentinel)) { throw 'detector log contains raw benign input' }
  }
  $eventLog | Set-Content -Encoding utf8 (Join-Path $evidence 'xss-staging-detector-input-events.log')
  $events = @()
  foreach ($line in ($eventLog -split "`r?`n")) {
    try { $events += ,(ConvertFrom-Json $line) } catch { }
  }
  $startup = @($events | Where-Object { $_.event -eq 'xss_candidate_ready' })
  $appEvents = @($events | Where-Object { $_.source -eq 'signed_app_input' -and $_.signal_profile -eq 'xss_search' })
  if ($startup.Count -ne 1 -or $startup[0].model_version -ne 'p5-xss-decoded-q-char-v1-20261124' -or
      $startup[0].model_sha256 -ne '700aec00d810ccdc9b6e7790566d91076c161ced1715033c088af244dcb31ef5' -or
      $startup[0].vectorizer_sha256 -ne 'ef172c210a8bd8b178c7c90342565edeaa9462a9682bf92ea2e12d32822ba7ed' -or
      $startup[0].threshold -ne 0.7574261506846934 -or $appEvents.Count -ne 6 -or
      @($appEvents | Where-Object { $_.model_version -ne 'p5-xss-decoded-q-char-v1-20261124' -or $_.source_revision -ne $revision }).Count -gt 0 -or
      @($appEvents | Where-Object { $_.target_utf8_bytes -eq 2048 }).Count -ne 1) {
    throw 'exact candidate did not receive the verified six valid app inputs'
  }
  $inputReport = @{
    status = 'PASS'; app_revision = $revision; app_image_id = $appId; detector_image_id = $detectorImage
    model_version = $startup[0].model_version; model_sha256 = $startup[0].model_sha256
    vectorizer_sha256 = $startup[0].vectorizer_sha256; fingerprint = $startup[0].fingerprint
    threshold = $startup[0].threshold; signed_app_input_events = $appEvents.Count
    scored_cases = @('plain', 'apostrophe', 'unicode', 'technical', 'empty', 'at_target_limit')
    no_event_cases = @('missing', 'over_target_limit'); exact_limit_target_bytes = 2048
    raw_values_logged = $false
  }
  Save-Json (Join-Path $evidence 'xss-staging-app-input-verification.json') $inputReport

  $offlineOutput = Invoke-Compose @('run', '--rm', '-T', '--no-deps', '--pull', 'never', 'offline-checks', 'python', '-B', '/xss-checks.py', 'offline-incident')
  $offlineResult = Parse-JsonOutput $offlineOutput
  if ($offlineResult.status -ne 'PASS_POSTED_TO_ISOLATED_SCORER' -or
      $offlineResult.model_version -ne 'p5-xss-decoded-q-char-v1-20261124' -or
      $offlineResult.threshold -ne 0.7574261506846934 -or
      $offlineResult.prior_frozen_score -lt $offlineResult.threshold) {
    throw 'approved offline fixture did not produce a frozen-model positive'
  }
  Save-Json (Join-Path $evidence 'xss-staging-offline-fixture-scorer-check.json') $offlineResult
  $incidentsText = Invoke-Compose @('exec', '-T', 'detector', 'python', '-B', '/protection/ids.py', 'list')
  $incidents = Parse-JsonOutput $incidentsText
  $offlineIncident = @($incidents | Where-Object { $_.evidence.correlation_id -eq $offlineResult.correlation_id })
  if ($offlineIncident.Count -ne 1) { throw 'offline positive incident correlation missing' }
  $offlineEvidence = $offlineIncident[0].evidence
  if ($offlineEvidence.source -ne 'approved_offline_fixture' -or
      $offlineEvidence.signal_profile -ne 'xss_search' -or $offlineEvidence.signal_category -ne 'xss' -or
      $offlineEvidence.finding_id -ne 'PT-XSS-001' -or $offlineEvidence.model_version -ne 'p5-xss-decoded-q-char-v1-20261124' -or
      $offlineEvidence.model_fingerprint -ne '86664e7f60734b0d4e4bb1084ad9b7c8242bacc68c995f684febb399c3bedff5' -or
      $offlineEvidence.scores.xss -lt $offlineEvidence.threshold -or $offlineEvidence.classification -notcontains 'xss') {
    throw 'offline IDS incident did not retain the real model decision'
  }
  Save-Json (Join-Path $evidence 'xss-staging-offline-ids-incident.json') @{
    status = 'PASS'; incident_id = $offlineIncident[0].id; incident_status = $offlineIncident[0].status
    correlation_id = $offlineEvidence.correlation_id; source = $offlineEvidence.source
    route = $offlineEvidence.route; finding_id = $offlineEvidence.finding_id
    signal_profile = $offlineEvidence.signal_profile; signal_category = $offlineEvidence.signal_category
    classification = $offlineEvidence.classification; model_version = $offlineEvidence.model_version
    model_fingerprint = $offlineEvidence.model_fingerprint; model_sha256 = $offlineEvidence.model_sha256
    vectorizer_sha256 = $offlineEvidence.vectorizer_sha256; score = $offlineEvidence.scores.xss
    threshold = $offlineEvidence.threshold; target_utf8_bytes = $offlineEvidence.target_utf8_bytes
    raw_values_logged = $false
  }

  $enableOutput = Invoke-Compose @('exec', '-T', 'detector', 'python', '-B', '/protection/ids.py', 'gate', 'enable', 'PT-XSS-001', 'owner-approved-phase-4-lab')
  $enableOutput | Set-Content -Encoding utf8 (Join-Path $evidence 'xss-gate-enable-audit.json')
  $env:PURPLE_TEAM_XSS_LAB_GATE_ENABLED = '1'
  $null = Invoke-Compose @('up', '-d', '--no-deps', '--force-recreate', 'detector') |
    Set-Content -Encoding utf8 (Join-Path $evidence 'xss-gate-enforcement-on-recreate.log')
  $null = Wait-Detector
  $activeOutput = Invoke-Compose @('run', '--rm', '-T', '--no-deps', '--pull', 'never', 'checks', 'python', '-B', '/xss-checks.py', 'proxy', 'active', $controlProbe.selected_positive_case_id)
  $active = Parse-JsonOutput $activeOutput
  if ($active.status -ne 'PASS' -or $active.mode -ne 'active') { throw 'active gate proxy check failed' }
  Save-Json (Join-Path $evidence 'xss-gate-proxy-active.json') $active

  $env:PURPLE_TEAM_XSS_LAB_GATE_ENABLED = '0'
  $null = Invoke-Compose @('up', '-d', '--no-deps', '--force-recreate', 'detector') |
    Set-Content -Encoding utf8 (Join-Path $evidence 'xss-gate-enforcement-off-recreate.log')
  $null = Wait-Detector
  $monitorOutput = Invoke-Compose @('run', '--rm', '-T', '--no-deps', '--pull', 'never', 'checks', 'python', '-B', '/xss-checks.py', 'proxy', 'monitor', $controlProbe.selected_positive_case_id)
  $monitor = Parse-JsonOutput $monitorOutput
  if ($monitor.status -ne 'PASS' -or $monitor.mode -ne 'monitor') { throw 'monitor-only proxy check failed' }
  Save-Json (Join-Path $evidence 'xss-gate-proxy-monitor-only.json') $monitor

  $retireOutput = Invoke-Compose @('exec', '-T', 'detector', 'python', '-B', '/protection/ids.py', 'gate', 'monitor', 'PT-XSS-001')
  $retireOutput | Set-Content -Encoding utf8 (Join-Path $evidence 'xss-gate-retirement-audit.json')
  $retiredOutput = Invoke-Compose @('run', '--rm', '-T', '--no-deps', '--pull', 'never', 'checks', 'python', '-B', '/xss-checks.py', 'proxy', 'monitor', $controlProbe.selected_positive_case_id)
  $retired = Parse-JsonOutput $retiredOutput
  if ($retired.status -ne 'PASS') { throw 'retired gate did not return to forwarding mode' }
  Save-Json (Join-Path $evidence 'xss-gate-proxy-retired.json') $retired
  $finalGateState = Parse-JsonOutput (Invoke-Compose @('exec', '-T', 'detector', 'python', '-B', '/protection/ids.py', 'gate', 'status'))
  if ($finalGateState.'PT-XSS-001' -ne 'manual') { throw 'gate retirement did not persist' }

  $finalEventsText = Invoke-Compose @('logs', '--no-color', '--no-log-prefix', 'detector')
  $finalEventsText | Set-Content -Encoding utf8 (Join-Path $evidence 'xss-staging-detector-all-events.jsonl')
  $finalEvents = @()
  foreach ($line in ($finalEventsText -split "`r?`n")) { try { $finalEvents += ,(ConvertFrom-Json $line) } catch { } }
  $positiveRequestIds = @($active.cases.model_positive_benign_control.request_id,
                           $monitor.cases.model_positive_benign_control.request_id,
                           $retired.cases.model_positive_benign_control.request_id)
  $finalIncidents = Parse-JsonOutput (Invoke-Compose @('exec', '-T', 'detector', 'python', '-B', '/protection/ids.py', 'list'))
  $incidentByRequest = @{}
  foreach ($requestId in $positiveRequestIds) {
    $rows = @($finalIncidents | Where-Object { $_.evidence.request_id -eq $requestId })
    if ($rows.Count -ne 1) { throw 'proxy model decision did not persist as one redacted incident' }
    $incidentByRequest[$requestId] = $rows[0].evidence
  }
  $proxyProofs = @()
  foreach ($requestId in $positiveRequestIds) {
    $event = $incidentByRequest[$requestId]
    if ($event.source -ne 'offline_model' -or $event.finding_id -ne 'PT-XSS-001' -or
        $event.classification -notcontains 'xss' -or $event.model_version -ne 'p5-xss-decoded-q-char-v1-20261124' -or
        $event.model_fingerprint -ne $controlProbe.model_fingerprint -or
        $event.scores.xss -lt $event.threshold) { throw 'proxy outcome lacks a real frozen-model decision' }
    $expectedDisposition = if ($requestId -eq $active.cases.model_positive_benign_control.request_id) { 'blocked' } else { 'forwarded' }
    if ($event.disposition -ne $expectedDisposition) { throw 'gate disposition differs from the proxy result' }
    $proxyProofs += @{
      request_id = $requestId; source = $event.source; classification = $event.classification
      reason = $event.reason; disposition = $event.disposition; model_version = $event.model_version
      model_fingerprint = $event.model_fingerprint; score = $event.scores.xss
      threshold = $event.threshold; finding_id = $event.finding_id
    }
  }
  $scores = @($proxyProofs | ForEach-Object { [double]$_.score })
  if ($scores.Count -ne 3 -or [Math]::Abs($scores[0] - $scores[1]) -gt 1e-12 -or
      [Math]::Abs($scores[1] - $scores[2]) -gt 1e-12) {
    throw 'the frozen candidate decision changed across gate modes'
  }
  Save-Json (Join-Path $evidence 'xss-gate-proxy-model-decisions.json') $proxyProofs
  $expectedIncidentKeys = @($offlineResult.correlation_id) + $positiveRequestIds
  $incidentProofs = @()
  foreach ($key in $expectedIncidentKeys) {
    $found = @($finalIncidents | Where-Object {
      $_.evidence.correlation_id -eq $key -or $_.evidence.request_id -eq $key
    })
    if ($found.Count -ne 1) { throw 'expected redacted IDS incident missing from the incident store' }
    $event = $found[0].evidence
    if ($event.finding_id -ne 'PT-XSS-001' -or ($event.signal_category -and $event.signal_category -ne 'xss')) {
      throw 'stored incident is outside the approved XSS finding'
    }
    if ($event.model_version -ne 'p5-xss-decoded-q-char-v1-20261124' -or
        $event.model_fingerprint -ne $controlProbe.model_fingerprint -or
        $event.scores.xss -lt $event.threshold) { throw 'stored incident lacks the exact positive model decision' }
    $incidentProofs += @{
      incident_id = $found[0].id; status = $found[0].status; source = $event.source
      correlation_id = $event.correlation_id; request_id = $event.request_id
      signal_profile = $event.signal_profile; signal_category = $event.signal_category
      finding_id = $event.finding_id; classification = $event.classification
      reason = $event.reason; disposition = $event.disposition; model_version = $event.model_version
      model_fingerprint = $event.model_fingerprint; score = $event.scores.xss
      threshold = $event.threshold; target_utf8_bytes = $event.target_utf8_bytes
    }
  }
  Save-Json (Join-Path $evidence 'xss-staging-redacted-incident-proofs.json') $incidentProofs
  $audit = Invoke-Compose @('exec', '-T', 'detector', 'python', '-B', '/protection/ids.py', 'gate', 'audit')
  $audit | Set-Content -Encoding utf8 (Join-Path $evidence 'xss-gate-audit.jsonl')
  $attestation = @{
    status = 'PASS'; project = $project; app_revision = $revision; app_image_id = $appId
    detector_image_id = $detectorImage; nginx_image_id = $nginxId; checks_python_image_id = $pythonId
    model_version = 'p5-xss-decoded-q-char-v1-20261124'; model_sha256 = '700aec00d810ccdc9b6e7790566d91076c161ced1715033c088af244dcb31ef5'
    vectorizer_sha256 = 'ef172c210a8bd8b178c7c90342565edeaa9462a9682bf92ea2e12d32822ba7ed'
    model_fingerprint = $controlProbe.model_fingerprint; threshold = $controlProbe.threshold
    app_input_handoff = 'PASS'; offline_real_model_ids_incident = 'PASS'
    real_proxy_active_block = 'PASS'; monitor_only_forwards_and_alerts = 'PASS'
    gate_retirement_forwarding = 'PASS'; final_gate_mode = 'manual'
    benign_and_out_of_scope_forwarded = 'PASS'; labeled_values_sent_to_app_or_proxy = $false
    raw_values_logged = $false; cleanup = 'pending'
  }
  Save-Json (Join-Path $evidence 'xss-staging-attestation.json') $attestation
  $completed = $true
  Write-Output 'stage_verdict=PASS before_cleanup'
}
catch {
  @{ status = 'FAIL'; stage = 'isolated_xss_staging'; detail = 'See console exception; no raw fixture values recorded.' } |
    ConvertTo-Json | Set-Content -Encoding utf8 (Join-Path $evidence 'xss-staging-failure-summary.json')
  throw
}
finally {
  if ($started) {
    $env:PURPLE_TEAM_XSS_LAB_GATE_ENABLED = '0'
    try {
      $down = Invoke-Compose @('down', '--volumes', '--remove-orphans')
      $down | Set-Content -Encoding utf8 (Join-Path $evidence 'xss-staging-compose-down.log')
    } catch {
      'Compose teardown failed; inspect the project-scoped cleanup commands.' |
        Set-Content -Encoding utf8 (Join-Path $evidence 'xss-staging-cleanup-failure.txt')
    }
    $containers = @(& docker ps -a --filter "label=com.docker.compose.project=$project" --format '{{.ID}}')
    $networks = @(& docker network ls --filter "label=com.docker.compose.project=$project" --format '{{.ID}}')
    $volumes = @(& docker volume ls --filter "label=com.docker.compose.project=$project" --format '{{.Name}}')
    $cleanup = @{ status = if ($containers.Count -eq 0 -and $networks.Count -eq 0 -and $volumes.Count -eq 0) { 'PASS' } else { 'FAIL' }
      project = $project; containers_remaining = $containers.Count; networks_remaining = $networks.Count; volumes_remaining = $volumes.Count }
    Save-Json (Join-Path $evidence 'xss-staging-cleanup-verification.json') $cleanup
    if ($completed) {
      $attestationPath = Join-Path $evidence 'xss-staging-attestation.json'
      $finalAttestation = Get-Content -Raw $attestationPath | ConvertFrom-Json -AsHashtable
      $finalAttestation.cleanup = $cleanup.status
      Save-Json $attestationPath $finalAttestation
    }
  }
  Remove-Item Env:PURPLE_TEAM_SOURCE_REVISION,Env:PURPLE_TEAM_APP_IMAGE,Env:PURPLE_TEAM_APP_ID,
    Env:PURPLE_TEAM_ENVIRONMENT,Env:PURPLE_TEAM_APP_IMAGE_ID,Env:PURPLE_TEAM_EVENT_SECRET,
    Env:PURPLE_TEAM_XSS_FINAL_FIXTURE,Env:PURPLE_TEAM_XSS_LAB_GATE_ENABLED -ErrorAction SilentlyContinue
}
