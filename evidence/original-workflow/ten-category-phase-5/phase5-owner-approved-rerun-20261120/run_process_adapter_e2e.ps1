$ErrorActionPreference = 'Stop'
$evidence = $PSScriptRoot
$network = 'p5-cmdi-ref-e96-20261120'
$detectorName = 'p5-cmdi-ids-e96-20261120'
$appName = 'p5-cmdi-app-e96-20261120'
$detectorTag = 'purple-team/offline-ids-phase5-observe:e96c73b86ba0'
$runnerImage = 'sha256:e0537cf92a25197c96456f4c6ffee0579889ed3ac67de670fd10dd544dffce83'
$reference = Join-Path $evidence 'os-command-process-reference'
$idsImage = (docker image inspect $detectorTag --format '{{.Id}}').Trim()
if ($LASTEXITCODE -ne 0) { throw 'Patched IDS image is unavailable' }
$source = (Get-Content -Raw (Join-Path $evidence 'os-command-process-source-attestation.json') | ConvertFrom-Json).combined_source_revision
$secretBytes = [byte[]]::new(32)
$rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
$rng.GetBytes($secretBytes)
$secret = [BitConverter]::ToString($secretBytes).Replace('-', '').ToLowerInvariant()
[Array]::Clear($secretBytes, 0, $secretBytes.Length)
$rng.Dispose()

if (docker network ls --filter "name=^$network$" --format '{{.Name}}') { throw 'Network name already exists' }
if (docker ps -a --filter "name=^/$detectorName$" --format '{{.ID}}') { throw 'Detector container name already exists' }
if (docker ps -a --filter "name=^/$appName$" --format '{{.ID}}') { throw 'App container name already exists' }

$started = $false
try {
  $networkId = (& docker network create --internal --label 'org.purple-team.phase5=os-command-reference' $network).Trim()
  if ($LASTEXITCODE -ne 0) { throw 'Could not create isolated internal network' }
  $networkInspect = docker network inspect $network | Out-String
  $networkInspect | Set-Content -LiteralPath (Join-Path $evidence 'process-adapter-network.json')
  $networkObject = $networkInspect | ConvertFrom-Json
  if (-not $networkObject[0].Internal) { throw 'Docker network is not internal' }

  $detectorArgs = @(
    'run', '-d', '--name', $detectorName, '--label', 'org.purple-team.phase5=os-command-reference',
    '--network', $network, '--network-alias', 'detector', '--read-only', '--tmpfs', '/tmp', '--tmpfs', '/state',
    '-e', 'PURPLE_TEAM_APP_ID=capstone-juice-shop', '-e', 'PURPLE_TEAM_ENVIRONMENT=isolated-lab',
    '-e', ('PURPLE_TEAM_SOURCE_REVISION=' + $source), '-e', ('PURPLE_TEAM_APP_EVENT_SECRET=' + $secret),
    $detectorTag, 'serve'
  )
  $detectorOutput = & docker @detectorArgs 2>&1
  if ($LASTEXITCODE -ne 0) { $detectorOutput | Set-Content (Join-Path $evidence 'process-adapter-detector-start.log'); throw 'Detector container failed to start' }
  $detectorOutput | Set-Content (Join-Path $evidence 'process-adapter-detector-start.log')
  $started = $true

  $mountAdapter = 'type=bind,source=' + (Join-Path $reference 'process_adapter.py') + ',target=/work/process_adapter.py,readonly'
  $mountWorker = 'type=bind,source=' + (Join-Path $reference 'process_adapter_worker.py') + ',target=/work/process_adapter_worker.py,readonly'
  $mountHarness = 'type=bind,source=' + (Join-Path $evidence 'run_process_adapter_e2e.py') + ',target=/work/run_process_adapter_e2e.py,readonly'
  $appArgs = @(
    'run', '--rm', '--name', $appName, '--label', 'org.purple-team.phase5=os-command-reference',
    '--network', $network, '--read-only', '--tmpfs', '/tmp',
    '-e', 'PURPLE_TEAM_APP_ID=capstone-juice-shop', '-e', 'PURPLE_TEAM_ENVIRONMENT=isolated-lab',
    '-e', ('PURPLE_TEAM_SOURCE_REVISION=' + $source), '-e', ('PURPLE_TEAM_EVENT_SECRET=' + $secret),
    '--mount', $mountAdapter, '--mount', $mountWorker, '--mount', $mountHarness,
    '--workdir', '/work', '--entrypoint', 'python', $runnerImage, '-B', '/work/run_process_adapter_e2e.py'
  )
  $appOutput = & docker @appArgs 2>&1
  $appCode = $LASTEXITCODE
  $appOutput | ForEach-Object { $_.ToString() } | Set-Content -LiteralPath (Join-Path $evidence 'process-adapter-app-run.json')
  if ($appCode -ne 0) { throw "Reference app returned exit code $appCode" }

  $incidentOutput = & docker exec $detectorName python -B /protection/ids.py list 2>&1
  $incidentCode = $LASTEXITCODE
  $incidentText = @($incidentOutput | ForEach-Object { $_.ToString() }) -join [System.Environment]::NewLine
  $incidentText | Set-Content -LiteralPath (Join-Path $evidence 'process-adapter-trusted-incidents.json')
  if ($incidentCode -ne 0) { throw 'Could not read detector incident state' }
  $incidents = ConvertFrom-Json -InputObject $incidentText
  $rows = @($incidents)
  if ($rows.Count -ne 1) { throw "Expected one isolated trusted incident, got $($rows.Count)" }
  $event = $rows[0].evidence
  if ($event.source -ne 'trusted_app_event' -or
      $event.finding_id -ne 'PT-OS-COMMAND-INJECTION-001' -or
      $event.categories -notcontains 'os_command_injection' -or
      $event.source_revision -ne $source -or
      $event.route -ne '/process-adapter/catalog' -or
      $event.operation -ne 'catalog.lookup' -or
      $event.reason -ne 'application_policy_denied' -or
      $event.enforcement_outcome -ne 'app_denied' -or
      $event.gate_mode -ne 'ids') { throw 'Trusted denial event did not match the allowlisted policy' }
  if ($incidentText.Contains('P5_CMDI_MARKER')) { throw 'Denied input leaked into incident evidence' }

  $outputObject = ($appOutput | Select-Object -Last 1).ToString() | ConvertFrom-Json
  if ($outputObject.ordinary_operation -ne 'PASS' -or
      -not $outputObject.fixed_program_ran -or
      $outputObject.denial_stopped_before_process_execution -ne $true -or
      $outputObject.denial_http_response_204 -ne $true -or
      $outputObject.marker_created -ne $false) { throw 'App-side operation assertions did not pass' }

  $containerPorts = docker inspect $detectorName --format '{{json .HostConfig.PortBindings}}'
  if ($containerPorts -and $containerPorts -ne '{}') { throw 'Detector unexpectedly published a host port' }
  [ordered]@{
    detector_image_id = $idsImage
    detector_image_tag = $detectorTag
    runner_image_id = $runnerImage
    reference_source_revision = $source
    network_internal = $networkObject[0].Internal
    detector_host_published_ports = 0
    ordinary_process_invocations = 1
    denial_process_invocations = 0
    trusted_event_finding_id = $event.finding_id
    trusted_event_source = $event.source
    trusted_event_reason = $event.reason
    trusted_event_outcome = $event.enforcement_outcome
    verdict = 'PASS'
  } | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $evidence 'process-adapter-e2e-summary.json')
}
finally {
  if ($started) {
    & docker rm -f $detectorName 2>$null | Out-Null
  }
  $stillThere = docker ps -a --filter "name=^/$detectorName$" --format '{{.ID}}'
  if ($stillThere) { throw 'Detector container cleanup failed' }
  $networkStillThere = docker network ls --filter "name=^$network$" --format '{{.Name}}'
  if ($networkStillThere) {
    & docker network rm $network 2>$null | Out-Null
  }
  $networkStillThere = docker network ls --filter "name=^$network$" --format '{{.Name}}'
  if ($networkStillThere) { throw 'Internal network cleanup failed' }
  'detector_containers=0; app_containers=0; networks=0; published_ports=0' |
    Set-Content -LiteralPath (Join-Path $evidence 'process-adapter-cleanup.txt')
  [Array]::Clear($secretBytes, 0, $secretBytes.Length)
}
Get-Content -Raw (Join-Path $evidence 'process-adapter-e2e-summary.json')