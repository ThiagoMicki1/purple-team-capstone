param([Parameter(Mandatory)][string]$EvidenceDirectory)

$ErrorActionPreference = 'Stop'
$phase = $PSScriptRoot
$capstone = (Resolve-Path (Join-Path $phase '../../..')).Path
$out = (New-Item -ItemType Directory -Force -Path $EvidenceDirectory).FullName
$project = "purple-juice-gate-$PID"
$retests = Join-Path $phase 'retests'
$approved = Get-Content -Raw (Join-Path $retests 'approved.json') | ConvertFrom-Json
$archive = Join-Path $phase "hosted-push-44443853604/juice-shop-image-$($approved.checkout_sha)/juice-shop-image.tar"
$currentImage = "purple-team/juice-shop:$($approved.checkout_sha)"
$previousImage = 'purple-team/juice-shop:b27525b911b8bbf9f7b83131149197e2461d2964'
$compose = @('-p', $project, '--env-file', 'lab/onboarding.env', '-f', 'lab/compose.yaml',
    '-f', 'lab/compose.checks.yaml', '-f', 'lab/compose.isolated.yaml', '-f', 'lab/compose.ids.yaml',
    '-f', 'lab/compose.gate.yaml', '-f', 'evidence/original-workflow/juice-shop-gate-phase-3/compose.juice-gate.yaml')
$sha = $approved.checkout_sha
$sqli = 'JS-LOGIN-SQLI-001'
$xss = 'JS-SEARCH-XSS-001'
$oldAppImage = $env:PURPLE_APP_IMAGE
$matrix = [System.Collections.Generic.List[object]]::new()
$started = $false

function Compose([string[]]$CommandArgs) {
    & docker compose @compose @CommandArgs
    if ($LASTEXITCODE -ne 0) { throw "Compose failed: $CommandArgs ($LASTEXITCODE)" }
}

function Gate([string[]]$CommandArgs) {
    Compose (@('exec', '-T', 'detector', 'python', '-B', '/protection/ids.py', 'gate') + $CommandArgs)
}

function GateStatus {
    return ((Gate @('status') | Out-String) | ConvertFrom-Json)
}

function CheckHttp([string]$Stage) {
    $raw = Compose @('run', '--rm', '--no-deps', '-T', 'checks', 'python', '-B', '/juice-probe.py', $Stage)
    $actual = ($raw -join "`n") | ConvertFrom-Json
    $expected = switch ($Stage) {
        'baseline' { @{storefront = 200; catalog = 200; search = 200} }
        'wrong-image' { @{storefront = 200; catalog = 200; search = 200} }
        'both-gated' { @{storefront = 200; catalog = 403; search = 403} }
        'sql-retired' { @{storefront = 200; catalog = 200; search = 403} }
        'rollback' { @{storefront = 200; catalog = 403; search = 403} }
    }
    foreach ($route in $expected.Keys) {
        if ($actual.actual.$route.status -ne $expected[$route]) {
            throw "$Stage $route expected $($expected[$route]), got $($actual.actual.$route.status)"
        }
    }
    $matrix.Add(@{stage = $Stage; expected = $expected; actual = $actual.actual})
    $actual | ConvertTo-Json -Depth 8 | Set-Content -Encoding UTF8 (Join-Path $out "$Stage-http.json")
}

function RejectRetire([string]$Evidence) {
    $before = GateStatus
    $priorPreference = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $raw = & docker compose @compose exec -T detector python -B /protection/ids.py gate retire $sqli $Evidence 2>&1 | Out-String
        $code = $LASTEXITCODE
    } finally { $ErrorActionPreference = $priorPreference }
    $after = GateStatus
    if ($code -eq 0 -or $before.$sqli -ne 'gate' -or $after.$sqli -ne 'gate' -or $before.$xss -ne $after.$xss) {
        throw "Invalid $Evidence evidence changed gate state: $raw"
    }
    $reason = if ($raw -match '(Retest is not from a successful push|Retest is stale, untrusted, or for another revision|The exact hosted image content is not running)') { $Matches[1] } else { $raw.Trim() }
    $matrix.Add(@{test = "reject retire $Evidence"; expected = 'rejected; both modes unchanged'
        actual = @{exit_code = $code; before = $before; after = $after; reason = $reason}})
}

function WriteJson([string]$Path, $Value) {
    $json = $Value | ConvertTo-Json -Depth 12
    [System.IO.File]::WriteAllText($Path, $json + "`n", [System.Text.UTF8Encoding]::new($false))
}

function WriteRuntimeForRollback([string]$ImageRef) {
    $containerId = (Compose @('ps', '-q', 'app') | Out-String).Trim()
    $image = (docker image inspect $ImageRef | ConvertFrom-Json)
    $container = (docker inspect $containerId | ConvertFrom-Json)
    $revision = $image.Config.Labels.'org.opencontainers.image.revision'
    WriteJson (Join-Path $retests 'runtime.json') @{
        run_id = [string]$approved.run_id; checkout_sha = $revision
        engine_image_id = $image.Id; container_image_id = $container.Image
        image_config_sha256 = $image.Id; revision_label = $revision
        rootfs_diff_ids_match = $true; image_archive_sha256 = 'rollback image'
        container_id = $containerId
    }
}

Set-Location $capstone
Start-Transcript -Path (Join-Path $out 'transcript.txt') -Force | Out-Null
try {
    $env:PURPLE_APP_IMAGE = $previousImage
    Compose @('config', '--quiet')
    $started = $true
    Compose @('run', '--rm', '--no-deps', '-T', 'detector', 'gate', 'initialize')
    Compose @('up', '-d', '--wait', '--wait-timeout', '60', 'app', 'proxy', 'detector')
    Compose @('exec', '-T', 'proxy', 'nginx', '-t') | Set-Content -Encoding UTF8 (Join-Path $out 'nginx-config-test.txt')
    CheckHttp 'wrong-image'

    $oldContainerId = (Compose @('ps', '-q', 'app') | Out-String).Trim()
    $oldImage = (docker image inspect $previousImage | ConvertFrom-Json)
    $oldContainer = (docker inspect $oldContainerId | ConvertFrom-Json)
    WriteJson (Join-Path $retests 'runtime.json') @{
        run_id = [string]$approved.run_id; checkout_sha = $approved.checkout_sha
        engine_image_id = $oldImage.Id; container_image_id = $oldContainer.Image
        image_config_sha256 = $oldImage.Id
        revision_label = $oldImage.Config.Labels.'org.opencontainers.image.revision'
        rootfs_diff_ids_match = $false; image_archive_sha256 = 'different local build'
        container_id = $oldContainerId
    }
    $before = GateStatus
    $priorPreference = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $raw = & docker compose @compose exec -T detector python -B /protection/ids.py gate retire $sqli push 2>&1 | Out-String
        $code = $LASTEXITCODE
    } finally { $ErrorActionPreference = $priorPreference }
    $after = GateStatus
    if ($code -eq 0 -or $before.$sqli -ne 'gate' -or $after.$sqli -ne 'gate') {
        throw "A different local build retired SQLi: $raw"
    }
    $reason = if ($raw -match '(The exact hosted image content is not running)') { $Matches[1] } else { $raw.Trim() }
    $matrix.Add(@{test = 'HTTP 200 with different image'; expected = 'push retest rejected; gate active'
        actual = @{http = 'baseline returned 200'; expected_image_id = $approved.image_id
            running_image_id = $oldContainer.Image; revision_label = $oldImage.Config.Labels.'org.opencontainers.image.revision'
            retire_exit_code = $code; rejection = $reason; gate = $after.$sqli}})

    $env:PURPLE_APP_IMAGE = $currentImage
    Compose @('up', '-d', '--force-recreate', '--wait', '--wait-timeout', '60', 'app')
    $containerId = (Compose @('ps', '-q', 'app') | Out-String).Trim()
    $attestation = & python -B (Join-Path $phase 'juice_runtime_attest.py') $currentImage $containerId $archive | Out-String
    if ($LASTEXITCODE -ne 0) { throw "Runtime content attestation failed: $attestation" }
    $attestation | Set-Content -Encoding UTF8 (Join-Path $out 'runtime-attestation.json')
    CheckHttp 'baseline'

    Gate @('verify-negative') | Set-Content -Encoding UTF8 (Join-Path $out 'negative-evidence.json')
    foreach ($case in 'pr', 'failed', 'stale', 'wrong-revision') { RejectRetire $case }
    $before = GateStatus
    if ($before.$sqli -ne 'gate' -or $before.$xss -ne 'gate') { throw 'Both gates must remain active before the trusted release' }
    $matrix.Add(@{test = 'verified exact hosted push before retirement'; expected = 'trusted report accepted; gates remain active'
        actual = @{checkout_sha = $sha; image_config_sha256 = (Get-Content -Raw (Join-Path $retests 'runtime.json') | ConvertFrom-Json).image_config_sha256; gate = $before}})

    Gate @('signal', $sqli, 'eligible') | Out-Null
    Gate @('signal', $xss, 'eligible') | Out-Null
    CheckHttp 'both-gated'
    Gate @('retire', $sqli, 'push') | Set-Content -Encoding UTF8 (Join-Path $out 'retirement.json')
    $retired = GateStatus
    if ($retired.$sqli -ne 'ids' -or $retired.$xss -ne 'gate') { throw "Unexpected per-finding state: $retired" }
    $matrix.Add(@{test = 'retire matching finding'; expected = @{$sqli = 'ids'; $xss = 'gate'}; actual = $retired})
    CheckHttp 'sql-retired'

    $incidentsRaw = Compose @('exec', '-T', 'detector', 'python', '-B', '/protection/ids.py', 'list')
    $incidents = ($incidentsRaw -join "`n") | ConvertFrom-Json
    $sqlAlert = $incidents | Where-Object { $_.evidence.finding_id -eq $sqli -and $_.evidence.disposition -eq 'forwarded' } | Select-Object -First 1
    if (-not $sqlAlert) { throw 'Forwarded SQLi IDS decision did not create an incident' }
    WriteJson (Join-Path $out 'incidents.json') $incidents

    Gate @('prepare-rollback') | Out-Null
    $env:PURPLE_APP_IMAGE = $previousImage
    Compose @('up', '-d', '--force-recreate', '--wait', '--wait-timeout', '60', 'app')
    WriteRuntimeForRollback $previousImage
    Gate @('finish-rollback') | Out-Null
    $rolledBack = GateStatus
    if ($rolledBack.$sqli -ne 'gate' -or $rolledBack.$xss -ne 'gate') { throw "Rollback failed to re-arm gates: $rolledBack" }
    CheckHttp 'rollback'

    $auditRaw = Compose @('exec', '-T', 'detector', 'python', '-B', '/protection/ids.py', 'gate', 'audit')
    $auditRaw | Set-Content -Encoding UTF8 (Join-Path $out 'gate-audit.jsonl')
    $log = Compose @('logs', '--no-log-prefix', '--no-color', 'detector')
    $events = @($log | Where-Object { $_ -match '^\{"event"' })
    $events | Set-Content -Encoding UTF8 (Join-Path $out 'detector-events.jsonl')
    if (-not ($events | Where-Object { $_ -match 'JS-LOGIN-SQLI-001.*"disposition":"forwarded"' })) {
        throw 'Forwarded SQLi IDS event is missing from detector logs'
    }
    $matrix | ConvertTo-Json -Depth 12 | Set-Content -Encoding UTF8 (Join-Path $out 'matrix.json')
    "Phase 3 Juice Shop gate proof passed ($($matrix.Count) records)." | Write-Host
} finally {
    if ($started) {
        $ErrorActionPreference = 'Continue'
        & docker compose @compose down --volumes
        $cleanupCode = $LASTEXITCODE
        $containers = @(docker compose @compose ps -aq)
        $networks = @(docker network ls -q --filter "label=com.docker.compose.project=$project")
        $volumes = @(docker volume ls -q --filter "label=com.docker.compose.project=$project")
        WriteJson (Join-Path $out 'teardown.json') @{compose_down_exit_code = $cleanupCode
            remaining_containers = $containers; remaining_networks = $networks; remaining_volumes = $volumes
            passed = ($cleanupCode -eq 0 -and !$containers.Count -and !$networks.Count -and !$volumes.Count)}
        if ($cleanupCode -ne 0 -or $containers.Count -or $networks.Count -or $volumes.Count) {
            Write-Error 'Disposable Juice Shop lab cleanup failed.'
        }
    }
    $matrix | ConvertTo-Json -Depth 12 | Set-Content -Encoding UTF8 (Join-Path $out 'matrix.json')
    $env:PURPLE_APP_IMAGE = $oldAppImage
    Stop-Transcript | Out-Null
}
