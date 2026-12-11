param(
    [Parameter(Mandatory)][ValidateSet('owner-approved-phase-4-lab')][string]$Approval,
    [Parameter(Mandatory)][string]$EvidenceDirectory
)

$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory -Path $EvidenceDirectory | Out-Null
$out = (Resolve-Path -LiteralPath $EvidenceDirectory).Path
$compose = @('-p', "purple-phase4-$PID", '--env-file', 'lab/onboarding.env',
    '-f', 'lab/compose.yaml', '-f', 'lab/compose.checks.yaml', '-f', 'lab/compose.isolated.yaml',
    '-f', 'lab/compose.ids.yaml', '-f', 'lab/compose.gate.yaml')
$driver = Get-Content -Raw lab/protection/verify_ids.py
$matrix = [System.Collections.Generic.List[object]]::new()
$sql = 'PT-SQLI-001'
$xss = 'PT-XSS-001'
$releaseBefore = $env:PURPLE_LAB_RELEASE

function Invoke-Compose {
    $ErrorActionPreference = 'Continue'
    & docker compose @compose @args
    if ($LASTEXITCODE -ne 0) { throw "Compose failed: $args ($LASTEXITCODE)" }
}

function Gate {
    Invoke-Compose exec -T detector python -B /protection/ids.py gate @args
}

function Reject([string]$expected, [string[]]$operation) {
    $ErrorActionPreference = 'Continue'
    $actual = & docker compose @compose exec -T detector python -B /protection/ids.py gate @operation 2>$null |
        Out-String | ConvertFrom-Json
    if ($LASTEXITCODE -ne 1 -or $actual.rejected -ne $expected -or $actual.mode -ne $actual.previous) {
        throw "Unexpected result for rejected operation: $operation"
    }
    $matrix.Add(@{test = ($operation -join ' '); expected = $expected; actual = $actual})
}

function Check-Http([string]$label, [int]$inventory, [int]$display) {
    $ErrorActionPreference = 'Continue'
    $actual = $driver | docker compose @compose run --rm -T checks python - gate inventory display ordinary |
        Out-String | ConvertFrom-Json
    if ($LASTEXITCODE -ne 0) { throw "HTTP probe failed: $label" }
    $expected = @{inventory = $inventory; display = $display; ordinary = 200}
    $matrix.Add(@{test = $label; expected = $expected; actual = $actual})
    foreach ($route in $expected.Keys) {
        if ($actual.$route.status -ne $expected[$route]) {
            throw "$label / $route expected $($expected[$route]), observed $($actual.$route.status)"
        }
        if ($baseline -and $expected[$route] -eq 200 -and
            $actual.$route.response_sha256 -ne $baseline.$route.response_sha256) {
            throw "$label / $route changed the ordinary response"
        }
    }
    "$label / inventory=$inventory display=$display ordinary=200" | Write-Host
    return $actual
}

function Check-Mode([string]$inventory, [string]$display) {
    $state = Gate status | ConvertFrom-Json
    if ($state.$sql -ne $inventory -or $state.$xss -ne $display) { throw "Unexpected gate state: $state" }
    $matrix.Add(@{test = 'status'; expected = @{$sql = $inventory; $xss = $display}; actual = $state})
}

function Deploy-Fixture([string]$release, [string]$sqlHash, [string]$xssHash) {
    Gate prepare-release $release | Out-Null
    Reject 'Release is pending' @('retire', $sql, 'push')
    $prior = Invoke-Compose ps -q fixture-release
    $env:PURPLE_LAB_RELEASE = $release
    Invoke-Compose up -d --wait --wait-timeout 30 fixture-release
    $current = Invoke-Compose ps -q fixture-release
    $revision = Gate running | ConvertFrom-Json
    if (-not $current -or $current -eq $prior -or $revision.$sql -ne $sqlHash -or $revision.$xss -ne $xssHash) {
        throw "Release $release did not start with the expected source hashes"
    }
    Gate finish-release | Out-Null
    $matrix.Add(@{test = "deploy $release"; expected = @{$sql = $sqlHash; $xss = $xssHash}
        actual = $revision; previous_container = $prior; running_container = $current})
}

$env:PURPLE_LAB_RELEASE = 'previous'
try {
    Invoke-Compose config --quiet
    Invoke-Compose up -d --wait --wait-timeout 45 proxy detector fixture-release
    Invoke-Compose exec -T proxy nginx -t
    Invoke-Compose run --rm -T checks | Set-Content -Encoding UTF8 (Join-Path $out 'defensive.json')
    $old = Gate running | ConvertFrom-Json
    $before = Get-Content -Raw evidence/phase-4/before.json | ConvertFrom-Json
    foreach ($finding in $before.fixtures) {
        if ($old.($finding.finding_id) -ne $finding.revision) { throw 'Pre-fix fixture revision mismatch' }
    }
    $approved = Get-Content -Raw lab/checks/approved-revisions.json | ConvertFrom-Json
    $baseline = Check-Http 'Default IDS' 200 200
    Reject 'Unsupported operation for this approval or mode' @('enable', $sql, 'unapproved')
    foreach ($finding in $sql, $xss) {
        Gate enable $finding $Approval | Out-Null
        Gate signal $finding eligible | Out-Null
    }
    Check-Mode active active
    Check-Http 'Both eligible gates' 403 403 | Out-Null

    $controls = [ordered]@{benign = 'benign'; uncertain = 'uncertain'; unsupported = 'unsupported_family'
        ineligible = 'ineligible'; 'other-family' = 'outside_finding_scope'; learned = 'offline_model_monitoring'}
    foreach ($signal in $controls.Keys) {
        Gate signal $sql $signal | Out-Null
        Check-Http $signal 200 403 | Out-Null
        $decision = Invoke-Compose logs --no-log-prefix --no-color detector |
            Where-Object { $_ -match '^\{"event".*"route":"/purple-fixtures/inventory"' } |
            Select-Object -Last 1 | ConvertFrom-Json
        if ($decision.reason -ne $controls[$signal] -or $decision.disposition -ne 'forwarded') {
            throw "Wrong recorded policy decision for $signal"
        }
        if ($signal -in ('uncertain', 'unsupported') -and $decision.event -ne 'detector_alert') {
            throw "Expected an alert for $signal"
        }
        $matrix.Add(@{test = "policy $signal"; expected = $controls[$signal]; actual = $decision})
    }
    Gate signal $sql eligible | Out-Null
    Reject 'Untrusted or stale retest evidence' @('retire', $sql, 'pr')
    Reject 'Untrusted or stale retest evidence' @('retire', $sql, 'stale')
    Reject 'Missing retest evidence' @('retire', $sql, 'missing')
    Reject 'Approved fix is not the running revision' @('retire', $sql, 'push')
    Check-Http 'CI passes while old release runs' 403 403 | Out-Null

    Deploy-Fixture 'sql-fixed' $approved.$sql $old.$xss
    Reject 'Missing retest evidence' @('retire', $sql, 'missing')
    Check-Http 'Fixed release without verified evidence' 403 403 | Out-Null
    Gate retire $sql push | Out-Null
    Reject 'Approved fix is not the running revision' @('retire', $xss, 'push')
    Check-Mode retired active
    Check-Http 'Retired SQLi only' 200 403 | Out-Null
    Invoke-Compose restart proxy detector
    Invoke-Compose up -d --wait --wait-timeout 30 proxy detector
    Check-Mode retired active
    Check-Http 'Proxy and detector restarted' 200 403 | Out-Null

    Invoke-Compose stop detector
    Check-Http 'Scoped detector outage' 200 503 | Out-Null
    Invoke-Compose up -d --wait --wait-timeout 30 detector
    Check-Http 'Detector recovered' 200 403 | Out-Null
    Deploy-Fixture 'previous' $old.$sql $old.$xss
    Check-Mode active active
    Check-Http 'Older revision rolled back' 403 403 | Out-Null

    Invoke-Compose stop detector
    Check-Http 'Both active during outage' 503 503 | Out-Null
    Invoke-Compose run --rm --no-deps -T detector gate monitor $sql | Out-Null
    Check-Http 'Manual SQLi return to IDS during outage' 200 503 | Out-Null
    Invoke-Compose up -d --wait --wait-timeout 30 detector
    Check-Mode manual active
    Check-Http 'Manual IDS persists on detector recovery' 200 403 | Out-Null

    $events = Invoke-Compose logs --no-log-prefix --no-color proxy detector |
        Where-Object { $_ -match '^\{"event"' }
    $events | Set-Content -Encoding UTF8 (Join-Path $out 'events.jsonl')
    $entries = $events | ForEach-Object { $_ | ConvertFrom-Json }
    foreach ($route in '/purple-fixtures/inventory', '/purple-fixtures/display') {
        if (-not ($entries | Where-Object { $_.route -eq $route -and $_.disposition -eq 'blocked' -and
                $_.reason -eq 'simulated_gate_block' -and $_.source -eq 'controlled_lab' })) {
            throw "No eligible policy block recorded for $route"
        }
    }
    if (-not ($entries | Where-Object { $_.route -eq '/purple-fixtures/display' -and
            $_.reason -eq 'unavailable' -and $_.disposition -eq 'unavailable' })) {
        throw 'Scoped fail-closed health event missing'
    }
    if (-not ($entries | Where-Object { $_.route -eq '/purple-fixtures/inventory' -and
            $_.reason -eq 'unavailable' -and $_.disposition -eq 'forwarded' })) {
        throw 'Fail-open IDS health event missing'
    }
    Gate audit | Set-Content -Encoding UTF8 (Join-Path $out 'audit.jsonl')
    $audit = Get-Content (Join-Path $out 'audit.jsonl') | ForEach-Object { $_ | ConvertFrom-Json }
    if (-not ($audit | Where-Object { $_.action -eq 'monitor' -and $_.finding_id -eq $sql -and $_.mode -eq 'manual' })) {
        throw 'Manual return to IDS was not audited'
    }
    "Phase 4 matrix passed ($($matrix.Count) records)."
} finally {
    $matrix | ConvertTo-Json -Depth 8 | Set-Content -Encoding UTF8 (Join-Path $out 'matrix.json')
    Invoke-Compose down --volumes
    $env:PURPLE_LAB_RELEASE = $releaseBefore
}
