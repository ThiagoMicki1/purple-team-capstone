param(
    [Parameter(Mandatory)][ValidateSet('Validate', 'Start', 'Check', 'AssessSql', 'ReviewSql', 'Stop')][string]$Action,
    [Parameter(Mandatory)][ValidatePattern('^\d{8}-\d{6}$')][string]$RunId
)

$ErrorActionPreference = 'Stop'
$CapstoneRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..\..')).Path
$DvwaSource = Join-Path (Split-Path -Parent $CapstoneRoot) 'DVWA-Acceptance-Source'
$DvwaRevision = '502ac150ce37c20ca6e04cab7c5ca959f315f2d0'
$DvwaComposeFile = Join-Path $DvwaSource 'compose.yml'
if (-not (Test-Path -LiteralPath $DvwaComposeFile -PathType Leaf)) {
    throw "The pinned source checkout is required at '$DvwaSource'."
}

$EvidenceDirectory = Join-Path $CapstoneRoot "evidence\dvwa-acceptance\$RunId"
if ($Action -eq 'ReviewSql') {
    $reviewFile = Join-Path $EvidenceDirectory 'sql-binding-review.json'
    if (Test-Path -LiteralPath $reviewFile) { throw "A review is already recorded in $reviewFile." }
    $reportFile = Get-ChildItem -LiteralPath $EvidenceDirectory -File -Filter 'sql-binding-assessment-*.json' |
        Sort-Object Name -Descending | Select-Object -First 1
    if (-not $reportFile) { throw 'Run AssessSql and review its report first.' }
    $reportHash = (Get-FileHash -LiteralPath $reportFile.FullName).Hash.ToLowerInvariant()
    $report = Get-Content -Raw -LiteralPath $reportFile.FullName | ConvertFrom-Json
    $checkHash = (Get-FileHash -LiteralPath (Join-Path $PSScriptRoot 'check_sqli.php')).Hash.ToLowerInvariant()
    if ($report.run_id -ne $RunId -or $report.app_id -ne 'dvwa-acceptance' -or
        $report.finding_id -ne 'DVWA-SQLI-001' -or $report.source_revision -ne $DvwaRevision -or
        $report.image_id -notmatch '^sha256:[a-f0-9]{64}$' -or $report.check_sha256 -cne $checkHash -or
        $report.baseline_report -cnotmatch '^baseline-proxy-[0-9]{8}-[0-9]{6}-[0-9]{3}\.json$' -or
        $report.result -ne 'candidate_requires_review' -or $report.assertion_passed -isnot [bool] -or
        $report.assertion_passed -or $report.positive_control_passed -isnot [bool] -or
        -not $report.positive_control_passed -or $report.database_api_path -ne 'direct_query' -or
        $report.statement_text_varied -isnot [bool] -or -not $report.statement_text_varied -or
        $report.ordinary_lookups -ne 2 -or $report.separately_bound_parameters_per_lookup -ne 0) {
        throw 'The assessment does not contain the expected DVWA baseline finding.'
    }
    $baselineFile = Join-Path $EvidenceDirectory $report.baseline_report
    if ((Get-FileHash -LiteralPath $baselineFile).Hash.ToLowerInvariant() -cne $report.baseline_report_sha256) {
        throw 'The baseline proxy report changed after assessment.'
    }
    $baseline = Get-Content -Raw -LiteralPath $baselineFile | ConvertFrom-Json
    if ($baseline.run_id -ne $RunId -or $baseline.source_revision -ne $report.source_revision -or
        $baseline.image_id -ne $report.image_id -or $baseline.ordinary_page_status -ne 200) {
        throw 'The assessment and proxy verification describe different builds.'
    }

    Write-Output "Reviewing $($reportFile.Name)"
    $report | Select-Object finding_id, source_revision, image_id, assertion, assertion_passed,
        ordinary_lookups, database_api_path, statement_text_varied, separately_bound_parameters_per_lookup, positive_control_passed |
        Format-List | Out-Host
    if ((Read-Host 'Type CONFIRM DVWA-SQLI-001 to record your review') -cne 'CONFIRM DVWA-SQLI-001') {
        throw 'Review was not confirmed.'
    }
    $reviewer = (Read-Host 'Reviewer name').Trim()
    if (-not $reviewer) { throw 'A reviewer name is required.' }
    if ((Get-FileHash -LiteralPath $reportFile.FullName).Hash.ToLowerInvariant() -cne $reportHash) {
        throw 'The assessment changed during review.'
    }
    [ordered]@{
        run_id = $RunId
        app_id = $report.app_id
        finding_id = $report.finding_id
        source_revision = $report.source_revision
        image_id = $report.image_id
        assessment_report = $reportFile.Name
        assessment_report_sha256 = $reportHash
        reviewer = $reviewer
        reviewed_at = (Get-Date).ToUniversalTime().ToString('o')
        result = 'confirmed_defensive_finding'
    } | ConvertTo-Json | Out-File -LiteralPath $reviewFile -Encoding UTF8 -NoClobber
    Write-Output "Confirmed $($report.finding_id). Review: $reviewFile"
    return
}

if ($Action -eq 'AssessSql') {
    $baselineFile = Get-ChildItem -LiteralPath $EvidenceDirectory -File -Filter 'baseline-proxy-*.json' |
        Sort-Object Name -Descending | Select-Object -First 1
    if (-not $baselineFile) { throw 'Save the baseline proxy check before assessing SQL binding.' }
    $baseline = Get-Content -Raw -LiteralPath $baselineFile.FullName | ConvertFrom-Json
    if ($baseline.run_id -ne $RunId -or $baseline.source_revision -ne $DvwaRevision -or
        $baseline.image_id -notmatch '^sha256:[a-f0-9]{64}$' -or $baseline.ordinary_page_status -ne 200) {
        throw 'The baseline report does not identify the expected DVWA build and proxy check.'
    }

    $check = Join-Path $PSScriptRoot 'check_sqli.php'
    $mount = "type=bind,source=$check,target=/check_sqli.php,readonly"
    $output = & docker run --rm --pull never --network none --read-only --cap-drop ALL `
        --security-opt no-new-privileges --entrypoint php --mount $mount $baseline.image_id -n /check_sqli.php
    $checkExit = $LASTEXITCODE
    if ($checkExit -notin 0, 1 -or -not $output) {
        throw "The SQL binding check could not run (exit $checkExit)."
    }
    $result = ($output -join "`n") | ConvertFrom-Json
    if ($result.positive_control_passed -ne $true -or
        $result.assertion_passed -isnot [bool] -or $result.assertion_passed -ne ($checkExit -eq 0)) {
        throw 'The SQL binding check returned inconsistent evidence.'
    }

    $reportFile = Join-Path $EvidenceDirectory ('sql-binding-assessment-{0}.json' -f (Get-Date -Format 'yyyyMMdd-HHmmss-fff'))
    [ordered]@{
        run_id = $RunId
        app_id = 'dvwa-acceptance'
        finding_id = 'DVWA-SQLI-001'
        source_revision = $baseline.source_revision
        image_id = $baseline.image_id
        baseline_report = $baselineFile.Name
        baseline_report_sha256 = (Get-FileHash -LiteralPath $baselineFile.FullName).Hash.ToLowerInvariant()
        check_sha256 = (Get-FileHash -LiteralPath $check).Hash.ToLowerInvariant()
        assertion = 'Separate integer binding in the PHP MySQLi lookup'
        assertion_passed = $result.assertion_passed
        ordinary_lookups = $result.ordinary_lookups
        database_api_path = $result.database_api_path
        statement_text_varied = $result.statement_text_varied
        separately_bound_parameters_per_lookup = $result.separately_bound_parameters_per_lookup
        positive_control_passed = $result.positive_control_passed
        result = if ($result.assertion_passed) { 'successful_check' } else { 'candidate_requires_review' }
    } | ConvertTo-Json | Set-Content -LiteralPath $reportFile -Encoding UTF8
    $verdict = if ($result.assertion_passed) { 'PASS' } else { 'FAIL (candidate requires review)' }
    Write-Output "SQL binding assertion: $verdict. Report: $reportFile"
    return
}

if ($Action -in 'Start', 'Check') {
    $checkedOutRevision = git -C $DvwaSource rev-parse HEAD
    if ($LASTEXITCODE -ne 0 -or $checkedOutRevision -ne $DvwaRevision) {
        throw "The baseline check requires DVWA revision $DvwaRevision."
    }
    $sourceStatus = git -C $DvwaSource status --porcelain
    if ($LASTEXITCODE -ne 0 -or $sourceStatus) {
        throw 'The baseline check requires a clean DVWA checkout.'
    }
}

$env:DVWA_ACCEPTANCE_DIR = $PSScriptRoot.Replace('\', '/')
$env:DVWA_ACCEPTANCE_REVISION = $DvwaRevision
$Compose = @('-p', "dvwa-acceptance-$RunId", '-f', $DvwaComposeFile,
    '-f', (Join-Path $PSScriptRoot 'compose.yaml'))

function Invoke-DvwaCompose([string[]]$Command) {
    $previousPreference = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        & docker compose @Compose @Command
        if ($LASTEXITCODE -ne 0) { throw "DVWA Compose failed (exit $LASTEXITCODE): $Command" }
    } finally {
        $ErrorActionPreference = $previousPreference
    }
}

if ($Action -eq 'Stop') {
    Invoke-DvwaCompose @('down')
    return
}

$config = (Invoke-DvwaCompose @('config', '--format', 'json') | Out-String) | ConvertFrom-Json
$proxyPorts = $config.services.proxy.ports
if ($config.services.dvwa.ports -or $config.services.db.ports -or
    $proxyPorts.Count -ne 1 -or $proxyPorts[0].host_ip -ne '127.0.0.1' -or
    $proxyPorts[0].published -ne '4280' -or -not $config.networks.dvwa.internal) {
    throw 'Expected a private DVWA network and one published proxy port on 127.0.0.1:4280.'
}
Write-Output 'PASS: DVWA and MariaDB use an unpublished internal network. The proxy binds to 127.0.0.1:4280.'
if ($Action -eq 'Validate') { return }

New-Item -ItemType Directory -Force -Path $EvidenceDirectory | Out-Null
if ($Action -eq 'Start') {
    Invoke-DvwaCompose @('build', 'dvwa')
    Invoke-DvwaCompose @('up', '--no-build', '--wait')
    Invoke-DvwaCompose @('ps')
    Write-Output 'Open http://127.0.0.1:4280/ in your browser to initialize the disposable database.'
    return
}

$appContainer = Invoke-DvwaCompose @('ps', '-q', 'dvwa')
if (-not $appContainer) { throw 'No DVWA container is running in this project.' }
$image = docker inspect --format '{{.Image}}' $appContainer
if ($LASTEXITCODE -ne 0 -or -not $image) { throw 'Could not inspect the running DVWA image.' }
$labels = docker image inspect --format '{{json .Config.Labels}}' $image
if ($LASTEXITCODE -ne 0 -or
    ($labels | ConvertFrom-Json).'org.opencontainers.image.revision' -ne $DvwaRevision) {
    throw 'Running DVWA image lacks the expected baseline source label.'
}
$uri = 'http://127.0.0.1:4280/'
$response = Invoke-WebRequest -UseBasicParsing -Uri $uri -TimeoutSec 20
if ($response.StatusCode -ne 200) { throw "Unexpected ordinary page status $($response.StatusCode)." }
$reportFile = Join-Path $EvidenceDirectory ('baseline-proxy-{0}.json' -f (Get-Date -Format 'yyyyMMdd-HHmmss-fff'))
[ordered]@{
    run_id = $RunId
    source_revision = $DvwaRevision
    image_id = $image
    ordinary_page_status = [int]$response.StatusCode
    proxy_listener = '127.0.0.1:4280'
    app_ports_published = $false
    database_ports_published = $false
} | ConvertTo-Json | Set-Content -LiteralPath $reportFile -Encoding UTF8
Write-Output "PASS: An ordinary page loads through the DVWA proxy. Report: $reportFile"
