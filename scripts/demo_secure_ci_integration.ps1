[CmdletBinding()]
param([string]$RunId = [Guid]::NewGuid().ToString("N"),
      [ValidateSet("express", "django")][string]$App = "express")

$ErrorActionPreference = "Stop"
if ($RunId -notmatch '^[a-zA-Z0-9-]+$') { throw "RunId must contain only letters, digits, or hyphens." }

$root = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$evidence = if ($App -eq "django") {
    Join-Path $root "evidence\capstone-expansion\phase-2\$RunId"
} else {
    Join-Path $root "evidence\secure-ci-integration\demo\$RunId"
}
$target = Join-Path $env:TEMP "capstone-secure-ci-$App-$RunId"
$toolRoot = Join-Path $env:TEMP "capstone-secure-ci-tools-$App-$RunId"
$artifact = Join-Path $env:LOCALAPPDATA "CapstoneSecureCIArtifacts\$App-$RunId"
$fixture = Join-Path $root "tests\compose-onboarding\$App"
$onboard = Join-Path $root "scripts\onboard_compose.py"
$installer = Join-Path $root "scripts\secure_ci_onboard.py"
$utf8 = New-Object System.Text.UTF8Encoding($false)
$python = (Get-Command python -ErrorAction Stop).Source
$port = if ($App -eq "django") { 8000 } else { 3000 }
$health = if ($App -eq "django") { "/healthz" } else { "/health" }

if ((Test-Path $evidence) -or (Test-Path $target) -or (Test-Path $toolRoot) -or (Test-Path $artifact)) {
    throw "This run ID already exists. Choose a new RunId."
}
New-Item -ItemType Directory -Force -Path $evidence, $target, $artifact | Out-Null
Get-ChildItem -LiteralPath $fixture -File | Copy-Item -Destination $target

function Write-JsonFile([string]$Path, $Value) {
    $json = $Value | ConvertTo-Json -Depth 30
    [System.IO.File]::WriteAllText($Path, $json + "`n", $utf8)
}

function Invoke-Logged([string]$WorkingDirectory, [string]$Executable, [string[]]$Arguments,
                       [string]$LogPath, [switch]$AllowFailure) {
    $oldCount = $env:GIT_CONFIG_COUNT
    $env:GIT_CONFIG_COUNT = "0"
    Push-Location -LiteralPath $WorkingDirectory
    try {
        $output = & $Executable @Arguments 2>&1
        $code = $LASTEXITCODE
        $lines = @($output | ForEach-Object { $_.ToString() })
        [System.IO.File]::WriteAllLines($LogPath, [string[]]$lines, $utf8)
    }
    finally {
        Pop-Location
        if ($null -eq $oldCount) { Remove-Item Env:GIT_CONFIG_COUNT -ErrorAction SilentlyContinue }
        else { $env:GIT_CONFIG_COUNT = $oldCount }
    }
    if ($code -ne 0 -and -not $AllowFailure) { throw "$Executable failed with exit code $code; see $LogPath" }
    return $code
}

function Invoke-Git([string[]]$Arguments) {
    $oldCount = $env:GIT_CONFIG_COUNT
    $env:GIT_CONFIG_COUNT = "0"
    Push-Location -LiteralPath $target
    try {
        $output = & git @Arguments 2>&1
        $code = $LASTEXITCODE
    }
    finally {
        Pop-Location
        if ($null -eq $oldCount) { Remove-Item Env:GIT_CONFIG_COUNT -ErrorAction SilentlyContinue }
        else { $env:GIT_CONFIG_COUNT = $oldCount }
    }
    if ($code -ne 0) { throw "git $($Arguments -join ' ') failed: $($output -join ' ')" }
}

function Get-GitOutput([string[]]$Arguments) {
    $oldCount = $env:GIT_CONFIG_COUNT
    $env:GIT_CONFIG_COUNT = "0"
    Push-Location -LiteralPath $target
    try {
        $output = & git @Arguments 2>&1
        $code = $LASTEXITCODE
    }
    finally {
        Pop-Location
        if ($null -eq $oldCount) { Remove-Item Env:GIT_CONFIG_COUNT -ErrorAction SilentlyContinue }
        else { $env:GIT_CONFIG_COUNT = $oldCount }
    }
    if ($code -ne 0) { throw "git $($Arguments -join ' ') failed: $($output -join ' ')" }
    return [string]::Join("`n", [string[]]@($output | ForEach-Object { $_.ToString() })).Trim()
}

Invoke-Git @("init", "-b", "main")
Invoke-Git @("config", "user.name", "Disposable Fixture Owner")
Invoke-Git @("config", "user.email", "fixture-owner@example.invalid")
Invoke-Git @("add", "--all")
Invoke-Git @("commit", "-m", "checked-in Express fixture")
$baseRevision = Get-GitOutput @("rev-parse", "HEAD")
$review = Join-Path $evidence "review"
$inspectOutput = Join-Path $evidence "normal-inspect.stdout.txt"
$inspectArgs = @("-B", $onboard, "inspect", "--compose", "compose.yaml", "--status", "prelaunch",
                 "--service", "web", "--port", "$port", "--health", $health)
if ($App -eq "express") { $inspectArgs += @("--defensive-service", "defensive") }
$inspectArgs += @("--secure-ci-output", $review)
$null = Invoke-Logged $target $python $inspectArgs $inspectOutput
$inspection = Get-Content -LiteralPath $inspectOutput -Raw | ConvertFrom-Json
$proposal = Get-Content -LiteralPath (Join-Path $review "proposal.json") -Raw | ConvertFrom-Json
if ($inspection.secure_ci.status -ne "awaiting approval" -or -not $inspection.secure_ci.target_unchanged) {
    throw "Normal onboarding did not return a read-only secure CI recommendation."
}
if ($proposal.inventory.app_profile -ne "$App-compose") { throw "Proposal selected the wrong app profile." }
$scope = @($proposal.approval_scope | Sort-Object)
if ($scope.Count -eq 0) { throw "The fixture proposal has no managed additions." }

$approvalPath = Join-Path $evidence "owner-approval.simulated.json"
$approval = [ordered]@{
    schema_version = "secure-ci-owner-approval/v1"
    decision = "approve"
    approved_by = "Disposable fixture owner"
    approved_at_utc = [DateTime]::UtcNow.ToString("o")
    repository_id = $proposal.target.repository_id
    target_root = $proposal.target.root
    base_revision = $proposal.target.base_revision
    proposal_digest = $proposal.proposal_digest
    scope = $scope
    simulation = $true
}
Write-JsonFile $approvalPath $approval
$record = Join-Path $evidence "install-record.json"
$installPrefix = @("-B", $installer, "install", "--repo", $target, "--proposal",
                   (Join-Path $review "proposal.json"), "--approval", $approvalPath,
                   "--record", $record, "--allow-simulated-approval")
$null = Invoke-Logged $target $python ($installPrefix + @()) (Join-Path $evidence "install-preview.stdout.txt")
$preview = Get-Content -LiteralPath (Join-Path $evidence "install-preview.stdout.txt") -Raw | ConvertFrom-Json
$previewDifference = @(Compare-Object -ReferenceObject $scope -DifferenceObject @($preview.files_to_add | Sort-Object))
if ($previewDifference.Count -ne 0) {
    throw "Preview file set differs from the simulated approval scope."
}
$null = Invoke-Logged $target $python ($installPrefix + @("--apply")) (Join-Path $evidence "install-apply.stdout.txt")
$null = Invoke-Logged $target $python ($installPrefix + @("--apply")) (Join-Path $evidence "install-reapply.stdout.txt")
$apply = Get-Content -LiteralPath (Join-Path $evidence "install-apply.stdout.txt") -Raw | ConvertFrom-Json
$repeat = Get-Content -LiteralPath (Join-Path $evidence "install-reapply.stdout.txt") -Raw | ConvertFrom-Json
if ($apply.files_added -ne $scope.Count -or $repeat.files_added -ne 0) {
    throw "Install or idempotent reapply did not match the reviewed scope."
}
$createdText = Get-GitOutput @("ls-files", "--others", "--exclude-standard")
$created = @($createdText -split "`n" | Where-Object { $_ } | Sort-Object)
$createdDifference = @(Compare-Object -ReferenceObject $scope -DifferenceObject $created)
if ($createdDifference.Count -ne 0) { throw "Created files differ from the approved scope." }

Invoke-Git @("add", "--all")
Invoke-Git @("commit", "-m", "install approved secure CI fixture")
$releaseRevision = Get-GitOutput @("rev-parse", "HEAD")
$clean = Get-GitOutput @("status", "--porcelain=v1", "--untracked-files=all")
if ($clean) { throw "Release checkout is not clean after the reviewed install commit." }

$toolVenv = $toolRoot
$null = Invoke-Logged $target $python @("-B", "-m", "venv", $toolVenv) (Join-Path $evidence "tool-venv.stdout.txt")
$toolPython = Join-Path $toolVenv "Scripts\python.exe"
$null = Invoke-Logged $target $toolPython @("-m", "pip", "install", "--disable-pip-version-check", "detect-secrets==1.5.0") `
    (Join-Path $evidence "detect-secrets-install.stdout.txt")
$env:PATH = (Join-Path $toolVenv "Scripts") + ";" + $env:PATH

$ciDir = Join-Path $evidence "local-ci"
New-Item -ItemType Directory -Force -Path $ciDir | Out-Null
$ciResults = [ordered]@{}
foreach ($job in @("unit", "semgrep", "secrets", "compose")) {
    $report = Join-Path $ciDir "$job.json"
    $log = Join-Path $ciDir "$job.stdout.txt"
    $null = Invoke-Logged $target $python @("-B", "ci\security_ci.py", $job, "--output", $report) $log
    $ciResults[$job] = (Get-Content -LiteralPath $report -Raw | ConvertFrom-Json).result
    if ($ciResults[$job] -ne "passed") { throw "Local $job job failed; see $report" }
}
$gateLog = Join-Path $ciDir "required.stdout.txt"
$null = Invoke-Logged $target $python @("-B", "ci\security_ci.py", "aggregate", "--unit", "success",
                                         "--semgrep", "success", "--secrets", "success", "--compose", "success") $gateLog
$ciResults["required"] = "passed"

$oldSyft = $env:SYFT_BIN
$oldGrype = $env:GRYPE_BIN
$env:SYFT_BIN = Join-Path $root "evidence\secure-ci-onboarding\phase-4\tools\syft.exe"
$env:GRYPE_BIN = Join-Path $root "evidence\secure-ci-onboarding\phase-4\tools\grype.exe"
$releaseLog = Join-Path $evidence "release-run.stdout.txt"
$releaseRecordPath = Join-Path $artifact "release-record.json"
try {
    $releaseExit = Invoke-Logged $target $python @("-B", "ci\secure_release.py", "run", "--revision",
                                                   $releaseRevision, "--output", $artifact) $releaseLog -AllowFailure
}
finally {
    if ($null -eq $oldSyft) { Remove-Item Env:SYFT_BIN -ErrorAction SilentlyContinue } else { $env:SYFT_BIN = $oldSyft }
    if ($null -eq $oldGrype) { Remove-Item Env:GRYPE_BIN -ErrorAction SilentlyContinue } else { $env:GRYPE_BIN = $oldGrype }
}
if (-not (Test-Path $releaseRecordPath)) { throw "Release runner produced no record; see $releaseLog" }
$release = if (Test-Path $releaseRecordPath) { Get-Content -LiteralPath $releaseRecordPath -Raw | ConvertFrom-Json } else { $null }
if ($null -ne $release) {
    foreach ($name in @("release-record.json", "candidate.cdx.json", "grype.json", "grype-db-status.json")) {
        $source = Join-Path $artifact $name
        if (Test-Path $source) { Copy-Item -LiteralPath $source -Destination (Join-Path $evidence $name) }
    }
}

$archive = Join-Path $artifact "candidate.oci.tar"
$recordHash = if (Test-Path $releaseRecordPath) { (Get-FileHash -LiteralPath $releaseRecordPath -Algorithm SHA256).Hash.ToLowerInvariant() } else { $null }
$archiveHash = if (Test-Path $archive) { (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash.ToLowerInvariant() } else { $null }
$request = $null
if ($null -ne $release -and $release.decision -eq "eligible") {
    $request = [ordered]@{
        schema_version = "secure-ci-promotion-request/v1"
        decision = "pending_owner_approval"
        repository_id = $release.repository_id
        source_revision = $release.source_revision
        release_digest = $release.release_digest
        release_record_sha256 = $recordHash
        image_manifest_digest = $release.image.manifest_digest
        image_config_digest = $release.image.config_digest
        archive_sha256 = $archiveHash
        artifact_path = $archive
        release_record_path = $releaseRecordPath
        approval_scope = "Stage this exact OCI archive in isolated local Compose, verify the running manifest identity, health, and independent PT-BAC-001 owner/other-owner test, then tear the project down."
        hosted_actions = "not run; named disposable GitHub repository and remote-action approval are pending"
    }
    Write-JsonFile (Join-Path $evidence "promotion-request.pending.json") $request
}
[System.IO.File]::WriteAllText((Join-Path $evidence "artifact-location.txt"), $artifact + "`n", $utf8)

$summary = [ordered]@{
    schema_version = "secure-ci-integration-demo/v1"
    run_id = $RunId
    app = $App
    target_root = $target
    repository_id = $proposal.target.repository_id
    onboarding_base_revision = $baseRevision
    onboarding_status = $inspection.secure_ci.status
    proposal_digest = $proposal.proposal_digest
    exact_approved_file_set = $scope
    simulated_fixture_owner_approval = $true
    install_files_added = $apply.files_added
    idempotent_reapply_files_added = $repeat.files_added
    installed_release_revision = $releaseRevision
    release_checkout_clean = $true
    local_ci = $ciResults
    release_exit_code = $releaseExit
    release_decision = if ($release) { $release.decision } else { "not produced" }
    source_revision = if ($release) { $release.source_revision } else { $null }
    release_digest = if ($release) { $release.release_digest } else { $null }
    release_record_sha256 = $recordHash
    image_manifest_digest = if ($release) { $release.image.manifest_digest } else { $null }
    image_config_digest = if ($release) { $release.image.config_digest } else { $null }
    archive_sha256 = $archiveHash
    artifact_path = $archive
    promotion_request = if ($request) { "promotion-request.pending.json" } else { $null }
    hosted_ci = "pending named disposable repository and action-specific approval"
    exact_image_staging = if ($request) { "pending exact-release owner approval" } else { "not eligible; no staging request created" }
    finding_retest = "not run; exact image staging approval is pending"
    gate_retirement = "not attempted; separate temporary gate approval is required"
    monitoring_incident = "not created in this local demo"
    app_source_patch = "none"
    holdout_access = "none"
}
Write-JsonFile (Join-Path $evidence "verification.json") $summary
Write-Output ($summary | ConvertTo-Json -Depth 20)
