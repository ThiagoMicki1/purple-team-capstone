$ErrorActionPreference = 'Stop'

$project = 'purple-assessment-phase3'
$files = @(
    'lab/compose.yaml',
    'lab/compose.checks.yaml',
    'lab/compose.isolated.yaml'
)
$compose = @('compose', '--env-file', 'lab/onboarding.env', '-p', $project)
foreach ($file in $files) { $compose += @('-f', $file) }
docker @compose down --volumes --remove-orphans
if ($LASTEXITCODE -ne 0) { throw 'Isolated Compose teardown failed.' }

$containers = @(docker ps -a -q --filter "label=com.docker.compose.project=$project")
$networks = @(docker network ls -q --filter "label=com.docker.compose.project=$project")
$volumes = @(docker volume ls -q --filter "label=com.docker.compose.project=$project")
if ($LASTEXITCODE -ne 0) { throw 'Could not inspect cleanup state.' }

$result = if ($containers.Count -eq 0 -and $networks.Count -eq 0 -and $volumes.Count -eq 0) { 'passed' } else { 'failed' }
$report = [ordered]@{
    project = $project
    result = $result
    remaining_containers = $containers
    remaining_networks = $networks
    remaining_volumes = $volumes
    app_and_detector_images_retained = $true
}
$out = Join-Path $PSScriptRoot 'lab-compose-cleanup.json'
[System.IO.File]::WriteAllText($out, (($report | ConvertTo-Json -Depth 4) + "`n"), [System.Text.UTF8Encoding]::new($false))
Get-Content -LiteralPath $out
if ($result -ne 'passed') { exit 1 }
