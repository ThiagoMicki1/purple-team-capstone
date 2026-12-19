$ErrorActionPreference = 'Stop'

$images = @(docker image ls --format '{{.Repository}}:{{.Tag}}')
if ($LASTEXITCODE -ne 0) { throw 'Docker image inventory failed.' }
$temporaryImages = @($images | Where-Object { $_ -like 'purple-assessment/*' })

$containers = @(docker ps -a --format '{{.Names}}')
if ($LASTEXITCODE -ne 0) { throw 'Docker container inventory failed.' }
$temporaryContainers = @($containers | Where-Object { $_ -like '*purple-assessment*' })

$candidateReference = 'purple-onboarding-express:phase2-assessment-reviewed-20261125'
$candidateInspect = docker image inspect --format '{{.Id}}' $candidateReference
if ($LASTEXITCODE -ne 0) { throw 'Pinned candidate image is unavailable.' }
$candidateId = $candidateInspect.Trim()
$expectedCandidateId = 'sha256:b198262b406b1613ac60b6d8e0e518dd39f437521f8648e5414951ec2bdc90b1'

$report = [ordered]@{
    result = if ($temporaryImages.Count -eq 0 -and $temporaryContainers.Count -eq 0 -and $candidateId -eq $expectedCandidateId) { 'passed' } else { 'failed' }
    temporary_assessment_images = $temporaryImages
    temporary_assessment_containers = $temporaryContainers
    pinned_candidate = [ordered]@{ reference = $candidateReference; expected_id = $expectedCandidateId; actual_id = $candidateId; identity_matches = ($candidateId -eq $expectedCandidateId) }
}
$json = $report | ConvertTo-Json -Depth 5
$reportPath = Join-Path $PSScriptRoot 'phase2-cleanup-verification.json'
[System.IO.File]::WriteAllText($reportPath, $json + "`n", [System.Text.UTF8Encoding]::new($false))
Write-Output $json
if ($report.result -ne 'passed') { exit 1 }
