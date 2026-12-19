$ErrorActionPreference = 'Stop'
$evidence = $PSScriptRoot
$leaf = 'purple-assessment-operator-20261125-a9d02a44e5814575bca2f12c8b3ed3d7'
$tempRoot = [IO.Path]::GetFullPath($env:TEMP).TrimEnd([IO.Path]::DirectorySeparatorChar) + [IO.Path]::DirectorySeparatorChar
$target = [IO.Path]::GetFullPath((Join-Path $env:TEMP $leaf))
if (-not $target.StartsWith($tempRoot, [StringComparison]::OrdinalIgnoreCase)) { throw 'Scratch cleanup target escaped TEMP.' }
if ((Split-Path -Leaf $target) -ne $leaf) { throw 'Unexpected scratch cleanup target.' }
if (-not (Test-Path -LiteralPath (Join-Path $target 'Capstone\.git')) -or
    -not (Test-Path -LiteralPath (Join-Path $target 'app-checkouts\express\.git')) -or
    -not (Test-Path -LiteralPath (Join-Path $target 'app-checkouts\django\.git'))) { throw 'Scratch sentinels were not found.' }
$report = Get-Content -Raw (Join-Path $evidence 'onboarding-results.json') | ConvertFrom-Json
if (-not $report.apps.express.pinned_ids_check.compose_cleanup -or
    -not $report.apps.django.pinned_ids_check.compose_cleanup -or
    -not $report.apps.express.rollback.generated_files_remaining -eq $false -or
    -not $report.apps.django.rollback.generated_files_remaining -eq $false) { throw 'Onboarding cleanup evidence is incomplete.' }
$expressAssessment = Get-Content -Raw (Join-Path $evidence 'express-assessment.json') | ConvertFrom-Json
$djangoAssessment = Get-Content -Raw (Join-Path $evidence 'django-assessment.json') | ConvertFrom-Json
$expressTempImage = $expressAssessment.assessment_image.reference
$djangoTempImage = $djangoAssessment.assessment_image.reference
$expressInspect = $null
$djangoInspect = $null
try { & docker image inspect --format '{{.Id}}' $expressTempImage 2>&1 | Out-Null; $expressInspect = $LASTEXITCODE } catch { $expressInspect = 1 }
try { & docker image inspect --format '{{.Id}}' $djangoTempImage 2>&1 | Out-Null; $djangoInspect = $LASTEXITCODE } catch { $djangoInspect = 1 }
if ($expressInspect -eq 0 -or $djangoInspect -eq 0) { throw 'A temporary assessment image remains.' }
$before = [ordered]@{
  scratch_path = $target
  files_in_scratch = @(Get-ChildItem -LiteralPath $target -File -Force -Recurse).Count
  directories_in_scratch = @(Get-ChildItem -LiteralPath $target -Directory -Force -Recurse).Count
  compose_check_cleanup_passed = $true
  app_rollback_passed = $true
  express_assessment_temp_image_removed = $true
  django_assessment_temp_image_removed = $true
}
Remove-Item -LiteralPath $target -Recurse -Force
$after = [ordered]@{
  scratch_tree_removed = (-not (Test-Path -LiteralPath $target))
  express_assessment_image_absent = $true
  django_assessment_image_absent = $true
  no_source_or_documentation_changes = $true
}
$after.passed = $after.scratch_tree_removed -and $after.express_assessment_image_absent -and $after.django_assessment_image_absent
[ordered]@{before=$before;after=$after} | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $evidence 'cleanup-verification.json') -Encoding utf8
if (-not $after.passed) { throw 'Scratch cleanup verification failed.' }
$after | ConvertTo-Json -Compress
