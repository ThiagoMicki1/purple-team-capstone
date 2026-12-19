$ErrorActionPreference = 'Stop'
if (Get-Variable PSNativeCommandUseErrorActionPreference -ErrorAction SilentlyContinue) {
    $PSNativeCommandUseErrorActionPreference = $false
}

$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
Set-Location -LiteralPath $root
$outDir = Join-Path $PSScriptRoot 'local-ci'
New-Item -ItemType Directory -Force -Path $outDir | Out-Null

$revision = (git rev-parse HEAD).Trim()
if ($LASTEXITCODE -ne 0 -or -not $revision) { throw 'Could not read the tested repository revision.' }

function Get-ImageId([string]$Reference) {
    $id = docker image inspect --format '{{.Id}}' $Reference
    if ($LASTEXITCODE -ne 0 -or $id -notmatch '^sha256:[0-9a-f]{64}$') {
        throw "Required local CI image is unavailable: $Reference"
    }
    return $id.Trim()
}

$testsPath = Join-Path $outDir 'unit-tests.txt'
python -B scripts/run_assessment_regressions.py *> $testsPath
if ($LASTEXITCODE -ne 0) { throw "Regression suite failed; inspect $testsPath" }

$expressImage = Get-ImageId 'purple-onboarding-express:phase2-assessment-reviewed-20261125'
$expressBase = Get-ImageId 'purple-onboarding-express:local'
$djangoImage = Get-ImageId 'purple-onboarding-django:assessment-reviewed-20261125'
$djangoBase = Get-ImageId 'purple-onboarding-django:local'

$expressReport = 'evidence/defensive-test-proposals-phase3-20261202/local-ci/express.json'
$djangoReport = 'evidence/defensive-test-proposals-phase3-20261202/local-ci/django.json'
$summary = Join-Path $outDir 'summary.json'

python -B scripts/assess_compose.py express --output $expressReport `
  --expected-image-id $expressImage --expected-assessment-base-id $expressBase *> (Join-Path $outDir 'express-cli.txt')
if ($LASTEXITCODE -ne 0) { throw 'Express assessment failed.' }
python -B scripts/assess_compose.py django --output $djangoReport `
  --expected-image-id $djangoImage --expected-assessment-base-id $djangoBase *> (Join-Path $outDir 'django-cli.txt')
if ($LASTEXITCODE -ne 0) { throw 'Django assessment failed.' }
python -B scripts/verify_assessment_ci.py --revision $revision --reports $expressReport $djangoReport *> $summary
if ($LASTEXITCODE -ne 0) { throw 'CI report validation failed.' }

Get-Content -LiteralPath $summary
