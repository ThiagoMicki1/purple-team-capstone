$ErrorActionPreference = 'Stop'
$repo = 'C:\Users\Thiago Micki\School\Capstone'
$evidence = Join-Path $repo 'evidence\original-workflow\ten-category-phase-5\phase5-sqli-ids-staging-20261121'
$comparison = Get-Content -Raw (Join-Path $evidence 'juice-shop-ids-comparison.json') | ConvertFrom-Json
$offline = Get-Content -Raw (Join-Path $evidence 'offline-sqli-juice-shape-diagnostic.json') | ConvertFrom-Json
$inert = Get-Content -Raw (Join-Path $evidence 'juice-shop-inert-alert-check.json') | ConvertFrom-Json

if ($comparison.status -ne 'PASS' -or $comparison.cases.Count -ne 6 -or
    $comparison.signed_input_events -ne 4 -or $comparison.route_only_events -ne 6 -or
    $comparison.new_model_no_score_cases -ne 2 -or
    $comparison.false_alerts_on_benign_requests.old_frozen -ne 0 -or
    $comparison.false_alerts_on_benign_requests.input_only -ne 0 -or
    $comparison.false_alerts_on_benign_requests.either -ne 0) {
  throw 'Staging comparison summary does not match the expected results'
}
if ($comparison.candidate_fingerprint -ne '0f846003ef78f75fdf808ecbc5bf7f8c3c3065e51ca7526ddcb4dfe6e7d895a6' -or
    [math]::Abs([double]$comparison.old_threshold - 0.20708153611682614) -gt 1e-15 -or
    [math]::Abs([double]$comparison.input_only_threshold - 0.5692707254805902) -gt 1e-15) {
  throw 'Staging model or threshold changed'
}
$validationSqli = 0
$validationSqliProperty = $offline.offline_metrics.clean_validation_diagnostic.class_counts.PSObject.Properties['sqli']
if ($null -ne $validationSqliProperty) { $validationSqli = [int]$validationSqliProperty.Value }
if ($offline.candidate_materialization.fingerprint -ne '0f846003ef78f75fdf808ecbc5bf7f8c3c3065e51ca7526ddcb4dfe6e7d895a6' -or
    [math]::Abs([double]$offline.candidate_materialization.threshold - 0.5692707254805902) -gt 1e-15 -or
    $offline.offline_metrics.train_in_sample_diagnostic.class_counts.sqli -ne 7 -or $validationSqli -ne 0) {
  throw 'Offline diagnostic artifact does not match the expected data/model contract'
}
if ($inert.status -ne 'PASS' -or $inert.alert.event -ne 'detector_alert' -or
    $inert.alert.source -ne 'inert_test' -or $inert.alert.disposition -ne 'monitor_only' -or
    @($inert.alert.categories) -notcontains 'sqli' -or -not $inert.cleanup_verified) {
  throw 'Inert IDS alert result is missing or unexpected'
}

$rawFixtures = @('Notebook', "O'Brien", "O''Brien", ('caf' + [char]0x00E9),
                ('caf' + [char]0x00C3 + [char]0x00A9))
foreach ($file in (Get-ChildItem $evidence -File -Recurse | Where-Object { $_.Extension -in '.json', '.log' })) {
  $contents = Get-Content -Raw -LiteralPath $file.FullName
  foreach ($fixture in $rawFixtures) {
    if ($contents.Contains($fixture)) { throw "Raw benign fixture found in $($file.FullName)" }
  }
}
foreach ($project in @('capstone-p5-sqli-ids-20261121', 'capstone-p5-sqli-inert-20261121')) {
  if ((docker ps -a --filter "label=com.docker.compose.project=$project" --format '{{.ID}}') -or
      (docker network ls --filter "label=com.docker.compose.project=$project" --format '{{.ID}}') -or
      (docker volume ls --filter "label=com.docker.compose.project=$project" --format '{{.Name}}')) {
    throw "Compose resources remain for $project"
  }
}
Write-Host 'PASS: fixed model contracts, reported counts, redacted evidence, inert alert, and Compose cleanup.'
