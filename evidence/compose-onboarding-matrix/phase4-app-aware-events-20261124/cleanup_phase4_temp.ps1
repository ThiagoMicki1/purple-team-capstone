$ErrorActionPreference = 'Stop'
$tempRoot = [IO.Path]::GetFullPath($env:TEMP).TrimEnd([char]'\') + '\'
$targets = @(Get-ChildItem -LiteralPath $env:TEMP -Directory -Filter 'purple-phase4-*')
$verified = @()

foreach ($item in $targets) {
    $path = [IO.Path]::GetFullPath($item.FullName)
    if (-not $path.StartsWith($tempRoot, [StringComparison]::OrdinalIgnoreCase) -or
        $item.Name -notmatch '^purple-phase4-(express|django)-[A-Za-z0-9_-]+$' -or
        ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw "Refusing unverified cleanup target: $path"
    }

    $children = @(Get-ChildItem -LiteralPath $path -Force | Select-Object -ExpandProperty Name)
    if (-not ($children -contains '.git' -and $children -contains 'compose.yaml' -and
              (($children -contains 'app.mjs') -or ($children -contains 'app.py')))) {
        throw "Target does not match a Phase 4 framework fixture: $path"
    }

    $framework = if ($children -contains 'app.mjs') { 'express' } else { 'django' }
    $verified += [pscustomobject]@{ path = $path; framework = $framework }
}

foreach ($item in $verified) {
    Remove-Item -LiteralPath $item.path -Recurse -Force
}

$remaining = @(Get-ChildItem -LiteralPath $env:TEMP -Directory -Filter 'purple-phase4-*' |
    Select-Object -ExpandProperty FullName)
$record = [ordered]@{
    verified_temp_root = $tempRoot
    removed = $verified
    remaining_phase4_temp_directories = $remaining
    all_removed = ($remaining.Count -eq 0)
    note = 'Removed only temporary Express/Django fixture checkouts from this Phase 4 run and its failed retries.'
}
$evidencePath = Join-Path $PSScriptRoot 'retry-7\phase4-temp-checkout-cleanup.json'
[IO.File]::WriteAllText($evidencePath, ($record | ConvertTo-Json -Depth 5))
if ($remaining.Count -ne 0) {
    throw 'Phase 4 temporary checkout cleanup incomplete'
}
Get-Content -LiteralPath $evidencePath -Raw
