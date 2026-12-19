param(
    [Parameter(Mandatory = $true)][string]$OutputDirectory,
    [Parameter(Mandatory = $true)][string]$ApprovedFixture,
    [Parameter(Mandatory = $true)][string]$ManifestOutput
)

$ErrorActionPreference = 'Stop'
$images = [ordered]@{
    'purple-team/offline-ids:v1-17914f353edfc958' = 'sha256:444d5a13e9713bb8885cd6933d6b8c8e03ec23154bcb7da201999d5798093b29'
    'purple-team/offline-ids:juice-shop-sqli-xss-v1-20261124-gate3' = 'sha256:0a780ec24886b1d1184c0b9705e7566b05cc2ed74c53116db1d5e9b6e3a28528'
    'purple-team/offline-ids:sqli-profile-router-v2-20261124' = 'sha256:731c3da16331e201f3d72c6a13685fb181376640c0ed4897a665d97edb9d51de'
    'purple-team/juice-shop-phase5-sqli-parameterized-search:ab63d9bf0122' = 'sha256:bc25927bf367e5163c87efc8c2f90b8c952f0f1d9b1dfe42c58f7809539bb70c'
    'purple-team/vampi-sqli-safe:f16052dce83f' = 'sha256:02969bf9de186e73b80c882e716440c14039b8f8558b1c4834ab32c9605e6873'
    'purple-team/local/wordpress-catalog:phase5-sqli-json-profile-20261122' = 'sha256:86c6c5f08956d3cfef88c638e1f52d3fb8c8e3062c352f8cc4876437d6595246'
    'purple-team/local/wordpress-seed:lab' = 'sha256:b1af92432bf5c5a306996ea27a9b22d35879e12690f976a3e69331249a18bd15'
    'mariadb:11.8.5' = 'sha256:345fa26d595e8c7fe298e0c4098ed400356f502458769c8902229b3437d6da2b'
    'purple-team/local/nginx-pinned:0dcc88822d45' = 'sha256:0dcc88822d45581e65ae329f8be769762bf628d3b2bb7d2a077d4aa5c98b30e3'
    'purple-team/local/python-pinned:05a994d2344e' = 'sha256:05a994d2344eb364cc186910f4fc8786a38215f39f00d0acc25bff33a08f4177'
}
$portableSources = [ordered]@{
    'purple-team/local/nginx-pinned:0dcc88822d45' = 'docker.io/library/nginx@sha256:0dcc88822d45581e65ae329f8be769762bf628d3b2bb7d2a077d4aa5c98b30e3'
    'purple-team/local/python-pinned:05a994d2344e' = 'docker.io/library/python@sha256:05a994d2344eb364cc186910f4fc8786a38215f39f00d0acc25bff33a08f4177'
}

$output = [IO.Path]::GetFullPath($OutputDirectory)
$manifestPath = [IO.Path]::GetFullPath($ManifestOutput)
if (Test-Path -LiteralPath $output) { throw 'Choose a new output directory so no existing package is overwritten.' }
if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) {
    [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($manifestPath)) | Out-Null
}
[IO.Directory]::CreateDirectory($output) | Out-Null

$imageRecords = @()

$fixturePath = [IO.Path]::GetFullPath($ApprovedFixture)
if (-not (Test-Path -LiteralPath $fixturePath -PathType Leaf) -or (Get-Item -LiteralPath $fixturePath).Attributes -band [IO.FileAttributes]::ReparsePoint) {
    throw 'Approved fixture must be a regular local file.'
}
$fixture = Get-Content -Raw -LiteralPath $fixturePath | ConvertFrom-Json
if ($fixture.PSObject.Properties.Name -join ',' -ne 'value' -or -not ($fixture.value -is [string])) {
    throw 'Approved fixture schema differs from the reviewed value-only fixture.'
}
$sha256 = [Security.Cryptography.SHA256]::Create()
$fixtureHash = ([BitConverter]::ToString($sha256.ComputeHash([Text.Encoding]::UTF8.GetBytes($fixture.value)))).Replace('-', '').ToLowerInvariant()
$sha256.Dispose()
$fixtureBytes = [Text.Encoding]::UTF8.GetByteCount($fixture.value)
if ($fixtureHash -ne '824a362b55d17e550c2f0b2c7e503861b45c9296fa805d97d1ab9a0ae546988d' -or $fixtureBytes -ne 26) {
    throw 'Approved fixture fingerprint or size did not match.'
}
$fixtureBundlePath = Join-Path $output 'approved-sqli-fixture.json'
Copy-Item -LiteralPath $fixturePath -Destination $fixtureBundlePath

$imageBundlePath = Join-Path $output 'images.tar'
$temporaryAliases = @($portableSources.Keys)
try {
    foreach ($alias in $portableSources.Keys) {
        $source = $portableSources[$alias]
        $sourceInspect = docker image inspect $source | ConvertFrom-Json
        if ($LASTEXITCODE -ne 0 -or $sourceInspect.Id -ne $images[$alias]) {
            throw "Pinned source identity is missing or mismatched: $source"
        }
        docker image tag $source $alias
        if ($LASTEXITCODE -ne 0) { throw "Could not create local portable alias: $alias" }
    }
    foreach ($entry in $images.GetEnumerator()) {
        $inspect = docker image inspect $entry.Key | ConvertFrom-Json
        if ($LASTEXITCODE -ne 0 -or $inspect.Id -ne $entry.Value) {
            throw "Pinned image identity is missing or mismatched: $($entry.Key)"
        }
        $imageRecords += [ordered]@{
            reference = $entry.Key
            source_reference = if ($portableSources.Contains($entry.Key)) { $portableSources[$entry.Key] } else { $entry.Key }
            image_id = $inspect.Id
            size_bytes = $inspect.Size
            repo_digests = @($inspect.RepoDigests)
            purpose = if ($entry.Key -like '*juice-shop-sqli-xss*') { 'Juice Shop combined SQLi and XSS detector' }
                      elseif ($entry.Key -like '*sqli-profile-router*') { 'VAmPI and WordPress SQLi-only detector' }
                      elseif ($entry.Key -like '*offline-ids:v1-*') { 'Detector build base' }
                      elseif ($entry.Key -like '*juice-shop-phase5*') { 'Pinned Juice Shop app and profile probe' }
                      elseif ($entry.Key -like '*vampi-sqli-safe*') { 'Pinned VAmPI app' }
                      elseif ($entry.Key -like '*wordpress-catalog*') { 'Pinned WordPress app' }
                      elseif ($entry.Key -like '*wordpress-seed*') { 'Disposable WordPress catalog seed' }
                      elseif ($entry.Key -like 'mariadb:*') { 'WordPress database' }
                      elseif ($entry.Key -like '*nginx-pinned*') { 'Pinned isolated proxy; local alias resolved to source digest and checked by image ID' }
                      else { 'Pinned benign cross-app probe runtime; local alias resolved to source digest and checked by image ID' }
        }
    }
    docker image save --output $imageBundlePath @($images.Keys)
    if ($LASTEXITCODE -ne 0) { throw 'Docker image save failed.' }
}
finally {
    foreach ($alias in $temporaryAliases) {
        docker image rm $alias 2>$null | Out-Null
    }
}
$imageBundleHash = (Get-FileHash -LiteralPath $imageBundlePath -Algorithm SHA256).Hash.ToLowerInvariant()
$imageBundleBytes = (Get-Item -LiteralPath $imageBundlePath).Length
$fixtureBundleHash = (Get-FileHash -LiteralPath $fixtureBundlePath -Algorithm SHA256).Hash.ToLowerInvariant()

$manifest = [ordered]@{
    schema_version = 1
    images = $imageRecords
    image_bundle = [ordered]@{ file = 'images.tar'; sha256 = $imageBundleHash; bytes = $imageBundleBytes }
    fixtures = [ordered]@{
        approved_sqli = [ordered]@{
            file = 'approved-sqli-fixture.json'; file_sha256 = $fixtureBundleHash
            value_sha256 = $fixtureHash; value_bytes = $fixtureBytes
            destination = 'isolated detector scorer only; never app or proxy'
        }
        juice_shop_xss = [ordered]@{
            embedded_in = 'combined Juice Shop detector image and /protection/juice_shop_onboarding_check.py'
            source_sha256 = (Get-FileHash lab/protection/juice_shop_onboarding_check.py -Algorithm SHA256).Hash.ToLowerInvariant()
            input = 'existing escaped-code harmless fixture; scorer only'
        }
    }
    frozen_detectors = [ordered]@{
        sqli_router_sha256 = '96153eb4570091d8ca8de05e0c721dc35770ecdd91ecafd6e16f9e2d895beac5'
        sqli_router_code_sha256 = 'e6230660fbd881cac4030f559356556e811630c71ce387de10ef3e0150973d6a'
        model_a = [ordered]@{ sha256 = '05a49b0bf0c70fa289b976010aa61b1c9ddf0902eb485c852f37dd229f5c2828'; vectorizer_sha256 = 'bd9ec5824b779b263e4b6ac17891ef64e9b43a86063abc1c04a8fffe145180cd'; threshold = 0.20708153611682614 }
        model_b = [ordered]@{ sha256 = 'e8f8e610ae56f9d9169b1a8bff582ec9c22bf27738e0659408a3716839d76f76'; vectorizer_sha256 = 'daf8b2330557e9ca4feb28a340417626bc4c9394f0b4474891ec28c7fce184cb'; threshold = 0.35786529154200997; fingerprint = 'b6a234a6bab4b2b10c99a1f814a91e92e014c594eec6a2d24bece5c497421804' }
        xss_model = [ordered]@{ sha256 = '700aec00d810ccdc9b6e7790566d91076c161ced1715033c088af244dcb31ef5'; vectorizer_sha256 = 'ef172c210a8bd8b178c7c90342565edeaa9462a9682bf92ea2e12d32822ba7ed'; threshold = 0.7574261506846934; fingerprint = '86664e7f60734b0d4e4bb1084ad9b7c8242bacc68c995f684febb399c3bedff5' }
    }
}
[IO.File]::WriteAllText($manifestPath, ($manifest | ConvertTo-Json -Depth 12) + "`n", [Text.UTF8Encoding]::new($false))
[ordered]@{
    status = 'PASS'
    image_count = $imageRecords.Count
    image_bundle_bytes = $imageBundleBytes
    image_bundle_sha256 = $imageBundleHash
    fixture_sha256 = $fixtureHash
    fixture_bytes = $fixtureBytes
    manifest = $manifestPath
    bundle_directory = $output
} | ConvertTo-Json -Depth 4
