$ErrorActionPreference = 'Stop'
$expressImage = 'purple-onboarding-express:local'
$djangoImage = 'purple-onboarding-django:local'
$expressId = docker image inspect --format '{{.Id}}' $expressImage
if ($LASTEXITCODE -ne 0) { throw 'Express image lookup failed' }
$djangoId = docker image inspect --format '{{.Id}}' $djangoImage
if ($LASTEXITCODE -ne 0) { throw 'Django image lookup failed' }
$expressContent = docker run --rm --network none --entrypoint sha256sum $expressImage /app/app.mjs /app/health.test.mjs
if ($LASTEXITCODE -ne 0) { throw 'Express image content hash failed' }
$djangoContent = docker run --rm --network none --entrypoint sha256sum $djangoImage /app/app.py
if ($LASTEXITCODE -ne 0) { throw 'Django image content hash failed' }

$expressParser = @'
const assert = require("node:assert/strict");
const express = require("express");
const app = express();
function bound(value) {
  let bytes = Buffer.from(value, "utf8");
  if (bytes.length <= 2048) return value;
  bytes = bytes.subarray(0, 2048);
  while (bytes.length) {
    try { return new TextDecoder("utf-8", { fatal: true }).decode(bytes); }
    catch { bytes = bytes.subarray(0, bytes.length - 1); }
  }
  return "";
}
app.get("/fixture", (req, res) => {
  const raw = req.query.q;
  const value = typeof raw === "string" && raw.length ? bound(raw) : null;
  res.json({value, duplicate: Array.isArray(raw), missing: raw === undefined});
});
const server = app.listen(0, "127.0.0.1", async () => {
  const base = "http://127.0.0.1:" + server.address().port + "/fixture";
  try {
    const get = async (query) => (await (await fetch(base + query)).json());
    assert.equal((await get("?q=O%27Brien+guide")).value, "O'Brien guide");
    assert.equal((await get("?q=plus%2Bsign")).value, "plus+sign");
    assert.equal((await get("?q=%2527")).value, "%27");
    assert.equal((await get("?q=")).value, null);
    assert.equal((await get("?x=1")).missing, true);
    assert.equal((await get("?q=a&q=b")).duplicate, true);
    assert.equal((await get("?q=" + encodeURIComponent("a".repeat(2048) + String.fromCharCode(0xE9)))).value.length, 2048);
    assert.equal((await get("?q=" + encodeURIComponent("a".repeat(2047) + String.fromCharCode(0xE9)))).value.length, 2047);
    console.log(JSON.stringify({framework:"Express 5.1.0", fixtures:8, passed:true,
      decode_once:true, duplicate_rejected:true, empty_and_missing_rejected:true, utf8_bound:2048}));
  } catch (error) { console.error(error.message); process.exitCode = 1; }
  finally { server.close(); }
});
'@
$expressParserResult = $expressParser | docker run -i --rm --network none --entrypoint node $expressImage -
if ($LASTEXITCODE -ne 0) { throw 'Express parser fixtures failed' }

$expressSample = @'
import assert from "node:assert/strict";
import { app } from "./app.mjs";
const server = app.listen(0, "127.0.0.1", async () => {
  const base = "http://127.0.0.1:" + server.address().port + "/health";
  try {
    const bodies = [];
    for (const query of ["", "?q=O%27Brien+guide", "?q=SELECT+templates"]) {
      const response = await fetch(base + query);
      assert.equal(response.status, 200);
      bodies.push(await response.text());
    }
    assert.equal(new Set(bodies).size, 1);
    assert.equal(bodies[0], '{"ready":true}');
    console.log(JSON.stringify({app:"Express sample", route:"/health", user_input_profile:false,
      ordinary_queries:3, status:200, response_unchanged:true, passed:true}));
  } catch (error) { console.error(error.message); process.exitCode = 1; }
  finally { server.close(); }
});
'@
$expressSampleResult = $expressSample | docker run -i --rm --network none --entrypoint node $expressImage --input-type=module -
if ($LASTEXITCODE -ne 0) { throw 'Express sample route fixtures failed' }
$expressHealthResult = docker run --rm --network none --entrypoint node $expressImage --test health.test.mjs
if ($LASTEXITCODE -ne 0) { throw 'Express health test failed' }

$djangoParser = @'
import json
from django.conf import settings
if not settings.configured:
    settings.configure(SECRET_KEY="inert-fixture", DEFAULT_CHARSET="utf-8")
import django
django.setup()
from django.test import RequestFactory
rf = RequestFactory()
def extract(url):
    request = rf.get(url)
    values = request.GET.getlist("q")
    if len(values) != 1 or not values[0]:
        return None
    raw = values[0].encode("utf-8")
    return raw[:2048].decode("utf-8", errors="ignore")
assert extract("/fixture?q=O%27Brien+guide") == "O'Brien guide"
assert extract("/fixture?q=plus%2Bsign") == "plus+sign"
assert extract("/fixture?q=%2527") == "%27"
assert extract("/fixture?q=") is None
assert extract("/fixture?x=1") is None
assert extract("/fixture?q=a&q=b") is None
assert len(extract("/fixture?q=" + "a"*2048 + "%C3%A9")) == 2048
assert len(extract("/fixture?q=" + "a"*2047 + "%C3%A9")) == 2047
print(json.dumps({"framework":"Django 5.2.0", "fixtures":8, "passed":True,
       "decode_once":True, "duplicate_rejected":True, "empty_and_missing_rejected":True,
       "utf8_bound":2048}))
'@
$djangoParserResult = $djangoParser | docker run -i --rm --network none --entrypoint python $djangoImage -
if ($LASTEXITCODE -ne 0) { throw 'Django parser fixtures failed' }

$djangoSample = @'
import json, os
os.environ.setdefault("DB_HOST", "db")
os.environ.setdefault("DB_PASSWORD", "inert")
from unittest.mock import Mock, patch
import app as sample
from django.test import RequestFactory
cursor = Mock()
cursor.fetchone.return_value = (1,)
class CursorContext:
    def __enter__(self): return cursor
    def __exit__(self, *_args): return False
rf = RequestFactory()
bodies = []
with patch.object(sample.connection, "cursor", return_value=CursorContext()):
    for query in ("", "?q=O%27Brien+guide", "?q=SELECT+templates"):
        response = sample.health(rf.get("/healthz" + query))
        assert response.status_code == 200
        bodies.append(response.content)
assert len(set(bodies)) == 1
assert bodies[0] == b'{"postgres_ready": true}'
assert cursor.execute.call_count == 3
print(json.dumps({"app":"Django sample", "route":"/healthz", "user_input_profile":False,
       "ordinary_queries":3, "status":200, "response_unchanged":True, "passed":True}))
'@
$djangoSampleResult = $djangoSample | docker run -i --rm --network none --entrypoint python -e DB_HOST=db -e DB_PASSWORD=inert $djangoImage -
if ($LASTEXITCODE -ne 0) { throw 'Django sample route fixtures failed' }

$sourceFiles = @(
  'tests/compose-onboarding/express/app.mjs',
  'tests/compose-onboarding/express/health.test.mjs',
  'tests/compose-onboarding/express/Dockerfile',
  'tests/compose-onboarding/django/app.py',
  'tests/compose-onboarding/django/Dockerfile',
  'lab/nginx.ids.conf',
  'lab/protection/ids.py'
)
$sourceHashes = @{}
foreach ($file in $sourceFiles) {
  $sourceHashes[$file] = (Get-FileHash -Algorithm SHA256 -LiteralPath $file).Hash.ToLowerInvariant()
}
$imageHashes = @{}
foreach ($line in $expressContent + $djangoContent) {
  $parts = $line -split '\s+'
  $imageHashes[$parts[-1]] = $parts[0]
}
if (($imageHashes['/app/app.mjs'] -ne $sourceHashes['tests/compose-onboarding/express/app.mjs']) -or ($imageHashes['/app/health.test.mjs'] -ne $sourceHashes['tests/compose-onboarding/express/health.test.mjs']) -or ($imageHashes['/app/app.py'] -ne $sourceHashes['tests/compose-onboarding/django/app.py'])) {
  throw 'App image source does not match the checked-out fixtures'
}
$report = [ordered]@{
  checkout_revision = (git rev-parse HEAD).Trim()
  express_image = $expressId.Trim()
  django_image = $djangoId.Trim()
  image_content_sha256 = $imageHashes
  framework_extraction = @(
    ($expressParserResult | ConvertFrom-Json),
    ($djangoParserResult | ConvertFrom-Json)
  )
  sample_routes = @(
    ($expressSampleResult | ConvertFrom-Json),
    ($djangoSampleResult | ConvertFrom-Json)
  )
  express_health_test_output = @($expressHealthResult)
  source_sha256 = $sourceHashes
  detector_signal = @{
    nginx = 'Fixed allowlisted path only; mirrored query and body are omitted.'
    scorer = 'Current IDS call uses method GET, target route, and empty body.'
    app_handoff = 'Neither sample app forwards an approved decoded query value to IDS.'
  }
  conclusion = 'Framework extraction fixtures pass; these sample apps remain unsuitable for SQLi input-profile coverage because their only routes are health endpoints.'
}
$out = Join-Path (Resolve-Path .).Path 'evidence/original-workflow/ten-category-phase-5/phase5-sqli-value-dev-20261120/sample-profile-checks.json'
$json = $report | ConvertTo-Json -Depth 8
[System.IO.File]::WriteAllText($out, $json + [Environment]::NewLine, [System.Text.UTF8Encoding]::new($false))
Get-Content $out
