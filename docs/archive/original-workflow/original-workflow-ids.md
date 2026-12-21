# Purple Team local IDS monitoring

Run from the capstone root with the synthetic Juice Shop lab. The overlay mirrors an allowlisted request to the detector while the existing proxy forwards the original request to Juice Shop. The app and detector use isolated Compose networks with no published ports. [NGINX mirror module](https://nginx.org/en/docs/http/ngx_http_mirror_module.html)

```powershell
$ids = @('-p', 'purple-ids-local', '--env-file', 'lab/onboarding.env',
    '-f', 'lab/compose.yaml', '-f', 'lab/compose.checks.yaml',
    '-f', 'lab/compose.isolated.yaml', '-f', 'lab/compose.ids.yaml')
docker compose @ids up -d --build --wait proxy detector
docker compose @ids run --rm -T checks
docker compose @ids logs --no-log-prefix detector proxy
```

The approved lab scoring input is `GET`, a fixed allowlisted path, and an empty body field. The five paths are `/`, `/api/Products`, `/rest/products/search`, `/api/Products/1`, and `/rest/products/1/reviews`. The scoring copy excludes query parameters, request bodies, original headers, credentials, cookies, and client addresses. The original request keeps its normal application behavior.

Decision and incident evidence records include the app ID, environment, category list, frozen model version, optional finding ID and gate-rule version, and enforcement outcome. The onboarding manifest records the same app/environment scope and ten-category coverage matrix. SQLi and XSS can be marked configured when their fixed-route mirror is installed; this does not verify category coverage. All other categories remain unsupported until a trusted signal and independent check are available.

The detector verifies the frozen manifest, runtime code hash, model bundle digests, and library versions before serving readiness at `/ready` on the detector’s internal port. NGINX uses 100 ms DNS, connect, and send timeouts and a 200 ms read timeout for the mirror, with zero retries. Detector errors leave the application response on its normal forwarding path. An unavailable detector or timeout creates a redacted `monitoring_health_alert` in the proxy log. A health alert uses a null model version because the proxy could not obtain a decision for that request.

Decision logs record the fixed route, model version, flagged families, source, and monitoring disposition. A flagged decision emits a `detector_alert` and opens an incident. Container logs are limited to two 1 MB files per proxy and detector. The lab volume holds redacted incident records. Repeated identical decisions share an active incident, and a later decision can open a new incident after closure. Use the incident ID from `list` to take each action in order.

```powershell
docker compose @ids exec -T detector python -B /protection/ids.py list
$incidentId = Read-Host 'Incident ID'
docker compose @ids exec -T detector python -B /protection/ids.py acknowledge $incidentId
docker compose @ids exec -T detector python -B /protection/ids.py investigate $incidentId
docker compose @ids exec -T detector python -B /protection/ids.py document $incidentId
docker compose @ids exec -T detector python -B /protection/ids.py close $incidentId
docker compose @ids down
```

Use `down` to keep the volume for later incident review. Use `down --volumes` to discard synthetic lab incidents at the end of a disposable exercise. A live pilot requires separate approval. The path-only lab measurements cover the listed ordinary routes and the frozen model’s lab behavior.
