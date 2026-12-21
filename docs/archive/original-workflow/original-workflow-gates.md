# Purple Team local per-finding gates

Run from the capstone root after separate owner approval for the lab rules. The gate overlay adds a synthetic recorder release service to the isolated Phase 3 project. The approved rules apply to `GET /purple-fixtures/inventory` for `PT-SQLI-001` and `GET /purple-fixtures/display` for `PT-XSS-001`. Juice Shop continues to serve its usual routes through the monitoring proxy.

```powershell
$gate = @('-p', 'purple-gate-local', '--env-file', 'lab/onboarding.env',
    '-f', 'lab/compose.yaml', '-f', 'lab/compose.checks.yaml', '-f', 'lab/compose.isolated.yaml',
    '-f', 'lab/compose.ids.yaml', '-f', 'lab/compose.gate.yaml')
$env:PURPLE_LAB_RELEASE = 'previous'
docker compose @gate up -d --wait proxy detector fixture-release
docker compose @gate run --rm --no-deps -T detector gate status
docker compose @gate run --rm --no-deps -T detector gate enable PT-SQLI-001 owner-approved-phase-4-lab
```

The gate starts in IDS mode. An active rule uses NGINX’s authorization subrequest to consult the same detector service. An eligible controlled decision matching the enrolled family returns HTTP 403. Unsupported, uncertain, ineligible, and other-family decisions forward and can alert. The frozen path-only model runs in monitoring mode in this lab. An active enrolled route returns HTTP 503 if the detector is unavailable. Other routes continue ordinary forwarding. The proxy and detector retain only redacted policy events and the gate volume retains operator audit records.

Gate decision and operator records carry `app_id`, `environment`, route, category, finding ID, model or rule version, and the enforcement outcome or current mode. HTTP scoring events cannot invoke gate lifecycle actions. Gate enablement remains an explicit operator command, and retirement still requires the separately trusted revision-bound retest below.

To deploy the previously approved inventory recorder fix, prepare the release transaction before changing the fixture container. The detector keeps retirement disabled while the transaction is pending, and restores any previously retired rule to its approved active state until the release is checked. Only the checked-out Phase 2 push report with its pinned hash can verify this lab’s approved fix. Retirement also checks the source hash served by the running fixture release.

```powershell
docker compose @gate run --rm --no-deps -T detector gate prepare-release sql-fixed
$env:PURPLE_LAB_RELEASE = 'sql-fixed'
docker compose @gate up -d --wait fixture-release
docker compose @gate run --rm --no-deps -T detector gate running
docker compose @gate run --rm --no-deps -T detector gate finish-release
docker compose @gate run --rm --no-deps -T detector gate retire PT-SQLI-001 push
```

Use the same prepare, deploy, and finish sequence with `previous` for rollback. All fixture release changes in this lab go through that sequence. A manually disabled rule stays in IDS across releases. To switch a rule to IDS during a detector outage, run the following one-off command against the shared gate volume.

```powershell
docker compose @gate run --rm --no-deps -T detector gate monitor PT-SQLI-001
docker compose @gate run --rm --no-deps -T detector gate audit
docker compose @gate down
```

`down` keeps the disposable lab’s approval state and audit. `down --volumes` removes them. The lab verifier starts a fresh project and removes its volumes when finished. It requires the separate lab approval recorded for the exercise.

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/verify_gate.ps1 `
    -Approval owner-approved-phase-4-lab -EvidenceDirectory "$env:TEMP/PurpleGateEvidence"
```
