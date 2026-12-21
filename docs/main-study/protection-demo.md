# Phase 5 local protection demo

Ordinary Juice Shop requests travel through one NGINX proxy at `127.0.0.1:8080`. The check service exercises forwarding outcomes with inert simulated detector events. The frozen offline model scores separate inert inputs through the same decision interface in monitoring mode. The temporary gate and IDS response scenarios use simulated eligibility. The evidence covers local policy behavior, state persistence and normal-use integration.

## Run the demo

Run these commands from the capstone directory with a fresh Compose project name. The first build retrieves the pinned Python runtime dependencies.

```powershell
$demo = @('-p', 'capstone-protection-example', '-f', 'lab/compose.yaml', '-f', 'lab/compose.protection.yaml')
docker compose @demo build demo
docker compose @demo up -d --wait proxy
docker compose @demo run --rm -T demo exercise
docker compose @demo run --rm -T demo acknowledge
docker compose @demo run --rm -T demo investigate
docker compose @demo run --rm -T demo document
docker compose @demo run --rm -T demo close
docker compose @demo run --rm -T demo verify
docker compose @demo down
```

The exercise opens incident `PT-INC-001` and prints its finding ID, detector source, decision reason and verified fixture revision. The response commands record the four steps in order. The report and volume retain the sanitized incident history. To inspect the saved state later, bring the same project back up and run `verify`. A different project name starts a new exercise and state volume.

| Check | Expected | Observed |
| --- | --- | --- |
| Policy matrix | Default monitoring. A high-confidence simulated detection can block one request only in the opted-in case. Uncertain, unsupported, ineligible and unrelated cases forward. | All 24 simulated decisions matched. The opted-in gate and opted-in IDS each exercised a block with a benign follow-up allowed. |
| Benign integration | Five ordinary flows pass. Zero simulated benign blocks. | 5/5 HTTP checks passed, with zero unintended simulated blocks. |
| Retest lifecycle | Failed, missing, wrong-revision and wrong-finding records preserve state. One approved pass retires only its gate. | All four invalid inputs preserved both findings. `PT-SQLI-001` moved to IDS, while `PT-XSS-001` stayed gated. |
| Detector outage | Opted-in unresolved routes block in the simulation. IDS and unrelated routes still pass. Recovery restores normal decisions. | All outage and recovery assertions passed. |
| Proxy and origin | Host reaches proxy. Host and edge client cannot connect directly to origin. Proxy restarts and recovers health. | Proxy returned 200. Origin access failed. Restart count rose from 0 to 1 after signaling NGINX. Deliberately stopping the only proxy interrupted access, and restarting it restored HTTP 200. |
| Incident and persistence | Incident actions proceed in order. Finding state and the incident persist across restarts. | Premature close was rejected. Acknowledge, investigate, document and close succeeded. Before/after restart reports matched. |
| Offline model | Frozen manifest and runtime digests match, and scores have the documented shape and cutoff flags. | `v1-17914f353edfc958` scored both inert fixtures in the Linux runtime. Both decisions forwarded in monitoring mode. |

See the [full policy matrix](../../evidence/phase-5/exercise.json), [host boundary checks](../../evidence/phase-5/host-boundary.txt), [restart checks](../../evidence/phase-5/restart-command.txt), [post-restart state and model output](../../evidence/phase-5/verify-after.json), and [evidence verification](../../evidence/phase-5/matrix-verification.txt). The single proxy remains an availability dependency. Phase 6 is complete according to [`task_plan.md`](../../task_plan.md). This demo exercises local simulated policy decisions and does not reopen or score test inputs.
