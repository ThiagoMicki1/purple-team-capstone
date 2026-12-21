# DDoS flow detector follow-up runbook

This runbook records the post-packaging attempt-02 procedure. The original protocol and source audit remain in [the main DDoS runbook](operator-runbook.md). Performance evidence is controlled synthetic lab evidence only.

For the post-evaluation gate hash hardening, use [approval request v2](approvals/revised-gate-approval-request.md) and [runtime identity](../../../evidence/ddos-flow-blocking/runtime-approval-v2-identity.json). Approval ID `DDOS-GATE-APPROVAL-2026-12-05-01` is superseded and rejected by the current operator. The owner approved ID02 and its isolated recorder proof completed; the stack has been retired and torn down.

## Frozen evaluation

The post-fix cohort lives outside the workspace at `%LOCALAPPDATA%\CapstoneDdosFlowStudy\pt-ddos-flow-synthetic-20261205-02`. The test seed and rows stay there. The repository contains only the manifest digests and final metrics.

```powershell
$staging = "$env:LOCALAPPDATA\CapstoneDdosFlowStudy\pt-ddos-flow-synthetic-20261205-02"
python -B -m unittest discover -s tests -p 'test_ddos_flow.py' -v
python -B scripts/train_ddos_flow.py $staging evidence/ddos-flow-blocking/frozen-attempt-02
python -B scripts/evaluate_ddos_flow.py $staging evidence/ddos-flow-blocking/frozen-attempt-02
```

The delivered test was generated and scored once. Do not rerun the evaluator on that path. The first one-time result remains under `evidence/ddos-flow-blocking/frozen/`; the post-fix freeze and result are under `evidence/ddos-flow-blocking/frozen-attempt-02/`.

## Start the monitor-only lab

The network is internal. On the verified Docker Desktop engine, the Compose host port bindings were not usable, so the demo runs clients from inside the Compose network rather than weakening isolation.

```powershell
$staging = "$env:LOCALAPPDATA\CapstoneDdosFlowStudy\pt-ddos-flow-synthetic-20261205-02"
$env:PURPLE_TEAM_DDOS_BUNDLE_DIR = "../../evidence/ddos-flow-blocking/frozen-attempt-02"
$env:PURPLE_TEAM_DDOS_HMAC_SECRET = python -B -c "import secrets; print(secrets.token_hex(32))"
docker compose -f lab/ddos_flow/compose.yaml up -d --build
```

For an already running stack, obtain the current per-run secret into the PowerShell environment without printing or saving it:

```powershell
$env:PURPLE_TEAM_DDOS_HMAC_SECRET = (& docker exec capstone-ddos-flow-lab-monitor-1 python -B -c "import os; print(os.environ['PURPLE_TEAM_DDOS_HMAC_SECRET'])").Trim()
```

Run the validation-only scorer inside a temporary Compose client. The only data file mounted into it is `validation-inputs.jsonl`; no sealed test data or seed is mounted.

```powershell
$lab = (Resolve-Path lab).Path.Replace('\','/')
$scripts = (Resolve-Path scripts).Path.Replace('\','/')
$validation = (Resolve-Path "$staging\validation-inputs.jsonl").Path.Replace('\','/')
$code = "import sys; sys.path.insert(0, '/repo/lab/ddos_flow'); import demo; [demo.run('/staging', '/ddos', kind, 'http://monitor:9000/flow-summary') for kind in ('positive','positive','benign')]"
docker compose -f lab/ddos_flow/compose.yaml run --rm --no-deps --entrypoint python `
  --volume "${lab}:/repo/lab:ro" --volume "${scripts}:/repo/scripts:ro" `
  --volume "${validation}:/staging/validation-inputs.jsonl:ro" `
  monitor -B -c $code
```

The expected results are a real frozen-model alert, then duplicate suppression for the repeated window, then a benign no-alert decision. The summary values are never printed by the demo.

Send ordinary recorder requests through the running proxy from its own container:

```powershell
docker exec capstone-ddos-flow-lab-proxy-1 python -B -c "import urllib.request; paths=('/ddos-recorder/targeted','/ddos-recorder/control','/ddos-recorder/below-threshold'); [print(p,urllib.request.urlopen('http://127.0.0.1:8000'+p).status) for p in paths]"
```

For the outage proof, stop only the IDS container and repeat targeted/control requests through the proxy. They should both return 200 and reach the recorder. Restart the IDS, wait for its Docker health state to become `healthy`, and confirm targeted requests still forward while the gate is absent.

## Temporary gate: approval required

Do not activate the gate until the owner explicitly approves [the exact request](approvals/revised-gate-approval-request.md). Activation and every decision check require the approval digest, actual frozen config-file digest, frozen-manifest digest, active-state digest, and trusted-decision digest to match. A missing or mismatched hash must forward. After approval, refresh a positive validation decision, activate the gate, and immediately verify one targeted request returns 403 while control and below-threshold requests return 200. Compare recorder snapshots to confirm the targeted counter did not increment for the rejected request.

```powershell
docker exec capstone-ddos-flow-lab-proxy-1 python -B /lab/gate_operator.py activate --approval-id DDOS-GATE-APPROVAL-2026-12-05-02
```

The gate lasts 600 seconds, but each blocking decision must also be a fresh alert (at most 60 seconds old) from the frozen model, for `GET /ddos-recorder/targeted` only. Missing, benign, stale, expired, retired, wrong-scope, or unavailable-monitor decisions forward. Verify outage forwarding while active, then retire using the exact approved ID:

```powershell
docker exec capstone-ddos-flow-lab-proxy-1 python -B /lab/gate_operator.py retire --approval-id DDOS-GATE-APPROVAL-2026-12-05-02
```

Reissue a positive summary after retirement and confirm the same target request returns 200 in monitor mode. Clean up the disposable containers and volumes after the approved test:

```powershell
$env:PURPLE_TEAM_DDOS_BUNDLE_DIR = "../../evidence/ddos-flow-blocking/frozen-attempt-02"
$env:PURPLE_TEAM_DDOS_HMAC_SECRET = '0000000000000000000000000000000000000000000000000000000000000000'
docker compose -f lab/ddos_flow/compose.yaml down --volumes --remove-orphans
Remove-Item Env:PURPLE_TEAM_DDOS_HMAC_SECRET -ErrorAction SilentlyContinue
Remove-Item Env:PURPLE_TEAM_DDOS_BUNDLE_DIR -ErrorAction SilentlyContinue
```

## Recorded approved run

Approval ID `DDOS-GATE-APPROVAL-2026-12-05-02` passed in the disposable isolated stack. The same fresh frozen-model alert and matching configuration hash activated the 600-second maximum gate. The target returned 403 without incrementing the recorder; both controls returned 200 and incremented their counters. With the IDS stopped during the active gate, target and control returned 200 and reached the recorder. The operator retired the gate, a fresh frozen alert remained monitor-only, and the target returned 200. Duplicate suppression was verified in the separate monitor run. Cleanup removed all project containers, volumes, and networks. See [gate proof](../../../evidence/ddos-flow-blocking/gate-live-demo-v2.txt), [redacted incident](../../../evidence/ddos-flow-blocking/gate-live-redacted-incident-v2.json), and [teardown](../../../evidence/ddos-flow-blocking/gate-live-teardown-v2.txt). Detection metrics remain in the separate synthetic-results report.
