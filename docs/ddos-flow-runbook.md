# DDoS flow-summary lab runbook

This is a local synthetic study. Cohorts were created under `%LOCALAPPDATA%`; their labels and feature distributions are generated for this controlled lab. The final cohorts and test seeds were added to the private repository only after evaluation as a historical archive. They are exposed to repository collaborators and must not be used for tuning or a new confirmatory score. Do not add unrelated protected login artifacts. The first final result and its runtime startup failure are preserved separately; see [the packaging follow-up](ddos-flow-runtime-followup.md) and [archive guide](../research-data/follow-up-archive/README.md).

## Prepare, freeze, and score once

Run from `C:\Users\Thiago Micki\School\Capstone` in PowerShell:

```powershell
$staging = "$env:LOCALAPPDATA\CapstoneDdosFlowStudy\pt-ddos-flow-synthetic-20261205-02"
python -B scripts/prepare_ddos_synthetic.py $staging
python -B -m unittest tests.test_ddos_flow -v
python -B scripts/train_ddos_flow.py $staging evidence/ddos-flow-blocking/frozen-attempt-02
python -B scripts/evaluate_ddos_flow.py $staging evidence/ddos-flow-blocking/frozen-attempt-02
```

Preparation creates the new cohort once and refuses to overwrite an existing run. During the evaluation, preparation printed training/validation support only and kept test rows and the seed outside the repository. Training read only train and validation inputs plus redacted seal metadata. The evaluator verified the model, configuration, feature code, monitor code, policy, protocol, dependencies, and split digests, wrote `pretest-freeze-verification.json`, then opened and scored the test once. It refuses a second final result. The later archive does not authorize tuning from `final-results.json` or rerunning the exposed test as confirmatory evidence.

The result is controlled-lab evidence. A passing result may proceed to the monitor-only demonstration. It is not evidence of real-network DDoS accuracy or mitigation capacity.

## Monitor-only demonstration

Only run this section if the post-fix frozen model passes the recorded lab gates. Set the bundle directory so the isolated monitor loads the exact attempt-02 artifacts:

```powershell
$env:PURPLE_TEAM_DDOS_HMAC_SECRET = python -B -c "import secrets; print(secrets.token_hex(32))"
$env:PURPLE_TEAM_DDOS_BUNDLE_DIR = "../../evidence/ddos-flow-blocking/frozen-attempt-02"
docker compose -f lab/ddos_flow/compose.yaml down --volumes --remove-orphans
docker compose -f lab/ddos_flow/compose.yaml up -d --build
python -B lab/ddos_flow/demo.py $staging evidence/ddos-flow-blocking/frozen-attempt-02 positive
python -B lab/ddos_flow/demo.py $staging evidence/ddos-flow-blocking/frozen-attempt-02 positive
python -B lab/ddos_flow/demo.py $staging evidence/ddos-flow-blocking/frozen-attempt-02 benign
Invoke-WebRequest -UseBasicParsing http://127.0.0.1:8083/ddos-recorder/control
Invoke-WebRequest -UseBasicParsing http://127.0.0.1:8083/__snapshot
```

The same inert validation summary is signed and scored by the running IDS. The first positive call should create a redacted incident, the repeated call should report `duplicate_suppressed`, and the benign call should update the last decision without an alert. Ordinary requests reach the recorder because the gate is absent and defaults to monitor-only.

For the outage check, stop only the monitor, make ordinary `GET` requests to `/ddos-recorder/targeted` and `/ddos-recorder/control`, and confirm both still reach the recorder. Start the monitor again. The proxy checks monitor readiness for every target request and fails open when it is unavailable.

```powershell
docker compose -f lab/ddos_flow/compose.yaml stop monitor
Invoke-WebRequest -UseBasicParsing http://127.0.0.1:8083/ddos-recorder/targeted
Invoke-WebRequest -UseBasicParsing http://127.0.0.1:8083/ddos-recorder/control
docker compose -f lab/ddos_flow/compose.yaml start monitor
```

The monitor and proxy ports bind to loopback only. All three services use an internal Docker network. The recorder receives only ordinary low-volume `GET` requests; no attack traffic is generated or replayed.

## Separate gate approval and exact scope

Temporary enforcement is inactive by default and must not be enabled until the owner approves request `DDOS-GATE-APPROVAL-2026-12-05-01` after seeing the final model identity and real monitor incident.

The request is limited to service `capstone-ddos-recorder`, method `GET`, route `/ddos-recorder/targeted`, and a `403` response for a current, fresh alert from the frozen model and threshold. It expires after 600 seconds. `/ddos-recorder/control`, below-threshold requests, missing/stale decisions, a retired/expired gate, and monitor outage forward normally. The operator can retire it early. The exact freeze digest, model cutoff, and observed monitor result must be filled into the approval request after the final score and alert.

Only after an explicit owner approval for those exact terms:

```powershell
docker compose -f lab/ddos_flow/compose.yaml exec -T proxy python -B /lab/gate_operator.py activate --approval-id DDOS-GATE-APPROVAL-2026-12-05-01
python -B lab/ddos_flow/demo.py $staging evidence/ddos-flow-blocking/frozen-attempt-02 positive
Invoke-WebRequest -UseBasicParsing http://127.0.0.1:8083/ddos-recorder/targeted
Invoke-WebRequest -UseBasicParsing http://127.0.0.1:8083/ddos-recorder/control
Invoke-WebRequest -UseBasicParsing http://127.0.0.1:8083/__snapshot
```

Expected: the targeted request returns `403` and the recorder target counter does not increase; the unrelated control request returns `200` and is recorded. Post a benign summary and verify the targeted route forwards, then post a positive summary, stop the monitor, and verify the target forwards during the outage.

Retire early using the same exact approval ID, then post the frozen positive example again. The alert remains monitor-only and the targeted request forwards:

```powershell
docker compose -f lab/ddos_flow/compose.yaml exec -T proxy python -B /lab/gate_operator.py retire --approval-id DDOS-GATE-APPROVAL-2026-12-05-01
python -B lab/ddos_flow/demo.py $staging evidence/ddos-flow-blocking/frozen-attempt-02 positive
Invoke-WebRequest -UseBasicParsing http://127.0.0.1:8083/ddos-recorder/targeted
Invoke-WebRequest -UseBasicParsing http://127.0.0.1:8083/__snapshot
```

The focused regression exercises automatic expiry, stale/missing decisions, wrong route, benign decisions, and outage fail-open without activating the real gate. After evidence is saved:

```powershell
docker compose -f lab/ddos_flow/compose.yaml down --volumes --remove-orphans
Remove-Item Env:PURPLE_TEAM_DDOS_HMAC_SECRET -ErrorAction SilentlyContinue
```
