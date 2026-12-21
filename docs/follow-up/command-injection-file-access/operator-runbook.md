# Command injection and local file-access operator runbook

## Scope

This guide covers the frozen CMDi and **path-traversal** classifiers and their disposable local recorder demonstration. It does not claim an LFI classifier, a vulnerable Juice Shop sink, live app-route enforcement, or production blocking. The model predicts public traffic labels; defensive checks independently test the process and file-containment boundaries. Positive application metrics are unmeasured.

## Frozen release and data

- Source: SR-BH 2020 multi-label HTTP corpus, Harvard Dataverse v1.2, CC0 1.0. The project used its audited strict subset and group-preserving split. See the [extension protocol](evaluation-protocol.md) for provenance, exclusions, and limits.
- Model: `cmdi-lfi-v2-b85d4c2e277d6ec3`.
- Freeze manifest SHA-256: `6091cd1a76a1f409ddfa728b889180b6dafd7f567f5927de9f9a43d31f6a8ef8`.
- Contract SHA-256: `557dcd0417ab606f62ed2bc1584f97e62b5ca69ea97a9b072e5f91eea07f8749`.
- Cutoffs: CMDi `0.09768416422695433`; path traversal `0.2867923014352786`.
- Fresh test export SHA-256: `78bb3d4cbf43b805fbc3b8a7b76f6afbf070154ba3e1aa18ebafc0fd5311aa4f`. It was opened once after the recorded Phase 4 authorization. Do not reopen it for routine runs. Phase 6 used the saved aggregate results and only the named development exports for freeze verification.

## Public test metrics

The public test contains 44,920 rows in 11,686 groups. Intervals use 2,000 grouped-bootstrap draws; all 2,000 were valid. Benign support was 7,006 rows / 2,647 groups for each family.

| Family | TP / FP / FN / TN | Positive rows / groups | Negative rows / groups | Precision | Recall | F1 | Benign FPR | 95% intervals: P / R / F1 / FPR |
| --- | --- | --- | --- | ---: | ---: | ---: | ---: | --- |
| CMDi | 239 / 3 / 3 / 44,675 | 242 / 145 | 44,678 / 11,548 | 0.9876 | 0.9876 | 0.9876 | 0 / 7,006 | 0.9714–1 / 0.9725–1 / 0.9774–0.9974 / 0–0 |
| Path traversal | 1,589 / 0 / 8 / 43,323 | 1,597 / 525 | 43,323 / 11,244 | 1.0000 | 0.9950 | 0.9975 | 0 / 7,006 | 1–1 / 0.9910–0.9981 / 0.9955–0.9990 / 0–0 |

CMDi had three false positives, all among other-attack negatives. Path traversal had none. Other-family-only false positives were zero for both. Warm inference p50/p95 was 0.493/0.646 ms with one worker, one native thread, 200 warm-ups, and 1,000 calls. Both models and preprocessing total 1,042,575 bytes.

## Ordinary app behavior

The pinned Juice Shop image was `sha256:547bd3fef4a6d7e25e131da68f454e6dc4a59d281f8793df6853e6796c9bbf58`, source revision `36870cbbdfe7864698e1adf644c7bf772f67ebb7`. The benign capture covered 120 GETs across storefront, catalog, search, product details, and reviews, with 24 session groups. Both models flagged 0/120 requests. The separate sign-in and basket controls passed after correcting a bearer-token requirement. Positive app metrics remain unavailable.

## Recorder lifecycle

The two findings used separate owner authorizations and only predeclared, signed, inert controls. The model scored the controls before the gate; the adapter received the score, flag, cutoff, profile, revision, and digests without request text.

| Finding | Active eligible control | Recorder result | After retirement to monitor |
| --- | --- | --- | --- |
| `PT-OS-COMMAND-INJECTION-001` | Score 0.431598 > cutoff 0.097684; HTTP 403 before recorder | Only the benign control reached the recorder | Same frozen decision returned HTTP 200 as `monitor_only`; one redacted incident |
| `PT-PATH-TRAVERSAL-001` | Score 0.999979 > cutoff 0.286792; HTTP 403 before recorder | Only the benign control reached the recorder | Same frozen decision returned HTTP 200 as `monitor_only`; one redacted incident |

While one family was active, the other remained in monitor mode and continued recording independently. Both disposable Compose runs were removed afterward. Their pinned Python image was `sha256:05a994d2344eb364cc186910f4fc8786a38215f39f00d0acc25bff33a08f4177`; NGINX was `sha256:0dcc88822d45581e65ae329f8be769762bf628d3b2bb7d2a077d4aa5c98b30e3`.

## Clean operator rerun

The allowlisted temporary checkout at revision `ff005387242007205c3ce450e9dbbaa03020c3b9` started with a clean Git status. The clean run passed two defensive fixtures, five ordinary routes, 24 simulated decisions with zero mismatches, two offline model fixtures, proxy restart/recovery, direct-origin denial, and a monitor-mode recorder rerun for both extension findings. Machine summary: [Phase 6 clean checkout](../../../evidence/cmdi-lfi-extension/phase-6-clean-checkout.json). Detailed outputs: [lab regression](../../../evidence/cmdi-lfi-extension/phase-6-clean-checkout-lab-regression/) and [extension monitor rerun](../../../evidence/cmdi-lfi-extension/phase-6-clean-checkout-monitor-rerun.json).

For another monitor-only recorder run from the checkout, prepare a new short-lived control set first:

```powershell
python -B scripts/freeze_cmdi_lfi.py verify
python -B scripts/prepare_cmdi_lfi_gate_control.py
```

Set `CMDI_LFI_CONTROL_DIR` to the printed `control_directory`. Keep both modes in monitor, start the isolated stack, and run the checker from a temporary Python container on its internal network:

```powershell
$env:CMDI_LFI_CONTROL_DIR = '<printed control_directory>'
$env:CMDI_LFI_CMDI_MODE = 'monitor'
$env:CMDI_LFI_PATH_MODE = 'monitor'
docker compose -p capstone-cmdi-lfi-recorder -f lab/cmdi_lfi_acceptance/compose.yaml up -d --wait
$scriptPath = (Resolve-Path 'scripts/verify_cmdi_lfi_recorder.py').Path
docker run --rm --network capstone-cmdi-lfi-recorder_control `
  -e CMDI_LFI_PROXY_URL=http://proxy `
  --mount "type=bind,source=$scriptPath,target=/verify.py,readonly" `
  docker.io/library/python@sha256:05a994d2344eb364cc186910f4fc8786a38215f39f00d0acc25bff33a08f4177 `
  python -B /verify.py
docker compose -p capstone-cmdi-lfi-recorder -f lab/cmdi_lfi_acceptance/compose.yaml down --remove-orphans
```

The recorder network is intentionally internal; use the checker container rather than assuming host access to port 8081. New active-mode use requires a fresh, specific owner authorization. Do not use labeled data as proxy traffic or send it to Juice Shop.

## Before/after and rollback

| State | Finding mode | Eligible inert decision | Benign control | Rollback |
| --- | --- | --- | --- | --- |
| Before retirement | One separately authorized family in active mode | 403 before recorder | 200 forwarded | Recreate the disposable Compose stack with both modes set to `monitor` |
| After retirement | Both families in monitor mode | 200 forwarded with redacted incident | 200 forwarded | `docker compose ... down --remove-orphans`; no active stack remains |

The extension recorder is in-memory and disposable. It is not the persistent incident store from the original SQLi/XSS demo.

## Demo outline

1. Show the frozen manifest, cutoffs, public-test metrics, and benign app denominator.
2. Run the clean defensive and simulated lab command from the [clean checkout](../../../evidence/cmdi-lfi-extension/phase-6-clean-checkout.json).
3. Run the monitor-only extension command above and show the two redacted incidents.
4. Review the saved CMDi and path-traversal active and retirement reports; do not reactivate either gate without a new authorization.
5. Close with the limits: path traversal is not LFI, the bridge is not connected to live Juice Shop profiles, and app-positive quality is unmeasured.

## Evidence index

- [Phase 4 metrics and runtime](../../../evidence/cmdi-lfi-extension/phase-4-final-evaluation.md) · [Machine metrics](../../../evidence/cmdi-lfi-extension/phase-4-final-evaluation.json)
- [Ordinary app capture](../../../evidence/cmdi-lfi-extension/phase-4-app-behavior-rerun-01.json)
- [CMDi lifecycle](../../../evidence/cmdi-lfi-extension/phase-5-cmdi-lifecycle.md) · [Path-traversal lifecycle](../../../evidence/cmdi-lfi-extension/phase-5-path-lifecycle.md)
- [Monitor preparation](../../../evidence/cmdi-lfi-extension/phase-5-monitor-preparation.md) · [Failures and retries](../../../evidence/cmdi-lfi-extension/phase-5-recorder-troubleshooting.md) · [Clean-checkout retries](../../../evidence/cmdi-lfi-extension/phase-6-checkout-troubleshooting.md)
- [Phase 6 clean-checkout summary](../../../evidence/cmdi-lfi-extension/phase-6-clean-checkout.json)
