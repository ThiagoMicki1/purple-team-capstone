# Phase 5 recorder verification retries

Date: 2026-12-03

These retries used only the extension's predeclared inert controls. The recorder was disposable, remained in monitor mode, and never received request text.

| Attempt | Expected | Observed | Resolution |
| --- | --- | --- | --- |
| Initial signed-control preparation | Resolve each predeclared family fixture and compare its frozen score | `KeyError: 'cmdi'` before any holdout or app access because the private fixture key is the family name | Use the finding's configured family key. The corrected frozen-score checks passed; later preparations emitted fresh signed controls. |
| Host-side `python -B scripts/verify_cmdi_lfi_recorder.py` | Connect to the loopback proxy and verify monitor forwarding | `ConnectionRefusedError` at `127.0.0.1:8081`; the proxy is attached only to Compose's `internal: true` network and Docker did not publish a host listener | Keep the network internal and run the same checker as a temporary Python container on that network using `CMDI_LFI_PROXY_URL=http://proxy`. |
| First temporary-network check after a container restart | NGINX returns the configured mode route | NGINX returned 404 for `/__cmdi_lfi/modes` although the mounted config contained the exact route | `nginx -s reload` restored the configured route. A later clean stack recreation also loaded it correctly. |
| Monitor verification with the original signed controls | Two eligible and two benign decisions are recorded; one monitor incident per family | The expected incident assertion failed after controls had aged beyond the five-minute envelope validity window. The gate's invalid/stale path forwarded without creating a model incident. | Regenerate signed controls immediately before each short-lived recorder run. |

The failures did not read a holdout, change a model, alter a threshold, expose fixture text, or enable an active gate. The final clean monitor result is in [phase-5-monitor-verification.json](phase-5-monitor-verification.json).
