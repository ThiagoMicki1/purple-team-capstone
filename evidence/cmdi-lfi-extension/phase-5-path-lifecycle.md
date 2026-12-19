# Phase 5 path-traversal recorder lifecycle

Date: 2026-12-03. **Path-traversal lifecycle passed in the disposable recorder lab.** The tested file-access case is path traversal and containment; the dataset does not support an LFI classifier claim.

## Authorization and frozen decision

The owner replied “continue” to the pending request for one temporary path-traversal active-mode run. That response was applied only to this family. Immediately before the run, `python -B scripts/prepare_cmdi_lfi_gate_control.py` verified the extension freeze and reported `fresh_test_opened: false`. It rescored only the predeclared inert fixture.

| Field | Value |
| --- | --- |
| Finding | `PT-PATH-TRAVERSAL-001` |
| Trusted operation | `/ftp/:file` · `file.read` |
| Profile | `cmdi_lfi_validation_projection_v1` |
| Model / source revision | `cmdi-lfi-v2-b85d4c2e277d6ec3` · `585a853dff45c21475fa375bf0bd27b6026ac834` |
| Manifest / contract SHA-256 | `6091cd1a76a1f409ddfa728b889180b6dafd7f567f5927de9f9a43d31f6a8ef8` · `557dcd0417ab606f62ed2bc1584f97e62b5ca69ea97a9b072e5f91eea07f8749` |
| Eligible score / cutoff | `0.9999786462396152` / `0.2867923014352786` |
| Benign score / cutoff | `0.0027236186162771154` / `0.2867923014352786` |
| Eligible input digest | `007f3b439a97722c23a5b18edf98816d4365a77910507b048c6405b6e829f765` |

The scored and signed controls are in extension-local storage. Project evidence is limited to digests, scores, decisions, and provenance. [Control preparation](phase-5-control-preparation-20261203-192146-9643c6.json)

## Active run and retirement

During the one authorized active run, path traversal was `active` and CMDi remained `monitor`:

- Eligible path-traversal control: expected and observed HTTP 403 with disposition `blocked`.
- Recorder calls for path traversal increased by one for the benign control only; the blocked eligible event did not reach the recorder. Path incident delta was zero.
- Benign path control: HTTP 200 and `benign`.
- CMDi eligible and benign controls: both HTTP 200 in monitor mode; its redacted monitor incident was preserved independently.

The disposable stack was then recreated with both families in monitor mode. Using the same freshly signed fixture decisions, the eligible path-traversal control returned HTTP 200 as `monitor_only`, added one redacted incident, and forwarded to the recorder. The benign control remained `benign`. [Active result](phase-5-path-active-gate.json) · [Monitor retirement result](phase-5-path-monitor-retirement.json)

The existing path-containment invariant already passed with a synthetic allowed file and fake reader: an out-of-policy decision is rejected before the reader is called. No real file was read. Under the plan's existing-control branch, this is recorded as verified defensive coverage; no product source patch was proposed or applied.

The running disposable services used pinned images: Python `sha256:05a994d2344eb364cc186910f4fc8786a38215f39f00d0acc25bff33a08f4177` and NGINX `sha256:0dcc88822d45581e65ae329f8be769762bf628d3b2bb7d2a077d4aa5c98b30e3`. The adapter, trust contract, recorder, proxy config, Compose file, and verifier hashes are recorded in the Phase 5 log and reflect the checked-out files. The Compose project and network were removed after the run; no matching containers or network remain.

## Scope and remaining limits

This demonstrates a frozen-model decision driving a disposable recorder gate on a signed inert control. It does not route Juice Shop requests through the path profile, prove a vulnerable application sink, include a local file, or establish production enforcement. The adapter binds the route, operation, family, profile, model, and threshold in trusted configuration. Missing, invalid-signature, wrong-profile, and cross-family decisions fail open in the `active` policy unit checks; the HTTP active run specifically covered the valid eligible and benign controls.

Both finding lifecycles are now recorded in [the CMDi report](phase-5-cmdi-lifecycle.md) and this report. The remaining work is the extension's clean operator rerun and guide; the live app profile-routing limitation must stay explicit.
