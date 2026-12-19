# Phase 5 CMDi recorder lifecycle

Date: 2026-12-03. **CMDi lifecycle passed in the disposable recorder lab.** The path-traversal family remains monitor-only and still needs its separate authorization and lifecycle.

## Authorization and frozen decision

The owner replied “continue” to the pending request for one temporary CMDi active-mode run. That response was applied only to the CMDi check. Immediately before the run, `python -B scripts/prepare_cmdi_lfi_gate_control.py` verified the extension freeze and reported `fresh_test_opened: false`. It rescored only the predeclared inert fixture.

| Field | Value |
| --- | --- |
| Finding | `PT-OS-COMMAND-INJECTION-001` |
| Trusted operation | `/process-adapter/catalog` · `catalog.lookup` |
| Profile | `cmdi_lfi_validation_projection_v1` |
| Model / source revision | `cmdi-lfi-v2-b85d4c2e277d6ec3` · `585a853dff45c21475fa375bf0bd27b6026ac834` |
| Manifest / contract SHA-256 | `6091cd1a76a1f409ddfa728b889180b6dafd7f567f5927de9f9a43d31f6a8ef8` · `557dcd0417ab606f62ed2bc1584f97e62b5ca69ea97a9b072e5f91eea07f8749` |
| Eligible score / cutoff | `0.4315982374905969` / `0.09768416422695433` |
| Benign score / cutoff | `0.0027181538276121386` / `0.09768416422695433` |
| Eligible input digest | `0735c7eb2447efa0025679c100002e259e2dd2c26b54e644303a02a3a9766f16` |

The scored and signed controls are in extension-local storage. Project evidence is limited to digests, scores, decisions, and provenance. [Control preparation](phase-5-control-preparation-20261203-190326-bf6e75.json)

## Active run and retirement

During the one authorized active run, CMDi was `active` and path traversal remained `monitor`:

- Eligible CMDi control: expected and observed HTTP 403 with disposition `blocked`.
- Recorder calls for CMDi increased by one for the benign control only; the blocked eligible event did not reach the recorder. CMDi incident delta was zero.
- Benign CMDi control: HTTP 200 and `benign`.
- Path eligible and benign controls: both HTTP 200 in monitor mode; its redacted monitor incident was preserved independently.

The disposable stack was then recreated with both families in monitor mode. Using the same freshly signed fixture decisions, the eligible CMDi control returned HTTP 200 as `monitor_only`, added one redacted incident, and forwarded to the recorder. The benign control remained `benign`. [Active result](phase-5-cmdi-active-gate.json) · [Monitor retirement result](phase-5-cmdi-monitor-retirement.json)

The existing CMDi process-boundary invariant already passed with the mocked runner: the allowlisted executable and structured arguments are enforced, and denied input makes zero runner calls. Under the plan's existing-control branch, this is recorded as verified defensive coverage; no product source patch was proposed or applied.

The running disposable services used pinned images: Python `sha256:05a994d2344eb364cc186910f4fc8786a38215f39f00d0acc25bff33a08f4177` and NGINX `sha256:0dcc88822d45581e65ae329f8be769762bf628d3b2bb7d2a077d4aa5c98b30e3`. The adapter, trust contract, recorder, proxy config, Compose file, and verifier hashes are recorded in the Phase 5 log and reflect the checked-out files. The Compose project and network were removed after the run; no matching containers or network remain.

## Scope and remaining checks

This demonstrates a frozen-model decision driving a disposable recorder gate on a signed inert control. It does not route Juice Shop requests through the CMDi profile, prove a vulnerable application sink, execute a command, or establish production enforcement. The adapter binds the route, operation, family, profile, model, and threshold in trusted configuration. Missing, invalid-signature, wrong-profile, and cross-family decisions fail open in the `active` policy unit checks; the HTTP active run specifically covered the valid eligible and benign controls.

The path-traversal gate still needs separate authorization. Phase 5 remains open until that family is handled and all unsupported or unrun outcomes are documented.
