# Phase 5 monitor-only recorder preparation

Date: 2026-12-03. **Status: preparation passed; active gate demonstrations are still open.** Both modes remained `monitor`; no app patch or production routing was applied.

## Real frozen-model controls

Immediately before generating signed controls, `python -B scripts/prepare_cmdi_lfi_gate_control.py` verified the frozen bundle, four model files, four model-build code files, both named development exports, and reported `fresh_test_opened: false`. It re-scored only the already declared local fixtures and checked each score and flag against Phase 4 evidence. The source revision was `585a853dff45c21475fa375bf0bd27b6026ac834`; model version was `cmdi-lfi-v2-b85d4c2e277d6ec3`.

The signed controls are retained only in the extension-local directory referenced by [control preparation](phase-5-control-preparation-20261203-184957-637f40.json). Project evidence contains digests and model decisions, not the fixture text or HMAC secret.

| Finding | Trusted route / operation | Score / cutoff | Expected decision |
| --- | --- | ---: | --- |
| `PT-OS-COMMAND-INJECTION-001` | `/process-adapter/catalog` · `catalog.lookup` | 0.431598 / 0.097684 | Eligible model flag |
| `PT-PATH-TRAVERSAL-001` | `/ftp/:file` · `file.read` | 0.999979 / 0.286792 | Eligible model flag |
| CMDi benign control | Same fixed CMDi profile | 0.002718 / 0.097684 | No flag |
| Path benign control | Same fixed file-access profile | 0.002724 / 0.286792 | No flag |

These identifiers are fixed by the trusted adapter and signed event contract. The profile is the extension's `cmdi_lfi_validation_projection_v1`; it is not installed as a live app profile in the existing SQLi/XSS IDS.

## Monitor-only recorder check

`python -B scripts/verify_cmdi_lfi_recorder.py` passed from a temporary Python container attached to the Compose `internal: true` network, using `CMDI_LFI_PROXY_URL=http://proxy`. The isolated recorder proxy returned HTTP 200 for all four decisions. Eligible controls produced `monitor_only`; benign controls produced `benign`. Each finding recorded two events and one redacted monitor incident. [Machine results](phase-5-monitor-verification.json)

The host could not connect to `127.0.0.1:8081` because Docker did not publish the proxy attached only to the internal network. The proxy was kept isolated; the verification ran inside its network. The disposable stack and network were then removed, and no project containers or network remained.

## Defensive and regression checks

All commands exited 0:

| Check | Result |
| --- | --- |
| `python -B -m unittest tests.test_cmdi_lfi_gate_trust` | 3 trust tests passed, including invalid signature/profile and cross-family decisions failing open |
| `python -B -m unittest tests.test_phase3_process_adapter` | 2 CMDi process-boundary tests passed |
| `python -B -m unittest tests.test_cmdi_lfi_path_access` | 2 path-containment tests passed |
| `python -B scripts/offline_detector.py evidence/phase-3/default/shared` | Frozen SQLi/XSS bundle verified; 3 inert checks passed (`v1-17914f353edfc958`) |
| `python -B -m unittest tests.test_phase1_records` | 3 record regressions passed |
| `python -B -m unittest tests.test_phase2_gate` | 1 gate-policy regression passed |
| `python -B -m unittest tests.test_phase5_xss_candidate` | 3 XSS candidate regressions passed |

## Open gate and scope

The bridge accepts only predeclared signed fixture decisions. It does not receive app requests, pass labeled text through Juice Shop or NGINX, or establish a live app scoring route. Dataset metrics and ordinary-app evidence remain separate; this check proves only frozen-model decisions reached the disposable local recorder in monitor mode.

The first monitor verification attempt used expired controls and correctly failed open without incidents. A host-side attempt also hit the internal-network boundary, and a restart briefly returned NGINX 404s until configuration reload. Those attempts and resolutions are preserved in [recorder troubleshooting](phase-5-recorder-troubleshooting.md). Fresh controls fixed the expiry issue; the final monitor run passed.

**Next gate:** separate owner authorization is required before activating the CMDi recorder gate. After that family is completed, request authorization independently for path traversal. No gate has been activated yet.
