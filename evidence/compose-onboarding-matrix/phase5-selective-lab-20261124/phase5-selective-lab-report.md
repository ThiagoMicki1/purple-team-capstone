# Standard Compose onboarding — Phase 5 selective lab gate

Date: 2026-11-24. Scope: the isolated Juice Shop Compose installation and one disposable recorder route. No labeled record was sent to Juice Shop. No live routing, publishing, or production enforcement was changed.

## Verdict

**Phase 5: BLOCKED for the standard installer image.** The real-model gate proof passed using an already verified local gate-capable detector image, with the installed proxy and disposable recorder. The standard installer’s pinned combined detector image did not enforce the same positive decision: its packaged `demo.py` always returns monitor-only for `offline_model` decisions. The standard image therefore cannot pass the installed lab-path gate as currently packaged.

## Tested identities

| Component | Identity |
| --- | --- |
| Isolated install checkout | `1fe1a7ba717999da4c011ce2b9d3d8a354dfb5e6` |
| Juice Shop source / image | `57ffbd0982e2f8d7583bccbbe690446b1d2c911c`; `sha256:bc25927bf367e5163c87efc8c2f90b8c952f0f1d9b1dfe42c58f7809539bb70c` |
| Installed proxy image | `sha256:0dcc88822d45581e65ae329f8be769762bf628d3b2bb7d2a077d4aa5c98b30e3` |
| Standard combined SQLi/XSS detector | `purple-team/offline-ids:juice-shop-sqli-xss-v1-20261124`, `sha256:b5819ce4e768312593904bfd8ee970f5eea69344f03a7b48c56e37a8c3be3866` |
| Gate-capable lab detector used for the passing recorder proof | `purple-team/offline-ids:phase5-sqli-router-gate-20261123`, `sha256:55e47c57f2caa3b722db25e3abef15aead7948a7202816046b3c0c4e382363d1` |
| Disposable recorder image | `sha256:05a994d2344eb364cc186910f4fc8786a38215f39f00d0acc25bff33a08f4177` |
| Router / code | `profile-router-sqli-v2`; router SHA-256 `96153eb4570091d8ca8de05e0c721dc35770ecdd91ecafd6e16f9e2d895beac5`; code SHA-256 `e6230660fbd881cac4030f559356556e811630c71ce387de10ef3e0150973d6a` |
| Model A | SHA-256 `05a49b0bf0c70fa289b976010aa61b1c9ddf0902eb485c852f37dd229f5c2828`; threshold `0.20708153611682614` |
| Model B | SHA-256 `e8f8e610ae56f9d9169b1a8bff582ec9c22bf27738e0659408a3716839d76f76`; fingerprint `b6a234a6bab4b2b10c99a1f814a91e92e014c594eec6a2d24bece5c497421804`; threshold `0.35786529154200997` |

The gate proof exercised only `PT-SQLI-001` at `/purple-fixtures/inventory` with the verified Juice Shop query profile (model B). The other finding modes remained IDS. The temporary proxy config and detector override are evidence-only; the installed image tag and frozen model/router files were not changed.

## Commands, expected results, and observed results

| Check and command | Expected | Actual and evidence |
| --- | --- | --- |
| `python -B scripts/onboard_compose.py inspect --compose compose.yaml --status prelaunch --ids-profile juice-shop` | Clean checkout inspection succeeds without installing files. | PASS. [Inspect output](installer-inspect.txt) |
| `python -B scripts/onboard_compose.py install --compose compose.yaml --status prelaunch --ids-profile juice-shop --confirm-lab-inputs`, then repeat the same command. | First install writes the managed profile; repeat is idempotent. | PASS: 12 files added, then 0. [First install](installer-install-first.txt) · [repeat](installer-install-repeat.txt) |
| `python -B .purple-team/onboard.py check --ids` | Standard profile check passes with enforcement off and rollback cleanup intact. | PASS on the standard image; `passed=true`, `blocking_enabled=false`, teardown passed, and expected app image matched. [Structured check](standard-check-ids.txt) |
| `docker compose ... run --rm --no-deps -T phase5-checks active` with the standard combined image | A real above-threshold model decision through the proxy returns HTTP 403 and records zero recorder calls. | FAIL on the pinned standard image: the real B decision scored `0.882592759733467` above `0.35786529154200997`, but the request forwarded. The image’s `/protection/demo.py` SHA-256 is `de67a43cb6fca4a4a4312d4cacd742ccdfac99c067c95e0ecdfb1f353085a168`; the `offline_model` branch returns monitor-only, and the combined image Dockerfile does not copy the current gate-aware `lab/protection/demo.py`. [Failed gate attempt](model-driven-active-block.json) · [code audit](default-detector-code-audit.txt) |
| Repeat through the installed proxy after selecting the already verified local gate-capable image; `docker compose -p purple-phase5-onboarding-20261124 -f compose.yaml -f .purple-team/compose.json -f .purple-team/compose.ids.json -f <phase5 overlay> run --rm --no-deps -T --entrypoint python phase5-checks -B /staging/run_active_query_only.py` | Same frozen B model decision causes 403 before backend, with no source-tag rewrite or forced decision. | PASS for this controlled lab configuration: HTTP 403, zero recorder calls, `source=offline_model`, finding `PT-SQLI-001`, score/threshold and incident matched the exact model; model branch B. [Request result](active-real-model-query-only.json) · [redacted incident](active-block-incident-evidence.json) |
| `docker compose ... run --rm --no-deps -T phase5-checks profiles` with only SQLi selected | Benign, empty, missing, Unicode, truncated, spoofed-profile, unsupported, out-of-scope, and ordinary app requests forward. | PASS in active and monitor-only modes: 15/15 HTTP 200; recorder cases reached the recorder once; ordinary Juice Shop search reached Juice Shop. [Active-mode profiles](profiles-sqli-active-gate-image.json) · [monitor-mode profiles](profiles-monitor-final.json) |
| `docker compose exec -T detector python -B /protection/ids.py gate monitor PT-SQLI-001`, set `PURPLE_TEAM_SQLI_LAB_GATE_ENABLED=0`, recreate detector, then run the same 26-byte fixture via `/staging/run_monitor_query_only.py`. | Return to monitor-only: same model decision produces a redacted IDS incident and forwards to recorder. | PASS: HTTP 200, one recorder call, score `0.882592759733467`, threshold `0.35786529154200997`, `offline_model_monitoring`; gate status was `PT-SQLI-001=manual`, all other findings `ids`, enforcement env `0`. [Monitor request](monitor-positive-query-only-final.json) · [incident](monitor-positive-incident-final.json) · [gate status](gate-status-monitor-final.json) |
| Existing trusted-fix/retirement/rollback suite: `powershell -ExecutionPolicy Bypass -File scripts/verify_gate.ps1 -Approval owner-approved-phase-4-lab -EvidenceDirectory evidence/original-workflow/ten-category-phase-5/phase5-xss-precision-20261124/gate-lifecycle-final` | Retire only the fixed finding after verified revision; rollback restores its prior mode. | Reused PASS, 40 lifecycle records. The SQLi audit records the approved fixture revision/hash; stale, missing, wrong-revision, and pending-release retests were rejected; finding-specific retirement and rollback were exercised. [Lifecycle verdict](../../original-workflow/ten-category-phase-5/phase5-xss-precision-20261124/gate-lifecycle-final-verdict.json) · [matrix](../../original-workflow/ten-category-phase-5/phase5-xss-precision-20261124/gate-lifecycle-final/matrix.json) · [audit](../../original-workflow/ten-category-phase-5/phase5-xss-precision-20261124/gate-lifecycle-final/audit.jsonl) |
| `python -B -m unittest discover -s tests -v` with inherited `GIT_CONFIG_*` cleared for the child test process | Existing onboarding, IDS, gate, and incident regressions pass. | PASS, 44/44. The first run failed in fixture `git init` because inherited Git configuration overrode the test identity; the corrected process-local rerun passed. [Corrected regression log](unit-tests-git-env-cleared.txt) |
| `docker compose ... down --volumes --remove-orphans`, then `python -B .purple-team/onboard.py rollback` | No Phase 5 Compose resources or managed install changes remain. | Compose containers, networks, and volumes: 0. Installer rollback removed all 12 managed files. The approved fixture was removed. Automatic review rejected recursive removal of the verified in-evidence scratch checkout; it remains clean and rolled back. [Cleanup record](cleanup-verification.json) · [down log](compose-down-cleanup.txt) · [rollback log](installer-rollback-cleanup.txt) |

The initial model-forward result was diagnosed, not relabeled: the standard combined image lacks the approved gate-aware demo module. The successful 403 used a previously verified local gate image with the same router/model hashes and an evidence-only recorder route. Its NGINX config uses an explicit marker check for this exact SQLi recorder route because the generic dynamic-marker expression did not trigger in the installed test location. This does not prove the stock combined image or a live Juice Shop route can enforce.

## Pilot readiness checklist

Ready for owner review; no live pilot was started. Before a pilot, record explicit routing approval, the target environment/cohort/routes/fields, retention, window, rollback owner, and the service budgets. Compare baseline and monitored p50/p95 under representative traffic; the runbook suggests starting with an added-p95 limit of 20 ms. The owner must set HTTP error-rate and availability limits before the window. Set a benign false-alert budget and require zero unintended blocks. Confirm a named operator can restore monitoring within five minutes (runbook starting target), then verify health, model readiness, ordinary forwarding, and a redacted IDS decision. If any sample, label, budget, or monitoring window is incomplete, remain in IDS. See [runbook pilot criteria](../../../docs/original-workflow-runbook.md#3-run-a-limited-monitoring-pilot-after-approval).

## Remaining blocker and proposed patch

The default combined image must package the already gate-aware `demo.py` before the standard install can pass model-driven enforcement. Proposed minimal Dockerfile addition:

```diff
 COPY lab/protection/ids.py lab/protection/sqli_router_runtime.py lab/protection/xss_candidate_runtime.py lab/protection/juice_shop_onboarding_check.py /protection/
+COPY lab/protection/demo.py /protection/
```

This patch was not applied. Do not overwrite the existing portable image tag: the approved Phase 1 bundle pins its current image ID. After separate source-patch approval, build a new immutable combined-detector tag, update the installer and bundle manifest, then rerun clean install, model-driven gate, monitor rollback, and portability checks. The Phase 5 verdict remains blocked until that standard-image evidence passes.

The exact command ledger and replay prerequisites are in [phase5-commands.md](phase5-commands.md). The recorded checkout is clean after rollback. Compose containers, networks, and volumes are absent; the approved temporary fixture is deleted. One inert rolled-back evidence checkout remains because automatic review rejected recursive deletion.
