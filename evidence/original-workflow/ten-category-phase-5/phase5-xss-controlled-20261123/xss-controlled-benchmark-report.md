# Controlled SQLi and XSS milestone report

Date: 2026-11-24  
Scope: local, isolated Phase 5 controlled milestones only. Live routing and production enforcement were not touched. The original capstone holdouts and private split artifacts remain sealed.

## SQL injection

**Controlled DVWA SQLi verdict: PASS under the owner's scope-specific exception.** The controlled benchmark's original numerical result remains **FAIL** against the written false-alert limit: 120/120 positives detected and 19/100 synthetic benign inputs flagged (written maximum 1/100). The user accepted this result only for the DVWA controlled milestone. Independent-app acceptance remains BLOCKED.

The exact frozen DVWA router and model configuration was unchanged. The real Model B positive decision from approved offline record P001 scored `0.9190181882317331` against threshold `0.35786529154200997` and generated one redacted `offline_model` SQLi IDS incident in monitor-only mode (HTTP 204). The labeled fixture never reached DVWA or the proxy. The prior approved proxy-to-gate test remains the separate end-to-end proof for both model branches: genuine decisions yielded HTTP 403 and zero disposable-recorder calls. The DVWA monitor-only alert and the prior A/B gate proof are different evidence scopes.

Evidence: [DVWA benchmark report](../phase5-sqli-controlled-dvwa-20261123/dvwa-controlled-benchmark-report.md) · [real-model IDS proof](../phase5-sqli-controlled-dvwa-20261123/dvwa-model-ids-alert-proof.json) · [A/B proxy-to-gate proof](../phase5-sqli-normal-gate-followup-20261123/proxy-gate-active-summary.json).

## Cross-site scripting

**Controlled XSS verdict: FAIL.** The frozen XSS detector scored 83/120 positives and 0/100 synthetic benign controls as alerts. Overall: TP 83, FN 37, FP 0, TN 100; precision 100%, recall 69.17%, F1 81.77%, false-positive rate 0%, accuracy 83.18%, no-score rows 0/220. The recall 95% Wilson interval is 60.42%–76.73%; false-positive-rate 95% Wilson interval is 0%–3.70%. Median scoring latency was 0.949 ms; p95 was 1.551 ms; maximum was 4.193 ms.

| Positive source group | Detected / positives | Recall | 95% Wilson interval | Gate |
| --- | ---: | ---: | ---: | --- |
| Filter Bypass | 35/60 | 58.33% | 45.73%–69.94% | FAIL |
| Angular | 28/40 | 70.00% | 54.57%–81.93% | FAIL |
| Polyglot | 20/20 | 100% | 83.89%–100% | PASS |

The sole scored profile was projected Juice Shop `xss_search`, so per-profile counts equal the overall result; this is not per-app attribution. Positive-source examples are documentation code labeled by testing intent, not confirmed execution outcomes. The source is [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings/tree/08ea40e77db3f42ef8f20c65196f3936a19b6c86/XSS%20Injection) pinned to `08ea40e77db3f42ef8f20c65196f3936a19b6c86`, under its [MIT license](https://github.com/swisskyrepo/PayloadsAllTheThings/blob/08ea40e77db3f42ef8f20c65196f3936a19b6c86/LICENSE). Known exact and template overlap with approved development exports was removed, but overlap with the frozen model's broader training lineage cannot be excluded. The 100 benign controls were synthetic and labeled as such. This result is a controlled offline score, not independent app validation.

The tested input profile was browser Socket.IO `verifyLocalXssChallenge` string data, forwarded as a signed `GET /search?q=<encoded value>` event with empty body. Model features used method, encoded target, and body; validation decoded the query for profile checking. The target cap is 2,048 UTF-8 bytes. Empty values were scored; missing/non-string and over-limit values produced no score. The existing frozen model was `v1-17914f353edfc958`, model SHA-256 `05a49b0bf0c70fa289b976010aa61b1c9ddf0902eb485c852f37dd229f5c2828`, vectorizer SHA-256 `bd9ec5824b779b263e4b6ac17891ef64e9b43a86063abc1c04a8fffe145180cd`, threshold `0.23780463217514838`. No model, threshold, source, or telemetry change was made.

The unchanged acceptance limits were 114/120 detections, at most 1/100 benign false alerts, and at least 80% recall in each positive group with 20 or more examples. The detector met the false-alert limit but failed total detections and two qualifying group gates. No-score positives count as misses; there were none. Because the final set failed, the conditional XSS IDS alert and proxy/gate checks were not run. The independent app-held-out requirement and original workflow live IDS pilot remain open.

## Reproducible XSS evidence

| Command/check | Expected | Actual | Evidence |
| --- | --- | --- | --- |
| `python -B evidence/.../verify_xss_input_handoff.py` | Confirm benign app-to-detector handoff and bounds. | PASS; six scorer events from eight probes; one at-limit benign staging probe alerted. | [Input profile](xss-input-profile-report.json) · [handoff verification](xss-input-handoff-verification-final.json) |
| `python -B evidence/.../verify_xss_freeze.py` | Verify source, manifest, raw-fixture hashes/counts, frozen artifacts, and pre-score status. | PASS before final scoring: 120 positive, 100 synthetic benign; model and threshold frozen. | [Freeze check](xss-freeze-verification-final.json) · [freeze](xss-final-freeze.json) |
| `docker run --rm --network none --read-only --tmpfs /tmp --entrypoint python` with read-only mounts for the frozen evidence, external fixture, bundle, and scorer; `python -B /scoring/score_xss_benchmark.py --manifest /inputs/xss-final-manifest.json --freeze /inputs/xss-final-freeze.json --input /fixture/xss-final-fixture.json --bundle /bundle` | Score 220 frozen rows offline with the exact model; emit no raw values. | FAIL against recall gates; all 220 scored; no labeled record was sent to an app or proxy. | [Redacted score output](xss-offline-results.json) · [independent recomputation](xss-result-verification.json) · [setup diagnostics](xss-offline-run-setup-diagnostics.json) |
| `python -B evidence/.../verify_xss_benchmark_result.py` | Recompute confusion counts, groups, gates, and frozen identities independently from the redacted score output and fixture metadata. | PASS verification; reported counts, hashes, labels, groups, and gate outcomes matched. The benchmark itself remains FAIL. | [Verification result](xss-result-verification.json) |
| `docker compose ... down --volumes --remove-orphans`; query project containers, networks, volumes | Leave no staging resources. | PASS; no matching resources remain. Scoring container used `--rm`. | [Staging cleanup](xss-benign-staging-cleanup.json) · [offline cleanup verification](xss-offline-cleanup-verification.json) |

Two scorer launches failed before any labeled row was read: first, a file bind target could not be created below a read-only directory mount; second, the image's default IDS entrypoint ran instead of Python. The corrected run mounted the fixture directory read-only and used `--entrypoint python`, preserving network isolation and read-only model/data mounts. Details are [here](xss-offline-run-setup-diagnostics.json).

During evidence discovery, a tracked redacted audit summary exposed allocations for an unscored proposed SecLists split. No split rows/files or original/private holdout rows were opened, and the allocation was not reused. The XSS benchmark uses the separate pinned public source above.

Exact XSS staging images: Juice Shop revision `57ffbd0982e2f8d7583bccbbe690446b1d2c911c`, image `sha256:f34f94e810c61d6b96330832101795174c038093123617c49aae81be3a208daf`; detector image `sha256:e0537cf92a25197c96456f4c6ffee0579889ed3ac67de670fd10dd544dffce83`. These match the [image attestation](xss-benign-staging-image-attestation.json). The scored artifact came from the frozen bundle `evidence/phase-3/default/shared`; its model and vectorizer hashes are listed above.

Benign boundary diagnostic: the staging-only false alert came from a synthetic 2,038-byte repeated-ASCII probe at the exact target limit. The 20 final `synthetic_long` controls were ordinary product/help text and substantially shorter, so the 0/100 final false-alert result does not cover repeated-character boundary inputs. This difference is reported separately and does not change the frozen benchmark outcome.
