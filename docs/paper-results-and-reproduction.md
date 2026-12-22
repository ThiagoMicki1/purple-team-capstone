# Results and tests reported in the final paper

Source paper: [`PurpleTeamWeb-Finalv3.pdf`](../submission/PurpleTeamWeb-Finalv3.pdf).

This file records the tests and results reported there. Values below are scoped to the named samples and scenarios.

## Workflow and dependency closure

The workflow comparison crossed two reviewed Compose application profiles, two handoff methods, and six scenarios, for 24 planned cases. The integrated and manual handoffs both produced the expected disposition in the observed cases. The scenarios covered a clean release, a failed defensive check, stale approval, wrong image, missing independent retest, and passing independent retest. This was a correctness comparison, not a measurement of user productivity.

The dependency-closure test followed one genuine finding, CVE-2025-60876. Three scans mapped to one finding record. After owner-approved remediation, an independent access-control retest passed, a fresh scan found no matching advisory, and the finding remained closed on re-verification. This single case does not establish a general closure rate.

## Application integration

The integrated profiles covered OWASP Juice Shop SQLi and XSS traffic and VAmPI SQLi traffic. The tests covered configured installation, ordinary application use, monitoring evidence, repeat installation, and rollback. Successful installation and ordinary-use checks do not establish positive-request model accuracy or production blocking readiness.

## SQLi and XSS public request test

The public test contained 2,407 requests, with 1,546 benign, 473 SQLi, and 388 XSS requests.

| Candidate | Family | Precision | Recall | F1 | Benign false alerts |
| --- | --- | ---: | ---: | ---: | ---: |
| Class-prior baseline | SQLi | 19.65% | 100.00% | 0.3285 | 1,546 / 1,546 |
| Class-prior baseline | XSS | 16.12% | 100.00% | 0.2776 | 1,546 / 1,546 |
| Separate models | SQLi | 98.53% | 99.15% | 0.9884 | 1 / 1,546 |
| Separate models | XSS | 100.00% | 98.97% | 0.9948 | 0 / 1,546 |
| Shared model | SQLi | 99.58% | 99.15% | 0.9936 | 0 / 1,546 |
| Shared model | XSS | 99.74% | 99.48% | 0.9961 | 0 / 1,546 |

Macro F1 was 0.9916 for the separate models and 0.9949 for the shared model. Separate SQLi flagged one benign request and six XSS requests. Shared SQLi flagged two XSS requests and no benign requests. Shared XSS flagged one SQLi request. The grouped paired bootstrap estimated shared-minus-separate F1 differences of +0.0052 for SQLi, with a 95% interval from +0.0011 to +0.0102, and +0.0013 for XSS, with an interval from −0.0027 to +0.0055. The XSS interval includes zero.

Both learned candidates produced zero false alerts per family on 120 ordinary Juice Shop requests. That sample contained no positive Juice Shop requests, so it does not provide positive-traffic precision, recall, or F1.

| Candidate | Public-test warm p95 | Juice Shop p95 | Bundle size |
| --- | ---: | ---: | ---: |
| Separate models | 0.932 ms | 0.603 ms | 1,079,478 bytes |
| Shared model | 1.353 ms | 1.087 ms | 1,396,049 bytes |

## Profile-specific SQLi and XSS tests

The selected SQLi routing model detected 120 of 120 positive requests and produced three false alerts among 100 benign controls. It exceeded the study allowance of one benign false alert. A separate controlled SQLi transfer check also exceeded that allowance.

The decoded-value XSS profile had an F1 of 0.9831, detected 116 of 120 positive requests, and produced zero false alerts among 100 benign controls.

## Command injection and path traversal test

The public test contained 44,920 rows. Command injection achieved an F1 of 0.9876, with 239 true positives and three misses. Path traversal achieved an F1 of 0.9975, with 1,589 true positives and eight misses. Each family produced zero false alerts among 7,006 benign rows. Public-test p95 latency was 0.646 ms.

A pinned benign application capture produced zero flags in 120 requests per family. Approved disposable-recorder checks exercised each finding's gate lifecycle with inert decisions and separate approval. The proposed rules-baseline comparison remained unmeasured. Positive application-level detection remains unmeasured, and the paper makes no LFI result claim.

## Synthetic DDoS flow-window test

The test used 10-second windows across 30 positive episodes and 900 benign windows. The logistic model had 100% precision, detected all 150 positive windows across all 30 episodes, produced zero false alerts on the 900 benign windows, and had an F1 of 1.000. The fixed packet-rate rule detected 58 positive windows, missed 92, produced three false alerts, and detected 14 of 30 positive episodes. The perfect model score applies only to this generated cohort. It does not establish live-network generalization, mitigation capacity, or production blocking readiness.

## Reproduction boundary

The paper reports aggregate metrics and scoped conclusions. It does not reproduce protected request rows, split membership, or per-run logs. A fresh checkout can verify the saved frozen SQLi/XSS classifiers and run local defensive checks. The commands below do not rerun the historical held-out evaluations.

Install the pinned Python dependencies from the repository root.

```powershell
py -3.12 -m pip install -r requirements-detector.lock
```

Verify the saved validation record and run the three inert checks for each frozen classifier bundle.

```powershell
py -3.12 -B scripts/evaluate_frozen.py evidence/phase-3/default/validation-report.json --verify-only
py -3.12 -B scripts/offline_detector.py evidence/phase-3/default/baseline
py -3.12 -B scripts/offline_detector.py evidence/phase-3/default/separate
py -3.12 -B scripts/offline_detector.py evidence/phase-3/default/shared
```

Run the isolated local Compose checks.

```sh
docker compose -f lab/compose.yaml -f lab/compose.checks.yaml run --rm -T checks
docker compose -f lab/compose.yaml -f lab/compose.checks.yaml down
```

Twenty of the 21 DDoS source files listed in `evidence/ddos-flow-blocking/frozen-attempt-02/frozen.json` are preserved in [`source-at-freeze.zip`](../evidence/ddos-flow-blocking/frozen-attempt-02/source-at-freeze.zip), with their SHA-256 values in the adjacent manifest. The original frozen version of `tests/test_ddos_flow.py` could not be recovered. Its expected hash remains in `frozen.json`, while the current regression test is retained at its project path.
