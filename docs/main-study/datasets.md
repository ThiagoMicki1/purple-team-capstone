# Dataset register

This register summarizes the sources used in the paper and the later studies. It describes their role and result scope. The redacted [dataset audit](dataset-audit.md) records the original candidate review and approved projection. The [final evidence report](final-evidence.md) records the main study denominators and metrics.

| Source | Role in the project | Sharing and interpretation |
| --- | --- | --- |
| Multi-Class Web Attack Dataset, version 2, Mendeley Data, DOI `10.17632/zhzd5j9ffy.2` | Public request-family data for the original SQLi/XSS classifier comparison. The study retained benign, SQLi, and XSS rows and used request method, path/query, and body. | Listed as CC BY 4.0. The model predicts request-family labels. Those labels do not independently establish a vulnerability in an application. The final paper reports one authorized grouped public-test evaluation. |
| OWASP Juice Shop | Pinned reference application for the normal-use integration sample and local demonstration. | The saved capture contains 120 ordinary requests across five flows and 24 sessions. It provides benign false-alert and runtime observations. Positive-traffic performance is unavailable. |
| SR-BH 2020 multi-label HTTP corpus, Harvard Dataverse | Follow-up command-injection and path-traversal detector study. | Listed as CC0 1.0 in the study record. See the [follow-up protocol](../follow-up/command-injection-file-access/evaluation-protocol.md) for its projection and limits. |
| Generated flow summaries | Controlled DDoS detection and isolated gate demonstration. | Synthetic or controlled-lab evidence does not estimate real-network accuracy or mitigation capacity. See the [DDoS results](../follow-up/ddos-flow/results.md). |
| Generated authentication events | Login-abuse detection study and context follow-up. | Synthetic results are limited to the recorded benchmark and do not establish real-world login-abuse performance. See the [login-abuse results](../follow-up/login-abuse/results.md). |
| CIDDS-002 | Port-scan flow-window study. | The result missed the declared window-level targets. The study record explains the source and licensing limits. See the [flow data audit](../follow-up/port-scanning/flow-windows/data-audit.md) and [results](../follow-up/port-scanning/flow-windows/results.md). |
| DOROTHEA D1/D2 | Port-scan episode study. | The recorded test had source-ID overlap between development and test. This limits source-independent claims. See the [episode data audit](../follow-up/port-scanning/episodes/data-audit.md) and [results](../follow-up/port-scanning/episodes/results.md). |
| Checked-in Express and Django fixtures | Secure CI and application-onboarding checks. | These are controlled application fixtures for workflow verification. Their outcomes are reported separately from model metrics. See the [secure CI expansion summary](../follow-up/secure-ci/capstone-expansion/results-summary.md). |

## Interpretation boundary

The original paper's main performance claim concerns the fixed public dataset and the saved frozen-model evaluation. The Juice Shop capture measures ordinary-traffic behavior only. The follow-up studies have separate sources, protocols, and results. A classifier prediction is a traffic label, while an independent defensive test checks an application invariant.

This register links to aggregate reports and study protocols. It does not provide raw rows, holdouts, or split-membership artifacts. Follow [`AGENTS.md`](../../AGENTS.md) and the phase record in [`task_plan.md`](../../task_plan.md) for data-access boundaries.
