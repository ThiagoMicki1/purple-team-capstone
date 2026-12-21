# Follow-up study results

These studies followed the original SQL injection and cross-site scripting comparison. Each uses its own source, protocol, and evaluation. Their results do not change the main paper's two-family study.

| Study | Saved result and scope |
| --- | --- |
| Command injection and local file access | The SR-BH test covered 44,920 requests in 11,686 groups. F1 was 0.9876 for command injection and 0.9975 for path traversal. Each model recorded zero false positives among 7,006 benign test requests and zero alerts on the 120-request ordinary app sample. The file-access case tested path containment. Positive app metrics remain unmeasured. |
| DDoS flow summaries | The controlled synthetic evaluation used 1,050 windows from 150 episode groups. The public-source review did not produce a qualifying dataset. Saved detection and isolated gate results do not establish real-network accuracy or mitigation capacity. |
| Login abuse | The independently seeded synthetic model reached 68.97% recall against a 70% target and was not connected to the IDS. A context follow-up reached 60.64% recall with device context versus 63.83% for the matched model using the original features. The synthetic context signal does not establish real-world performance. |
| Port-scan flow windows | The CIDDS-002 test missed the predeclared window precision and recall targets. The logistic model reached 71.78% precision and 50.31% recall and detected 23 of 23 recorded scan episodes. Episode detection and window recall describe different outcomes. |
| Port-scan episodes | The DOROTHEA test reported 92.26% episode recall, but a source-separation check found 2,746 matching pseudonymous source IDs across development and test. This limited source-independent claims and blocked the monitor follow-up. |
| Secure CI and application onboarding | All 24 local comparison cells in the secure CI extension matched their expected outcome. A hosted representative release also passed. The separate ML-versus-rules comparison remains unmeasured because no cohort qualified. |

## Study records

- [Command injection and local file-access plan](command-injection-file-access/study-plan.md), [protocol](command-injection-file-access/evaluation-protocol.md), and [operator guide](command-injection-file-access/operator-runbook.md)
- [DDoS flow plan](ddos-flow/study-plan.md), [synthetic protocol](ddos-flow/synthetic-protocol-v1.md), [runbooks](ddos-flow/operator-runbook.md) and [results](ddos-flow/results.md)
- [Login-abuse plan](login-abuse/study-plan.md), [protocol](login-abuse/evaluation-protocol.md), [results](login-abuse/results.md), and [context follow-up](login-abuse/context-follow-up/evaluation-protocol.md)
- Port-scan [flow protocol](port-scanning/flow-windows/evaluation-protocol-v1.md), [flow results](port-scanning/flow-windows/results.md), [episode protocol](port-scanning/episodes/evaluation-protocol-v1.md), and [episode results](port-scanning/episodes/results.md)
- Secure CI [integration plan](secure-ci/integration/plan.md), [onboarding plan](secure-ci/onboarding/plan.md), and [capstone expansion summary](secure-ci/capstone-expansion/results-summary.md)

Use the result pages for historical claims and their limits. The source audits and protocols preserve why each study was selected and how it was evaluated. New confirmatory claims require a new independent test set and an approved protocol.
