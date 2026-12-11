# Follow-up studies

These summaries describe work after the original SQLi/XSS study. Each result belongs to its own source, protocol, and evaluation. The installed toolkit is maintained in [PurpleTeamWeb Public](https://github.com/ThiagoMicki1/PurpleTeamWeb-Public). This page records aggregate results from the later study reports. The full local evidence packages and development work have a separate review history.

| Study | What the saved results show |
| --- | --- |
| Command injection and path traversal | The SR-BH test covered 44,920 requests in 11,686 groups. F1 was 0.9876 for command injection and 0.9975 for path traversal. Each model recorded 0 false positives among 7,006 benign test requests and 0 alerts on the 120-request benign app sample. The file-access case tested path containment. Positive app metrics remain unmeasured. |
| DDoS flow summaries | A controlled synthetic evaluation and separate post-packaging run tested scoring and an isolated gate. The later test used 1,050 windows from 150 episode groups. The public-source review did not yield a qualifying dataset. These results leave real-network accuracy and mitigation capacity open. |
| Login abuse | The independently seeded synthetic model reached 68.97% recall against a 70% target and was not connected to the IDS. A context follow-up reached 60.64% recall with device context versus 63.83% for the matched model using the original features. The synthetic context signal does not establish real-world performance. |
| Port-scan flow windows | The CIDDS-002 test missed the predeclared window precision and recall targets. The logistic model reached 71.78% precision and 50.31% recall and detected 23 of 23 recorded scan episodes. Episode detection and window recall measure different outcomes. |
| Port-scan episodes | The DOROTHEA test met the reported performance thresholds, but the source-separation check found 2,746 matching pseudonymous source IDs across development and test. This blocked the monitor follow-up and any claim of verified source-independent performance. |
| Secure CI and application onboarding | All 24 local comparison cells in the secure CI extension matched their expected outcome. A hosted representative release also passed. The separate ML-versus-rules comparison remains unmeasured because no cohort qualified. |

[Dataset sources and study roles](datasets.md)
