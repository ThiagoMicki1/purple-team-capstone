# Port-scan episode study data audit — DOROTHEA v1

**Disposition:** DOROTHEA's NetFlow v5 pair qualifies for a fresh-to-Capstone, capture-separated offline follow-up. D1 is the development capture; the separately generated D2 slow-scan capture is reserved as the one-shot project test. Both are public, previously used in published research, so this is not a literature-blind or private holdout. The prior CIDDS-002 test and all protected login/Juice Shop holdouts are outside scope.

## Source, rights, and separation

The source is DOROTHEA's `NetFlow data without sampling` pair: [D1 training capture, DOI 10.5281/zenodo.4106730](https://zenodo.org/records/4106730) and [D2 test capture, DOI 10.5281/zenodo.4106738](https://zenodo.org/records/4106738). Zenodo identifies both records as CC BY 4.0. Attribute Ignacio Crespo and Adrián Campazas, and cite Campazas-Vega et al., “Flow-Data Gathering Using NetFlow Sensors for Fitting Malicious-Traffic Detection Models” (Sensors 20(24), 7294, 2020). The paper says DOROTHEA separates its emulated traffic from the Internet, derives labels from generated benign and attack activity, and uses different network address spaces for D1 and D2. D2 contains slow port scans with 5–10 seconds between requests. The source publication previously used D2 for model evaluation; its public availability means external prior exposure is known and disclosed.

A repository text search for `DOROTHEA`, DOI `4106730`, DOI `4106738`, and the NetFlow file names found no prior Capstone use. The earlier port-scan study used CIDDS-002, a different publisher, generator, capture, and label scheme. No original CIDDS-002 test rows were read for this study.

The newer CTU-IDSEVAL-6 record is CC BY 4.0 and has Zeek flow labels, but its source README describes only three port-scan capture groups. That support is too small for the predeclared grouped train/validation/test episode comparison, so it was not selected.

## D1 file and row audit

The D1 CSV was downloaded to `%LOCALAPPDATA%\CapstonePortScanEpisodeStudy_20261205\source\netflow_without_sampling_50-50_train.csv`. It is 361,748,333 bytes, MD5 `0396cb42f15ef1cf397b31e5c91c5f1b`, SHA-256 `469a31434b87b63f69ed702567390955c248602cbcc0ec95a272de48705fde95`.

The file has 25 fields: NetFlow v5 exporter/uptime fields, source and destination IPv4 addresses and ports, protocol, TCP flags, packet and octet counts, and a binary `Label`. The paper defines `0` as generated legitimate traffic and `1` as generated port-scan traffic. The flow features needed by the existing pipeline are available. Rows contain no payload or credentials. The parser uses raw addresses, ports, and flow times only for grouping and aggregation; persisted partitions contain HMAC group tokens and numeric summaries, never raw identifiers.

| D1 audit check | Result |
| --- | ---: |
| Rows | 2,608,030 |
| Benign label `0` | 1,429,038 |
| Port-scan label `1` | 1,178,992 |
| Unknown labels / invalid required rows | 0 / 0 |
| Distinct scan-source nodes | 298 |
| Scan windows / temporal clusters | 7,949 / 300 |
| Benign source nodes / source-hour groups | 5,767 / 43,548 |
| Scan source-hour groups | 377 |
| Invalid source/destination addresses or ports | 0 / 0 |
| Observed protocol IDs | TCP 6: 1,874,925; UDP 17: 729,414; ICMP 1: 3,691 |

A scan episode is not explicitly identified in the dataset. For this experiment, positive flows will be grouped by scanner source and a 60-second inactivity boundary; all episodes from the same source stay together in the D1 split. The pre-split D1 audit found 298 positive source groups and 300 temporal clusters. D2's published study description reports 100 scan nodes; actual eligible test support will be counted only during the authorized one-shot final score.

Benign controls in DOROTHEA are generated web browsing (HTTP/HTTPS), SMTP, and SSH. The source does not document benign service-discovery or authorized asset-inventory sessions; those controls are unavailable and will not be inferred from benign labels. DOROTHEA supports labeled normal-vs-scan windows, not a claim about distinguishing authorized inventory scans.

## Scope limits

D1 and D2 are controlled emulated captures, not production telemetry. D2 is a public source holdout, previously evaluated in the source paper, rather than a secret benchmark. Test scoring requires a separate source-host episode count and a minimum of 30 eligible scan episodes and 1,000 benign source-hour groups; failure of either support gate stops confirmatory scoring claims. Raw files and random split salt remain outside the repository.
