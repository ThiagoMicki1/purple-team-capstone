# DDoS flow data audit

- **Reviewed** 2026-12-05
- **Disposition** No reviewed public source meets the study's independent-group requirement for confirmatory DDoS scoring. The authorized fallback is a separate offline synthetic cohort. Any detector result is controlled-lab evidence only.

## Source review

| Candidate | Useful evidence | Limitation for this protocol | Decision |
|---|---|---|---|
| [CIC-DDoS2019](https://www.unb.ca/cic/datasets/ddos-2019.html) | Flow CSVs and attack/benign labels; the documentation lists 19 scheduled attack intervals across two days and describes label attribution. | Even treating every listed interval as independent yields fewer than the 20 positive groups required in either validation or test. The download page also requires personal details and did not provide a successful download during the earlier source check. | Exploratory only; no data acquired. |
| [Corrected CICIDS2017](https://intrusion-detection.distrinet-research.be/WTMC2021/tools_datasets.html) | Corrected flow labels and a DDoS class are documented. | The documented DDoS activity is a single campaign/capture context, so row count cannot supply independent episode support. Reuse terms were not resolved from the reviewed source page. | Excluded from confirmatory scoring; no data acquired. |
| [CICIoT2023](https://www.unb.ca/cic/datasets/iotdataset-2023.html) | Per-attack CSVs and 11 named DDoS scenario types are documented; original PCAPs and extracted flow CSVs are separate. | The reviewed official description does not establish at least 20 independently executed DDoS episodes for each evaluation split; scenario-type counts are not substituted for episode support. The reviewed page did not establish a license for this use. | Exploratory candidate only; no data acquired. |
| [Orion 2026](https://www.uel.br/grupos/orion/datasets/orion-2026.html) | Public flow CSV archive, CC BY 4.0, attribution instructions, and eight DoS/DDoS variants. | The release describes DDoS on two capture days but does not establish enough independently executed DDoS episodes to meet the split minimum. Day or attack-variant counts are not substituted for episode counts. | Rights are clear; support is not. No data acquired. |
| [CyberFlowIoT-GICAP](https://doi.org/10.71486/DYXT-2R24) | CC BY 4.0; flow summaries with per-capture files and documented labels. | The three flooding scenarios are single-source DoS (ICMP, TCP SYN, MQTT), not distributed DDoS. | Excluded as an incompatible target. |
| [DDoS-Sandbox](https://zenodo.org/records/15703855) | Flow-level records from multiple sources. | It combines different datasets and testbeds; the Zenodo record reviewed here does not declare a license. Independent episode provenance and source-specific compatibility were not established. | Excluded pending rights and provenance evidence. |

The audit used public source documentation and metadata only. No raw packet captures, source flow rows, or dataset archives were downloaded or inspected. Public source row counts are not treated as independent groups. The original login-abuse artifacts and `CapstonePhase2Staging` were not accessed.

## Fallback

Because no public source met both the target and group-support requirements, the study uses a generated cohort with labels assigned by the inert scenario generator, not by a public dataset or live traffic. The cohort is suitable for checking the frozen feature contract, operating-point procedure, scorer, alert wiring, and isolated policy behavior. It cannot establish real-network DDoS accuracy, deployment performance, or mitigation capacity.

## Public source references

- CIC-DDoS2019 source page: attack schedules, data description, and citation guidance.
- Corrected CICIDS2017 source page: corrected dataset/tooling description.
- CICIoT2023 official source page and [dataset paper](https://doi.org/10.3390/s23135941): scenario types and CSV/PCAP structure.
- Orion 2026 official source page: five-day layout, DDoS collection days, flow archive, and CC BY 4.0.
- [CyberFlowIoT-GICAP paper](https://pmc.ncbi.nlm.nih.gov/articles/PMC13068586/): source describes three DoS floods and separate capture sessions.
- DDoS-Sandbox Zenodo record: source composition and missing license declaration on the reviewed record.
