# Port-scan flow data audit

- **Reviewed** 2026-12-05
- **Disposition** CIDDS-002 supports a grouped, offline scan-family experiment. Evidence is limited to this emulated network and scanner. It does not support a general deployment claim. The week2 capture remains the predeclared final holdout until the feature code, model, rule, and validation cutoffs are frozen.

## Source and rights review

The official [CIDDS source page](https://www.hs-coburg.de/forschen/cidds-coburg-intrusion-detection-data-sets/) links the CIDDS-002 archive. The official [technical report](https://www.hs-coburg.de/wp-content/uploads/2024/11/Technical_Report_CIDDS-002.pdf) describes labeled, unidirectional NetFlow, two capture-week CSVs, an `AttackID` unique to each executed attack, and labels assigned using known attack time, origin, and target. It reports 20 scan episodes in week1 and 23 in week2. The authors say the data are openly available for reproducibility and request citation; the reviewed materials do not state a standard CC license. The source archive is retained outside the repository and no raw rows are redistributed.

The official archive was downloaded from the source page to `%LOCALAPPDATA%\CapstonePortScanStudy\source\CIDDS-002.zip` (214,257,978 bytes; SHA-256 `514e02f95d58d7b541cce78ef880330a2a93e66b5f28477e5954a478379ed132`). Its flow members are `week1.csv` (1,094,816,183 uncompressed bytes) and `week2.csv` (1,067,416,903 uncompressed bytes). No packet-capture member was extracted. The week2 member has not been opened; only archive-directory metadata and the official report were used to establish the holdout plan.

## Label and data-quality audit

A complete week1 flow pass found 8,185,992 rows: 7,919,622 `normal`, 162,688 `attacker` with `attackType=scan`, and 103,682 `victim` with `attackType=scan`. The attacker and victim roles are kept separate; only the scanner-side attacker rows define positive scan activity, normal rows define benign activity, and victim-side responses are excluded. There were 20 distinct scan `AttackID` groups, and no attacker/victim rows lacked an `AttackID`.

The CSV's `attackType` value is the coarse string `scan`, not a finer method label. The report documents several scan variants, but the flow descriptions did not expose a usable method token in the audited week1 groups. Accordingly, the planned target is the source's scan family as labeled, not a per-tool or per-protocol classifier. `AttackID`, IP addresses, ports, timestamps, descriptions, and class labels are never model features. Internal IPs are not anonymized in the original data; the local processor uses them only to group source windows and will persist no raw address or port value.

## Grouping and eligibility

The report says one internal client executed several scan episodes. The 43 AttackID episodes are independent executions, but share one emulated environment and scanner. The frozen split will use week1 for development, with all windows for an `AttackID` kept together in train or validation, and week2 as the capture-separated final test. It will report test episode support and uncertainty; no cross-scanner or cross-network generalization is claimed. Benign windows will be grouped by source and hour so windows from one benign group cannot cross development partitions.

No live scans, traffic generation, packet replay, or IDS/gate activation is part of this dataset phase. Derived flow summaries remain inert and outside the repository. The label/feature contract and comparison are in [the predeclared protocol](evaluation-protocol-v1.md).


## Week1 parsed-flow preparation

The finalized processor retained private-source 10-second windows for benign rows and scanner-side `attacker/scan` rows. In the 8,185,992-row week1 file, it formed 381,277 source windows and 374,483 labeled windows, including 20 scan episodes and 4,711 benign source-hour groups. It purged 6,794 benign windows in the same source-hour as a positive scan. It excluded 103,682 victim-role rows, 3,704,253 candidate rows whose source value was not parseable as a private address (including anonymized public-source values), and 3,374 rows with invalid required time/numeric fields. A further 5,980 rows had no usable destination-port value; those flows remained but contributed no destination-port cardinality.

All 20 scan `AttackID` groups were split intact into 14 train and 6 validation groups, with 3,297 and 1,414 benign source-hour groups respectively; overlap was zero. The pretest freeze passed model convergence and bound the feature/training code, scaler/model, both validation-selected cutoffs, config, source archive SHA-256, week2 member size, and CRC. A separate verification record confirms the week2 content rows were still unopened: [pretest verification](../../../../evidence/port-scan-flow/cidds002-v1/pretest-verification.json).
