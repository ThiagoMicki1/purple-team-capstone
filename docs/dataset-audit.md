# Dataset audit

This audit records the dataset decision made before training. The study selected the Mendeley v2 baseline. See the [final evidence](final-evidence.md) for the later authorized evaluation and its results.

## Candidates

| Dataset | Metadata findings | Fit and limits |
| --- | --- | --- |
| WAMM DS-Augmented-v2 - primary candidate | Repository lists CC BY 4.0, a two-column raw HTTP request/label schema, and 704,665 rows. It reports 146,085 SQLi, 2,895 XSS, and 493,515 normal examples. The authors describe deduplication, label correction, rule/LLM filtering, and manual review of over 300 randomly selected samples. | Best current public training candidate for full-request classification. The XSS class is much smaller than SQLi. Its labels describe request attack classes; the dataset does not independently establish that each request exploits a vulnerability in our target app. Some augmented examples were created with Burp Suite Pro, so using the published files does not require reproducing that paid generation process. |
| Multi-Class Web Attack Dataset (2026) - backup | Mendeley Data lists CC BY 4.0, 25,736 baseline requests with method, URL, payload, 56 derived features, and six labels; it also provides adversarial payload sets generated with multiple LLMs. | Useful as an external robustness check. It is smaller and recently published. The runtime feature extraction must match the dataset's feature definitions if those features are used. Labels still need independent app-level validation. |
| HttpParamsDataset - backup | Repository lists an MIT license and benign plus labeled parameter values. It reports 10,852 SQLi, 532 XSS, 89 command-injection, and 290 path-traversal values, plus 19,304 benign values. Its README describes a training/test split. | Payload-level only: these are parameter values, not complete requests. The README's stated total (“over 3100”) conflicts with the per-label counts, which sum to 31,067. Verify the files and upstream source rights before use; the README says the values were assembled from CSIC 2010, sqlmap, xssya, Vega, and FuzzDB. |
| CSIC 2010 - not selected | The catalog describes 36,000 normal and more than 25,000 anomalous generated requests, with normal/anomalous labels. It lists the data as not anonymized. | Not selected as a backup because family labels are not provided in the catalog record and there is a personal-data concern to resolve before use. |

## Required checks before adoption

1. Verify each archive's version, checksum, license, and source terms.
2. Inspect the actual files for schema mismatches, malformed requests, duplicates, and possible secrets or personal data. Treat payloads as data; never execute them.
3. Recompute class counts and determine whether labels distinguish SQLi, XSS, and benign examples consistently.
4. Decide which request fields and derived features exist both in training data and at the runtime proxy. Do not rely on features the proxy cannot observe.
5. Create reproducible grouped splits by payload template/source so near-duplicates do not cross training and test sets. Reserve final Juice Shop and project-fixture traffic as held-out application evaluation.
6. Verify app findings with independent defensive tests and fixed-code retests. Dataset labels describe traffic.

## Dataset decision

The study used the Mendeley v2 baseline. WAMM's reviewed XSS rows left too many labels unresolved using the agreed proxy-observable fields. HttpParamsDataset remains an unused parameter-only fallback requiring approval.

## Phase 2 file and row results

| Source | Exact release | Disposition |
| --- | --- | --- |
| WAMM DS-Augmented-v2 | Commit `2783eab560c4355f5976a57fc2e97a2e6c5c79a1`, archive SHA-256 `2631c31b8f4bdc389365274e6f22d9753534ef1e2eab52f3d1fd20c4f6bc65c9`, CC BY 4.0. Attribute Heba Osama, Omar Elebiary, Youssef Qassim, Mohamed Amgad, Ahmed Maghawry, Ahmed Saafan, and Haitham Ghalwash. | 704,665 raw rows total. Included raw benign/SQLi/XSS counts were 493,515 / 146,086 / 2,894. The database differs from the README by one row in each attack family. Removed 153 exact input keys shared across labels. After privacy screening, parse exclusions and deduplication, counts were 42,457 / 89,665 / 276. The post-repair XSS sample had 5 clear script cues, 14 markup-only cases, and 11 without a corroborating script or markup cue in the retained fields. Checking the dropped headers did not resolve the sample. WAMM was rejected for this protocol. |
| Multi-Class Web Attack Dataset baseline | Version 2, DOI `10.17632/zhzd5j9ffy.2`, file `baseline_dataset.csv`, SHA-256 `d3b3509555924de6e1d37522806f2debd97ea6659e8254a95ad98d19c28a24d6`, CC BY 4.0. Attribute Marija Popović and Pavle Vuletić. | 25,736 raw rows. Labels 0 = benign (12,000), 2 = SQLi (3,216), and 1 = XSS (3,057). Excluded labels 3, 4 and 5. The source defines `method`, `url`, and `payload` as the request method, full URL and body. Kept method, path/query and body. Dropped scheme, host, all derived features, and all auxiliary LLM datasets. |

| Mendeley v2 result | Benign | SQLi | XSS |
| --- | ---: | ---: | ---: |
| In-scope raw rows | 12,000 | 3,216 | 3,057 |
| Parse exclusions | 5 | 0 | 203 |
| Privacy screen exclusions | 1,046 | 54 | 250 |
| Exact duplicate rows removed | 646 | 0 | 13 |
| Ambiguous sampled rows excluded | 0 | 7 | 4 |
| Retained rows | 10,303 | 3,155 | 2,587 |

The backup had zero cross-label exact conflicts after projection and no fields exceeded the approved caps. Reviewed 30 retained rows per class using redacted syntax and context summaries. Request shapes were consistent with 30 benign, 23 SQLi and 26 XSS labels. Excluded the other 7 SQLi and 4 XSS sample rows because the projection lacked sufficient evidence to confirm their labels. For WAMM, the same review supported 29 benign, 28 SQLi, and 5 XSS labels with conservative evidence criteria. Agreement is a sample-based assessment of request labels. Markup alone is insufficient to establish XSS label agreement. The privacy screen is a conservative pattern screen and can miss context-dependent identifiers. Both candidates lack original case IDs in their usable schemas, so grouping uses the approved normalized fingerprint and near-duplicate check.

Commands and redacted outputs are recorded in the [Phase 2 log](../progress.md#phase-2-execution--2026-11-17). The original Phase 2 source and row-level input files were archived after evaluation in [the private post-evaluation archive](../research-data/phase2-staging-post-evaluation/README.md). The holdouts are now exposed to repository collaborators. See the [current access rule](../AGENTS.md).

## Sources

- [WAMM dataset repository, schema, labels, and license](https://github.com/CyShield-Security-R-D/WAMM-Dataset-Repository)
- [Multi-Class Web Attack Dataset (2026)](https://data.mendeley.com/datasets/zhzd5j9ffy/2)
- [HttpParamsDataset repository](https://github.com/Morzeux/HttpParamsDataset)
- [CSIC 2010 catalog record](https://www.impactcybertrust.org/dataset_view?idDataset=940)
