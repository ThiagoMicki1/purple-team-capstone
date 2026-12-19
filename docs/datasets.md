# Dataset register

The original evaluation protocol kept raw archives, request bodies, capture files, and row-level split membership outside Git through Phase 6. After the final evaluation, the owner authorized a one-time archive at [research-data/phase2-staging-post-evaluation](../research-data/phase2-staging-post-evaluation/README.md). It contains public-test inputs, the app evaluation input, and row-level split and audit files. Treat those holdouts as exposed. Use a new independent holdout for future confirmatory work. The original final evaluation followed the verified freeze. For historical review, use the saved results. [Data access rule](../AGENTS.md) · [Final evidence](final-evidence.md)

## Original study

| Dataset or evidence | Role | Where to review it |
| --- | --- | --- |
| Multi-Class Web Attack Dataset, Mendeley v2 baseline. Marija Popović and Pavle Vuletić, CC BY 4.0. | Used for separate and shared SQLi/XSS training, threshold selection, and grouped final testing. The baseline contains 25,736 rows before filtering. The study used only benign, SQLi, and XSS labels. | [Publisher record and license](https://data.mendeley.com/datasets/zhzd5j9ffy/2) · [Audited counts, file hash, and exclusions](dataset-audit.md) · [Archived CSV input](../research-data/phase2-staging-post-evaluation/baseline_dataset.csv) |
| WAMM DS-Augmented-v2. See the audit for authors, commit, and attribution. | Audited as a candidate. The review could not corroborate enough XSS labels in the fields available to the proxy, so the dataset was excluded from training and final scoring. | [Source and pinned release in the audit](dataset-audit.md) · [Archived audit database](../research-data/phase2-staging-post-evaluation/DS_Augmented_v2.db.xz) |
| Ordinary traffic from the pinned OWASP Juice Shop | 120 benign requests across five flows and 24 sessions. Used for false-alert and runtime measurements. | [Saved reference-app results](final-evidence.md#reference-app-holdout-and-runtime) |
| Project-owned local fixtures | Reviewed defensive tests and controlled policy decisions. These support the app and proxy checks, separately from model accuracy. | [Defensive checks](defensive-checks.md) · [Protection demo](protection-demo.md) |

HttpParamsDataset and CSIC 2010 were considered during source selection. Their metadata and disposition are recorded in the [dataset audit](dataset-audit.md).

## Follow-up research

| Source or cohort | Role and availability |
| --- | --- |
| SR-BH 2020 HTTP corpus, Harvard Dataverse v1.2, CC0 1.0 | Used for the command injection and path-traversal extension after audit and grouping. The generated development/test inputs, frozen models, validation scores, fixtures, and seal records are in the [post-evaluation follow-up archive](../research-data/follow-up-archive/README.md). The raw public source is available from the [source DOI](https://doi.org/10.7910/DVN/OGOIXX). |
| CIDDS-002, Coburg University of Applied Sciences | Used for the first port-scan study. Week 1 supplied development data and week 2 supplied the final capture. The reviewed materials did not state a standard redistribution license. [Publisher](https://www.hs-coburg.de/forschen/cidds-coburg-intrusion-detection-data-sets/) |
| DOROTHEA NetFlow, Ignacio Crespo and Adrián Campazas, CC BY 4.0 | D1 supplied development data; D2 supplied the follow-up test. The generated episode-study partitions and audit records are in the [post-evaluation follow-up archive](../research-data/follow-up-archive/README.md). The final source-separation check failed. The raw public releases remain available from the [D1 publication](https://zenodo.org/records/4106730) and [D2 publication](https://zenodo.org/records/4106738). |
| Login Data Set for Risk-Based Authentication, DAS Group v1.0.0, CC BY 4.0 | Audited for login abuse. Too few positive groups qualified, so this source was excluded from model fitting and scoring. The source release is linked rather than copied. [Publisher record](https://zenodo.org/records/6782156) |
| Synthetic login-abuse cohorts | The fixed-seed exploratory cohort had a pre-freeze aggregate exposure. The later independently seeded cohort and trusted-context follow-up supported controlled-lab comparisons. Generated inputs and seal files are in the [post-evaluation follow-up archive](../research-data/follow-up-archive/README.md), so their test rows and seeds are exposed to private-repository collaborators. |
| Synthetic DDoS flow summaries | Used in the controlled DDoS study and separately generated packaging follow-up. Public sources were reviewed but none qualified and no public flow data was acquired. Both generated cohorts and their test seeds are in the [post-evaluation follow-up archive](../research-data/follow-up-archive/README.md). |

The secure CI extension used build, test, release, and software inventory evidence from app fixtures. Its detailed local run records and approvals are now in the repository under `evidence/capstone-expansion/` and `evidence/secure-ci-integration/`. It did not score a new ML-versus-rules cohort. [Follow-up summary](follow-up-studies.md)

The post-evaluation follow-up bundles are for historical reproduction only. Their test rows, random seeds, split membership, and audit material are now exposed to private-repository collaborators. Do not use them for tuning or new confirmatory claims. The [archive guide](../research-data/follow-up-archive/README.md) describes the contents, restore command, and excluded materials.
