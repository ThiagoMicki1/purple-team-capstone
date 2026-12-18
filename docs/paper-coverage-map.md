# Final v3 paper coverage and reproduction map

This map pairs the supplied paper export with the code, protocols, and evidence preserved in this private repository. It separates results that can be rerun from results that are available only as reported aggregates.

## Canonical paper file

| Item | Repository file | Identity |
| --- | --- | --- |
| Submitted Final v3 export | [PurpleTeamWeb-Finalv3.pdf](../submission/PurpleTeamWeb-Finalv3.pdf) | 14 pages, 175,785 bytes, SHA-256 05274BBAEA499770A2DB001DBA38D800227C6D154B8C167E39AE4E9773FC3C86 |
| Editable LaTeX reconstruction | [main.tex](../submission/final-v3-reconstructed/main.tex), [provenance and build notes](../submission/final-v3-reconstructed/README.md) | Reconstructed from the submitted PDF. It includes its text, figure, tables, and bibliography in one TeX file. It is not the original Overleaf project. |
| Separate reviewed submission export | [PurpleTeamWeb-Submission.pdf](../submission/final/PurpleTeamWeb-Submission.pdf) | 9 pages, 99,256 bytes, SHA-256 4CCA14BB7E5E6B72CF14B735E63086264BA51A119F1B351FF1B1B68FF502E643 |
| Source for the reviewed submission export | [TeX source](../submission/final/PurpleTeamWeb-Paper.tex), [bibliography](../submission/final/references.bib), [build README](../submission/final/README.md), [source archive](../submission/final/PurpleTeamWeb-Editable-Source.zip), [review record](../submission/final/Review-Record.md) | TeX SHA-256 817FAD5D00BB4CBC5DD727C2A3A8B4912611BD81189F1CE89E750EC196A30150, bibliography SHA-256 9CF9B2320FEAACE0344EA2530FE800AB7A2B86F3F1F7BFDF8B803DB0951C1DC9 |

The original editable source for the submitted 14-page Final v3 export was not found. The new file under submission/final-v3-reconstructed is an editable reconstruction from the PDF, with formatting and page breaks that may differ. A separate reviewed source package is preserved under submission/final. Its title differs and it builds a separate 9-page PDF. It must not be treated as the source for Final v3. The files submission/paper/main.tex and submission/paper/review-aligned.tex are additional manuscript variants.

## Section-to-artifact map

| Paper section | Supporting material in this repository | Coverage |
| --- | --- | --- |
| I. Introduction and II. Background and Related Work | [Research questions](research-questions.md), [references](../submission/paper/references.bib), the paper PDF | The contribution and cited prior work are present. The source for the exact Final v3 export is absent. |
| III. Proposed Workflow | [New-laptop handoff](new-laptop-handoff.md), [onboarding plan](secure-ci-onboarding-plan.md), [secure CI integration plan](secure-ci-integration-plan.md), [protection demo](protection-demo.md), [coverage matrix](ten-category-coverage-matrix.md), [lab](../lab/), [secure CI template](../templates/secure-ci/) | The workflow description, runnable local example, and operator boundaries are in the clone. |
| IV. DevSecOps Decisions and Toolchain | [secure CI template](../templates/secure-ci/), [onboarding script](../scripts/secure_ci_onboard.py), [security policy](../scripts/security_assessment_rules.yml), [defensive checks](defensive-checks.md), [integration plan](secure-ci-integration-plan.md) | Implementation, configuration, checks, and decision documentation are present. Hosted run evidence is linked where available. |
| V-A. RQ1 method, integrated versus manual handoffs | [Expansion protocol](capstone-expansion-protocol.md), [redacted 24-cell aggregate](../evidence/capstone-expansion/results-table.md), [matrix summary](../evidence/capstone-expansion/phase-3/remaining-trials-20261204/matrix-verification.json), [runner correction summary](../evidence/capstone-expansion/phase-3/remaining-trials-20261204/trial-runner-correction.json) | All 24 expected and observed outcomes are represented in the aggregate. Detailed per-cell run payloads and approval records are not in the repository. |
| V-B. RQ2 method, real finding closure | [Redacted dependency-closure summary](paper-evidence/dependency-closure-summary.md), [submission summary](capstone-expansion-submission-summary.md), [monitor implementation](../scripts/sbom_monitor.py), [monitor tests](../tests/test_sbom_monitor.py) | The lifecycle outcome and its limits are recorded. The complete local approval and staging payloads are not archived. |
| V-C. RQ3 model data, freeze, and evaluation method | [Evaluation protocol](evaluation-protocol.md), [dataset register](datasets.md), [dataset audit](dataset-audit.md), [freeze manifest](../evidence/phase-3/frozen.json), [reproduction guide](reproduce-results.md) | Protocol, source provenance, and frozen artifacts are present. The original Phase 2 inputs and split records are now included in the post-evaluation archive. Restore them with the documented script. The holdouts are exposed and are unsuitable for new confirmatory claims. |
| V-D. End-to-end application integration | [Defensive-check guide](defensive-checks.md), [SQLi assertion](../lab/dvwa-acceptance/check_sqli.php), [XSS assertion](../lab/dvwa-acceptance/check_xss.php), [Express fixture](../tests/compose-onboarding/express/), [Django fixture](../tests/compose-onboarding/django/), [Juice Shop profile](../tests/compose-onboarding/juice-shop/), [VAmPI profile](../tests/compose-onboarding/vampi/) | Application fixtures and local verification instructions are present. Published positive accuracy on every application is not established. |
| VI-A. RQ1 results | [Redacted comparison table](../evidence/capstone-expansion/results-table.md), [matrix summary](../evidence/capstone-expansion/phase-3/remaining-trials-20261204/matrix-verification.json) | The aggregate records 24 complete cells, 0 partial cells, and 0 unrun cells. The additional 12 trials passed the saved verifier. The original detailed per-cell records remain outside the archive. |
| VI-B. RQ2 result | [Redacted dependency-closure summary](paper-evidence/dependency-closure-summary.md) | A real Express advisory closure and idempotent re-verification are summarized. The synthetic replay is distinguished from the real finding. |
| VI-C. RQ3 results | [Final evidence](final-evidence.md), [machine-readable metrics](../evidence/phase-6/final-metrics.json), [rebuilt validation record](../evidence/phase-6/rebuilt-validation.json), [frozen models](../evidence/phase-3/default/) | The paper’s original SQLi/XSS metrics, denominators, uncertainty, model identities, and bundle checks are documented. The exact test rows and split membership are not included. |
| VII. Workflow and model coverage | [Follow-up study summary](follow-up-studies.md), [CMDi/path-traversal protocol](cmdi-lfi-extension-protocol.md), [DDoS results](ddos-flow-blocking-results.md), [login-abuse results](login-abuse-ml-results.md), [port-scan flow results](port-scan-flow-results.md), [port-scan episode results](port-scan-episode-results.md), [coverage matrix](ten-category-coverage-matrix.md) | Study protocols, code, aggregate results, and known limits are included. Public source data are linked from the dataset register. Raw captures and private run payloads are not in the clone. |
| VIII. Evidence Trace for the Eight Steps | [Onboarding plan](secure-ci-onboarding-plan.md), [integration plan](secure-ci-integration-plan.md), [reproduction guide](reproduce-results.md), [secure CI template](../templates/secure-ci/), [lab](../lab/) | The evidence path for the workflow can be followed from documentation and code. This map does not claim that every historical local run file is archived. |
| IX. Discussion and threats to validity | [Final evidence and limitations](final-evidence.md), [follow-up summaries](follow-up-studies.md), [port-scan episode disposition](port-scan-episode-results.md), [dataset register](datasets.md) | Supported claims and study-specific limitations are documented alongside the results. |
| X. Conclusion and references | [Final v3 PDF](../submission/PurpleTeamWeb-Finalv3.pdf), [reconstructed LaTeX](../submission/final-v3-reconstructed/main.tex), [earlier LaTeX sources](../submission/paper/), [reference list](../submission/paper/references.bib) | The PDF is the submitted version. The reconstruction is editable, while the original V3 Overleaf source remains unavailable. |

## RQ3 data-readiness outcome

The secure-CI expansion’s ML-versus-rules comparison remains held and unmeasured. No candidate passed the combined rights, independent-label, support, field-mapping, and separation requirements. No cohort was scored. The available summary is in [capstone expansion status](capstone-expansion-submission-summary.md). Detailed historical candidate-audit payloads are not archived in this repository.

## What a fresh clone can reproduce

The [new-laptop handoff](new-laptop-handoff.md) and [reproduction guide](reproduce-results.md) provide the setup path. From a clean clone, a researcher can:

- Run the documented local Compose defensive checks and protection demo.
- Verify the saved frozen-model hashes and thresholds, then run offline smoke checks against the bundled model artifacts.
- Inspect the aggregate metrics, validation records, protocols, source register, and redacted result summaries.
- Restore the original Phase 2 staging snapshot and verify all source and decompressed-file hashes with the archive restore script.

The original dataset rows, captured reference-app input, split membership, and final evaluation inputs are now available in the post-evaluation Phase 2 archive. The restore script verifies every original file before writing it to the staging path. This packaging work did not rerun the original metrics. A historical check can use the recorded frozen models and thresholds, but exposed holdouts must not be used for tuning or new confirmatory claims. The dataset register links source releases and records their roles. The archived score tables remain the review record for the completed evaluation.

The RQ1 archive contains all 24 aggregate case outcomes and a verifier summary for the 12 additional trials. Full per-cell execution payloads and approval artifacts are absent. The RQ2 closure summary preserves outcome-level evidence without copying private approval or staging records. Follow-up studies have differing reproduction limits, recorded in their individual result documents.

## Paper-source and reference note

The supplied Final v3 PDF’s references [4] and [16] point to the GitHub slug purple-team-capstone-final. This archive is purple-team-capstone. The separate reviewed source package has its own source and bibliography, and it identifies pinned project revisions in its README. Confirm which manuscript and citation target the professor wants before publication. Both PDF versions are archived with their recorded identities.
