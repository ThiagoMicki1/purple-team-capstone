# Manuscript Review Record

Prepared 2026-12-11 for the separate submission package in this folder.

## Submission verdict

The revised manuscript is an editable source-and-PDF package aligned with the two public repositories named by the owner. The app-owner kit is pinned to `PurpleTeamWeb-Public` revision `76af54182408e4ed9b80a9306727af4425e2bb0e`; the capstone checkout and reference lab are pinned to `purple-team-capstone-final` revision `124e00b4624ce060258364abea325cb57bb9e437`. The classifier results remain tied to evaluated code revision `9fa3ecb1740d55ae2101fab51d7bf13ab397338e`. The manuscript source and PDF are separate from both repositories, so attach this package to the professor-visible submission.

The independent technical and literature reviews found no material numerical mismatch, overclaim, or unsupported citation in the prior manuscript revision. The product-alignment wording added on 2026-12-11 was checked against the pinned repositories; the earlier numeric scores are retained as historical ratings, not fresh ratings of this text. The exact professor rubric was not supplied; the direct course brief was used. The author block contains the supplied name only because no affiliation or contact details were provided.

## Revision identities and files

| Item | Identity |
|---|---|
| App-owner toolkit revision | Public `PurpleTeamWeb-Public` `main`, `76af54182408e4ed9b80a9306727af4425e2bb0e`, confirmed from the live remote on 2026-12-11. |
| Capstone checkout and reference-lab revision | Public `purple-team-capstone-final` `main`, `124e00b4624ce060258364abea325cb57bb9e437`, confirmed from the live remote on 2026-12-11. |
| Evaluated HTTP-model code revision | Clean checkout `9fa3ecb1740d55ae2101fab51d7bf13ab397338e`, recorded in the Phase 6 evidence. |
| Revised editable source | `PurpleTeamWeb-Paper.tex`; SHA-256 `817FAD5D00BB4CBC5DD727C2A3A8B4912611BD81189F1CE89E750EC196A30150`. |
| Companion bibliography | `references.bib`; SHA-256 `9CF9B2320FEAACE0344EA2530FE800AB7A2B86F3F1F7BFDF8B803DB0951C1DC9`. |
| Reviewed rendered PDF | `output/pdf/PurpleTeamWeb-Submission.pdf`; SHA-256 `4CCA14BB7E5E6B72CF14B735E63086264BA51A119F1B351FF1B1B68FF502E643`. |
| Editable-source archive | `PurpleTeamWeb-Editable-Source.zip` contains the TeX source, bibliography, README, and this review record. |
| Baseline manuscript source | `submission/paper/review-aligned.tex`; SHA-256 `9A32029953F81D4E4A86AC77A1323CFF4505E6A872663EC9AC1683BCFC94C3A3`. |
| Baseline bibliography | `submission/paper/references.bib`; SHA-256 `8ACA32EB6AD4EE3A9A021B07C39D4B60BC9F7EB3DA3C3B6FC2D1255E94CF0DC0`. |

The manuscript review used checked-in redacted records for provenance and prior checks. It did not enumerate or access the Phase 2 staging directory, raw data, either holdout, or private split-membership artifacts. The Phase 6 evaluation transcript was read only to verify that frozen-artifact, cutoff, and validation checks were recorded before the authorized evaluation-input reads. No model training, tuning, threshold selection, or scoring was performed during this manuscript pass. No manuscript-pass holdout access occurred that needs a `progress.md` entry.

## Professor/IEEE review: course and format requirements

| Requirement from `presetatio-and-paper.md` | Result |
|---|---|
| At least 5,000 words | Current PDF extraction counts 6,485 body words when whitespace-delimited and 6,606 when hyphenated compounds are split; both exceed the minimum. |
| Abstract 150–250 words | Current PDF extraction counts 225 whitespace-delimited words and 230 when hyphenated compounds are split. |
| 10–15 references; at least 10 research papers | 15 references total; 11 scholarly research papers (references 1, 2, 5–11, 13, and 14), plus one NIST standard, one dataset release, and two software repositories. |
| Required paper structure | Abstract, introduction, background/related work, PurpleTeamWeb workflow, evidence boundaries, evaluation method, results, discussion, conclusion, and references are present. |
| IEEE Journal format | Uses `\documentclass[journal]{IEEEtran}`, numbered sections/citations, index terms, captions, cross-references, and two-column layout. |
| Figure/table captions and prose description | Figure 1 and Tables I–IV have captions; surrounding prose explains the evidence or workflow each presents. |
| Conclusion at most half a page | The rendered conclusion fits in less than half a page. |

The PDF is nine US Letter pages. All nine pages were rendered and visually inspected for clipping, figure/table readability, references, glyphs, and column flow. Tectonic completed with no overfull boxes or unresolved citations/references. It emitted non-fatal fontconfig and underfull-box warnings; visual inspection found no resulting layout defect.

`Faculty-Review.md` is a faculty-style review rather than the instructor's rubric, and its abstract word count is stale. The direct course brief therefore governs; the current abstract counts 225–230 words, within its 150–250-word limit.

## Product alignment review

The manuscript now leads with the intended app-owner experience: provide a compatible Docker Compose app to a coding agent, then work through a coordinated, owner-approved security lifecycle. Its workflow description follows the public README and agent walkthrough, and the capstone repository's setup, support, finding-lifecycle, and reference-lab documents. It names the actual supported surface: isolated Compose setup, app tests and secure CI, finding review, four bounded HTTP query-field profiles, a pilot-first DDoS gate, staged release, independent retest, and gate retirement. Owner approval remains explicit for scope, file changes, live routing, each temporary gate, and deployment.

The manuscript separates product scope from measured evidence. The public repositories describe a broader workflow than the retrospective evaluation validates. The reported classifier scores still refer to the frozen Phase 6 code and data; simulated policy outcomes, the benign-only Juice Shop capture, and generated DDoS windows are not described as live blocking evidence. No model, threshold, result, holdout, or implementation was changed.

One repository-documentation mismatch remains visible in the pinned capstone README: its own-app install command clones `purple-team-capstone-review`, while the supplied repository is `purple-team-capstone-final`. The public app-owner README gives a clone command matching `PurpleTeamWeb-Public`. The paper describes the shared workflow and does not copy the conflicting clone command.

The independent scores below were recorded for the prior manuscript revision before this product-alignment pass. The current text has been checked against the two pinned repositories, and its numerical claims remain unchanged; these scores should not be read as fresh independent ratings of the revised wording.

## Technical review: claim and number audit

| Manuscript claim or numbers | Evidence and check | Resolution |
|---|---|---|
| Retained dataset: 10,303 benign, 3,155 SQL injection, 2,587 XSS; method, relative target and body fields; grouped split about 70/15/15, seed 1729 | `docs/dataset-audit.md`; `docs/phase-3-validation.md`; provenance and preprocessing summaries | Counts and scope agree with the redacted audit. The paper describes request-family labels and does not present them as app-level exploit labels. |
| Public test: 2,407 rows; benign 1,546 rows/1,351 groups; SQL injection 473/473 groups; XSS 388/385 groups | `docs/final-evidence.md`; `evidence/phase-6/final-metrics.json` | Row counts sum to 2,407. The reported benign false-positive-rate denominator is 1,546. |
| Table III confusion counts and derived metrics for class prior, separate, and shared candidates | `docs/final-evidence.md`; `evidence/phase-6/final-metrics.json` | TP/FP/FN/TN counts, precision, recall, and F1 agree. Other-family errors remain false positives in family precision and are listed separately from benign errors. Separate SQLi benign FPR recomputes as 1/1,546 = 0.065%; other learned benign FPRs are 0%; class-prior benign FPR is 100% for both families. |
| Macro F1 0.9949 shared vs 0.9916 separate; paired differences +0.0052 SQLi (95% CI +0.0011 to +0.0102) and +0.0013 XSS (−0.0027 to +0.0055); 2,000 grouped draws | `docs/final-evidence.md`; machine-readable Phase 6 metrics | Matches the recorded report. The text says the SQLi interval excludes zero and the XSS interval includes zero; it does not generalize the ranking to new sources. |
| Validation thresholds: separate SQLi 0.177587, XSS 0.274858; shared SQLi 0.207082, XSS 0.237805; pilot limits: precision ≥95%, recall ≥70%, benign FPR ≤1%, p95 ≤20 ms, bundle ≤50 MiB | `docs/phase-3-validation.md`; `evidence/phase-3/frozen.json` | Printed thresholds are rounded from the frozen manifest values. Paper states the selection and operating limits without changing them. |
| Freeze/evaluation order: manifest SHA-256 `4dccb2db…607bc137`; shared bundle `v1-17914f353edfc958`; freeze at 2026-11-18 02:12:33.676 UTC; evaluation reads logged at 02:38:22.990 and .992 UTC; evaluated code revision `9fa3ecb…b397338e` | `evidence/phase-3/frozen.json` (`frozen_at_utc` at line 80); `evidence/phase-3/freeze-check.txt`; `evidence/phase-6/evaluation-run.txt`; `docs/final-evidence.md` | The exact freeze time is present in the redacted manifest. The transcript records frozen files, cutoffs, and rebuilt validation scores verified before the authorized evaluation-input reads. The paper distinguishes evaluated code from the later repository revision carrying the report. |
| Runtime environment and method: Windows 11, Intel Core i5-11400H, Python 3.12.4, one worker/native thread; 200 warm-up + 1,000 timed calls for public/validation; 200 app warm-ups + one score per captured request | `docs/final-evidence.md`; `evidence/phase-6/rebuilt-validation.json`; `evidence/phase-6/evaluation-run.txt` | Conditions agree. The manuscript labels the values as local scoring time and excludes model loading and network time; app timing is not presented as end-to-end latency. |
| Public p50/p95: separate 0.503/0.932 ms, shared 0.935/1.353 ms; app p50/p95: separate 0.386/0.603 ms, shared 0.780/1.087 ms | `docs/final-evidence.md`; `evidence/phase-6/final-metrics.json` | Values agree at the precision shown. Interpretation preserves the faster separate pair and higher shared macro-F1 estimate. |
| Bundles: separate 1,079,478 bytes, shared 1,396,049 bytes; both below 50 MiB and both public p95 values below 20 ms | `docs/final-evidence.md`; `evidence/phase-6/final-metrics.json` | Counts and limits agree. Bundle definition includes model files, runtime contract, and fitted preprocessing. |
| Juice Shop: 120 benign requests, five flows, 24 sessions; zero learned alerts per family; class prior flags 120/120 per family | `docs/final-evidence.md`; `evidence/phase-6/final-metrics.json` | Matches the finite benign capture. The paper reports no positive-traffic precision/recall/F1 and says blocking readiness is unestablished. |
| Handoff comparison: 24 complete Express–Django cells, zero partial/unrun, every expected decision matched; no action count, time saving, or usability estimate | `docs/capstone-expansion-submission-summary.md` at revision 689; the detailed per-cell table is not present in that revision | Aggregate claim matches the checked-in summary. Unsupported per-cell metrics and efficiency claims were removed. |
| Dependency case: three scans/observations deduplicated to one CVE-2025-60876 finding; approved replacement passed independent app retest and fresh zero-match scan; closure re-verification idempotent | `docs/capstone-expansion-submission-summary.md` and its listed redacted lifecycle/closure evidence at revision 689 | Paper limits the claim to one closure path. It now says the finding arose from an SBOM scan of the Express profile, avoiding an implication that the CVE is an Express product vulnerability. NVD describes CVE-2025-60876 as a BusyBox wget issue: [NVD record](https://nvd.nist.gov/vuln/detail/CVE-2025-60876). |
| Defensive fixtures: two recorder invariants failed before the reviewed patch and passed afterward; five ordinary checks and 14 retest-state assertions passed | `evidence/phase-4/compare-check.txt`; `docs/final-evidence.md` | Matches the recorded defensive assertions. The paper explicitly does not call them live exploit confirmation. |
| Simulated policy: 24 outcomes matched; five benign cases forwarded without blocks; four invalid retests preserved state; two frozen-model fixtures checked in monitoring mode | `evidence/phase-5/matrix-verification.txt`; `evidence/phase-6/clean-lab/exercise.json`; `docs/final-evidence.md` | Matches the finite simulated matrix. The manuscript does not claim live model-driven blocking from these outcomes. |
| Synthetic flow study: 1,050 windows/150 disjoint groups (30 positive, 120 benign); logistic model 150/0/0/900 and 30/30 episodes; fixed rule 58/3/92/897 and 14/30 episodes; scorer p95 0.175/0.013 ms; Wilson intervals and scenario-conditioned limits | `docs/ddos-flow-blocking-results.md` at revision 689 | Counts and intervals match. The manuscript identifies generated inputs and says no public capture, live network generalization, upstream-capacity result, or mitigation was measured. |
| Coverage: ten-category matrix separates policy events, intrusion detection, and temporary enforcement; separate CMDi/path-traversal model comparison was held/unmeasured | `docs/ten-category-coverage-matrix.md`; `docs/capstone-expansion-submission-summary.md` at revision 689 | Paper makes no claim that ten classifier families were validated and reports no CMDi/path-traversal classifier F1. |
| Repository identity: app-owner kit `76af54182408e4ed9b80a9306727af4425e2bb0e`; capstone checkout `124e00b4624ce060258364abea325cb57bb9e437`; evaluated HTTP-model code `9fa3ecb1740d55ae2101fab51d7bf13ab397338e` | Live remote branch checks; pinned READMEs; `evidence/phase-6/clean-clone-retry.txt` | Public product repositories and the earlier model-evaluation revision are identified separately. The TeX source, bibliography, and PDF remain a separate package. |

## Literature review: reference verification

The candidate bibliography has 15 entries. The independent literature review checked the scholarly references against publisher, DOI, official documentation, or dataset records; the two GitHub references now resolve to the pinned public repositories. Some publisher pages were gated or inaccessible; for the ACM and Shahin papers, the reviewer checked an accessible paper PDF or author manuscript. The reviewer reported no misattribution or unsupported literature claim. The bibliography and PDF links are pinned to revisions `76af5418` and `124e00b4`.

| Ref. | Primary record | Claim supported in the manuscript |
|---:|---|---|
| 1 | [IEEE DOI](https://doi.org/10.1109/SP46214.2022.9833571) | Security weaknesses in selected code contributions generated by GitHub Copilot. |
| 2 | [ACM DOI](https://doi.org/10.1145/3576915.3623157) | Security and confidence outcomes in the studied AI-assistant coding experiment. |
| 3 | [Springer DOI](https://doi.org/10.1007/s10207-026-01290-6) | Survey of red- and blue-team automation challenges. |
| 4 | [USENIX Security paper](https://www.usenix.org/conference/usenixsecurity24/presentation/deng) | PentestGPT's modular approach to penetration testing. |
| 5 | [IEEE DOI](https://doi.org/10.1109/SP63933.2026.00132) | Incalmo's separation of planning and execution in emulated enterprise environments. |
| 6 | [ACL Anthology paper](https://aclanthology.org/2025.emnlp-industry.114/) | AutoPenBench milestones and human-assisted versus autonomous results. |
| 7 | [MDPI DOI](https://doi.org/10.3390/computers12110235) | Comparing multiple web vulnerability scanners and their application-dependent results. |
| 8 | [Springer DOI](https://doi.org/10.1186/s13174-019-0115-x) | Learning-based web attack detection from application execution traces. |
| 9 | [USENIX Security paper](https://www.usenix.org/conference/usenixsecurity25/presentation/ayzenshteyn) | Proactive defenses against LLM agents in controlled experiments. |
| 10 | [NIST SP 800-218](https://doi.org/10.6028/NIST.SP.800-218) | Secure Software Development Framework recommendations. |
| 11 | [IEEE DOI](https://doi.org/10.1109/ACCESS.2017.2685629) | Systematic review of continuous integration, delivery, and deployment. |
| 12 | [USENIX Security paper](https://www.usenix.org/conference/usenixsecurity19/presentation/torres-arias) | in-toto provenance guarantees across software supply-chain steps. |
| 13 | [PurpleTeamWeb-Public at pinned revision](https://github.com/ThiagoMicki1/PurpleTeamWeb-Public/tree/76af54182408e4ed9b80a9306727af4425e2bb0e), including the [agent walkthrough](https://github.com/ThiagoMicki1/PurpleTeamWeb-Public/blob/76af54182408e4ed9b80a9306727af4425e2bb0e/AGENTS.md), [support matrix](https://github.com/ThiagoMicki1/PurpleTeamWeb-Public/blob/76af54182408e4ed9b80a9306727af4425e2bb0e/docs/support-matrix.md), and [evaluation summary](https://github.com/ThiagoMicki1/PurpleTeamWeb-Public/blob/76af54182408e4ed9b80a9306727af4425e2bb0e/docs/evaluation.md) | App-owner installation workflow, profile boundaries, and public aggregate evaluation summary. |
| 14 | [purple-team-capstone-final at pinned revision](https://github.com/ThiagoMicki1/purple-team-capstone-final/tree/124e00b4624ce060258364abea325cb57bb9e437), including its [setup overview](https://github.com/ThiagoMicki1/purple-team-capstone-final/blob/124e00b4624ce060258364abea325cb57bb9e437/README.md), [support matrix](https://github.com/ThiagoMicki1/purple-team-capstone-final/blob/124e00b4624ce060258364abea325cb57bb9e437/docs/support-matrix.md), and [study roles](https://github.com/ThiagoMicki1/purple-team-capstone-final/blob/124e00b4624ce060258364abea325cb57bb9e437/docs/datasets.md) | Runnable toolkit, Juice Shop reference lab, support boundaries, and dataset-role documentation. |
| 15 | [Mendeley Data v2](https://doi.org/10.17632/zhzd5j9ffy.2) | Dataset name, version, attribution, and source schema. |

## Independent scores

Each reviewer used the same eight criteria and a 10-point scale. Baseline scores were recorded before editing. The professor/IEEE, technical, and literature final reviews are complete.

| Criterion | Technical (before → after) | Literature (before → after) | Professor/IEEE (before → after) |
|---|---:|---:|---:|
| Research question | 7 → 8 | 7 → 8 | 7 → 8 |
| Contribution | 6 → 7 | 6 → 7 | 7 → 8 |
| Methodology | 6 → 8 | 5 → 7 | 7 → 8 |
| Reproducibility | 4 → 7 | 3 → 7 | 5 → 8 |
| Interpretation | 7 → 9 | 6 → 8 | 7 → 8 |
| Limitations | 8 → 9 | 7 → 8 | 8 → 9 |
| Clarity | 7 → 8 | 6 → 8 | 7 → 8 |
| IEEE formatting | 7 → 8 | 7 → 8 | 8 → 8 |

The technical reviewer recalculated the classifier metrics, false-alert rates, macro-F1 values, and paired differences from the reported confusion counts; all matched. The reviewer found the result scopes accurate and identified no evidence blocker. The source/PDF traceability finding is closed by the new sentence in §“Reproducibility and evidence” and the matching hashes above. The reviewer also confirmed the exact freeze time in the redacted `frozen.json` manifest. The remaining technical reproducibility deduction reflects that the source package is separate from the cited repository revision and protected inputs cannot be independently redistributed.

The literature reviewer verified all 15 references and their specific claims. The remaining literature deductions reflect the finite aggregate workflow evidence, the novelty being primarily an application/evaluation contribution, and the need for professor access to the private evidence records. The professor/IEEE reviewer found the course requirements met and the PDF layout clean; its remaining formatting deduction reflects the author block's missing affiliation/contact details.

## Remaining reviewer deductions

| Location | Severity | Reason and remaining action |
|---|---|---|
| `\author{Thiago Micki}` on page 1 | Minor | IEEE/professor reviewers scored formatting at 8/10 because only the author's name is supplied. Add affiliation/contact details only if the course requires them; none were provided, so the manuscript does not invent them. |
| § Reproducibility and evidence; references [13]–[14] | Handoff condition | Technical and literature reproducibility scores remain below 10 because the evidence repository is private and the source package is separate from the cited revision. The package hashes are recorded here; the owner must attach this package and ensure the professor has repository access. |
| § Results, RQ1 workflow comparison | Minor evidence limit | The summary at revision 689 provides aggregate matched decisions but not its detailed per-cell table. The paper reports only the aggregate result and does not claim effort or time savings. No additional change is supported without the missing table. |
| § Introduction and Discussion | Minor scope limit | The central question and intended-user motivation are broader than the evidence, because owner comprehension and task efficiency were not studied. The paper explicitly states that those claims remain open; a future user study would be needed to resolve this deduction. |

## Material changes from the baseline

- Replaced unbounded product and implementation claims with the evidence available at the provisional grading revision.
- Removed unsupported CMDi/path-traversal classifier scores, routed SQLi/XSS claims without an accessible result table, action-count/timing claims, stale private product-run status, and unsupported live DDoS collector, mirror, cap, and routing-validation claims.
- Separated the public request benchmark, benign-only Juice Shop capture, recorder fixtures, simulated policy matrix, dependency closure, and generated flow cohort by input, unit, and supported conclusion.
- Added exact group supports, confusion counts, thresholds, grouped intervals, runtime conditions, artifact sizes, freeze hash/time, pre-evaluation verification order, and distinct submission/evaluation revisions.
- Corrected the project-summary bibliography path to the checked-in revision and added verified page ranges for the Pearce and Perry papers.
- Replaced the generic documentation-folder link with three clickable, immutable file links in reference [14] and balanced the final bibliography columns.
- Qualified the CVE case as an SBOM finding from the Express profile and did not attribute that CVE to the Express product.

## Remaining deductions and handoff items

The professor confirmed that the prior bibliography was balanced and readable and kept IEEE formatting at 8/10. The remaining minor deduction is the author block's missing affiliation/contact details if the course requires them; none were supplied, so none were invented. The manuscript and PDF must be attached to the professor-visible submission; the owner requested that submission be left to them. The original reviewer comparison summary does not include its detailed per-cell table, so only aggregate match decisions are reported. No separate faculty rubric was supplied.

