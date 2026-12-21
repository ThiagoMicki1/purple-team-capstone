# Findings & Decisions

## Requirements

- Deliver a phase-gated project plan and a reusable execution prompt. The executing agent must report and stop after every phase, then wait for explicit approval of the next phase.
- Follow the agreed two-family, one-profile capstone scope. Compare separate versus shared SQLi and XSS traffic classifiers. Use one pinned local Node.js/Express profile and OWASP Juice Shop as the reference app.
- Require `$ponytail:ponytail` for all coding during execution.

## Research Findings

- Phase 6 reproduced the clean-checkout benchmark and all tested Compose behavior. Hosted push and PR passed. The shared model scored 0.9949 public-test macro F1 versus 0.9916 for the separate pair. Both learned candidates flagged zero of 120 benign reference-app requests per family. See the [final evidence index](docs/main-study/final-evidence.md).

- Phase 5 passed 24 simulated decisions, 5 ordinary proxy flows and 2 frozen offline model fixtures. Restart verification preserved both finding states and the closed sanitized incident. Stopping the single proxy interrupted access until recovery. See the [protection report](docs/main-study/phase-5-protection.md).

- Phase 4 recorded two failing pre-fix fixture invariants and both passed after separately approved revisions. All five ordinary Juice Shop routes and 14 retest rules passed on the replay. The push/PR workflow passed local validation. See the [defensive-check report](docs/main-study/phase-4-checks.md).

- Phase 3 selected the shared classifier by validation macro F1 (0.9962 versus 0.9929 for separate). Both learned configurations met the validation pilots, and paired F1 intervals include zero difference. The shared model and both cutoffs are frozen. Rebuilding matched model and score hashes, and neither holdout was accessed. See the [Phase 3 validation report](docs/main-study/phase-3-validation.md).

- Phase 2 accepted Mendeley v2 after WAMM's XSS sample left too many unresolved labels in the fields available to the proxy. The backup split met the group minima and repeated all manifest hashes. The 120-request Juice Shop capture and 2,407-row public test were hash-verified and placed under the owner-approved procedural seal. See the [dataset audit](docs/main-study/dataset-audit.md) and [seal decision](progress.md#phase-2-seal-decision-and-gate-closure).

- Phase 1 confirmed public npm/PyPI package access and a Compose configuration smoke check. The proposed Juice Shop v19.0.0 Linux amd64 image digest and source revision agree. GitHub CLI reported credential scopes, while the intended repository's access and Actions settings await authorization. See the [Phase 1 evidence](progress.md#phase-1-execution--2026-11-17).
- The [proposed evaluation protocol](docs/main-study/evaluation-protocol.md) fixes grouped splits, holdout custody, pilot metrics, model candidates, and the independent defensive evidence criteria. No advisor rubric or eligible positive reference-app evidence was supplied.

- The capstone folder contained the glossary, scope, research questions, preliminary dataset audit, roadmap, and 19 ADRs. No app code, Compose project, CI workflow, archived dataset, model, or evaluation output was present there at inspection.
- The project documents define which metrics to report. They do not name numeric acceptance values, a holdout lock procedure, or a submission rubric. The plan proposes pilot values for owner review in Phase 1.
- The three candidate source pages were reachable during planning. No released files were fetched or audited at row level. The Mendeley source identifies its baseline as a six-class HTTP dataset under CC BY 4.0. HttpParamsDataset describes HTTP parameter values, so it cannot serve as an interchangeable full-request backup.
- The Git root resolves to the user-profile directory. The capstone has no dedicated checkout at the time of inspection. Docker Compose v5.4.0 and Docker server 29.7.2 responded. Node 22.8.0 and Python commands were present. Image build, installation, repository access, and CI permissions remain unverified.

## Technical Decisions
| Decision | Rationale |
|----------|-----------|
| Gate progress on recorded evidence and a new owner approval for each next phase. | A failed or incomplete test stays visible and a passing phase cannot silently authorize the next. |
| Keep classifier metrics, defensive remediation evidence, and proxy simulation outcomes individually attributable. | Each supports a different claim. |
| Use local defensive regression and incident-response simulation. | The original roadmap's exploit reproduction and production probing objectives are excluded from the execution plan. |

## Issues Encountered
| Issue | Resolution |
|-------|------------|
| ADR 0005 and glossary language describe automatic action from IDS incident response, while the detector is also described as alert-only in IDS. | The owner requested IDS block requests for supported families. The revised protocol proposes explicit IDS response opt-in and eligible high-confidence simulated blocks. |
| No verified target-app positive evidence is present. | Freeze ordinary reference traffic. Include positive target metrics only with eligible existing evidence under the approved protocol. |

## Resources

- [Project scope](docs/main-study/project-scope.md), [research questions](docs/main-study/research-questions.md), [implementation roadmap](docs/main-study/implementation-roadmap.md), and [dataset audit](docs/main-study/dataset-audit.md).
- [WAMM source repository](https://github.com/CyShield-Security-R-D/WAMM-Dataset-Repository), [Multi-Class Web Attack Dataset v2](https://data.mendeley.com/datasets/zhzd5j9ffy/2), and [HttpParamsDataset source repository](https://github.com/Morzeux/HttpParamsDataset).
