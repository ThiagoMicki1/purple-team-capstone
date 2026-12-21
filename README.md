# Purple Team capstone

This repository contains the paper, the original SQL injection and cross-site scripting study, its defensive lab, and separate follow-up studies.

## Research question

The main study compares one shared HTTP classifier with separate SQLi and XSS classifiers. It also evaluates a benign-only Juice Shop sample and a local defensive workflow. Traffic classification and application-fix verification are measured separately.

## Main result

| Measure | Separate models | Shared model |
| --- | ---: | ---: |
| Macro F1 on 2,407 public test requests | 0.9916 | 0.9949 |
| Warm p95 scoring time on the public test | 0.932 ms | 1.353 ms |
| Model and preprocessing bundle size | 1,079,478 bytes | 1,396,049 bytes |
| False alerts on 120 ordinary Juice Shop requests | 0 per family | 0 per family |

The shared model had higher macro F1. The separate pair used less space and ran faster. The Juice Shop sample contains ordinary traffic only. Positive Juice Shop performance and real-world blocking readiness remain unmeasured. Full denominators, uncertainty, and evidence paths are in [final evidence](docs/main-study/final-evidence.md).

## Repository layout

| Path | Contents |
| --- | --- |
| `docs/main-study/` | Scope, research questions, dataset audit, protocol, model validation, final evidence, and verification commands |
| `docs/follow-up/` | Independent follow-up studies grouped by topic, with each study's protocol, results, and run records |
| `docs/archive/original-workflow/` | Records from the earlier local integration |
| `docs/adr/` | Design decisions |
| `evidence/` | Saved model bundles, aggregate results, and redacted verification records |
| `lab/`, `scripts/`, `tests/` | Defensive lab, study code, and checks |
| `submission/` | Paper PDF and source files |
| `task_plan.md`, `progress.md`, `AGENTS.md` | Phase record, chronology, and data-access rule |

## Verification

The saved frozen models and validation record can be checked with the commands in [reproduction checks](docs/main-study/reproduction-checks.md). The historical public-test results are recorded in [final evidence](docs/main-study/final-evidence.md). The Compose checks and protection demo use ordinary application traffic, defensive fixtures, and simulated policy decisions.

## Data boundary

The authorized Phase 6 evaluation is complete. The private GitHub `main` branch contains post-evaluation archives described in the research record. Treat those files as historical material and follow the data-access rule in `AGENTS.md`. They do not support new confirmatory claims. Review data-sharing scope before granting access to the full private repository.
