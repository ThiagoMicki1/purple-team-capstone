# Purple Team capstone research archive

This private repository preserves the original study, the reviewed follow-up material, and the paper source. The [professor review repo](https://github.com/ThiagoMicki1/purple-team-capstone-review) contains the runnable capstone and installable workflow. [PurpleTeamWeb Public](https://github.com/ThiagoMicki1/PurpleTeamWeb-Public) is the release for independent app owners.

## Paper and research files

- [Review-aligned paper](submission/PurpleTeamWeb-Review-Aligned.pdf) and [LaTeX source](submission/paper/review-aligned.tex)
- [Original evaluation and evidence index](docs/final-evidence.md)
- [Follow-up studies](docs/follow-up-studies.md) and [secure CI expansion summary](docs/capstone-expansion-submission-summary.md)
- [Dataset register and access rules](docs/datasets.md)

The archive includes the previously published redacted evidence and selected later research records. Some follow-up reports still refer to working files held locally. Raw inputs, sealed holdouts, private split records, credentials, and generated local artifacts remain outside Git under the study protocol.

This capstone asks whether one machine-learning detector can recognize SQL injection and cross-site scripting (XSS) as accurately as two separate detectors. It also shows how an app team can take a confirmed security finding through review, a defensive test, a fix, and an independent retest.

## Start here

| I want to… | Go to |
| --- | --- |
| Read the results and see what was measured | [Final evaluation and evidence index](docs/final-evidence.md) |
| Continue on a new laptop | [New laptop handoff](docs/new-laptop-handoff.md) |
| Understand the research question, split, and evaluation rules | [Research questions](docs/research-questions.md) and [evaluation protocol](docs/evaluation-protocol.md) |
| Find a dataset, its source, or its role in the study | [Dataset register](docs/datasets.md) and [dataset audit](docs/dataset-audit.md) |
| Run the local lab or check the frozen models | [Reproduction guide](docs/reproduce-results.md) |
| See what the later studies found | [Follow-up studies](docs/follow-up-studies.md) |
| Install the maintained toolkit on my own app | [PurpleTeamWeb Public](https://github.com/ThiagoMicki1/PurpleTeamWeb-Public) |

## What the project does

1. **Compare the detectors.** The study takes the request method, relative target, and body as inputs. It keeps related requests in the same data split, fits models on training data, chooses thresholds on validation data, and freezes the models before scoring the held-out test groups.
2. **Verify findings separately.** The classifier labels traffic. An independent defensive test checks the app invariant, such as parameter binding or safe rendering. The lab records the reviewed fix and checks that an invalid retest leaves the finding open.
3. **Demonstrate protection and response.** A local proxy and intrusion detection system (IDS) record decisions. The lab uses controlled simulated decisions to exercise temporary gates, outage handling, and incident state. It uses the frozen model in an offline monitoring check.

## Main results

| Measure | Two separate models | One shared model |
| --- | ---: | ---: |
| Macro F1 on 2,407 public test requests | 0.9916 | 0.9949 |
| Warm p95 scoring time on the public test | 0.932 ms | 1.353 ms |
| Bundled model and preprocessing size | 1,079,478 bytes | 1,396,049 bytes |
| False alerts on 120 ordinary Juice Shop requests | 0 per family | 0 per family |

The shared model scored higher on macro F1. The separate models used less space and ran faster. The Juice Shop sample measures false alerts on ordinary traffic. Positive Juice Shop metrics and real-world blocking readiness remain unmeasured. [Full results, denominators, and uncertainty](docs/final-evidence.md)

## Where the files live

- [docs/](docs/) contains the research narrative, protocol, dataset register, reproduction steps, and [design decisions](docs/adr/).
- [Earlier workflow notes](docs/original-workflow-plan.md), [onboarding](docs/original-workflow-onboarding.md), [IDS](docs/original-workflow-ids.md), and [gate guides](docs/original-workflow-gates.md) preserve the first local integration for research history. The current install steps are linked above.
- [evidence/](evidence/) contains the phase records, frozen models, aggregate reports, and redacted checks. Use the [evidence index](docs/final-evidence.md#reproducibility-and-evidence-index) to find the relevant file.
- [lab/](lab/) runs the local defensive checks and proxy demo. [scripts/](scripts/) contains model and verification tools.
- [task_plan.md](task_plan.md), [progress.md](progress.md), and [AGENTS.md](AGENTS.md) record approvals, decisions, and data access rules.

The original research here is reproducible at the level of the bundled model checks and local lab. Rebuilding training inputs and rerunning the original evaluations require authorized data access. The dataset register links the sources and explains which evidence is available in the clone.
