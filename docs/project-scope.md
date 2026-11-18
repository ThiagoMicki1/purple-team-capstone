# Purple Team: A Framework for Web Application Security

**Status:** agreed capstone direction; implementation has not started.

## Purpose

Help an AI-assisted app builder check a supported web app, understand confirmed security issues, review safer code changes, and keep track of temporary protection and monitoring as the app changes.

## Capstone focus

- **Prototype:** an end-to-end Purple Team workflow for one documented, self-hosted Node.js/Express profile, using Docker Compose and OWASP Juice Shop as the fixed reference app.
- **First evaluated attack families:** SQL injection (SQLi) and cross-site scripting (XSS).
- **Research:** compare a separate ML traffic detector for each family with one shared detector, using unseen payload variants and target-app examples held out from training.
- **Long-term framework goal:** support at least ten attack families, each meeting the project's data, safe-test, detector-signal, and response criteria. Ten-family coverage is not required for the capstone evaluation.
- **Operating constraints:** free or project-generated data, offline-trained bundled models, human approval before source changes, and no serverless profile in the first version.

## Workflow

```mermaid
flowchart TD
    A[AI coding agent adds Compose and GitHub workflow files] --> B[Ask first: Is the app live?]
    B --> C[Check that the app matches the supported profile]
    C --> D[Create or refresh an isolated test copy]
    D --> E[Test selected attacks and normal use in the safe copy]
    E --> F{Is the app live?}
    F -->|Yes| G{Owner approves limited production probes?}
    G -->|Yes| H[Run predefined low-impact probes; stop on unexpected behavior]
    G -->|No| I[Skip production probes]
    F -->|No| I
    H --> J[Summarize safe-test results and any probe evidence]
    I --> J
    J --> K{Did safe tests confirm vulnerabilities?}
    K -->|No| L[Report which checks passed]
    L --> M{Owner wants IDS now or when app goes live?}
    M -->|Yes| N[Route live production through proxy in IDS mode]
    K -->|Yes| O[Show evidence and propose a source-code fix]
    O --> P{App is live or owner plans to launch with an issue?}
    P -->|Yes| Q{Owner approves production gate and IDS?}
    Q -->|Yes| R[Route production through proxy; restrict direct origin access]
    Q -->|No| S[Continue safe code-fix workflow]
    P -->|No| S
    R --> T[Gate blocks high-confidence covered attacks; IDS monitors]
    S --> U[Human reviews and approves any code change]
    T --> U
    U --> V[Push or pull request triggers safe retest]
    V --> W{Does this finding still reproduce?}
    W -->|Yes| X[Keep recommending the fix; keep its gate if enabled]
    X --> U
    W -->|No| Y[Mark this finding fixed; switch its deployed gate to IDS]
    Y --> M
    N --> Z[IDS monitors; unresolved findings keep their gates]
    T --> Z
    Z --> AA{High-confidence attack from a trained family?}
    AA -->|Yes| AB[Automatically block it and preserve evidence]
    AA -->|No or uncertain| AC[Alert owner with evidence and response steps]
    AB --> AD[Incident response investigates and safely retests after changes]
    AC --> AD
    AD --> V
```

The coding agent adds Docker Compose and GitHub workflow files to the supported app repository; no separate Purple Team command is required in the first version. Full attack testing and fix verification stay in the isolated test environment. Limited production probes are designed to avoid disruption, require owner approval, and stop if anything unexpected happens. Production protection is opt-in. If findings remain and the owner plans to launch, Purple Team asks whether to install a temporary gate and IDS. Every push or pull request reruns the safe tests. Each finding's gate stays until its issue no longer reproduces in safe retesting with blocking disabled; then that finding switches to IDS mode. A single proxy is used for the capstone, so its outage can interrupt the app. If the detector service fails while the proxy is healthy, gate mode blocks affected routes and alerts, while IDS mode allows traffic and alerts that monitoring is unavailable.

## What ML does

The ML model classifies request traffic for selected attack patterns. Separate safe tests confirm whether a vulnerability affects the application and whether the source fix works. The model does not prove that an application is vulnerable or fixed. It is trained offline and does not learn from live traffic.

## Research evaluation

Use public open data plus controlled project-generated traffic. Keep final target-app examples out of training and group related payload variants by template or source. Compare models on the same splits with per-family precision, recall, F1, false-positive rate, inference time, and model size. Use safe exploit and post-fix tests as independent ground truth.

## Boundaries

The first evaluation covers two attack families and one application profile. The framework reports exactly which checks ran and passed. A passing report does not mean the whole app is safe. High availability, multiple app stacks, serverless hosting, and ten-family evaluation are outside the capstone's initial implementation target.
