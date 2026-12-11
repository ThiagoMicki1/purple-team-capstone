# Proposed implementation roadmap

This order builds evidence and a safe end-to-end slice before adding production protection. No implementation has started.

## 1. Install and CI contract (decided)

The AI coding agent adds Docker Compose and GitHub workflow files to a supported app repository. Compose starts the local safe lab; GitHub reruns safe checks on pushes and pull requests. No separate Purple Team command is planned for the first version. Keep production probe and protection setup opt-in.

**Exit:** document the install/run flow and list the files the agent changes.

## 2. Audit the model data (metadata review started)

Review WAMM first, with the 2026 multi-class dataset and HttpParamsDataset as backups. A preliminary metadata review is recorded in `dataset-audit.md`; the actual files still need row-level inspection. Check license/provenance, label definitions, duplicates, class balance, and whether each example matches the detector input. Define grouped train/validation/test splits and keep final Juice Shop and fixture traffic out of training.

**Exit:** a reproducible data manifest, split files, and independent safe test cases for SQLi and XSS.

## 3. Compare offline detectors

Train separate SQLi/XSS detectors and one shared detector on the same data. Include a multi-label option only if examples support overlapping labels. Measure per-family precision, recall, F1, false-positive rate, inference time, and model size; test unseen payload variants.

**Exit:** a reproducible results report and a versioned candidate model.

## 4. Build the safe test loop

Use the Docker Compose profile to start an isolated Juice Shop copy. Implement controlled SQLi and XSS tests, normal-use checks, independent proof that an issue reproduces, and a safe retest after an AI-proposed, human-approved source fix.

**Exit:** one command runs the safe checks and produces a report with evidence and fix status.

## 5. Add the protection lifecycle

Integrate the separate proxy, trained detector, and request blocker. Track gate/IDS state per confirmed finding. Add detector-outage behavior, health checks, automatic restart, and alert evidence. Keep the single-proxy availability limitation visible.

**Exit:** the local demo can move an opted-in finding from gate mode to IDS after safe retesting.

## 6. Connect the coding agent and CI

Have the AI coding agent install/configure the supported profile, explain reports, and propose source changes for human review. Run safe tests on pushes and pull requests. Add production routing only after explicit owner approval; run only limited approved probes on production.

**Exit:** a clean repository can be set up from the documentation and repeat the safe workflow.

## 7. Evaluate the complete capstone

Run the same documented experiment and workflow from a clean environment. Report model results, false positives, safe exploit/fix outcomes, setup steps, known limits, and incident-response behavior.

**Exit:** another student can reproduce the evaluation and understand which checks ran and what they establish.
