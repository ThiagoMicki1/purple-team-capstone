# Purple Team capstone

This repository contains the research implementation, evaluation evidence, and local defensive lab for the Purple Team capstone. The project compares separate and shared SQL injection and cross-site scripting classifiers and demonstrates a defensive review and monitoring workflow on one pinned Juice Shop profile.

To try the installable kit with the included Express fixture or a reviewed Compose app, start with the [public PurpleTeamWeb quickstart](https://github.com/ThiagoMicki1/PurpleTeamWeb-Public#install-and-verify). It builds the detector locally and works without a GitHub account. To run this repository's standalone reference lab, follow the commands below.

- [Final results and evidence index](docs/final-evidence.md)
- [Evaluation protocol](docs/evaluation-protocol.md) and [dataset provenance](docs/dataset-audit.md)
- [Defensive checks and fixture review](docs/phase-4-checks.md)
- [Local protection and incident-response demo](docs/phase-5-protection.md)
- [Phase decisions, commands and reruns](progress.md)

## Reproduce the local checks

Use Docker with Compose and a free loopback port 8080. From a clean clone, run the defensive checks or use the full Windows PowerShell runner for both the defensive checks and the protection demo.

```powershell
docker compose -f lab/compose.yaml -f lab/compose.checks.yaml run --rm -T checks
docker compose -f lab/compose.yaml -f lab/compose.checks.yaml down
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/verify_lab.ps1 -EvidenceDirectory "$env:TEMP/CapstoneCleanEvidence"
```

The full runner requires a fresh evidence directory. It creates separate Compose projects and stops their containers on exit. The demo project retains a small state volume for its sanitized incident record. For individual operator commands, use the [Phase 5 guide](docs/phase-5-protection.md).

## Verify the bundled classifiers

From the repository root, use Python 3.12.4 and the pinned dependencies. These commands use the checked-in validation report and frozen model bundles. They check the archived digests and cutoffs and run an offline smoke test against each bundle.

```sh
python -m pip install -r requirements-detector.txt
python -B scripts/evaluate_frozen.py evidence/phase-3/default/validation-report.json --verify-only
python -B scripts/offline_detector.py evidence/phase-3/default/baseline
python -B scripts/offline_detector.py evidence/phase-3/default/separate
python -B scripts/offline_detector.py evidence/phase-3/default/shared
```

## Rebuild with authorized development data

The development exports are staged outside the repository. Follow [the holdout rule](AGENTS.md) for access to the two development exports and the separately authorized final inputs.

```powershell
python -m pip install -r requirements-detector.txt
python -B scripts/train_detectors.py "$env:TEMP/CapstoneRebuild"
python -B scripts/evaluate_frozen.py "$env:TEMP/CapstoneRebuild/validation-report.json" --verify-only
```

The verify-only command compares the rebuild with the archived configuration, artifacts, cutoffs, and validation-score digests. The [final evidence index](docs/final-evidence.md) contains the aggregate results from the authorized holdout run. The raw dataset, holdout rows, and request bodies are kept outside the repository.
