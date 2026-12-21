# Reproduction checks

The saved project files support the verification checks below. The main study's public-test and reference-app metrics are historical results from the authorized Phase 6 run and are documented in the [final evidence report](final-evidence.md). These commands verify frozen artifacts, validation records, and local defensive behavior.

## Environment

- Python 3.12.4 with the pinned dependencies in `requirements-detector.lock`
- Docker with Compose for the local lab checks
- A free loopback port 8080 for the Compose lab

On Windows, install the dependencies from PowerShell.

```powershell
py -3.12 -m pip install -r requirements-detector.lock
```

On macOS, create a virtual environment first.

```sh
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements-detector.lock
```

## Verify the frozen classifiers

Run these commands from the repository root. They verify the saved frozen artifacts, cutoffs, and validation scores, then load each model bundle and run three inert checks.

```powershell
py -3.12 -B scripts/evaluate_frozen.py evidence/phase-3/default/validation-report.json --verify-only
py -3.12 -B scripts/offline_detector.py evidence/phase-3/default/baseline
py -3.12 -B scripts/offline_detector.py evidence/phase-3/default/separate
py -3.12 -B scripts/offline_detector.py evidence/phase-3/default/shared
```

The same commands work with `python -B` on macOS after activating the Python 3.12 environment.

During this preparation, validation verification passed with `All frozen artifacts, cutoffs and rebuilt validation scores verified`. The baseline, separate, and shared bundles each passed three inert checks. Their model versions were `v1-33a2eb787119a51a`, `v1-82fd638cc005d288`, and `v1-17914f353edfc958` respectively.

## Run the local defensive checks

With Docker available, run the isolated Compose checks from the repository root.

```sh
docker compose -f lab/compose.yaml -f lab/compose.checks.yaml run --rm -T checks
docker compose -f lab/compose.yaml -f lab/compose.checks.yaml down
```

On Windows, the convenience runner can execute the clean lab checks and the local protection demo into a separate temporary evidence directory.

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/verify_lab.ps1 -EvidenceDirectory "$env:TEMP/CapstoneCleanEvidence"
```

See [Phase 4 checks](phase-4-checks.md) for defensive fixtures and [Phase 5 protection](phase-5-protection.md) for the simulated incident workflow. The local demo records simulated policy outcomes and does not establish production blocking.

## Read the reported results

- The [final evidence report](final-evidence.md) gives the original paper's denominators, metrics, uncertainty, timing, and evidence locations.
- [Phase 3 model validation](model-validation.md) preserves the saved validation results and chosen thresholds.
- The [follow-up studies](../follow-up/summary.md) summarizes later studies and points to their separate protocols and reports.

## Data and evaluation boundary

This guide does not restore, enumerate, or open archived model-development inputs, raw source data, holdouts, private audit records, or split-membership artifacts. Do not run archive-restore commands or reopen a completed test set. The frozen artifacts and redacted result records support historical verification. A new confirmatory study requires a new independent test set and an approved protocol.
