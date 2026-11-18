# Purple Team capstone

An offline comparison of separate and shared SQL injection and cross-site scripting classifiers, with a local defensive review and monitoring demo for one pinned Juice Shop profile.

- [Final results and evidence index](docs/final-evidence.md)
- [Evaluation protocol](docs/evaluation-protocol.md) and [dataset provenance](docs/dataset-audit.md)
- [Defensive checks and fixture review](docs/phase-4-checks.md)
- [Local protection and incident-response demo](docs/phase-5-protection.md)
- [Phase decisions, commands and reruns](progress.md)
- [Purple Team agent onboarding](docs/original-workflow-onboarding.md)

## Reproduce the local checks

Use Docker with Compose and a free loopback port 8080. From a clean clone, run the defensive checks or use the full Windows PowerShell runner for both the defensive checks and the protection demo.

```powershell
docker compose -f lab/compose.yaml -f lab/compose.checks.yaml run --rm -T checks
docker compose -f lab/compose.yaml -f lab/compose.checks.yaml down
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/verify_lab.ps1 -EvidenceDirectory "$env:TEMP/CapstoneCleanEvidence"
```

The full runner requires a fresh evidence directory. It creates separate Compose projects and stops their containers on exit. The demo project retains a small state volume for its sanitized incident record. For individual operator commands, use the [Phase 5 guide](docs/phase-5-protection.md).

## Reproduce the classifier evidence

Use Python 3.12.4 and [the pinned dependencies](requirements-detector.txt). The data exports are staged outside the repository. Follow [the holdout rule](AGENTS.md) for access to the two development exports and the separately authorized final inputs.

```powershell
python -m pip install -r requirements-detector.txt
python -B scripts/train_detectors.py "$env:TEMP/CapstoneRebuild"
python -B scripts/evaluate_frozen.py "$env:TEMP/CapstoneRebuild/validation-report.json" --verify-only
```

The verify-only command validates the frozen artifacts, cutoffs, and rebuilt scores. For the authorized final run, supply a new report output file in place of `--verify-only`. The resulting JSON contains aggregate comparisons and checksums. Repository files exclude the raw dataset, holdout rows and request bodies.
