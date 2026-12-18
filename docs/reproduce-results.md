# Reproduce the capstone results

## Reproduce the local checks

Use Docker with Compose and a free loopback port 8080. From a clean clone, run the defensive checks or use the full Windows PowerShell runner for both the defensive checks and the protection demo.

```powershell
docker compose -f lab/compose.yaml -f lab/compose.checks.yaml run --rm -T checks
docker compose -f lab/compose.yaml -f lab/compose.checks.yaml down
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/verify_lab.ps1 -EvidenceDirectory "$env:TEMP/CapstoneCleanEvidence"
```

The full runner requires a fresh evidence directory. It creates separate Compose projects and stops their containers on exit. The demo project retains a small state volume for its sanitized incident record. For individual operator commands, use the [Phase 5 guide](protection-demo.md).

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

The Phase 2 staging snapshot is available in [research-data/phase2-staging-post-evaluation](../research-data/phase2-staging-post-evaluation/README.md). On Windows, restore the original staging layout with the archive restore script. It checks the archive and reconstructed file hashes and refuses to write into a non-empty destination.

~~~powershell
python -B scripts/restore_phase2_staging_archive.py
~~~

The training rebuild below uses only the named train and validation inputs. The archived public-test inputs and split records are exposed after the post-evaluation archive. Keep them out of model development and use a new independent holdout for future confirmatory work.

```powershell
python -m pip install -r requirements-detector.txt
python -B scripts/train_detectors.py "$env:TEMP/CapstoneRebuild"
python -B scripts/evaluate_frozen.py "$env:TEMP/CapstoneRebuild/validation-report.json" --verify-only
```

The verify-only command compares the rebuild with the archived configuration, artifacts, cutoffs, and validation-score digests. The [final evidence index](final-evidence.md) contains the aggregate results from the authorized holdout run. Raw inputs and holdout rows are included in the post-evaluation staging archive for historical reproduction using the frozen models and thresholds. They cannot support a new confirmatory claim.
