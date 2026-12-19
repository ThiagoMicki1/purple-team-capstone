# Capstone holdout rule

Follow the phase approvals in [task_plan.md](task_plan.md). The owner approved a procedural seal for the public test and Juice Shop holdouts.

Before the authorized Phase 6 final evaluation, use only the named `train-inputs.jsonl` and `validation-inputs.jsonl` files in `%LOCALAPPDATA%/CapstonePhase2Staging` for model development. Do not enumerate the staging directory or open, hash, copy, or reconstruct either holdout, the raw source data, or private audit and split artifacts that reveal test membership. Use the redacted evidence in the project for provenance and prior checks.

In Phase 6, verify that the models, preprocessing, configuration and thresholds were frozen and hashed before reading holdouts for evaluation. Log any deliberate or accidental access in [progress.md](progress.md). Escalate early exposure before making confirmatory claims or using the affected data again.

## Post-evaluation archive status

On 2026-12-18, after Phase 6 was complete, the owner explicitly authorized a one-time archival of `%LOCALAPPDATA%/CapstonePhase2Staging` into the private repository under `research-data/phase2-staging-post-evaluation/`. The archive includes the public-test and app evaluation inputs, raw source data, and files that reveal row-level split membership. The archive restore script verifies the saved hashes before recreating the original staging layout.

This archival access happened after the frozen final evaluation. It did not change the models, preprocessing, thresholds, or reported results. All holdout and split-membership material in the archive is exposed to private-repository collaborators. Do not use these files for model tuning or a new confirmatory claim. Future confirmatory work requires a fresh independent holdout and an approved protocol. Keep the repository private and do not copy the archive to public repositories.

The owner later authorized the post-evaluation follow-up archive described in [research-data/follow-up-archive/README.md](research-data/follow-up-archive/README.md). It contains generated study inputs, models, holdout rows, seeds, and split/audit records for selected completed follow-up experiments. These materials are also exposed to private-repository collaborators and are for historical reproduction only. Keep the repository private. Do not use an archived test set for a new confirmatory claim.
