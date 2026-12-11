# Capstone holdout rule

Follow the phase approvals in [task_plan.md](task_plan.md). The owner approved a procedural seal for the public test and Juice Shop holdouts.

Before the authorized Phase 6 final evaluation, use only the named `train-inputs.jsonl` and `validation-inputs.jsonl` files in `%LOCALAPPDATA%/CapstonePhase2Staging` for model development. Do not enumerate the staging directory or open, hash, copy, or reconstruct either holdout, the raw source data, or private audit and split artifacts that reveal test membership. Use the redacted evidence in the project for provenance and prior checks.

In Phase 6, verify that the models, preprocessing, configuration and thresholds were frozen and hashed before reading holdouts for evaluation. Log any deliberate or accidental access in [progress.md](progress.md). Escalate early exposure before making confirmatory claims or using the affected data again.
