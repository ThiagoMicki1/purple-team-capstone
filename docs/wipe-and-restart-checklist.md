# New-computer and laptop-wipe checklist

This checklist covers files preserved in the private GitHub repository. It does not transfer protected research data.

The original `School/Capstone` checkout on this laptop is older and has local changes. Use the latest private GitHub `main` as the canonical software and documentation handoff.

## Before wiping the current computer

1. Confirm the private repository is accessible from the new computer account. The repo remains private.
2. Clone https://github.com/ThiagoMicki1/purple-team-capstone.git and confirm the latest main includes the paper archive and reviewed source package.
3. Follow the [new-laptop handoff](new-laptop-handoff.md).
4. Run the [frozen-model checks](reproduce-results.md#verify-the-bundled-classifiers) and the documented local Compose checks.
5. Build the separate reviewed source package using the [instructions](../submission/final/README.md).
6. Verify that the supplied Final v3 PDF opens. Its exact matching editable source was not found. The [package under submission/final](../submission/final/README.md) belongs to a different manuscript version.

## Research data limit

The repository preserves code, protocols, frozen model artifacts, aggregate results, and redacted evidence summaries. Exact row-level inputs, private split membership, some local run payloads, and protected holdout materials are not in GitHub. The project access rule prohibits copying or reconstructing those protected files during this handoff.

If the exact published metrics must remain independently reproducible, arrange an owner-approved data-access or preservation plan before erasing the current computer. The repository alone cannot regenerate every original score.
