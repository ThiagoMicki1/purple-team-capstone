# New-computer and laptop-wipe checklist

This checklist covers the handoff preserved in the private GitHub repository. It includes the paper PDF and editable reconstruction, source code, core Phase 2 staging archive, selected follow-up data/model bundles, and recovered detailed run evidence. The excluded items and reasons are listed in the [data archive guide](../research-data/follow-up-archive/README.md) and [local evidence note](local-evidence-archive.md).

The original `School/Capstone` checkout on this laptop is older and has local changes. Use the latest private GitHub `main` as the canonical software and documentation handoff.

## Before wiping the current computer

1. Confirm the private repository is accessible from the new computer account. The repo remains private.
2. Clone `main` using the instructions for the new computer's operating system in the [new-laptop handoff](new-laptop-handoff.md). On Windows, use the long-path setup before checkout. On macOS, clone normally from Terminal. Confirm the checkout is clean and includes the paper archive, reviewed source package, data bundles, and evidence manifest.
3. Follow the [new-laptop handoff](new-laptop-handoff.md).
4. Run the [frozen-model checks](reproduce-results.md#verify-the-bundled-classifiers) and the documented local Compose checks.
5. Build the separate reviewed source package using the [instructions](../submission/final/README.md).
6. Restore the Phase 2 and follow-up archives if the local study directory layout is needed. The restore scripts verify hashes and refuse conflicting files by default.
7. Verify that the supplied Final v3 PDF opens. Its exact matching editable source was not found. The [package under submission/final](../submission/final/README.md) belongs to a different manuscript version.

## Research data limit

The repository contains the exact original Phase 2 staging snapshot in lossless compressed form. Run `python -B scripts/restore_phase2_staging_archive.py` after cloning to restore the original files and verify their checksums. Run `python -B scripts/restore_followup_archives.py` to restore the selected follow-up study bundles. These archives expose test inputs, seeds, split membership, and audit records to private-repository collaborators. They are for historical tracing only. Do not tune on these holdouts or claim fresh confirmation from them. Some raw public sources are linked for download, while CIDDS-002 rows remain excluded because redistribution rights were unclear.

Adding these archives and run records did not rerun any scores or change reported results. Check the archive notes for the remaining data limits before starting a new study. Keep the repository private because it contains test and split information from completed evaluations.
