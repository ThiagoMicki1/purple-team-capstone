# New-computer and laptop-wipe checklist

This checklist covers files preserved in the private GitHub repository. The repository now includes a compressed, checksum-verified archive of the original Phase 2 staging inputs, authorized after the core evaluation. Follow-up-study holdouts and some local run evidence remain outside Git.

The original `School/Capstone` checkout on this laptop is older and has local changes. Use the latest private GitHub `main` as the canonical software and documentation handoff.

## Before wiping the current computer

1. Confirm the private repository is accessible from the new computer account. The repo remains private.
2. Clone https://github.com/ThiagoMicki1/purple-team-capstone.git and confirm the latest main includes the paper archive, reviewed source package, and Phase 2 data archive.
3. Follow the [new-laptop handoff](new-laptop-handoff.md).
4. Run the [frozen-model checks](reproduce-results.md#verify-the-bundled-classifiers) and the documented local Compose checks.
5. Build the separate reviewed source package using the [instructions](../submission/final/README.md).
6. Verify that the supplied Final v3 PDF opens. Its exact matching editable source was not found. The [package under submission/final](../submission/final/README.md) belongs to a different manuscript version.

## Research data limit

The repository contains the exact original Phase 2 staging snapshot in lossless compressed form. Run `python -B scripts/restore_phase2_staging_archive.py` after cloning to restore the original files and verify their checksums. This archive exposes the public-test and app inputs plus row-level split membership to private-repository collaborators. It is suitable for historical reproduction with frozen artifacts. Do not tune on these holdouts or claim fresh confirmation from them. Separate follow-up studies retain their own data-access limits, and some local run payloads remain unarchived.

The original core-study inputs are now preserved in the private repository. This archive restores the files but this packaging change did not rerun the scores. Check the follow-up study documents for data or detailed run records that remain outside Git before relying on the repository for those studies.
