# Local evidence archive

This repository now contains the local-only research evidence files recovered from the previous workstation. The [machine-readable manifest](../evidence/local-evidence-archive-manifest.json) lists the 4,863 included files and their original byte sizes and SHA-256 hashes. They total 133.62 MiB. The original evidence directory structure is preserved under `evidence/`.

The archive adds the detailed RQ1 comparison trials, RQ2 approval and staging records, study run logs, JSON/JSONL records, scripts, and trained model artifacts that were not in the GitHub clone. A secret-pattern scan of the selected evidence files found no findings. This archive does not rerun or revise any experiment.

The private repository also exposes holdout rows, split membership, seeds, and audit records that were preserved for historical traceability. Do not use those test materials for tuning or new confirmatory claims. Future confirmatory studies need fresh independent holdouts and approved protocols.

## Exclusions

The local-only evidence tree also contained 8 container-image TAR files totaling 885.81 MiB, two scanner executables totaling 173.72 MiB, and 22 Python bytecode cache files totaling 0.32 MiB. Those 1,059.85 MiB of rebuildable or cache artifacts are omitted. Another 615 files in 23 nested scratch Git checkouts totaling 0.67 MiB were left out because the project's source code is already in the repository and per-run outputs are preserved in the surrounding evidence folders. Pinned image references, scanner versions, their reports, and related text evidence are preserved. Temporary previews, PDF build tools, and the professor's sample project folder were outside the evidence archive and were not added.

Some public source archives are linked rather than copied. CIDDS-002 raw and derived rows remain excluded because the reviewed publisher materials did not state a standard redistribution license. The [follow-up data archive notes](../research-data/follow-up-archive/README.md) list these boundaries and provide the restore command for generated follow-up inputs.
