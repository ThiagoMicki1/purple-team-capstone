# Post-evaluation Phase 2 staging archive

This archive preserves the contents of the local CapstonePhase2Staging directory for research handoff. It was created after Phase 6 was completed, at the owner's explicit request, and contains public-test inputs plus row-level split and audit materials. The public-test and split-membership data are now exposed to every collaborator with access to the private GitHub repository. Do not use these holdouts for model tuning or for a new confirmatory evaluation. A fresh, independent holdout is required for a future confirmatory claim.

The source staging directory contained 32 files. The 903 MiB DS_Augmented_v2.db is represented by the existing DS_Augmented_v2.db.xz. Its decompressed bytes were verified against the database SHA-256. The five SQLite databases are stored as .sqlite.xz files. Each compressed copy was decompressed and verified byte-for-byte against its original. Other files retain their relative paths. source-manifest.csv records original and archived byte counts and SHA-256 values, including the mapping from each original database to its compressed representation.

To restore one compressed database using Python 3, run a streaming decompression command such as:

python -c "import lzma,shutil; shutil.copyfileobj(lzma.open(r'PATH_TO_FILE.sqlite.xz','rb'),open(r'PATH_TO_FILE.sqlite','wb'))"

Change both paths to the desired file. The standard-library lzma module is included with Python. The paper dataset sources and attribution are documented in [docs/datasets.md](../../docs/datasets.md). This staging archive includes both the accepted baseline and the WAMM audit candidate, which the study excluded from model fitting and final scoring.
