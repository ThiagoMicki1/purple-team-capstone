# Phase 6 checkout preparation retries

Date: 2026-12-03

| Attempt | Observed | Resolution |
| --- | --- | --- |
| First allowlist build | Stopped before Git initialization because the file list named a nonexistent revisions report under `evidence/phase-4/` | Removed the incorrect path. The approved revisions file is already under the allowlisted `lab/checks/` source directory. No holdout or staging data was involved. |
| Snapshot commit verification | The commit succeeded, then the PowerShell helper called `.Trim()` on the empty output from `git status --porcelain` and raised a null-value error | A targeted lookup of only `phase6-clean-checkout-*` snapshot directories confirmed the expected Git root, revision `ff005387242007205c3ce450e9dbbaa03020c3b9`, and clean initial status. |

The corrected snapshot was then used for the Phase 6 lab and model-backed monitor reruns; both exited 0. It contains only an explicit source allowlist, redacted evidence, and trusted model artifacts. Original and extension holdouts, raw sources, and private split/audit artifacts were not copied or accessed.
