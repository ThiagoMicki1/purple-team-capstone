# New laptop handoff

This private repository is the starting point for continuing the capstone on another machine. Give the new machine access to `ThiagoMicki1/purple-team-capstone`, then clone its `main` branch.

```powershell
git clone https://github.com/ThiagoMicki1/purple-team-capstone.git
Set-Location purple-team-capstone
```

The paper, research code, frozen core models, aggregate results, and the reviewed reproduction guide are stored here.

## Set up the original study

Use Python 3.12.4 and the pinned packages in `requirements-detector.txt`. Docker with Compose is required for the local lab. The checked-in `lab/onboarding.env` contains only isolated-lab identifiers and no credentials. Keep credentials out of it. From the repository root, follow [`docs/reproduce-results.md`](reproduce-results.md) to verify the frozen model bundles, run the offline smoke checks, and reproduce the defensive lab checks.

The core study is recorded as complete in [`task_plan.md`](../task_plan.md). Its final results and limitations are in [`docs/final-evidence.md`](final-evidence.md). The study's source register and access boundaries are in [`docs/datasets.md`](datasets.md) and [`AGENTS.md`](../AGENTS.md).

## Resume the follow-up work

Use [`progress.md`](../progress.md) for the chronological record and [`docs/follow-up-studies.md`](follow-up-studies.md) for the study summaries, protocols, and runbooks. The current dispositions include a port-scan source-overlap limitation and several synthetic or controlled-lab results. Preserve those limitations when describing the work.

Some run logs and evidence paths in the progress history refer to files from the previous laptop that were not included in this repository. The archived summaries and aggregate core-study evidence remain available. Do not assume a referenced local evidence file is present in a clean clone.

## Data and evaluation boundary

The post-evaluation staging archive includes raw source data, training and validation inputs, holdouts, row-level split membership, and private audit artifacts. Its files are visible to every collaborator with access to this private repository. From a clean clone, restore the exact staging layout to %LOCALAPPDATA%/CapstonePhase2Staging with this command. The script validates archive and reconstructed file hashes and refuses to write into a non-empty destination.

~~~powershell
python -B scripts/restore_phase2_staging_archive.py
~~~

The original holdouts were archived after Phase 6 and are now exposed to repository collaborators. Use the saved metrics for historical claims. Do not tune against these holdouts or present them as fresh confirmatory data. Future confirmatory work requires a new independent holdout and an approved protocol. Credentials and generated local outputs remain outside Git.

The old laptop also had local drafts and generated folders. This handoff preserves selected runbooks and project notes, but it does not include unreviewed evidence directories, per-machine environment overrides, caches, temporary outputs, or the professor's sample project folder.

## First checks on the new machine

1. Confirm GitHub access to the private repository and clone `main`.
2. Install Python 3.12.4 and the pinned packages.
3. Follow the frozen-model verification commands in `docs/reproduce-results.md`.
4. Run the documented Compose checks if Docker is available.
5. Read `AGENTS.md`, the evaluation protocol, and the dataset register before starting another model or evaluation run.
