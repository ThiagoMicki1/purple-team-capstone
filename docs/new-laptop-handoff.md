# New laptop handoff

This private repository is the starting point for continuing the capstone on another machine. Give the new machine access to `ThiagoMicki1/purple-team-capstone`, then clone its `main` branch.

On macOS, clone the private `main` branch from Terminal.

```sh
git clone --branch main https://github.com/ThiagoMicki1/purple-team-capstone.git
cd purple-team-capstone
```

On Windows, set the repository's long-path option before checkout. Some evidence paths exceed the default Windows path limit. This no-checkout sequence lets Git apply the setting before it writes files.

```powershell
$repo = Join-Path $env:USERPROFILE 'purple-team-capstone'
git clone --no-checkout --branch main https://github.com/ThiagoMicki1/purple-team-capstone.git $repo
Set-Location $repo
git config core.longpaths true
git checkout main
```

The submitted PDF, editable LaTeX reconstruction, research code, frozen core models, study results, recovered detailed run evidence, and restore guides are stored here. The original editable Overleaf source for Final v3 was not found, so the checked-in TeX is the accepted reconstruction from the PDF.

## Set up the original study

Use Python 3.12.4 and the pinned packages in `requirements-detector.txt`. On macOS, create a virtual environment and install the dependencies from the repository root.

```sh
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements-detector.txt
```

The research scripts use `LOCALAPPDATA` for their staging root. Set it in each shell session on macOS so those scripts and both restore tools use the standard Application Support folder.

```sh
export LOCALAPPDATA="$HOME/Library/Application Support"
```

Docker Desktop for Mac with Compose is required for the local container lab. The checked-in `lab/onboarding.env` contains only isolated-lab identifiers and no credentials. Keep credentials out of it. From the repository root, follow [`docs/reproduce-results.md`](reproduce-results.md) to verify the frozen model bundles, run the offline smoke checks, and reproduce the documented defensive checks.

The macOS setup and restore instructions have not been executed on Mac hardware. The full `scripts/verify_lab.ps1` convenience runner contains Windows-specific commands. On macOS, the direct Compose checks cover the defensive checks. The full protection-demo runner and PowerShell runbooks have not been validated on macOS.

The core study is recorded as complete in [`task_plan.md`](../task_plan.md). Its final results and limitations are in [`docs/final-evidence.md`](final-evidence.md). The study's source register and access boundaries are in [`docs/datasets.md`](datasets.md) and [`AGENTS.md`](../AGENTS.md).

## Resume the follow-up work

Use [`progress.md`](../progress.md) for the chronological record and [`docs/follow-up-studies.md`](follow-up-studies.md) for the study summaries, protocols, and runbooks. The current dispositions include a port-scan source-overlap limitation and several synthetic or controlled-lab results. Preserve those limitations when describing the work.

The repository now includes the local-only evidence files recovered from the previous laptop, with hashes in [the evidence archive note](local-evidence-archive.md). The excluded files are rebuildable container-image archives, scanner executables, Python caches, temporary previews, and large or unlicensed source/audit data described in the archive guides. Historical progress notes may still refer to those excluded local artifacts.

## Data and evaluation boundary

The post-evaluation archives include original-study source data, training and validation inputs, holdouts, row-level split membership, private audit artifacts, and selected project-generated follow-up study data. Their contents are visible to every collaborator with access to this private repository. The Phase 2 restore script validates archive and reconstructed file hashes and refuses to write into a non-empty destination. The follow-up restore script verifies each bundle and file, skips identical existing files, and refuses conflicting files unless `--overwrite` is supplied.

On macOS, first set `LOCALAPPDATA` as shown above, then restore both archives.

```sh
python3 -B scripts/restore_phase2_staging_archive.py
python3 -B scripts/restore_followup_archives.py
```

The Phase 2 files will be restored under `~/Library/Application Support/CapstonePhase2Staging`. Follow-up bundles will be restored under `~/Library/Application Support/CapstoneCmdiLfiExtension` and the other `Capstone...` directories.

On Windows, use PowerShell.

~~~powershell
python -B scripts/restore_phase2_staging_archive.py
python -B scripts/restore_followup_archives.py
~~~

The original and selected follow-up holdouts were archived after their evaluations and are exposed to repository collaborators. Use the saved metrics and artifacts for historical claims only. Do not tune against these holdouts or present them as fresh confirmatory data. Future confirmatory work requires a new independent holdout and an approved protocol. Public raw data can be retrieved from publisher links in [the dataset register](datasets.md). CIDDS-002 data are not redistributed because the reviewed materials did not state a standard redistribution license. Credentials and caches remain outside Git.

The old laptop also had local drafts and generated folders. The checked-in handoff preserves the relevant source, evidence, protocols, and selected generated study inputs. It excludes per-machine environment overrides, caches, temporary outputs, redundant container archives, unlicensed dataset rows, and the professor's sample project folder.

## First checks on the new machine

1. Confirm GitHub access to the private repository and clone `main`.
2. Install Python 3.12.4 and the pinned packages.
3. Follow the frozen-model verification commands in `docs/reproduce-results.md`.
4. Run the documented Compose checks if Docker is available.
5. Read `AGENTS.md`, the evaluation protocol, and the dataset register before starting another model or evaluation run.
