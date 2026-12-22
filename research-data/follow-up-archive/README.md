# Post-evaluation follow-up archive

This private archive preserves project-generated follow-up inputs, model bundles, split manifests, and run artifacts that were staged on the previous laptop. It was assembled after the associated evaluations. The archives and file-level SHA-256 values are listed in [manifest.json](manifest.json).

## Contents

| Bundle | Restores to | Preserved material |
| --- | --- | --- |
| [cmdi-lfi-extension.zip](cmdi-lfi-extension.zip) | `%LOCALAPPDATA%/CapstoneCmdiLfiExtension` | Development inputs, the evaluated holdout and seal, model runs and validation scores, gate fixtures, and benign app captures. |
| [ddos-flow-study.zip](ddos-flow-study.zip) | `%LOCALAPPDATA%/CapstoneDdosFlowStudy` | Both generated cohorts, including test rows, seed files, and manifests. |
| [login-abuse-synthetic.zip](login-abuse-synthetic.zip) | `%LOCALAPPDATA%/CapstoneLoginAbuse-PT-LOGIN-RATE-001-20261204` | The two project-generated synthetic cohorts and their split/seal files. |
| [login-abuse-context-followup.zip](login-abuse-context-followup.zip) | `%LOCALAPPDATA%/CapstoneLoginAbuse-PT-LOGIN-RATE-001-context-followup-20261204` | The generated context cohort, including test rows and seal files. |
| [port-scan-episode-study.zip](port-scan-episode-study.zip) | `%LOCALAPPDATA%/CapstonePortScanEpisodeStudy_20261205` | The generated DOROTHEA episode-study partitions, audit record, and test-access record. |

The bundles contain 126 files, 349.22 MiB uncompressed, stored in about 42.84 MiB of ZIP archives. Run the checksum-verifying restore script from the repository root on Windows.

```powershell
python -B scripts/restore_followup_archives.py
```

The script defaults to `%LOCALAPPDATA%`. It validates each archive and every enclosed file before writing. Existing files with matching hashes are skipped. Conflicting existing files cause a safe stop. Add `--overwrite` only when replacing the existing local copy is intended. A different destination root can be supplied with `--destination-root`.

## Access and use limits

The test rows, random seeds, split membership, and audit material in these bundles are now exposed to every collaborator with access to the private repository. This post-evaluation archival did not rerun or change the reported results. Use the records to trace historical results only. Do not tune against an archived test set or present it as new confirmatory evidence. A future confirmatory study needs a fresh independent holdout and an approved protocol.

## Materials intentionally kept out of this archive

- Public raw releases for SR-BH, DOROTHEA, and the login-risk dataset are linked from the [dataset register](../../docs/datasets.md). Their source archives are not duplicated here. The published login-risk cohort was excluded from model fitting and scoring after its support audit.
- CIDDS-002 raw and derived rows are not redistributed because the reviewed publisher materials did not state a standard redistribution license. The source and limitation are recorded in the [dataset register](../../docs/datasets.md).
- Large SQLite candidate-audit databases, unqualified source-candidate payloads, downloaded source ZIPs, scanner executables, Python caches, and OCI/container image archives are excluded. They are not inputs required to reproduce the reported model and workflow results. The source links, audit outcomes, locked code, model artifacts, configuration, and detailed text/JSON evidence are preserved where applicable.
- The roughly 1.03 GiB of local OCI image archives and scanner executables were not copied. The project records image digests and scanner versions in its evidence, and the local images can be fetched or rebuilt using the documented configuration.

These decisions keep the handoff self-contained for the reported experiments while avoiding duplicate public downloads, unlicensed redistribution, and large rebuildable tools. The paper scope and result limits are summarized in [docs/paper-results-and-reproduction.md](../../docs/paper-results-and-reproduction.md).
