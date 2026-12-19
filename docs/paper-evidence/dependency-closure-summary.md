# Redacted dependency-closure evidence summary

This summary preserves outcome-level facts from the project’s redacted lifecycle and closure re-verification records. Local file paths, approval payloads, staging records, and private state files are omitted.

## Real Express finding

An owner-approved replacement was tested in one isolated local Compose stage without a registry push. The exact replacement image passed health and defensive checks. An independent PT-BAC-001 retest confirmed that each test account could access its own record and received HTTP 403 when requesting another account’s record.

A fresh Grype 0.121.3 scan used a valid advisory database, version v6.1.10. It returned zero matches, and the affected BusyBox components were absent from the replacement SBOM. The real CVE-2025-60876 finding was closed against that replacement after the retest and scan. Re-verification returned already_closed and left the real finding state unchanged.

The replacement image manifest digest was sha256:0f988a3b75ff744bc28de6c7c7e6c6027a6cfe34e445662952a2d2855a647f78. Teardown verification recorded zero containers, networks, and volumes.

## Separate synthetic replay

A later-advisory demonstration used a synthetic finding in a separate replay state. That finding remained open. It was not a Grype finding and did not change the real advisory state.

## Reproduction boundary

The repository includes the lifecycle implementation and tests, this redacted result summary, and the recovered local approval, staging, retest, scan, and teardown records under [capstone expansion evidence](../../evidence/capstone-expansion/README.md) and [secure CI integration evidence](../../evidence/secure-ci-integration/README.md). A clean clone can inspect the workflow and verify the checked-in tests, then review the historical local closure artifacts. The hosted artifact ZIP itself was not independently rehashed because GitHub returned HTTP 403 to the archive-stream probe.
