# Phase 1 source review — 2026-12-03

## Expected exit evidence

Rank candidate datasets; record source versions, licenses, provenance, labels, input fields, label risks, planned defensive fixtures, metrics, split rules, and local handling. Select the best eligible fresh public source and begin Phase 2 when public metadata supports a defensible audit.

## Observed

- Selected Harvard Dataverse `SR-BH 2020 multi-label dataset`, DOI `10.7910/DVN/OGOIXX`, published record v1.2. The public API reported CC0 1.0 and a 436,437,661-byte CSV with publisher MD5 `173ec515308bdce5aec19cfd5b792596`. It reports 907,814 requests, including 525,195 normal and 382,619 anomalous rows.
- The public schema contains method, request target, body, and 13 CAPEC labels. The proposed target labels are CAPEC-88 OS Command Injection and CAPEC-126 Path Traversal. The latter supports a scoped path-containment claim only, not LFI.
- Dataset metadata describes 12 days of July 2020 WordPress traffic recorded in ModSecurity detection-only mode and then manually/semi-manually reviewed. Public documentation lists the request fields and label names. An independent 2026 analysis identifies label-noise risks; the protocol requires a seeded redacted manual review and separate raw/strict reporting.
- Ranked ECML/PKDD 2007 and HttpParamsDataset as conditional fallbacks. ECML lacks located reuse terms; HttpParams is MIT-licensed but parameter-only with 89 CMDi and 290 path-traversal rows, so it may not meet grouped minima. Excluded the Mendeley v2 files because project provenance records that source as the original capstone dataset.
- Recorded the complete input projection, numeric quality and support targets, split and grouping method, benign suite, independent defensive checks, named new development exports, separate sealed-test location, approval checkpoints, and handling limits in [the extension protocol](../../docs/cmdi-lfi-extension-protocol.md).

## Safety and expected/actual

Expected: review public metadata and redacted project provenance only; leave the original Phase 6 evidence and both original holdouts untouched. Actual: only public web pages/API metadata and redacted project documents were read. No dataset file was downloaded; no original staging directory, holdout, raw original source, private audit, or split-membership artifact was accessed, opened, copied, hashed, or reconstructed. No model fitting, patch application, gate activation, or Git write occurred.

## Gate decision

**Phase 1 passed.** The selected public record is licensed and has metadata for both target labels, benign examples, and proxy-observable request fields. Phase 2 must verify the actual file, labels, privacy, independent groups, and split support before accepting it. Phase 2 begins automatically under the owner's extension instruction. The fresh extension holdout remains sealed and requires a separate owner authorization before Phase 4 reads it.
