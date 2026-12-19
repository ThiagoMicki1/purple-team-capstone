# Controlled XSS improvement — Step 1

Date: 2026-11-24  
Scope: local offline development/calibration preparation and reuse of the existing benign Juice Shop input-path proof. No model was fitted or final benchmark scored in this step.

## Input profile

The verified profile remains the Juice Shop browser Socket.IO `verifyLocalXssChallenge` string, forwarded to the detector as a signed `GET /search?q=<percent-encoded value>` with an empty body. The detector's encoded-request baseline features method, target, and body. An input-only candidate will use the same query value after one query-string decode. The target cap is 2,048 UTF-8 bytes. Empty query values are scored; missing/non-string and over-limit values do not reach scoring. The prior benign staging check observed six scorer events from eight probes, with one false alert on a 2,038-byte repeated-ASCII value at the target limit. That outlier remains a required calibration diagnostic.

Reused staging evidence is pinned to Juice Shop revision `57ffbd0982e2f8d7583bccbbe690446b1d2c911c`, image `sha256:f34f94e810c61d6b96330832101795174c038093123617c49aae81be3a208daf`, and detector image `sha256:e0537cf92a25197c96456f4c6ffee0579889ed3ac67de670fd10dd544dffce83`. It covers this challenge-to-search handoff, not every ordinary search or rendered-DOM surface.

## Data and split

The development positives combine the approved Mendeley v2 XSS query rows and pinned PayloadsAllTheThings code examples. The Mendeley dataset is documented as CC BY 4.0; its class labels describe Normal/XSS/SQLi request classes, not independently verified exploit outcomes, and the source has no per-row app attribution. PayloadsAllTheThings is pinned at `08ea40e77db3f42ef8f20c65196f3936a19b6c86` under MIT; its code examples represent XSS testing intent, not observed application execution. Values are projected to the verified Juice Shop query field. The 200 added benign controls are synthetic and separately labeled; they cover product searches, apostrophes, Unicode, technical text, and ordinary prose near the target limit.

The prior failed final benchmark and its raw fixture were not opened. Its redacted exact-value and template hashes, plus the old synthetic-control generator's template IDs, were excluded during curation. 126 matching/related PayloadsAllTheThings candidate rows/templates were removed. The original capstone holdouts and private split artifacts were not accessed.

| Split | Rows | XSS | Benign | Targeted positive groups | Synthetic benign |
| --- | ---: | ---: | ---: | --- | ---: |
| Fit | 1,203 | 1,087 | 116 | Filter Bypass 48; Angular 23; Mendeley query group 1,016 | 100 |
| Calibration | 368 | 264 | 104 | Filter Bypass 30; Angular 20; Mendeley query group 214 | 100 |

Calibration benigns include 100 synthetic controls and 4 Mendeley controls; fit benigns include 100 synthetic controls and 16 Mendeley controls. Each synthetic split contains 20 controls in each of five categories. The long controls have target lengths 2,009–2,044 bytes for fit and 2,012–2,043 for calibration. Template groups stayed wholly within one split. Exact input hashes and template-group overlap across fit/calibration are zero; exact and normalized-template overlap with the prior failed final is zero. The scripts also verified each stored target parses to exactly the prepared decoded value and remains within 2,048 UTF-8 bytes.

## Checks

| Command | Expected | Actual | Evidence |
| --- | --- | --- | --- |
| `python -B evidence/original-workflow/ten-category-phase-5/phase5-xss-improvement-20261124/prepare_xss_development.py` | Create hash-attested grouped fit/calibration rows outside the repository; exclude failed-final exact/template overlap; do not fit or score. | PASS after correcting a synthetic family grouping issue; 1,203 fit rows and 368 calibration rows. Model fitting and final scoring remain false/not started. | [Readiness manifest](xss-development-readiness.json) |
| `python -B evidence/original-workflow/ten-category-phase-5/phase5-xss-improvement-20261124/verify_xss_development_split.py` | Independently check class/group totals, exact/template separation, input extraction, 2,048-byte cap, previous-final overlap, and no raw-value output. | PASS; 1,351 XSS and 220 benign across both splits; zero cross-split and previous-final overlap. | [Verification](xss-development-verification.json) |
| Reuse `python -B evidence/original-workflow/ten-category-phase-5/phase5-xss-controlled-20261123/verify_xss_input_handoff.py` and pinned image attestation | Confirm the approved benign staging request maps to the same encoded `q` input and bounds. | Existing pinned evidence PASS: six scorer events from eight benign probes; empty scored; missing and 2,049-byte values had no score; at-limit repeated ASCII produced one benign alert. | [Input report](../phase5-xss-controlled-20261123/xss-input-profile-report.json) · [handoff verification](../phase5-xss-controlled-20261123/xss-input-handoff-verification-final.json) · [image attestation](../phase5-xss-controlled-20261123/xss-benign-staging-image-attestation.json) |

## Gaps before fitting/final scoring

These are controlled, projected Juice Shop examples, not app-attributed attack outcomes. PATT labels encode documentation/testing intent; Mendeley labels are dataset classes. Related lineage with the frozen model's Mendeley-derived training data cannot be ruled out. Synthetic long text exercises the input bound but is not a representative traffic sample. The final set must be a fresh set and must not reuse the preserved failed benchmark rows or templates.
