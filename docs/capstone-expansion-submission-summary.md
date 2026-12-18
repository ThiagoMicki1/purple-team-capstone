# Capstone expansion submission summary

## Status

The Express and Django secure-CI work, real Express software-bill-of-materials (SBOM) finding lifecycle, operator guidance, and comparison results are summarized here. All 24 comparison cells are complete. Phase 5 remains held and unmeasured because no candidate met the data-readiness requirements for a valid ML-versus-rules comparison. No cohort was scored. The aggregate records and archive limits are linked below.

| Requirement | Reported result | Available repository record |
| --- | --- | --- |
| Express onboarding and secure release | Five CI checks passed. The approved release passed integrated and manual clean-release stages. | [Secure CI plan](secure-ci-integration-plan.md), [Express onboarding fixture](../tests/compose-onboarding/express/), [comparison aggregate](../evidence/capstone-expansion/results-table.md) |
| Django target remediation and release | The approved patch and release passed the reported CI, scan, and staging checks. | [Django onboarding fixture](../tests/compose-onboarding/django/), [secure CI template](../templates/secure-ci/), [comparison aggregate](../evidence/capstone-expansion/results-table.md). The detailed patch and stage payloads are not archived here. |
| Django exact-image runtime | Integrated and manual stages passed database-backed health, independent PT-BAC-001, and teardown checks. | [Django fixture](../tests/compose-onboarding/django/), [comparison aggregate](../evidence/capstone-expansion/results-table.md). Detailed stage records are not archived here. |
| 24-case Express–Django comparison | 24 complete, 0 partial, and 0 unrun. All expected decisions matched. The 12 additional trials passed the saved verifier. | [Redacted results table](../evidence/capstone-expansion/results-table.md), [matrix verifier summary](../evidence/capstone-expansion/phase-3/remaining-trials-20261204/matrix-verification.json), [runner correction summary](../evidence/capstone-expansion/phase-3/remaining-trials-20261204/trial-runner-correction.json) |
| Express SBOM finding closure | The real CVE-2025-60876 finding was closed after an approved replacement, independent retest, fresh zero-match Grype scan, and clean teardown. Re-verification was idempotent. | [Redacted dependency-closure summary](paper-evidence/dependency-closure-summary.md), [monitor implementation](../scripts/sbom_monitor.py), [monitor tests](../tests/test_sbom_monitor.py) |
| Later-advisory monitor demonstration | Synthetic replay only. It remained open and separate from the real Grype finding. | [Redacted dependency-closure summary](paper-evidence/dependency-closure-summary.md) |
| ML versus rules | Held and unmeasured. No candidate passed the combined rights, label, support, field, and separation gates. | [Dataset register](datasets.md), [follow-up study summary](follow-up-studies.md), [paper coverage map](paper-coverage-map.md#rq3-data-readiness-outcome) |
| Hosted Express release | A hosted representative release passed in the recorded GitHub Actions run. The local verification payload is not archived here. | [GitHub Actions run 47405576696](https://github.com/ThiagoMicki1/capstone-secure-ci-integration-20261204/actions/runs/47405576696) |
| Focused regression suite | The final historical rerun reported 44 tests passed. The runner and relevant test sources are included. The run transcript is not archived here. | [Regression runner](../scripts/run_assessment_regressions.py), [test suite](../tests/) |
| Package integrity | Current source and reproduction entry points are documented. The original package-verifier output is not archived here. | [Paper coverage map](paper-coverage-map.md), [reproduction guide](reproduce-results.md) |

## Core identities

- **Express comparison release:** source revision cd8e42b5a3d223b840c7806900db909af0150493, release digest da8200ab53af1ce26ba5484f29f4b1588605c86fbec6d3209ead00b54091cc8a, manifest sha256:c01d02df93c2ee67bcf0479a7e4d3ce9c68d8821218a5882c97be183efef894e. The aggregate records this identity for both clean-release methods.
- **Django patched release:** source revision f34a82c0caa9d6a7afe732d2a48b7a6ee27fd24e, release digest f9968399fa4f14f157b3d076648932076d0348bc7d6cf012e9c5ca661141e4b9, manifest sha256:d310f995d010f8ffc1a22497afeee1777817a4e656d5a63956844c8b1a0961ee.
- **Express replacement:** source revision 81245882d0120db5ecc377635f430bd65ca35dea, release digest 77c9fa96769d87f8279a61e9d723a48be641c5eaa12eebd84d65778dcfaf0269, manifest sha256:0f988a3b75ff744bc28de6c7c7e6c6027a6cfe34e445662952a2d2855a647f78. See the [redacted closure summary](paper-evidence/dependency-closure-summary.md).

## Remaining limitations

The matrix verifier is an aggregate summary. It records the 12 initial cells, 12 additional passing trials, and the final 24-cell totals. It does not contain per-cell approval bindings or detailed run payloads. The [results table](../evidence/capstone-expansion/results-table.md) also states which negative controls used invalid synthetic inputs.

The ML-versus-rules result remains unmeasured. No candidate passed all data-readiness requirements, so no baseline or model was scored. The synthetic later-advisory replay is not part of the real finding state. The hosted artifact ZIP digest was reported by GitHub, but direct archive streaming returned HTTP 403 and the ZIP was not independently rehashed locally. The exact archived evidence that is absent from this clone is listed in the [paper coverage map](paper-coverage-map.md).
