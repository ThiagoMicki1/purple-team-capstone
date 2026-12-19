# Defensive assessment workflow — Phase 2 candidate review

**Verdict: PASS for the Phase 2 assessment-integrity candidate and regression gate.** The user approved the exact assessment-image pin update by saying “continue.” The pin update was applied in `scripts/assess_compose.py`; app source, installer configuration, and traffic settings were not changed. Phase 3 has not started.

## Candidate and evidence

The Express assessment report had a medium `installed-image-source-binding` candidate. It is confirmed as an image/source revision mismatch, not a confirmed application vulnerability. The pinned image reference and ID are internally consistent, but its embedded `app.mjs` is not the current checked-out file.

| Item | Observed |
| --- | --- |
| Repository revision | `585a853dff45c21475fa375bf0bd27b6026ac834` |
| Current Express `app.mjs` SHA-256 | `5b8fdeb8fcb7579423f13a9f637dd189b1614f7e1c4ecb5b286e3891bd40aee3` |
| Current Express `health.test.mjs` SHA-256 | `64cf4d77f94b2c420ceb8ad8d42c642e8655a1a90e221f01a39e42989f7ea943` |
| Pinned image | `purple-onboarding-express:phase2-input-profiles-20261124`, ID `sha256:bb0ee15dd7a7318cf0d17770320cca978a8ff14f8d2b7792216e01568e8b80f3` |
| Pinned image embedded files | `app.mjs` `979d3ac626ea6c6299c7ad93988f3dd274f6458fc292a182a82a4feaa388d967`; `health.test.mjs` matches current source |
| Source-current candidate image | `purple-onboarding-express:phase2-assessment-reviewed-20261125`, ID `sha256:b198262b406b1613ac60b6d8e0e518dd39f437521f8648e5414951ec2bdc90b1` |
| Candidate embedded files | Both SHA-256 values match the current workspace |

The existing health check passes on both images. The reviewed `PT-BAC-001` check failed on the pinned image and passed on the candidate. On the candidate, synthetic root and owner controls returned HTTP 200 and the synthetic cross-owner request returned HTTP 403. Both checks ran with Docker networking disabled, a read-only root, and synthetic identities; request values and credentials were not saved.

## Commands and results

| Command/check | Expected | Actual | Evidence |
| --- | --- | --- | --- |
| `docker image inspect --format '{{.Id}}' purple-onboarding-express:phase2-input-profiles-20261124` and the same command for `purple-onboarding-express:phase2-assessment-reviewed-20261125` | Resolve to the exact pinned and candidate image IDs. | PASS; IDs are `sha256:bb0ee15...` and `sha256:b198262...` respectively. | [Rerun JSON](express-source-image-review-rerun.json) |
| `python -B evidence/defensive-assessment-phase2-review-20261125/run_phase2_express_candidate_review.py` | Compare embedded source hashes, existing health test, and `PT-BAC-001` on both images; save only redacted outcomes. | PASS as a comparison: pinned image source mismatch and policy check failure; source-current candidate matches source and passes both checks. | [Runner](run_phase2_express_candidate_review.py) · [Rerun JSON](express-source-image-review-rerun.json) |
| Candidate build using `tests/compose-onboarding/express/Dockerfile.phase2`, `--network=none`, `--pull=false`, and a temporary context containing only `app.mjs` and `health.test.mjs` | Derive a local candidate from the already-pinned Express base without network access. | PASS; candidate ID `sha256:b198262...`; build context was removed after the build. | [Build log](express-image-build.txt) |
| `python -B -m unittest -v tests/test_assess_compose.py` | Redaction and assessment-report regressions pass. | PASS, 4/4. | [Test output](phase2-unit-tests.txt) |
| `python -B scripts/assess_compose.py express --output evidence/defensive-assessment-phase2-review-20261125/express-assessment-phase2.json` | Assessment binds to the pinned image, confirms source match, passes health and `PT-BAC-001`, records redaction, and cleans its temporary assessment image. | PASS; 10 successful checks, 0 scanner candidates, 0 confirmed findings, 4 not run; source/config unchanged. Installed and expected image IDs match, embedded source matches workspace, health and `PT-BAC-001` pass. | [CLI output](phase2-express-assessment.txt) · [Assessment JSON](express-assessment-phase2.json) |
| `powershell -NoProfile -File evidence/defensive-assessment-phase2-review-20261125/verify_phase2_cleanup.ps1` | No temporary assessment containers or images remain; keep the pinned candidate image available. | PASS; no temporary resources found, candidate reference and image ID match. | [Cleanup verification](phase2-cleanup-verification.json) · [Verifier](verify_phase2_cleanup.ps1) |

## Applied patch

Update only the Express image reference and expected ID in `scripts/assess_compose.py`:

```diff
-        "image": "purple-onboarding-express:phase2-input-profiles-20261124",
-        "expected_image_id": "sha256:bb0ee15dd7a7318cf0d17770320cca978a8ff14f8d2b7792216e01568e8b80f3",
+        "image": "purple-onboarding-express:phase2-assessment-reviewed-20261125",
+        "expected_image_id": "sha256:b198262b406b1613ac60b6d8e0e518dd39f437521f8648e5414951ec2bdc90b1",
```

This pin change updates the assessment fixture target only; it does not change application code, traffic, or the existing onboarding Compose profile. The assessment tool SHA-256 after the patch is `ae009de60164ac6224d2e60c4595e8a4dfc0bb1fe9b250ea364129ba4d667b84`; the final Express assessment JSON SHA-256 is `5af11c52c0756f9d5730d662d9abbcc4276ffb2d425c9823c5e75d7836cf73f5`. Its source snapshot SHA-256 remains `894788dd1c9a8f09936af4bf54f4313e04251943834bd1ee4da3ed4ca3354339`.

## Remaining gaps

- No application vulnerability was confirmed; the reviewed `PT-BAC-001` control succeeds on the source-current candidate.
- Django's pinned image/source mismatch and two redacted secret-scanner candidates remain open; they were not changed in this Express-focused review.
- Stale Grype advisory data and absent Trivy/pip-audit remain Phase 1 assessment coverage gaps.
