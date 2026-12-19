# Phase 3 training, validation and freeze — 2026-12-03

## Expected exit checks

Fit only on the named fresh train export, select thresholds only on the named validation export, compare the class-prior baseline, separate models and a shared two-output model, report grouped uncertainty and runtime, reproduce the build, freeze and hash the selected artifacts/configuration/cutoffs, and document the two independent defensive checks. Do not open the fresh public-test export.

## Inputs and frozen configuration

- Training read only `%LOCALAPPDATA%/CapstoneCmdiLfiExtension/development/train-inputs.jsonl` (SHA-256 `5c976f1f7dc7ad2441d0fae710afbd9005f183edcfe431ebbd3181a61e17eb9d`) and `validation-inputs.jsonl` (SHA-256 `21a7896c1cb67f5857e074458a978f25ec6798abbd798510d39994fbc165ad0f`). Both matched the Phase 2 export hashes. The trainer validates the exact row schema and bounds and asserts train/validation group disjointness and positive/negative support.
- Compared a train-only class-prior baseline, two separate binary logistic-regression models, and a shared two-output classifier chain. The selected separate model uses a train-fitted character TF-IDF vectorizer (3–5 grams, 50,000-feature cap) and logistic regression (`lbfgs`, `C=1`, `max_iter=1000`, no class weighting, seed 1729). The shared candidate uses a fixed CMDi-then-path-traversal `ClassifierChain` with `predict_proba`.
- Preprocessing bounds are UTF-8 bytes: method 32, relative target 2,048 and body 8,192. Thresholds were selected on validation by maximum F1 among thresholds meeting all pilot targets, breaking ties by lower benign FPR then higher cutoff; when none meet all targets, the same ordering selects the best available cutoff.
- Uncertainty uses 2,000 grouped-bootstrap draws at seed 1729. Timing uses one worker and one native thread, 200 warm-ups and 1,000 batch-size-one inferences through the offline scorer.

## Validation results

All figures below are validation-only and do not estimate fresh-test performance.

| Candidate | CMDi precision / recall / F1 | Path-traversal precision / recall / F1 | Benign FPR (CMDi / path) | Warm p50 / p95 | Bundle bytes | Macro F1 |
| --- | --- | --- | --- | --- | ---: | ---: |
| Class-prior baseline | 0.0054 / 1.000 / 0.0107 | 0.0356 / 1.000 / 0.0687 | 1.000 / 1.000 | 0.009 / 0.012 ms | 2,137 | 0.0397 |
| Separate (selected) | 0.9877 / 0.9917 / 0.9897 | 1.0000 / 0.9956 / 0.9978 | 0 / 0 | 0.507 / 0.670 ms | 1,042,575 | 0.9937 |
| Shared classifier chain | 0.9877 / 0.9917 / 0.9897 | 0.9962 / 0.9944 / 0.9953 | 0 / 0 | 1.835 / 2.167 ms | 1,042,437 | 0.9925 |

The separate candidate's frozen cutoffs are **0.09768416422695433 for CMDi** and **0.2867923014352786 for path traversal**. Its CMDi confusion counts are TP 240, FP 3, FN 2, TN 44,666; all three false positives were on other-attack negatives, with zero benign and zero path-family-only false positives. Path traversal has TP 1,590, FP 0, FN 7, TN 43,314, with zero benign or other-family false positives. Validation support was 242 CMDi-positive rows / 143 groups, 1,597 path-positive rows / 535 groups, and 7,008 benign rows / 2,668 groups for each family. Every validation bootstrap interval had 2,000 valid draws.

Selected separate-model 95% grouped-bootstrap intervals:

| Family | Precision | Recall | F1 | Benign FPR |
| --- | --- | --- | --- | --- |
| CMDi | 0.9659–1.0000 | 0.9803–1.0000 | 0.9778–0.9983 | 0–0 |
| Path traversal | 1.0000–1.0000 | 0.9913–0.9988 | 0.9956–0.9994 | 0–0 |

Both learned candidates meet the Phase 1 validation quality targets and the shared candidate also fits the runtime and bundle limits. The baseline misses precision and benign FPR. The separate model wins the predeclared learned-candidate macro-F1 comparison. Each model bundle passed three inert scorer checks, including UTF-8 truncation and exact score-to-threshold flag behavior.

## Rebuild and frozen artifact

- Candidate build: `%LOCALAPPDATA%/CapstoneCmdiLfiExtension/models/phase3-run-03`. Clean rebuild: `.../models/phase3-rebuild-01`. All three organizations' contract files and model artifacts matched byte-for-byte; input digests, code digests, selected organization and validation-score digest matched. Validation-score SHA-256: `b1ee4906274cbd0899b73950763038e0e7b706db05c9da4299077fddb15ec08b`.
- Frozen bundle: `%LOCALAPPDATA%/CapstoneCmdiLfiExtension/models/frozen-v2/separate`, model version `cmdi-lfi-v2-b85d4c2e277d6ec3`. Its contract, two family models and vectorizer are read-only. Contract SHA-256: `557dcd0417ab606f62ed2bc1584f97e62b5ca69ea97a9b072e5f91eea07f8749`; freeze-manifest SHA-256: `6091cd1a76a1f409ddfa728b889180b6dafd7f567f5927de9f9a43d31f6a8ef8`.
- `python -B scripts/freeze_cmdi_lfi.py verify` passed: 4 bundle files, 4 build-code files and both named development exports matched the manifest. It reports `fresh_test_opened: false`. The validation report SHA-256 is `76eaa9d425ce937ba8740cc1334c164b98ee893d5276c2e276d3d644dc160416`.

## Independent defensive checks

- CMDi: existing `lab/checks/process_adapter.py` and `tests/test_phase3_process_adapter.py`. Two tests passed. The assertion verifies a fixed Python executable and worker path, structured arguments, `shell=False`, denial of non-allowlisted input before the runner is called, and a redacted trusted event. The subprocess runner and event transport are mocked/local; no process was launched for the check.
- Path containment: new `lab/checks/scoped_file_access.py` and `tests/test_cmdi_lfi_path_access.py`. Two tests passed using a temporary synthetic root. The approved synthetic file is readable; relative traversal, backslash traversal, encoded/double-encoded traversal and an absolute path are rejected before the fake reader is called. No host file, app or proxy is accessed.
- Existing `tests/test_phase2_app_events.py` also passed all four tests for trusted, scoped `file.read` incident handling. These checks do not claim LFI semantics and do not activate a recorder gate.

## Gate decision

**Phase 3 passed.** The selected model, preprocessing, configuration, validation cutoffs, code and input digests are frozen and reproducible; both independent defensive checks have scoped assertions and passing evidence. The original six-phase models and evidence remain unchanged. The fresh extension test export remains sealed and unread. Phase 4 cannot read it until the owner separately authorizes its release.

Validation performance is not final-test evidence. The file-family claim remains path traversal only, not LFI. No live app attack request, product fix, temporary gate or production enforcement was performed.
