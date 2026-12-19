# Implementation attempts and diagnoses

These attempts occurred before the final cohort was generated. No sealed test file existed or was opened.

| Attempt | Expected | Actual | Diagnosis and disposition |
|---|---|---|---|
| Initial Windows unit import | Import the IDS handler for a local route test. | `ModuleNotFoundError: No module named 'fcntl'`. | The IDS uses POSIX `flock`; the host is Windows. Added a test-only no-op lock shim for the single-writer host test. The isolated Linux Compose run remains responsible for checking real file locking. |
| Cutoff selector unit case | Accept a small in-memory validation vector. | Raised `ValueError: Validation needs both positive and benign windows`. | The selector assumed NumPy inputs and treated Python-list comparison as a scalar. It now normalizes inputs to NumPy arrays. Regression passed. |
| First development validation invocation | Import the synthetic generator from an inline Python session. | `ModuleNotFoundError: No module named 'prepare_ddos_synthetic'`. | Inline sessions do not add `scripts/` to `sys.path`; no rows were generated in that failed command. The repeat explicitly added the project scripts path and used only train/validation rows. |
| Development metric review | Count distinct positive and benign-only episodes separately. | The first output counted positive episodes' two pre-onset windows as benign groups, reporting 150 benign groups instead of 120. | Corrected the benign-group denominator to subtract every positive episode; added a regression assertion for 30 positive / 120 benign groups. This was a validation-only result, not final scoring. |
| IDS handler stub test | Exercise a signed alert twice. | Connection closed before response because the test stub lacked `cutoff`, `model_sha256`, and `config_sha256` attributes required by the real frozen model interface. | Updated only the fake model to match the runtime contract; the route test then passed with first alert `incident_created` and duplicate `duplicate_suppressed`. |

The final regression log and final validation report are recorded separately. The Windows test shim does not test cross-process locking; the Linux Compose monitor is the follow-up check.
