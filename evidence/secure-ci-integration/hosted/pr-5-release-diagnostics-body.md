## Summary
- Add failure-class, safe BuildKit step ordinal, and exit-code diagnostics for Docker image builds and Grype database status.
- Do not persist or print raw subprocess output.
- Add a local regression asserting synthetic secret-like text is absent from diagnostics.

## Verification
- `python -B -m unittest tests.test_secure_ci_policy`: 12 tests passed.
- The hosted release failure being diagnosed produced no OCI image and no eligible release record.