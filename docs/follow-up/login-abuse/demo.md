# Login-abuse detection demo

This demo presents the frozen synthetic comparison and existing rate-limit evidence. The model missed the predeclared recall target, so the conditional IDS integration was not run and no model-driven incident is shown.

1. Run the focused checks from the [operator runbook](operator-runbook.md). All 12 pass, including the existing signed app-event and redacted incident regressions.
2. Open [the freeze check](../../../evidence/login-abuse-ml/freeze-check.txt) and [frozen manifest](../../../evidence/login-abuse-ml/frozen-manifest.json). Confirm the cutoff, model, preprocessing, fixed rule, code, dependencies, train/validation hashes and sealed test digest were verified before test scoring.
3. Open [the final results](../../../evidence/login-abuse-ml/final-results.json) or [the comparison table](results.md). The model raised 60 true alerts and 7 false alerts; the fixed rule raised none. Model recall was 68.97%, so it did not qualify for IDS integration.
4. Review the existing [account-isolation check](../../../evidence/original-workflow/ten-category-phase-4/phase4-followup-proposal/telemetry-patched-phase4-runtime/phase4-followup-runtime-login-account.log): ten failed attempts for one account reached 429 while a separate account remained 401. The existing [login-rate check](../../../evidence/original-workflow/ten-category-phase-4/phase4-followup-proposal/telemetry-patched-phase4-runtime/phase4-followup-runtime-ip-recovery.log) also recorded 429 after repeated failures. These logs are redacted and predate this ML extension.

No new model event was sent to the IDS. Duplicate suppression, model incident redaction, ordinary successful login handoff, and detector-outage behavior were not demonstrated for this candidate because its recall gate failed. The existing rate-limit policy was not changed, and the ten-category coverage count remains unchanged.
