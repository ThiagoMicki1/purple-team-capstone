# PT-LOGIN-RATE-001 synthetic test integrity note

Date: 2026-12-04

Before fitting, the first synthetic generator run printed the test partition's aggregate support and per-scenario counts, and the public fixed seed plus generator made scenario assignments reconstructible. I viewed that aggregate output. No test JSONL row or scenario-map file was opened, no model was fitted, no threshold was selected, and no test score was computed. The old synthetic-v1 staging output is preserved outside the repository and is not eligible for confirmatory scoring. No CapstonePhase2Staging entry, original public test, Juice Shop holdout, raw Capstone source, or private original split artifact was accessed.

The generated test digest and aggregate support were part of the new-fixture seal; they are recorded here as generator evidence, not as test performance. The first test had 89 positive and 236 benign groups. The issue is early availability of the scenario composition and reproducible seed, not access to individual test rows.

The owner approved replacing this cohort on 2026-12-04. Protocol v3 uses a fresh 256-bit OS-generated test seed, withheld from source, logs and development inputs, and prints no test scenario aggregates. The v2 cohort remains preserved and nonconfirmatory; the v3 result is recorded separately in the data audit and results report.
