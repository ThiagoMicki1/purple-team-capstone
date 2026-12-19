# Express clean-release comparison cells

Both approved local staging methods used the same immutable release, OCI archive, manifest, approval, health check, and PT-BAC-001 owner/other-owner retest. Each method used a separate disposable Compose project and finished with zero remaining containers or networks.

- [Approval and preflight](preflight.json), [owner approval record](approval.json)
- Integrated: [stage](integrated/staging-record.json), [PT-BAC-001 retest](integrated/pt-bac-001-retest.json), [timing/actions](integrated/timing.json), [teardown](integrated/teardown-record.json)
- Manual: [evidence review](manual/manual-review.json), [stage](manual/staging-record.json), [PT-BAC-001 retest](manual/pt-bac-001-retest.json), [timing/actions](manual/timing.json), [teardown](manual/teardown-record.json)
- Machine-readable join: [summary](summary.json)

The integrated stage command took 9.411 seconds and the manual flow took 47.091 seconds from its evidence review to verified staging. Their start boundaries differ, and active operator time and approval wait were not instrumented; these elapsed values do not establish a speed ratio. Both retests returned 200 for each principal's own basket and 403 for the other principal's basket.
