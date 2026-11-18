# Purple Team capstone completion plan

## Goal

Deliver a reproducible defensive security prototype for one self-hosted Node.js/Express profile and an offline comparison of separate versus shared SQLi and XSS classifiers. Demonstrate a local remediation and monitoring workflow with OWASP Juice Shop as the fixed reference app. Keep the two-family capstone separate from the longer-term ten-family roadmap.

## Next Step

Review the completed [final evidence package](docs/final-evidence.md). All six phases are complete.

## Current Phase

Phases 1–6 passed. Both holdouts were accessed for the authorized final run after the freeze was verified.

## Phase control

- Begin Phase 1 with the execution prompt. For every later phase, require evidence that the preceding phase passed and a fresh, explicit owner message authorizing the numbered phase. General instructions to finish the capstone give the agent authority to work within the current phase.
- For each failed check, record the expected result, actual result, command or test ID, evidence location, diagnosis, and next action in [progress.md](progress.md). Fix the cause, rerun the failed check, then rerun the affected regression checks. Try a different evidence-driven approach if the repair fails. Continue independent work in the current phase. Escalate after three distinct unsuccessful attempts at the same gate, or as soon as an external dependency or owner decision prevents meaningful progress.
- A phase passes when every required check has evidence. Where a gate explicitly offers two outcomes, record which branch passed and its evidence. For a required check that remains blocked, keep the phase open and report the blocker. Never mark an unrun or inconclusive check as passed.
- On a pass, update the phase status and next step here, record results in `progress.md`, and give the owner a final phase report. **End the turn and wait for explicit approval of the next phase.** After a blocked report, resume only the same phase on owner direction. After Phase 6, end with the completed evidence package.
- Record method or implementation changes and rerun affected upstream evidence. If a change invalidates a completed phase, reopen it and stop for owner review before resuming downstream work. Changes to the research question, accepted evidence, thresholds, data split, or supported profile require owner review. Preserve the prior protocol and results so changes can be audited.

## Scope and evidence

- Keep the reference profile as one local, pinned Compose installation with a single reverse proxy, bundled offline models, and no paid service dependency. The lab and CI exercise ordinary traffic, defensive source review, inert regression fixtures, and simulated detector events. Juice Shop supplies normal-use integration and reference-app traffic. Project-owned defensive fixtures may supply the remediation demonstration. Label where each result came from.
- Use public attack-label datasets as inert local data for defensive classification. Vulnerability status comes from a separate defensive evidence record, such as the reviewed source condition and a test of the defensive invariant. A classifier prediction only establishes a traffic label. Describe remediation evidence as defensive verification and report the original exploit-confirmation and live-probe objectives as outside this execution plan. Use sanitized existing case evidence only if it is already available, approved for use, and non-executable.
- Keep GitHub Actions limited to safe checks and the protection demo local. Production onboarding is documentation only, with protection off by default. The revised protocol proposes that IDS observes, alerts, records incident evidence and can request a one-request simulated block for an eligible high-confidence detection when the owner enables IDS response. The temporary gate and its outage policy remain scoped to opted-in unresolved findings.
- Use the existing scope, research questions, roadmap, dataset audit, glossary, and ADRs as project inputs. Apply `$ponytail:ponytail` in full mode before coding in any phase.

## Phases

### Phase 1: Baseline and approve the evaluation protocol

- Inventory the actual workspace and any owner-designated implementation repo. Check the Git root, Docker engine and Compose, Node and Python versions, dependency access, and available CI permissions. Record prerequisites, commands, outcomes, and the intended local and remote paths. The current folder inherits a Git root under the user profile. Keep changes in the capstone and defer repository setup or remote use until the owner confirms the intended project repository.
- Write a short protocol fixing the reference app image and revision, allowed traffic and ports, positive and negative evidence sources, grouping rule, seed, dataset fallback order, model/baseline candidates, score definitions, performance method, and results format. Record an advisor rubric if supplied and identify any requirement the defensive scope cannot fulfill. Define how the holdout will be sealed before fitting any model.
- Propose the pilot targets below and the final claim each test can support. Have the owner review them at the phase stop. Record any advisor-mandated criteria and resolve conflicts before the owner authorizes Phase 2.

**Exit gate:** Baseline inventory and preflight outcomes are recorded. The report identifies the intended dedicated Git root and any owner choice needed, the classifier study and defensive demo each have independent evidence criteria, and the written protocol names each measure, split, and fallback. Phase 2 begins only after the owner explicitly approves the repository choice and protocol, including any adjustments.

**Status:** complete

**Gate evidence:** [Phase 1 preflight and verdict](progress.md#phase-1-execution--2026-11-17) and [proposed evaluation protocol](docs/evaluation-protocol.md). No repository setup or capstone remote checks were performed.

### Phase 2: Audit data and freeze the holdouts

- Check the exact WAMM release first. Record source and retrieval version, checksums, license and attribution, input schema, label map, raw and retained class counts, parse failures, duplicates, cross-label conflicts, and privacy screening. Sample 30 records per included class or all if fewer. Record agreement and classify disagreements using redacted notes or counts. Resolve or exclude ambiguous rows and report how exclusions affect class balance. Confirm that retained features can be derived from the same fields in the local proxy.
- If WAMM cannot satisfy the protocol after repair, audit the 2026 Multi-Class Web Attack Dataset as the first full-request backup. Use HttpParamsDataset only for an approved parameter-only study with the corresponding narrower claims. Record which sources were accepted or rejected and why. Keep raw datasets, request bodies, and credentials out of Git and CI artifacts.
- Create deterministic train, validation, and sealed public test manifests. Group related examples by provenance or template and audit exact and near-duplicate overlap across splits. Establish the bounded local Compose reference and record ordinary Juice Shop traffic for a sealed app holdout. Include positive target-specific measurements only if the protocol has eligible, independently labeled pre-existing evidence. Inert simulations remain a separate system test. Keep both final holdouts unused during model development under the owner-approved access rule.

**Exit gate:** The audit identifies an accepted dataset and its exact revision. Regenerating manifests yields the same hashes, exact duplicate and declared template-group overlap checks return zero across splits, and the near-duplicate audit records and resolves discovered overlaps. Train, validation and public test each satisfy the Phase 1 class/group minima. App holdout is frozen with its provenance and supported metrics. A missing required evidence source keeps the phase open until a compliant source is available or the owner approves a revised claim and protocol.

**Status:** complete

**Gate evidence:** Dataset selection, split and overlap checks, app capture and the owner-approved procedural seal are recorded in the [Phase 2 log](progress.md#phase-2-execution--2026-11-17). Files remain outside the repository, under the access rules in [AGENTS.md](AGENTS.md).

### Phase 3: Compare and package the offline classifiers

- Train a simple baseline, separate SQLi/XSS detectors, and a shared detector with the same split, available fields, and evaluation budget. Fit preprocessing only on train. Use a multi-label objective if the audited data supports overlapping labels. Compare variants on validation and select per-family thresholds using validation alone.
- Produce per-family confusion counts, support, precision, recall, F1, and benign false-positive rate. Define the denominator as benign rows, separately from other-family misclassifications. Record uncertainty with grouped resampling when supported and explain any undefined metric or insufficient group count. Measure warm p50/p95 inference latency and deployed artifact size for each approach, including both artifacts for the separate pair. Record machine, worker count, input bounds, warm-up, sample count, seeds, dependency versions, and model hashes.
- Package the selected model and preprocessing with a versioned runtime contract and a small offline inference check. If quality misses a pilot target, inspect validation errors and change one meaningful variable per iteration. Freeze configuration, thresholds, and artifact versions before final evaluation. An IDS-only research candidate is an acceptable preset outcome if the evidence is complete and its status is explicit.

**Exit gate:** Both model organizations and the baseline have comparable validation reports, the benchmark and artifact can be rebuilt from recorded inputs, the bundle can score inert fixtures through the runtime contract, and the frozen candidate has a documented disposition for each family. Any family below the pilot targets is IDS-only. The final holdouts remain sealed.

**Status:** complete

**Gate evidence:** [Validation report](docs/phase-3-validation.md), [frozen manifest](evidence/phase-3/frozen.json), and [rebuild and contract checks](evidence/phase-3/freeze-check.txt). Both learned organizations met the quality and runtime targets. The shared candidate had the higher validation macro F1 and was frozen with both per-family validation cutoffs. Final performance remains pending.

### Phase 4: Build the defensive review and retest workflow

- Implement the documented Compose/CI check entry point and keep GitHub Actions on push and pull request. Use pinned dependencies, repository-local configuration, minimal permissions, and reports containing test names, commit/version, outcomes, and redacted evidence.
- Define two reviewed defensive finding cases, one per family. Make the test check an independent defense invariant, such as input binding at the database boundary and escaping at a rendering boundary. Ordinary interactions with the reference app and separate inert fixture tests provide integration and remediation evidence. Produce a stable finding ID, family, affected input, source evidence, proposed change, and retest result. Demonstrate that a failed, missing, or wrong-revision retest leaves a finding open.
- Present a concrete patch or diff for each case for human review. A phase approval does not approve a source patch. Use a preapproved reference revision or get explicit approval before applying the proposed fix. Run the retest with proxy blocking disabled and record the before/after invariant result and the normal-use checks.

**Exit gate:** Both family cases have independent redacted evidence, documented patch review, failing pre-fix and passing post-fix defensive assertions, and passing ordinary-use checks. The invalid-retest cases preserve finding state. A clean local Compose invocation produces the report, and workflow validation confirms push and PR configuration. Hosted CI runs are verified in Phase 6 when the owner-authorized GitHub repository is available.

**Status:** complete

**Gate evidence:** [Fixture patch review](docs/phase-4-patch-review.md), [clean Compose comparison](evidence/phase-4/compare-check.txt), and [local push/PR workflow verification](evidence/phase-4/workflow-check.txt). Both approved revisions verified, five ordinary-use checks passed, and every invalid retest kept its finding open.

### Phase 5: Integrate local proxy protection and incident response

- Route local demo requests through one proxy. Verify the origin cannot be reached directly from the demo client. Implement shared-detector decisions, explicit opt-in for gate behavior, persisted state keyed by finding, state transitions scoped to that finding, and an evidence-backed IDS alert and incident-response record. Use deterministic inert inputs and simulated scores for the policy matrix.
- Verify each outcome: default monitoring without blocking, an opted-in eligible simulated gate or IDS decision blocks once, uncertain, unsupported and ineligible decisions alert or pass as prescribed, benign and unrelated routes pass, a verified retest moves only its finding from gate to IDS, and an invalid retest moves none. After a verified retest, check the separate opt-in rule for IDS response. Check detector outage on gated, unrelated, and IDS routes, recovery, proxy health and restart, and state persistence. Record the single-proxy outage as an availability limit.
- Wire the frozen model artifact through the same detector interface and verify version and evidence fields in the report. The demo can exercise routing with simulated decisions even if the learned model is eligible only for IDS. Show how an owner would acknowledge, investigate, document, and close an incident locally.

**Exit gate:** All applicable proxy and lifecycle assertions pass, including zero unintended blocks in the finite benign regression suite, one transition with a second finding preserved, correct outage and recovery results, a sanitized incident record, and reachable proxy plus unreachable direct origin. Report which decisions came from simulation and which came from real offline-model integration. No live blocking capability is claimed from this matrix.

**Status:** complete

**Gate evidence:** [Policy matrix and operator guide](docs/phase-5-protection.md), [matrix verification](evidence/phase-5/matrix-verification.txt), [proxy restart](evidence/phase-5/restart-command.txt), and [frozen integration report](evidence/phase-5/verify-after.json). All simulated and real integration checks passed.

### Phase 6: Run the final evaluation and deliver the capstone

- From a clean checkout and clean Compose state, run the documented checks, reproduce the benchmark from its manifest, and execute the signed-off final evaluations using the frozen candidates and thresholds. Report public unseen-group results and the available reference-app results separately. A benign-only app holdout measures benign false positives and latency. Positive target metrics require eligible positive evidence.
- Record per-family metrics and denominators, group support and uncertainty, inference latency, model size, benchmark environment, prototype test matrix, scope limits, and what each result supports. Publish scripts/commands, artifact hashes, data attribution and provenance, and a short demo and operator reproducibility guide in the project. Record actual push and pull request run URLs from the owner-authorized repo. Obtain a second-person cold run if the advisor requires one.
- Treat a valid underperforming result as a research result. Record which pilot targets missed and retain the IDS-only disposition where required. If a correctness defect invalidates final metrics, preserve the first run, document the defect, rerun affected checks, and record holdout exposure. Any tuning informed by viewed final results requires approval, a revised protocol, and a genuinely fresh holdout for a new confirmatory claim.

**Exit gate:** The clean run follows the guide and reproduces the required functional checks, benchmark and report. Frozen model results include all metrics supported by the approved evidence. Push and PR CI each pass in the approved repository, or the owner explicitly approves local-only CI evidence as a scope change. All required advisor items are linked to evidence or identified as an unresolved blocker. The final evidence index clearly states any limited, failed, or unmeasurable result. Stop and deliver the final report.

**Status:** complete

**Gate evidence:** [Final report and index](docs/final-evidence.md), [verification](evidence/phase-6/verification.txt), [hosted push](https://github.com/ThiagoMicki1/purple-team-capstone/actions/runs/44224463057), and [hosted PR](https://github.com/ThiagoMicki1/purple-team-capstone/actions/runs/44224537848). No advisor rubric or second-person cold-run requirement was provided.

## Proposed evaluation targets for Phase 1 approval

| Measure | Proposed target and measurement |
| --- | --- |
| Public split support | At least 20 independent positive groups per family and 100 benign groups in each evaluation split (validation and public test). Require support for both families in train and document actual group sizes. Adjust only through the protocol review. |
| Benign reference-app support | At least 100 ordinary requests spanning at least five documented flows. Report independent session or flow groups and uncertainty. Any positive target evidence needs its own approved provenance and support requirements. |
| Pilot classifier thresholds | Per family, precision at least 95%, recall at least 70%, and benign false-positive rate at most 1% at the frozen operating point. Report F1 and intervals. Treat these as validation pilot targets, with final results reported separately. A family missing a target on validation or on a final split that measures it stays IDS-only. An unmeasurable target-app positive metric does not establish target-app blocking readiness. |
| Runtime envelope | Warm detector p95 at most 20 ms and deployed bundle at most 50 MiB, measured on the pinned local CPU setup with at least 1,000 timed inferences after warm-up and representative bounded input sizes. Compare p50/p95 and size for both organizations. A miss is an IDS-only research outcome and must remain visible. |
| Functional pass | All required deterministic checks pass for both families, with zero unintended blocks in the benign regression suite and an independent verified retest for each finding. |

## Decisions Made

| Decision | Rationale |
| --- | --- |
| Six phases with an owner stop after each pass | Each checkpoint gives the owner testable evidence before the next work begins. |
| Freeze metrics and evaluation rules before fitting | Model iteration uses validation, preserving final evaluation. |
| Make the numerical pilot targets provisional | Existing notes list measures and leave numeric acceptance values unspecified. |
| Use defensive invariant tests and simulation | The workflow can demonstrate reviews, retests and protection state with bounded evidence. The original active-testing evidence is outside this plan. |
| Confirm the project Git root in Phase 1 | The observed ancestor repository is outside the capstone folder. |
| Propose a dedicated checkout at the current capstone path and a new private `ThiagoMicki1/purple-team-capstone` repository | Preserves the existing workspace boundary. Owner approval is required before repository setup or remote access. |
| Pin Juice Shop v19.0.0 by Linux amd64 image digest and source revision | Registry metadata and the upstream tag agreed on the revision. Use ordinary app traffic and independent defensive assertions. |
| Revise the initial alert-only IDS proposal after owner feedback | High-confidence supported detections may request a one-request simulated block under an explicit IDS response opt-in. The owner approved the revised protocol before Phase 2 started. |
| Use the approved Mendeley v2 baseline fallback | WAMM's XSS sample had too many unresolved labels in the agreed proxy-observable fields. The backup completed the file audit, redacted sample review and deterministic split checks. |
| Apply the owner-approved procedural seal | Both holdout digests matched at seal time. Access is prohibited until the Phase 6 final run, with the enforcement limit recorded in the protocol and progress log. |
| Freeze the shared logistic-regression candidate | It ranked first under the approved macro F1 selection rule. Both learned organizations and the class-prior baseline are retained for final evaluation. |
| Use recorder-only source fixtures for defensive retests | Both fixture fixes were separately approved. The independent checks exercise separate bindings and HTML text escaping, with ordinary Juice Shop traffic covered by a separate integration check. |
| Keep Phase 5 policy decisions in the local Compose demo | NGINX forwards ordinary Juice Shop traffic. Inert simulated detector events exercise gate and IDS outcomes, and the frozen model runs in offline monitoring mode. A project-specific volume retains the two finding states and sanitized incident. |
| Publish the Phase 6 evidence to the owner-approved private repository | Hosted push and PR checks passed. External holdout files are represented by digests and aggregate evidence. |

## Errors Encountered

| Error | Resolution |
| --- | --- |
| An unscoped initial Git check resolved to the user-profile repository and produced access warnings. | Subsequent checks were scoped to the capstone. Phase 1 requires the project repo decision before Git writes. |
| Phase 1 npm tarball smoke check printed blank metadata fields despite a successful npm exit. | Preserved the initial output. Joined multiline JSON before parsing, selected the first package, and asserted the package name, version, size and integrity. The retry passed. |
| Phase 2 initial request parser normalized CRLF inside bodies. | Preserved the first audit, kept body contents intact in the parser, added an assertion and reran the affected audit. |
| The reference image did not resolve `node` on PATH. | Used the image's absolute Node entrypoint and repeated the proxy and origin checks. |
| The initial backup split concentrated every multi-row group in train. | Preserved that output, changed the allocator to consider relative remaining class quotas and reran split and overlap checks. |
| The first Phase 4 approval lookup used raw bytes, which could vary after a checkout with CRLF conversion. | Digest normalized UTF-8 source. Verified each approved digest against LF and CRLF copies and reran the clean Compose regression. |
| The Phase 6 clone path used a Windows short name, and the initial logged Python retry lost embedded quotes. | Verified filesystem identity with `Path.samefile()`, confirmed the exact commit and clean checkout, and preserved the failed guard transcript. |
