# Faculty-style review of PurpleTeamWeb

The strongest capstone argument is that people can build an application faster with a coding agent than they can learn to verify its security. PurpleTeamWeb makes the owner's decisions explicit and carries independent evidence from a proposal to a verified fix. The evaluation supports the behavior of that workflow on the covered profiles.

## Course brief

- IEEE journal draft with more than 6,000 body words, a 198-word abstract, and 15 cited references, including 11 research papers.
- One workflow figure and two results tables, captioned and discussed in the paper.
- Nine timed PowerPoint slides and three DevSecOps backup slides with native speaker notes. The target is under seven minutes. Actual delivery time depends on rehearsal.

## Questions to defend

**Central question:** How can you secure your web app with an agent-driven security workflow?

| Question | Answer the evidence supports |
| --- | --- |
| Does an integrated handoff preserve decisions and reduce manual work? | Integrated and manual methods matched all 24 expected decisions. Integrated took six recorded actions versus nine in six comparable defensive and retest pairs. Process wall time was slightly higher in those pairs. Owner effort and ease of use were unmeasured. |
| How can an owner tell that a fix worked? | Point to the approved application revision and image, the finding-specific independent retest, and the ordinary-use control. For the real dependency finding, the workflow also required a fresh scan of the approved replacement. |
| Which attack types are best covered? | Broken access control is the clearest example of direct application-policy verification. SQL injection and XSS have the strongest public request-monitoring evidence. Command injection and path traversal have narrower positive application evidence, and the DDoS result is synthetic. |
| Why choose different models for the same attack? | A request-context model sees the surrounding HTTP structure. A decoded-value model sees the relevant field after extraction by the app. The research router used one frozen scorer per reviewed profile, and unsupported inputs received no score. |
| Did input routing solve SQL injection detection? | The research router detected 120 of 120 positives but raised three alerts on 100 benign inputs, exceeding its limit of one. It supports the design rationale for routing. It did not qualify as a broadly validated deployment rule. |
| How does the workflow help a low-code builder? | It translates intent into a testable assertion, explains what is being approved, and records the next decision if evidence is missing. A user study would be needed to measure whether this actually improves comprehension or approval decisions. |

## The two operating loops and the DDoS model

- **First pass.** The agent and owner establish the approved checks, install or reuse secure CI, and record the baseline and known findings.
- **Later passes.** A push or pull request runs the same checks against a new revision. A monitored finding can also start a review. The workflow evaluates the candidate, retests on the exact approved image, and preserves the finding history.
- **DDoS.** Logistic regression uses trusted ten-second flow summaries. It detected 30 of 30 synthetic episodes, compared with 14 of 30 for the fixed rate rule, without a false alert on 900 benign windows. The evaluation concerns generated traffic and a monitoring signal.

## DevSecOps defense questions

| Question | Answer to explain |
| --- | --- |
| Why run several change checks? | Application tests verify behavior. Semgrep checks reviewed source patterns. detect-secrets detects candidate credentials. Compose validates the effective test environment. The required job insists on all four successes. |
| Why keep both Syft and Grype? | Syft constructs the release inventory in CycloneDX; Grype compares the inventory or OCI image to advisories. Retaining the inventory allows a later advisory review without rebuilding the original deployment. |
| Why does a passing CI run leave release approval open? | PR checks attach to a source revision. The release must produce a verifiable image, pass policy, and be approved and independently retested. The owner-triggered kit release also verifies the private registry digest and a fresh install before publication. |
| What does the monitor do during a failure? | In monitor mode the proxy continues ordinary forwarding and can record a health alert. An unsupported input remains unscored. An invalid image, approval, scan or retest holds the corresponding release or finding decision. |

## Scope and submission check

The workflow is designed to extend across common web stacks that can run in Docker Compose. The same approval, artifact checks, and finding lifecycle apply. A new or unreviewed stack needs a reviewed service and health definition, a way to run its own defensive tests, and compatible routing for any model coverage claim.

The paper and slides use verified outcomes and leave test setup details in the project evidence. The public classification results, application-policy checks, and artifact verification support different kinds of claims. The historical input-router experiment is identified separately from the kit's approved input profiles and selectable catalog.

The private GitHub source and passing hosted defensive checks were verified. Earlier trusted release attempts failed and a later attempt was running at the last check. A final product release and digest lock remained unverified.
