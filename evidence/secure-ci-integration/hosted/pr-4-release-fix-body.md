Avoid creating untracked Python bytecode before the trusted release clean-checkout guard. Adds Python -B to both release-script invocations. The workflow regression asserts both invocations in the Capstone source tree.

The locally approved patch and test evidence are indexed under evidence/secure-ci-integration/hosted/release-clean-check-fix-review.json. This PR changes only the trusted release workflow.
