# Attempt 2 diagnostic

Approval conversion and proposal validation succeeded in attempt 1 and produced `approved-form-profiles.json`. The second runner invocation reused that evidence path, while `approve-inputs` intentionally refuses to overwrite an existing runtime configuration. The CLI correctly stopped before any staging installation. This was a rerun-path collision in the evidence runner; the runner now writes each generated profile to a unique versioned filename and records its hash. No source or detector behavior failed, and no Compose project was started.
