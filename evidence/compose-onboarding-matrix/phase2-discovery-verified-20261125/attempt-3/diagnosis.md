# Attempt 3 diagnostic

The installer check passed and reported the pinned detector and app image IDs. A second threshold assertion still evaluated incorrectly inside the PowerShell runner even though direct inspection of the saved JSON showed every scored event at `0.20708153611682614`. The assertion was rewritten as an explicit per-event loop with a 1e-12 numeric tolerance. This remains a runner verification issue; no detector, app, or input handoff failure was observed. The standard check cleaned up its Compose resources before the runner stopped.
