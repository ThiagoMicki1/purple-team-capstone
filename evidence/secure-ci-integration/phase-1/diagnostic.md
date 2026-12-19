# Phase 1 diagnostic

An initial deterministic symlink regression failed twice because its test double did not match Windows pathlib behavior: patching pathlib.Path did not override the concrete WindowsPath method, then a path-object equality check did not match the path yielded by glob. The assertion expected an unverified workflow and observed it as reusable. The production check was not the failing condition. The test now patches the concrete path class and recognizes the synthetic symlink by filename; its focused run and the full 25-test suite pass.

The test double avoided creating a real filesystem symlink. The production inventory now reports a workflow symlink without reading its target.
