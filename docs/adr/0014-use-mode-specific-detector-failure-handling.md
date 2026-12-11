# Use mode-specific detector failure handling

If the ML detector or its decision service is unavailable while the reverse proxy is still operating, apply different behavior by mode:

- In gate mode, block requests to routes associated with unresolved confirmed findings, alert the owner, and continue serving unrelated routes.
- In IDS mode, allow traffic through and alert that monitoring is unavailable.

This limits exposure of a known vulnerable route during temporary protection while preserving availability for unrelated app functions. It also keeps IDS mode from interrupting the app when its monitoring component fails. This decision covers detector failure while the proxy itself remains healthy; proxy failure behavior is still open.
