# Add safe project-owned test fixtures

The framework may include small, intentionally vulnerable test apps or endpoints for attack families that cannot be safely reproduced in the OWASP Juice Shop Docker profile. Juice Shop remains the first fixed reference target. Project-owned fixtures run only in the isolated test environment; dangerous Juice Shop modes are not re-enabled, and fixtures are not production targets.

This lets the long-term framework evaluate more attack families while preserving repeatable exploit and fix verification. Each family still must meet the project's inclusion rule for labeled data, observable detector signals, safe tests, and a defined response.
