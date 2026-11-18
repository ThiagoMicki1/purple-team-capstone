# Use Docker Compose and a GitHub workflow for installation

The AI coding agent installs Purple Team by adding the required Docker Compose configuration and GitHub workflow to the supported app repository. Docker Compose runs the safe test lab locally; the workflow reruns safe checks on pushes and pull requests. A separate Purple Team command is out of scope for the first version. Production probes and production gate/IDS deployment remain owner-approved actions.

This keeps installation repository-local and uses the already selected Compose profile and push/PR testing flow.
