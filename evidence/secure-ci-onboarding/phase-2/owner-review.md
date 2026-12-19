# Owner review packet: disposable Express fixture

This approval is synthetic and applies only to the disposable repository recorded below. It does not authorize a real repository write, hosted Actions run, repository protection change, or image promotion.

- Target: `local:secure-ci-express-d10c7af8e3ea4074ad1e6cb52d37c744`
- Reviewed base: `3ae09130ded09bac1f75c59264634df5fe389cb9`
- Proposal SHA-256: `39fcf7b1107d754320ad2f36e0f3ba024a341b1eb44457d7e7bd7f258514ee0e`
- Approval: synthetic fixture owner record, `simulation: true`
- Exact proposed diff: [proposal.diff](../phase-1/reviewed/proposal.diff)

## Proposed changes

Install two repo-local GitHub Actions workflows and five CI support files. Push and pull request checks run with `contents: read`; checkout and artifact actions use full commit pins; PR jobs receive no deployment credentials. The required status rejects missing, skipped, canceled, or failed checks.

The four required PR checks run the existing Express fixture test in a network-disabled container, local Semgrep rules, pinned detect-secrets with value/hash-redacted reports, and Compose validation that rejects host ports, host networking, privileged mode, external networks, and host bind mounts.

The trusted release workflow runs only on pushes to the reviewed default branch. It runs source checks, builds one `linux/amd64` OCI artifact, tests the loaded image, emits CycloneDX with Syft 1.57.2, and scans the same OCI archive with Grype 0.121.3. A Grype database older than 168 hours, missing evidence, an artifact mismatch, or a Critical, High, or Unknown advisory holds release. Promotion approval binds the repo, source revision, release record digest, and OCI manifest digest. Staging uses an internal Compose network with no published ports and checks the running config digest. With no prior approved deployment, rollback is a clean Compose teardown.

## Gaps the owner sees

- The fixture has no npm lockfile, so dependency resolution is not reproducible.
- Its Dockerfile uses a mutable `node:22-bookworm-slim` tag. The release records and scans the exact built OCI archive, but the input tag can change across builds.
- The disposable repository has no GitHub remote. Required status checks, branch protection, push protection, and environment approval are unknown and remain separate admin settings.

The fixture installer will apply this exact diff only under an explicit simulated approval flag. A real repository still requires a fresh proposal and authorization for its named repository and remote action.
