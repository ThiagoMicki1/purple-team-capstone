Applies the already-reviewed Express fixture remediation to the disposable hosted fixture so the trusted release workflow can build the remediated source.

Changes exactly three fixture files: pin the amd64 Node base image and upgrade Alpine packages in Dockerfile; lock Express 5.3.0 and use npm ci through package.json/package-lock.json. Application routes and discovery configuration remain unchanged.

Local approval and evidence: evidence/secure-ci-integration/source-remediation/proposal-20261204-02/. This PR does not change workflows or repository settings.
