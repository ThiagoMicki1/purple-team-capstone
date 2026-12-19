# Juice Shop isolated proof demo

Run from the Capstone checkout with Docker Desktop available:

    $evidenceDirectory = Join-Path 'evidence/original-workflow/juice-shop-e2e/runs' (Get-Date -Format 'yyyyMMdd-HHmmssfff')
    python -B evidence/original-workflow/juice-shop-e2e/phase4-e2e-run.py --evidence-directory $evidenceDirectory

The runner creates a private Compose project with internal networks and no published ports, imports the saved hosted push image, runs ordinary read-only requests, exercises the gate and IDS controls from inside the detector container, then removes the project volumes.

1. **Show release identity.** Open hosted-image-import.json and runtime-attestation.json. The tested source is 5960fe0d01019b794858f9d5af58c1f95ecfbf79. Compare the hosted config digest with the local Engine/container image ID; inspect the config and rootfs match fields. The hosted release source is run 44443853604.
2. **Show real model behavior.** Open offline-fixture-scores.json and real-model-proxy.json. The events labeled offline_model contain the exact score objects, threshold flags, and classifications delivered to the gate. The saved fixtures all classify benign and produce HTTP 200. No model-driven block is claimed.
3. **Show negative evidence and finding transition.** Open wrong-image-verification.json and retest-negative-controls.json. The different image returned HTTP 200 but was rejected. PR-only, failed, stale, and wrong-revision evidence were rejected. Open gate-transition.json to see SQLi move to IDS while XSS remains gated. The adjacent sqli-gated and both-gated reports are controlled_lab policy demonstrations, not ML results.
4. **Show IDS operations.** Open incidents-created.json and incident-lifecycle.json. The controlled_lab SQLi alert was forwarded with HTTP 200 and its incident was acknowledged, investigated, documented, and closed. detector-outage.json records ordinary traffic on the storefront and retired IDS route, fail-closed behavior for the still-gated route, and only new unavailable health alerts. detector-recovery.json shows healthy status, restored scoring, and incident persistence.
5. **Show rollback and cleanup.** Open rollback.json, teardown.json, and docker-cleanup.json. Both gates return after the older image starts; controlled eligible routes block, benign routes pass, the Compose project has no remaining containers, networks, or volumes, and proof-only image tags were removed while the original local cache tag remained.

The reviewed final run is in runs/20261118-233317170/. Its command log is commands.jsonl and the machine-readable verdict is final-summary.json. The overall model-driven blocking result is UNVERIFIED because no approved inert fixture crossed threshold. Production latency and real-user false-alert rates were outside the accepted capstone scope.
