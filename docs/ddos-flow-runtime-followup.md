# DDoS monitor packaging follow-up

The first one-time synthetic evaluation remains preserved in `evidence/ddos-flow-blocking/frozen/`. Its model passed the controlled-lab score gates, but the first container start failed before readiness because the detector image omitted `input_profiles.py`, which `ids.py` imports eagerly. The preserved trace is `evidence/ddos-flow-blocking/monitor-start-failure.txt`.

The fix adds the IDS import dependencies to the image and checks the copy/ignore rules in the focused regression suite. It does not change the flow projection, feature set, model, threshold-selection procedure, rule, or score handler. Since the Docker packaging is included in the freeze manifest, a fresh external cohort with a new CSPRNG test seed is used for the post-fix final check. Train and validation are regenerated from the same fixed development seeds. The earlier final test is not read again or used to select a new threshold.

The post-fix test bundle and score are stored separately under `evidence/ddos-flow-blocking/frozen-attempt-02/`; the monitor compose file accepts `PURPLE_TEAM_DDOS_BUNDLE_DIR` so the demo can load that exact frozen bundle while preserving the first result.

All model-performance claims remain controlled synthetic lab evidence. A successful monitor run establishes only the frozen scorer and redacted alert path in this isolated recorder setup.
