# Share the detector between the gate and IDS

The production gate and IDS will use the same trained ML traffic detector for selected attack patterns. In gate mode, detections go to a separate blocking mechanism; after a safe retest verifies the code fix with blocking disabled, the detector changes to alert-only IDS mode. This keeps detection consistent while giving blocking and alerting separate jobs.
