# Step 3 — Fresh three-profile SQLi final readiness and freeze

**Step verdict: PASS for fresh-set curation and pre-score freeze. This is not an acceptance result.**

The B/A/B router and thresholds were frozen before new final records were scored. No model was trained. The previous failed final's 220 rows, exact values, and template groups are excluded. We selected new WAMM rows by public source class and source/template group, after the profile-specific preprocessing audit; raw values are not serialized.

| Profile | SQLi positives | Public normal controls | Synthetic benign controls | Positive family allocation |
|---|---:|---:|---:|---|
| Juice Shop query | 40 | 27 | 7 | time 34, union 6 |
| VAmPI path | 40 | 26 | 7 | time 33, union 7 |
| WordPress JSON title | 40 | 27 | 6 | time 33, union 7 |
| **Total** | **120** | **80** | **20** | **time 100, union 20** |

The final uses 120 distinct request-level WAMM SQLi examples, each assigned to one profile only, plus 80 distinct WAMM normal values and 20 newly authored benign controls. New synthetic controls are split across ordinary product, apostrophe, Unicode, technical, and long inputs; they are reported separately from public normal rows. Profile allocations and pattern groups are fixed in the hash-only manifest. Source-template groups are assigned to one profile only, with no more than ten positives per template group. Each profile has 40 positives and therefore qualifies for the 80% group gate; time (100) and union (20) are the predeclared positive families.

WAMM DS-Augmented-v2 is CC BY 4.0, pinned by archive SHA-256 `2631c31b8f4bdc389365274e6f22d9753534ef1e2eab52f3d1fd20c4f6bc65c9`. Its request-level labels were publisher-generated with regex/LLM consensus and stated expert review. This release's selected rows all map to one anonymized Host group; no named app can be identified. Values are projected to the three request shapes and do not prove app-specific outcomes. The 80 public normal controls share that limitation. Synthetic controls are benign by construction, not app-observed traffic.

Exact and source-template overlap with all prior final rows/groups was excluded. Exact and source-template overlap with the frozen Mendeley dev/cal profile split was excluded. Synthetic controls were checked against exact and template hashes from the public source and development/calibration set. The old model and Superviz full training lineages remain unavailable for row-level overlap; this is recorded as a limit rather than assumed clean. The prior final uses WAMM's same anonymized Host group; the new test is row/template-disjoint but not independently app-sourced.

## Freeze and reproduction

| Command/check | Expected | Actual | Evidence |
|---|---|---|---|
| `python -B evidence/original-workflow/ten-category-phase-5/phase5-sqli-controlled-benchmark-20261122/freeze_step3_profile_final.py` | Audit rights-pinned WAMM rows offline; exclude prior final/devcal exact and related groups; freeze 120/100 profile allocations and positive groups without model scoring. | PASS if counts, profile assignments, overlap and no-raw assertions hold; no final scores are opened by this command. | [Freezer](freeze_step3_profile_final.py), [manifest](step3-profile-final-manifest.json), [preopen attestation](step3-profile-final-preopen-attestation.json) |

The model score set is now frozen. The next command may score only the manifest rows using the frozen B/A/B route and exact input mappings. The original capstone holdouts and private split artifacts remain sealed.
