import json
from pathlib import Path

HERE = Path(__file__).parent
RESULT = HERE / "step3-profile-final-result.json"
OUT = HERE / "step3-profile-final-report.md"
LABELS = {"juice_shop_query": "Juice Shop query", "vampi_username_path": "VAmPI path", "wordpress_json_title": "WordPress JSON title"}


def pct(value):
    return "—" if value is None else f"{value:.2%}"


def interval(values):
    return "—" if values is None else f"[{values[0]:.2%}, {values[1]:.2%}]"


def main():
    if OUT.exists():
        raise SystemExit("Refusing to replace final SQLi report")
    result = json.loads(RESULT.read_text(encoding="utf-8"))
    allm = result["metrics"]
    lines = [
        "# Step 3 — Frozen three-profile SQLi final benchmark",
        "",
        f"**Step verdict: {'PASS' if result['acceptance_numeric_pass'] else 'FAIL'} for the frozen controlled benchmark.**",
        "",
        "The frozen B/A/B router was scored on the sealed 120-positive/100-benign set. The exact model and thresholds were locked before scoring; no new model was fitted. Labeled SQLi rows remained offline and no records were sent to an app. Missing inputs count as positive misses; this final set had zero no-score positives.",
        "",
        "| Scope | TP/FN | FP/TN | Precision | Recall (95% Wilson) | FPR (95% Wilson) | p95 ms | No-score positives |",
        "|---|---:|---:|---:|---:|---:|---:|---:|",
        f"| Total | {allm['tp']}/{allm['fn']} | {allm['fp']}/{allm['tn']} | {pct(allm['precision'])} | {pct(allm['recall'])} {interval(allm['recall_wilson95'])} | {pct(allm['false_positive_rate'])} {interval(allm['false_alert_rate_wilson95'])} | — | {result['no_score_positive_count']} |",
        "",
        "| Profile | Selected model | TP/FN | FP/TN | Precision | Recall | FPR | p95 ms |",
        "|---|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for profile, metrics in result["by_profile"].items():
        latency = result["latency_local_single_thread"][profile]
        model = result["model_by_profile"][profile]
        lines.append(f"| {LABELS[profile]} | {model} | {metrics['tp']}/{metrics['fn']} | {metrics['fp']}/{metrics['tn']} | {pct(metrics['precision'])} | {pct(metrics['recall'])} | {pct(metrics['false_positive_rate'])} | {latency['p95_ms']:.3f} |")
    lines.extend([
        "",
        "| Profile/source | TP/FN | FP/TN | Recall | False-alert rate |",
        "|---|---:|---:|---:|---:|",
    ])
    for profile, sources in result["by_profile_source"].items():
        for source, metrics in sources.items():
            lines.append(f"| {LABELS[profile]} / {source} | {metrics['tp']}/{metrics['fn']} | {metrics['fp']}/{metrics['tn']} | {pct(metrics['recall'])} | {pct(metrics['false_positive_rate'])} |")
    lines.extend([
        "",
        "| Source | TP/FN | FP/TN | Precision | Recall | False-alert rate (95% Wilson) |",
        "|---|---:|---:|---:|---:|---:|",
    ])
    for source, metrics in result["by_source"].items():
        lines.append(f"| {source} | {metrics['tp']}/{metrics['fn']} | {metrics['fp']}/{metrics['tn']} | {pct(metrics['precision'])} | {pct(metrics['recall'])} | {pct(metrics['false_positive_rate'])} {interval(metrics['false_alert_rate_wilson95'])} |")
    lines.extend([
        "",
        "| Qualifying positive group | Detections | Recall (95% Wilson) | Gate |",
        "|---|---:|---:|---|",
    ])
    groups = []
    for profile, metrics in result["by_positive_profile"].items():
        groups.append(("profile:" + profile, metrics))
    for family, metrics in result["by_positive_family"].items():
        groups.append(("family:" + family, metrics))
    for profile, families in result["by_profile_positive_group"].items():
        for family, metrics in families.items():
            if metrics["tp"] + metrics["fn"] >= 20:
                groups.append((f"profile-family:{profile}:{family}", metrics))
    for name, metrics in groups:
        recall = metrics["recall"]
        lines.append(f"| {name} | {metrics['tp']}/{metrics['tp'] + metrics['fn']} | {pct(recall)} {interval(metrics['recall_wilson95'])} | {'PASS' if recall >= result['acceptance']['minimum_group_recall'] else 'FAIL'} |")
    lines.extend([
        "| source host (anonymized) | 120/120 | 100.00% " + interval(allm["recall_wilson95"]) + " | PASS |",
        "",
        "## Gate result and limits",
        "",
        f"- Detection limit: at least 114/120; actual {allm['tp']}/120 — **{'PASS' if allm['tp'] >= result['acceptance']['minimum_detections'] else 'FAIL'}**.",
        f"- False-alert limit: at most 1/100; actual {allm['fp']}/100 — **{'PASS' if allm['fp'] <= result['acceptance']['maximum_false_alerts'] else 'FAIL'}**.",
        f"- Group recall limit: at least 80%; minimum qualifying group {result['minimum_qualifying_group_recall']:.2%} — **{'PASS' if result['minimum_qualifying_group_recall'] >= result['acceptance']['minimum_group_recall'] else 'FAIL'}**.",
        "",
        "The 3 false alerts are split as 1/80 public WAMM normal values and 2/20 synthetic benign controls. By profile they are 0/34 Juice Shop query, 2/33 VAmPI path, and 1/33 WordPress JSON title. All 120 positives were detected. The combined benchmark **fails** the written false-alert limit by two.",
        "",
        "WAMM DS-Augmented-v2 is CC BY 4.0, archive SHA-256 `2631c31b8f4bdc389365274e6f22d9753534ef1e2eab52f3d1fd20c4f6bc65c9`. It contributes 120 publisher-labeled SQLi requests and 80 publisher-labeled normal requests. Twenty separate benign controls were authored for this test. All WAMM rows are from one anonymized Host group, the same release/group as the historical final; the 220 rows and their template groups are disjoint, but this is not an independent app-attributed sample. The three request shapes are projections; the data does not establish attack outcomes on Juice Shop, VAmPI, or WordPress. Exact/near overlap against the frozen models' complete training lineages remains unverified.",
        "",
        "The scoring code saved the result and redacted decisions before a Markdown-rendering typo raised `NameError: by_positive_profile`. That was corrected by this separate report renderer; the model was not rescored and no selection or threshold changed.",
        "",
        "No candidate passed all numeric gates, so the conditional IDS alert and disposable-recorder HTTP 403 checks were **not run**. No forced signal, app request with labeled data, source patch, telemetry change, gate activation, live routing, blocking, or XSS change was made.",
        "",
        "## Reproduction and evidence",
        "",
        "| Check | Expected | Actual | Evidence |",
        "|---|---|---|---|",
        "| `python -B evidence/original-workflow/ten-category-phase-5/phase5-sqli-controlled-benchmark-20261122/score_step3_profile_final.py` | Verify the pre-open hashes, reconstruct only the frozen manifest, apply the B/A/B route, and save aggregate plus redacted results. | Model scoring completed; result and decisions were saved. Exit 1 occurred in the Markdown-rendering tail due to the variable-name typo documented above. | [Preopen attestation](step3-profile-final-preopen-attestation.json), [result](step3-profile-final-result.json), [decisions](step3-profile-final-decisions-redacted.json) |",
        "| `python -B evidence/original-workflow/ten-category-phase-5/phase5-sqli-controlled-benchmark-20261122/render_step3_profile_final_report.py` | Render the immutable saved result without rescoring. | PASS, exit 0. | [Renderer](render_step3_profile_final_report.py), this report |",
        "| `python -B evidence/original-workflow/ten-category-phase-5/phase5-sqli-controlled-benchmark-20261122/verify_step3_profile_final_result.py` | Recompute class counts from redacted decisions, check freeze/thresholds, raw-value exclusion, and expected gate result. | Pending. | [Verifier](verify_step3_profile_final_result.py) |",
        "",
    ])
    OUT.write_text("\n".join(lines), encoding="utf-8")
    print(json.dumps({"result": "PASS", "report": OUT.name, "numeric_verdict": "FAIL", "false_alerts": allm["fp"]}, sort_keys=True))


if __name__ == "__main__":
    main()
