#!/usr/bin/env python3
"""Score only the frozen controlled DVWA SQLi benchmark through the router."""

import argparse
import hashlib
import json
import statistics
import time
from collections import Counter, defaultdict
from pathlib import Path

from sqli_router_runtime import FrozenSqliRouter


def sha_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def wilson(success: int, total: int) -> list[float] | None:
    if total == 0:
        return None
    z = 1.959963984540054
    p = success / total
    denom = 1 + z * z / total
    center = (p + z * z / (2 * total)) / denom
    margin = z * ((p * (1 - p) / total + z * z / (4 * total * total)) ** 0.5) / denom
    return [max(0.0, center - margin), min(1.0, center + margin)]


def metrics(rows: list[dict]) -> dict:
    positive = [row for row in rows if row["label"] == "sqli"]
    benign = [row for row in rows if row["label"] == "benign"]
    tp = sum(row["detected"] for row in positive)
    fp = sum(row["detected"] for row in benign)
    fn = len(positive) - tp
    tn = len(benign) - fp
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    fpr = fp / (fp + tn) if fp + tn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {
        "total": len(rows), "positives": len(positive), "benign": len(benign),
        "tp": tp, "fn": fn, "fp": fp, "tn": tn,
        "detections": tp, "misses": fn, "false_alerts": fp,
        "no_score_total": sum(row["no_score"] for row in rows),
        "no_score_positives": sum(row["no_score"] for row in positive),
        "accuracy": (tp + tn) / len(rows) if rows else 0.0,
        "precision": precision, "recall": recall, "f1": f1,
        "false_positive_rate": fpr,
        "recall_wilson_95": wilson(tp, len(positive)),
        "false_positive_rate_wilson_95": wilson(fp, len(benign)),
    }


def run(manifest_path: Path, freeze_path: Path, input_path: Path) -> dict:
    manifest_bytes = manifest_path.read_bytes()
    freeze_bytes = freeze_path.read_bytes()
    if sha_file(manifest_path) == "":
        raise ValueError("Benchmark manifest digest could not be computed")
    manifest = json.loads(manifest_bytes)
    freeze = json.loads(freeze_bytes)
    if (freeze.get("status") != "FROZEN_BEFORE_SCORING"
            or freeze.get("scoring_performed") is not False
            or freeze.get("data", {}).get("manifest_sha256") != sha_file(manifest_path)
            or freeze.get("data", {}).get("raw_fixture_sha256") != sha_file(input_path)
            or manifest.get("status") != "FROZEN_BEFORE_SCORING"
            or manifest.get("scoring_performed") is not False):
        raise ValueError("Final scoring freeze, manifest, or raw fixture integrity check failed")
    if len(manifest.get("rows", [])) != 220:
        raise ValueError("Frozen manifest does not contain the approved 220 row design")

    router = FrozenSqliRouter()
    raw_rows = json.loads(input_path.read_text(encoding="utf-8"))["rows"]
    if len(raw_rows) != 220:
        raise ValueError("Frozen offline fixture row count mismatch")
    expected_ids = [row["record_id"] for row in manifest["rows"]]
    if [row["record_id"] for row in raw_rows] != expected_ids:
        raise ValueError("Frozen fixture row ordering does not match its manifest")

    records = []
    latencies = []
    for row in raw_rows:
        start = time.perf_counter_ns()
        scored, metadata = router.score(
            row["input_profile"], row["method"], row["target"], row["body"], row["raw_input"])
        elapsed_ms = (time.perf_counter_ns() - start) / 1_000_000
        latencies.append(elapsed_ms)
        score = scored.get("scores", {}).get("sqli")
        detected = bool(scored.get("flags", {}).get("sqli", False))
        no_score = metadata.get("selected_model") is None or score is None
        records.append({
            "record_id": row["record_id"], "label": row["label"], "group": row["group"],
            "selected_model": metadata.get("selected_model"),
            "model_version": metadata.get("model_version"),
            "threshold": metadata.get("threshold"),
            "score": score, "input_available": metadata.get("input_available", False),
            "input_bytes": metadata.get("input_bytes", 0),
            "detected": detected, "no_score": no_score, "latency_ms": elapsed_ms,
        })

    overall = metrics(records)
    group_rows = defaultdict(list)
    for record in records:
        if record["label"] == "sqli":
            group_rows[record["group"]].append(record)
    groups = {group: {**metrics(rows), "recall": metrics(rows)["recall"],
                      "positive_group_size": len(rows),
                      "qualifies_for_group_gate": len(rows) >= freeze["acceptance"]["qualifying_group_minimum"]}
              for group, rows in sorted(group_rows.items())}
    group_gate = all(
        value["recall"] >= freeze["acceptance"]["minimum_recall_by_positive_group"]
        for value in groups.values() if value["qualifies_for_group_gate"])
    gates = {
        "detections_at_least_114_of_120": overall["tp"] >= freeze["acceptance"]["positive_detections_minimum"],
        "false_alerts_at_most_1_of_100": overall["fp"] <= freeze["acceptance"]["benign_false_alerts_maximum"],
        "all_qualifying_positive_groups_recall_at_least_80_percent": group_gate,
    }
    return {
        "verdict": "PASS_CONTROLLED_DVWA" if all(gates.values()) else "FAIL_CONTROLLED_DVWA",
        "independent_phase5_acceptance": "BLOCKED_NOT_CLAIMED",
        "manifest_sha256": sha_file(manifest_path),
        "freeze_sha256": hashlib.sha256(freeze_bytes).hexdigest(),
        "raw_fixture_sha256": sha_file(input_path),
        "model": {"version": "sqli-superviz26-char-superviz26-v1-dev",
                  "fingerprint": "b6a234a6bab4b2b10c99a1f814a91e92e014c594eec6a2d24bece5c497421804",
                  "sha256": "e8f8e610ae56f9d9169b1a8bff582ec9c22bf27738e0659408a3716839d76f76",
                  "threshold": 0.35786529154200997,
                  "router_sha256": "96153eb4570091d8ca8de05e0c721dc35770ecdd91ecafd6e16f9e2d895beac5",
                  "profile_overlay_sha256": "87fe9b402fac88a30fd598b6583b4ae002fbf3c2084eb490a5a575bb6ee28e2d"},
        "overall": overall,
        "groups": groups,
        "selected_model_counts": dict(sorted(Counter(row["selected_model"] or "none" for row in records).items())),
        "gates": gates,
        "latency_ms": {"median": statistics.median(latencies),
                       "p95": sorted(latencies)[max(0, int(0.95 * len(latencies)) - 1)],
                       "max": max(latencies)},
        "per_record_redacted_scores": records,
        "raw_values_logged": False,
        "labeled_rows_sent_to_app_or_proxy": False,
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--manifest", type=Path, default=Path("/staging/evidence/dvwa-benchmark-manifest.json"))
    parser.add_argument("--freeze", type=Path, default=Path("/staging/evidence/dvwa-final-freeze.json"))
    parser.add_argument("--input", type=Path, default=Path("/fixtures/dvwa-raw-fixture.json"))
    args = parser.parse_args()
    result = run(args.manifest, args.freeze, args.input)
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
