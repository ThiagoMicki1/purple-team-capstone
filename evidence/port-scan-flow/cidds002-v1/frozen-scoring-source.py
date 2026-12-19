"""Offline CIDDS-002 scan-family flow study; raw rows never leave the local parser."""

import argparse
import csv
import hashlib
import hmac
import ipaddress
import json
import math
import secrets
import sys
import time
import warnings
import zipfile
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
from sklearn.exceptions import ConvergenceWarning
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from threadpoolctl import threadpool_limits

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(Path(__file__).resolve().parent))
from ddos_flow_benchmark import paired_disagreements, sha256_file, wilson_interval

PROTOCOL = "portscan-cidds002-flow-v1"
SOURCE_SHA256 = "514e02f95d58d7b541cce78ef880330a2a93e66b5f28477e5954a478379ed132"
WEEK1 = "CIDDS-002/traffic/week1.csv"
WEEK2 = "CIDDS-002/traffic/week2.csv"
FEATURES = (
    "flows_per_10s_window", "distinct_destination_count_capped_1024",
    "distinct_destination_ports_capped_1024", "tcp_fraction", "udp_fraction",
    "icmp_fraction", "syn_without_ack_fraction", "single_packet_fraction",
    "mean_duration_source_units", "bytes_per_packet",
)
RULE_INDEX = FEATURES.index("distinct_destination_ports_capped_1024")
BENIGN_BUDGET = 0.01
MODEL_VERSION = "pt-portscan-flow-logreg-cidds002-v1"
ROW_FIELDS = {"group_id", "scenario", "window_index", "label", "features"}


def digest(salt, value):
    return hmac.new(salt, value.encode("utf-8"), hashlib.sha256).hexdigest()


def write_json(path, value, exclusive=False):
    mode = "x" if exclusive else "w"
    with Path(path).open(mode, encoding="utf-8", newline="\n") as output:
        json.dump(value, output, indent=2, sort_keys=True, allow_nan=False)
        output.write("\n")


def parse_bucket(value):
    parsed = datetime.fromisoformat(value.strip())
    if parsed.tzinfo:
        parsed = parsed.astimezone(timezone.utc).replace(tzinfo=None)
    return int((parsed - datetime(1970, 1, 1)).total_seconds() // 10)


def numeric(value):
    parsed = float(value)
    if not math.isfinite(parsed) or parsed < 0:
        raise ValueError("invalid non-negative numeric flow field")
    return parsed


def new_accumulator(source, bucket, salt):
    return {
        "source_token": digest(salt, "source:" + source), "bucket": bucket,
        "flow_count": 0, "normal_count": 0, "scan_count": 0,
        "attack_groups": set(), "destinations": set(), "ports": set(),
        "tcp": 0, "udp": 0, "icmp": 0, "syn_without_ack": 0,
        "single_packet": 0, "packets": 0.0, "bytes": 0.0, "duration": 0.0,
    }


def features_from_accumulator(acc):
    count = acc["flow_count"]
    if count <= 0:
        raise ValueError("empty flow window")
    packets = acc["packets"]
    features = {
        "flows_per_10s_window": min(count, 1_000_000),
        "distinct_destination_count_capped_1024": min(len(acc["destinations"]), 1024),
        "distinct_destination_ports_capped_1024": min(len(acc["ports"]), 1024),
        "tcp_fraction": acc["tcp"] / count,
        "udp_fraction": acc["udp"] / count,
        "icmp_fraction": acc["icmp"] / count,
        "syn_without_ack_fraction": acc["syn_without_ack"] / count,
        "single_packet_fraction": acc["single_packet"] / count,
        "mean_duration_source_units": min(acc["duration"] / count, 60_000),
        "bytes_per_packet": min(acc["bytes"] / packets, 10_000_000) if packets else 0.0,
    }
    project(features)
    return features


def project(features):
    if not isinstance(features, dict) or set(features) != set(FEATURES):
        raise ValueError("feature schema mismatch")
    values = []
    for name in FEATURES:
        value = features[name]
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
            raise ValueError("feature is not finite numeric data")
        values.append(float(value))
    if any(value < 0 for value in values):
        raise ValueError("negative feature")
    if any(value > high for value, high in zip(values, (1_000_000, 1024, 1024, 1, 1, 1, 1, 1, 60_000, 10_000_000))):
        raise ValueError("feature exceeds frozen bounds")
    return np.asarray(values, dtype=np.float64)


def classify_window(acc):
    groups = acc["attack_groups"]
    if acc["scan_count"] and len(groups) == 1:
        return 1, next(iter(groups)), "scan"
    if acc["scan_count"] and len(groups) != 1:
        return None
    if acc["normal_count"]:
        return 0, None, "benign"
    return None


def aggregate_rows(rows, salt):
    """Build 10-second source windows using only in-memory raw identifiers."""
    windows = {}
    quality = Counter()
    for row in rows:
        quality["csv_rows"] += 1
        label = (row.get("label") or "").strip().casefold()
        attack_type = (row.get("attackType") or "").strip().casefold()
        is_scan = label == "attacker" and attack_type == "scan"
        is_normal = label == "normal"
        if not (is_scan or is_normal):
            quality["excluded_other_label_rows"] += 1
            continue
        source = (row.get("Src IP Addr") or "").strip()
        try:
            if not ipaddress.ip_address(source).is_private:
                quality["excluded_nonprivate_source_rows"] += 1
                continue
        except ValueError:
            quality["invalid_source_rows"] += 1
            continue
        attack_id = (row.get("attackID") or "").strip()
        if is_scan and attack_id in ("", "-", "--", "---"):
            quality["scan_rows_missing_attack_id"] += 1
            continue
        try:
            bucket = parse_bucket(row["Date first seen"])
            duration = numeric(row["Duration"])
            packets = numeric(row["Packets"])
            byte_count = numeric(row["Bytes"])
        except (KeyError, TypeError, ValueError, OverflowError):
            quality["invalid_required_rows"] += 1
            continue
        key = (source, bucket)
        acc = windows.get(key)
        if acc is None:
            acc = new_accumulator(source, bucket, salt)
            windows[key] = acc
        acc["flow_count"] += 1
        acc["normal_count"] += int(is_normal)
        acc["scan_count"] += int(is_scan)
        if is_scan:
            acc["attack_groups"].add(digest(salt, "episode:" + attack_id))
        destination = (row.get("Dst IP Addr") or "").strip()
        if destination and destination not in ("-", "--", "---"):
            acc["destinations"].add(digest(salt, "destination:" + destination))
        try:
            port = int((row.get("Dst Pt") or "").strip())
            if 0 <= port <= 65535:
                acc["ports"].add(digest(salt, "port:" + str(port)))
            else:
                quality["invalid_destination_port_rows"] += 1
        except (TypeError, ValueError):
            quality["invalid_destination_port_rows"] += 1
        protocol = (row.get("Proto") or "").strip().casefold()
        if protocol == "tcp":
            acc["tcp"] += 1
        elif protocol == "udp":
            acc["udp"] += 1
        elif protocol in ("icmp", "icmpv6"):
            acc["icmp"] += 1
        flags = (row.get("Flags") or "").strip().upper().replace(" ", "")
        if "S" in flags and "A" not in flags:
            acc["syn_without_ack"] += 1
        acc["single_packet"] += int(packets == 1)
        acc["packets"] += packets
        acc["bytes"] += byte_count
        acc["duration"] += duration

    labeled = []
    positive_source_hours = set()
    first_bucket = {}
    for (source, bucket), acc in windows.items():
        result = classify_window(acc)
        if result is None:
            quality["ambiguous_or_unlabeled_windows"] += 1
            continue
        label, group_id, scenario = result
        if label:
            hour_key = (acc["source_token"], bucket // 360)
            positive_source_hours.add(hour_key)
            first_bucket[group_id] = min(first_bucket.get(group_id, bucket), bucket)
        else:
            group_id = digest(salt, f"benign-hour:{acc['source_token']}:{bucket // 360}")
        labeled.append({"bucket": bucket, "source_hour": (acc["source_token"], bucket // 360),
                        "group_id": group_id, "scenario": scenario, "label": label,
                        "features": features_from_accumulator(acc)})

    examples = []
    for row in labeled:
        if row["label"] == 0 and row["source_hour"] in positive_source_hours:
            quality["benign_windows_purged_near_scan"] += 1
            continue
        examples.append({"group_id": row["group_id"], "scenario": row["scenario"],
                         "window_index": row["bucket"] - first_bucket[row["group_id"]]
                         if row["label"] else 0,
                         "label": row["label"], "features": row["features"]})
    quality["source_windows"] = len(windows)
    quality["labeled_windows"] = len(examples)
    quality["scan_episode_groups"] = len({r["group_id"] for r in examples if r["label"]})
    quality["benign_source_hour_groups"] = len({r["group_id"] for r in examples if not r["label"]})
    return examples, dict(quality)


def split_groups(groups, salt, train_ratio=0.70):
    ordered = sorted(set(groups), key=lambda group: digest(salt, "split:" + group))
    if len(ordered) < 2:
        raise ValueError("At least two independent groups are required for train/validation")
    count = min(len(ordered) - 1, max(1, int(len(ordered) * train_ratio)))
    return set(ordered[:count]), set(ordered[count:])


def write_partition(path, rows):
    with Path(path).open("x", encoding="utf-8", newline="\n") as output:
        for row in sorted(rows, key=lambda r: (r["group_id"], r["window_index"])):
            output.write(json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n")


def load_partition(path):
    rows = []
    with Path(path).open("r", encoding="utf-8") as source:
        for line_number, line in enumerate(source, 1):
            row = json.loads(line)
            if (not isinstance(row, dict) or set(row) != ROW_FIELDS
                    or not isinstance(row.get("group_id"), str)
                    or len(row["group_id"]) != 64
                    or row.get("scenario") not in ("scan", "benign")
                    or type(row.get("window_index")) is not int or row["window_index"] < 0
                    or type(row.get("label")) is not int or row["label"] not in (0, 1)):
                raise ValueError(f"invalid partition row {line_number}")
            if row["label"] != int(row["scenario"] == "scan"):
                raise ValueError(f"label/stratum mismatch at row {line_number}")
            project(row["features"])
            rows.append(row)
    if not rows:
        raise ValueError("partition is empty")
    groups = defaultdict(set)
    for row in rows:
        groups[row["group_id"]].add(row["label"])
    if any(len(labels) != 1 for labels in groups.values()):
        raise ValueError("group has inconsistent labels")
    X = np.vstack([project(row["features"]) for row in rows])
    return {"X": X, "y": np.asarray([row["label"] for row in rows], dtype=np.uint8),
            "groups": np.asarray([row["group_id"] for row in rows], dtype=object),
            "scenarios": np.asarray([row["scenario"] for row in rows], dtype=object),
            "window_index": np.asarray([row["window_index"] for row in rows], dtype=np.int64),
            "rows": rows}


def select_cutoff(y, scores, budget=BENIGN_BUDGET):
    y = np.asarray(y, dtype=np.uint8)
    scores = np.asarray(scores, dtype=np.float64)
    positives, negatives = int(np.sum(y)), int(np.sum(y == 0))
    if not positives or not negatives or len(y) != len(scores) or not np.all(np.isfinite(scores)):
        raise ValueError("validation needs finite scores and both labels")
    thresholds, inverse = np.unique(scores, return_inverse=True)
    tp_at = np.bincount(inverse, weights=y, minlength=len(thresholds))
    fp_at = np.bincount(inverse, weights=(1 - y), minlength=len(thresholds))
    tp = np.cumsum(tp_at[::-1])[::-1]
    fp = np.cumsum(fp_at[::-1])[::-1]
    recall = tp / positives
    fpr = fp / negatives
    precision = np.divide(tp, tp + fp, out=np.zeros_like(tp), where=(tp + fp) != 0)
    eligible = np.flatnonzero(fpr <= budget)
    candidates = [(float(recall[i]), float(precision[i]), float(thresholds[i]), int(fp[i]), int(tp[i]))
                  for i in eligible]
    no_alert_cutoff = float(np.nextafter(np.max(scores), np.inf))
    candidates.append((0.0, 0.0, no_alert_cutoff, 0, 0))
    best = max(candidates, key=lambda item: (item[0], item[1], item[2]))
    return {"cutoff": best[2], "validation_recall": best[0],
            "validation_precision": best[1], "validation_false_alerts": best[3],
            "validation_true_positives": best[4], "validation_benign_windows": negatives,
            "validation_fpr": best[3] / negatives, "budget": budget,
            "selected_on": "validation only"}


def metrics(data, predictions):
    y = np.asarray(data["y"], dtype=np.uint8)
    groups = np.asarray(data["groups"], dtype=object)
    scenarios = np.asarray(data["scenarios"], dtype=object)
    window_index = np.asarray(data["window_index"], dtype=np.int64)
    predictions = np.asarray(predictions, dtype=bool)
    tp = int(np.sum(predictions & (y == 1)))
    fp = int(np.sum(predictions & (y == 0)))
    fn = int(np.sum(~predictions & (y == 1)))
    tn = int(np.sum(~predictions & (y == 0)))
    state = {}
    for group, label, alert, index in zip(groups, y, predictions, window_index):
        group = str(group)
        entry = state.setdefault(group, {"label": int(label), "onset": None,
                                         "first_alert": None, "alerted": False})
        if entry["label"] != int(label):
            raise ValueError("one group contains both labels")
        if label:
            entry["onset"] = int(index) if entry["onset"] is None else min(entry["onset"], int(index))
            if alert:
                entry["first_alert"] = int(index) if entry["first_alert"] is None else min(entry["first_alert"], int(index))
        elif alert:
            entry["alerted"] = True
    positive = [entry for entry in state.values() if entry["label"]]
    benign = [entry for entry in state.values() if not entry["label"]]
    detected = sum(entry["first_alert"] is not None for entry in positive)
    alerted_benign = sum(entry["alerted"] for entry in benign)
    delays = [(entry["first_alert"] - entry["onset"] + 1) * 10
              for entry in positive if entry["first_alert"] is not None]
    positive_mask = y == 1
    benign_mask = y == 0
    by_scenario = {
        "scan": {
            "windows": int(np.sum(positive_mask)), "true_positives": tp,
            "window_recall": tp / int(np.sum(positive_mask)),
            "window_recall_95_wilson_ci": wilson_interval(tp, int(np.sum(positive_mask))),
            "episode_groups": len(positive), "groups_detected": detected,
            "episode_recall": detected / len(positive) if positive else None,
            "episode_recall_95_wilson_ci": wilson_interval(detected, len(positive)),
        },
        "benign": {
            "windows": int(np.sum(benign_mask)), "false_alerts": fp,
            "false_alert_rate_per_window": fp / int(np.sum(benign_mask)),
            "false_alert_rate_per_window_95_wilson_ci": wilson_interval(fp, int(np.sum(benign_mask))),
            "source_hour_groups": len(benign), "groups_alerted": alerted_benign,
            "false_alert_rate_per_source_hour_group": alerted_benign / len(benign) if benign else None,
            "false_alert_rate_per_source_hour_group_95_wilson_ci": wilson_interval(alerted_benign, len(benign)),
        },
    }
    return {
        "confusion": {"tp": tp, "fp": fp, "fn": fn, "tn": tn},
        "support": {"windows": len(y), "positive_windows": tp + fn,
                    "benign_windows": fp + tn, "positive_episode_groups": len(positive),
                    "benign_source_hour_groups": len(benign)},
        "precision": tp / (tp + fp) if tp + fp else 0.0,
        "precision_95_wilson_ci": wilson_interval(tp, tp + fp),
        "window_recall": tp / (tp + fn) if tp + fn else 0.0,
        "window_recall_95_wilson_ci": wilson_interval(tp, tp + fn),
        "false_alerts_per_benign_window": fp / (fp + tn) if fp + tn else None,
        "false_alerts_per_benign_window_95_wilson_ci": wilson_interval(fp, fp + tn),
        "positive_episode_recall": detected / len(positive) if positive else None,
        "positive_episode_recall_95_wilson_ci": wilson_interval(detected, len(positive)),
        "false_alerted_benign_groups": alerted_benign,
        "false_alerts_per_benign_group": alerted_benign / len(benign) if benign else None,
        "false_alerts_per_benign_group_95_wilson_ci": wilson_interval(alerted_benign, len(benign)),
        "time_to_first_alert_seconds": {
            "detected_episodes": len(delays), "missed_episodes": len(positive) - len(delays),
            "median": float(np.median(delays)) if delays else None,
            "p95": float(np.percentile(delays, 95)) if delays else None,
        },
        "per_scenario": by_scenario,
        "uncertainty": "Wilson 95% intervals; group support is small and all flows share one emulated source.",
    }


def fit_data(train_path, validation_path):
    train = load_partition(train_path)
    validation = load_partition(validation_path)
    if len(np.unique(train["y"])) != 2 or len(np.unique(validation["y"])) != 2:
        raise ValueError("train and validation must each contain both labels")
    if set(train["groups"]) & set(validation["groups"]):
        raise ValueError("group leakage between train and validation")
    return train, validation


def latency(model, row, rule_cutoff, repeats=1000):
    x = project(row["features"]).reshape(1, -1)
    model_ms, rule_ms = [], []
    with threadpool_limits(limits=1):
        for _ in range(300):
            model.predict_proba(x)
            _ = x[0, RULE_INDEX] >= rule_cutoff
        for _ in range(repeats):
            start = time.perf_counter_ns()
            model.predict_proba(x)
            model_ms.append((time.perf_counter_ns() - start) / 1_000_000)
            start = time.perf_counter_ns()
            _ = x[0, RULE_INDEX] >= rule_cutoff
            rule_ms.append((time.perf_counter_ns() - start) / 1_000_000)
    return {"scope": "warm in-process scorer; excludes flow-window acquisition",
            "warmup_calls": 300, "measured_calls": repeats,
            "model_p50_ms": float(np.percentile(model_ms, 50)),
            "model_p95_ms": float(np.percentile(model_ms, 95)),
            "fixed_rule_p50_ms": float(np.percentile(rule_ms, 50)),
            "fixed_rule_p95_ms": float(np.percentile(rule_ms, 95))}


def train_freeze(archive_path, stage_path, evidence_path):
    archive_path, stage_path, evidence_path = map(Path, (archive_path, stage_path, evidence_path))
    if (stage_path / "test-access-attempted.json").exists():
        raise RuntimeError("test access already attempted; refusing to fit or refreeze")
    if sha256_file(archive_path) != SOURCE_SHA256:
        raise ValueError("source archive digest changed")
    if evidence_path.exists():
        raise FileExistsError("refusing to overwrite port-scan evidence")
    evidence_path.mkdir(parents=True)
    train, validation = fit_data(stage_path / "train-inputs.jsonl", stage_path / "validation-inputs.jsonl")
    model = make_pipeline(StandardScaler(), LogisticRegression(
        C=1.0, class_weight="balanced", solver="liblinear", max_iter=1000,
        random_state=20261205))
    with warnings.catch_warnings(record=True) as caught, threadpool_limits(limits=1):
        warnings.simplefilter("always", ConvergenceWarning)
        model.fit(train["X"], train["y"])
    converged = not any(issubclass(item.category, ConvergenceWarning) for item in caught)
    model_scores = model.predict_proba(validation["X"])[:, 1]
    model_selection = select_cutoff(validation["y"], model_scores)
    rule_selection = select_cutoff(validation["y"], validation["X"][:, RULE_INDEX])
    model_prediction = model_scores >= model_selection["cutoff"]
    rule_prediction = validation["X"][:, RULE_INDEX] >= rule_selection["cutoff"]
    validation_summary = {
        "model": metrics(validation, model_prediction),
        "fixed_rule": metrics(validation, rule_prediction),
        "paired_disagreements": paired_disagreements(validation["y"], model_prediction, rule_prediction),
    }
    latency_summary = latency(model, validation["rows"][0], rule_selection["cutoff"])
    model_path = evidence_path / "model.joblib"
    joblib.dump(model, model_path, compress=3)
    config = {
        "protocol": PROTOCOL, "model_version": MODEL_VERSION, "feature_names": list(FEATURES),
        "window_seconds": 10, "preprocessing": "StandardScaler fitted on train only",
        "classifier": {"type": "LogisticRegression", "C": 1.0, "class_weight": "balanced",
                       "solver": "liblinear", "max_iter": 1000, "random_state": 20261205},
        "model_cutoff": model_selection["cutoff"], "model_cutoff_selection": model_selection,
        "fixed_rule": {"expression": "distinct_destination_ports_capped_1024 >= cutoff",
                        "cutoff": rule_selection["cutoff"], "selection": rule_selection},
        "benign_alert_budget": BENIGN_BUDGET, "validation_results": validation_summary,
        "latency": latency_summary,
    }
    config_path = evidence_path / "config.json"
    write_json(config_path, config, exclusive=True)
    with zipfile.ZipFile(archive_path) as source:
        info = source.getinfo(WEEK2)
    frozen = {
        "status": "frozen_before_test_read", "protocol": PROTOCOL,
        "protocol_sha256": sha256_file(ROOT / "docs/port-scan-flow-protocol-v1.md"),
        "source_archive_sha256": SOURCE_SHA256,
        "test_member_metadata": {"name": WEEK2, "uncompressed_bytes": info.file_size,
                                 "crc32": f"{info.CRC:08x}"},
        "train_sha256": sha256_file(stage_path / "train-inputs.jsonl"),
        "validation_sha256": sha256_file(stage_path / "validation-inputs.jsonl"),
        "feature_and_training_code_sha256": sha256_file(Path(__file__)),
        "model_sha256": sha256_file(model_path), "config_sha256": sha256_file(config_path),
        "train_scan_episode_groups": len(set(train["groups"][train["y"] == 1])),
        "validation_scan_episode_groups": len(set(validation["groups"][validation["y"] == 1])),
        "train_benign_groups": len(set(train["groups"][train["y"] == 0])),
        "validation_benign_groups": len(set(validation["groups"][validation["y"] == 0])),
        "converged": converged, "test_access_attempted": False,
        "dependencies": {"numpy": __import__("importlib.metadata", fromlist=["version"]).version("numpy"),
                         "scikit_learn": __import__("importlib.metadata", fromlist=["version"]).version("scikit-learn"),
                         "joblib": __import__("importlib.metadata", fromlist=["version"]).version("joblib")},
    }
    write_json(evidence_path / "validation-results.json", validation_summary, exclusive=True)
    write_json(evidence_path / "frozen.json", frozen, exclusive=True)
    print(json.dumps({"status": frozen["status"], "model_sha256": frozen["model_sha256"],
                      "config_sha256": frozen["config_sha256"],
                      "feature_code_sha256": frozen["feature_and_training_code_sha256"],
                      "train_scan_groups": frozen["train_scan_episode_groups"],
                      "validation_scan_groups": frozen["validation_scan_episode_groups"],
                      "validation_model_recall": validation_summary["model"]["positive_episode_recall"],
                      "validation_rule_recall": validation_summary["fixed_rule"]["positive_episode_recall"],
                      "test_access_attempted": False}, sort_keys=True))


def score_test(archive_path, stage_path, evidence_path):
    archive_path, stage_path, evidence_path = map(Path, (archive_path, stage_path, evidence_path))
    frozen_path = evidence_path / "frozen.json"
    config_path = evidence_path / "config.json"
    model_path = evidence_path / "model.joblib"
    frozen = json.loads(frozen_path.read_text(encoding="utf-8"))
    config = json.loads(config_path.read_text(encoding="utf-8"))
    if (frozen.get("status") != "frozen_before_test_read"
            or frozen.get("test_access_attempted") is not False
            or frozen.get("source_archive_sha256") != SOURCE_SHA256
            or sha256_file(archive_path) != SOURCE_SHA256
            or sha256_file(Path(__file__)) != frozen.get("feature_and_training_code_sha256")
            or sha256_file(config_path) != frozen.get("config_sha256")
            or sha256_file(model_path) != frozen.get("model_sha256")
            or config.get("protocol") != PROTOCOL):
        raise ValueError("frozen candidate verification failed before test access")
    marker = stage_path / "test-access-attempted.json"
    test_rows_path = stage_path / "test-inputs.jsonl"
    if marker.exists() or test_rows_path.exists() or (evidence_path / "final-results.json").exists():
        raise FileExistsError("refusing to open or score this holdout a second time")
    with zipfile.ZipFile(archive_path) as source:
        info = source.getinfo(WEEK2)
        expected = frozen["test_member_metadata"]
        if (info.filename != expected["name"] or info.file_size != expected["uncompressed_bytes"]
                or f"{info.CRC:08x}" != expected["crc32"]):
            raise ValueError("test member metadata does not match the frozen source")
    write_json(marker, {"status": "read_started", "protocol": PROTOCOL,
                        "frozen_sha256": sha256_file(frozen_path)}, exclusive=True)
    with zipfile.ZipFile(archive_path) as source:
        with source.open(WEEK2) as binary:
            reader = csv.DictReader(__import__("io").TextIOWrapper(binary, encoding="utf-8-sig", errors="strict", newline=""))
            examples, audit = aggregate_rows(reader, (stage_path / "split-salt.bin").read_bytes())
    if not examples:
        raise ValueError("test capture produced no eligible windows")
    write_partition(test_rows_path, examples)
    test = load_partition(test_rows_path)
    model = joblib.load(model_path)
    scores = model.predict_proba(test["X"])[:, 1]
    model_prediction = scores >= config["model_cutoff"]
    rule_scores = test["X"][:, RULE_INDEX]
    rule_prediction = rule_scores >= config["fixed_rule"]["cutoff"]
    model_metrics = metrics(test, model_prediction)
    rule_metrics = metrics(test, rule_prediction)
    latency_summary = latency(model, test["rows"][0], config["fixed_rule"]["cutoff"])
    gates = {
        "precision_at_least_95_percent": model_metrics["precision"] >= 0.95,
        "recall_at_least_70_percent": model_metrics["window_recall"] >= 0.70,
        "benign_window_false_alerts_at_most_1_percent": model_metrics["false_alerts_per_benign_window"] <= 0.01,
        "warm_p95_at_most_20ms": latency_summary["model_p95_ms"] <= 20.0,
    }
    results = {
        "protocol": PROTOCOL, "evidence_class": "public emulated-flow capture; offline",
        "test_member": WEEK2, "model_version": config["model_version"],
        "model_sha256": frozen["model_sha256"], "config_sha256": frozen["config_sha256"],
        "model_cutoff": config["model_cutoff"], "fixed_rule_cutoff": config["fixed_rule"]["cutoff"],
        "model": model_metrics, "fixed_rule": rule_metrics,
        "paired_disagreements": paired_disagreements(test["y"], model_prediction, rule_prediction),
        "warm_latency": latency_summary, "screening_gates": gates,
        "model_pass": all(gates.values()), "test_data_audit": audit,
        "test_feature_sha256": sha256_file(test_rows_path),
        "limitations": ["one emulated environment and scanner source",
                        "source scan-family labels do not support per-tool method scoring",
                        "offline capture evidence only; no IDS or gate integration"],
    }
    write_json(evidence_path / "test-data-audit.json", audit, exclusive=True)
    write_json(evidence_path / "final-results.json", results, exclusive=True)
    write_json(marker, {"status": "scored_once", "protocol": PROTOCOL,
                        "frozen_sha256": sha256_file(frozen_path),
                        "test_feature_sha256": results["test_feature_sha256"]})
    print(json.dumps({"status": "scored_once", "model_pass": results["model_pass"],
                      "model_recall": model_metrics["window_recall"],
                      "model_episode_recall": model_metrics["positive_episode_recall"],
                      "model_precision": model_metrics["precision"],
                      "model_false_alert_rate": model_metrics["false_alerts_per_benign_window"],
                      "rule_recall": rule_metrics["window_recall"],
                      "rule_episode_recall": rule_metrics["positive_episode_recall"],
                      "test_scan_groups": model_metrics["support"]["positive_episode_groups"],
                      "test_benign_groups": model_metrics["support"]["benign_episode_groups"]}, sort_keys=True))


def prepare_dev(archive_path, stage_path):
    archive_path, stage_path = Path(archive_path), Path(stage_path)
    if stage_path.exists():
        raise FileExistsError("refusing to overwrite an existing port-scan staging run")
    if sha256_file(archive_path) != SOURCE_SHA256:
        raise ValueError("source archive digest changed")
    stage_path.mkdir(parents=True)
    salt = secrets.token_bytes(32)
    (stage_path / "split-salt.bin").write_bytes(salt)
    with zipfile.ZipFile(archive_path) as source:
        info = source.getinfo(WEEK1)
        with source.open(info) as binary:
            reader = csv.DictReader(__import__("io").TextIOWrapper(binary, encoding="utf-8-sig", errors="strict", newline=""))
            examples, audit = aggregate_rows(reader, salt)
    positives = {r["group_id"] for r in examples if r["label"]}
    benign = {r["group_id"] for r in examples if not r["label"]}
    positive_train, positive_validation = split_groups(positives, salt)
    benign_train, benign_validation = split_groups(benign, salt)
    train = [r for r in examples if (r["group_id"] in (positive_train if r["label"] else benign_train))]
    validation = [r for r in examples if (r["group_id"] in (positive_validation if r["label"] else benign_validation))]
    if set(r["group_id"] for r in train) & set(r["group_id"] for r in validation):
        raise RuntimeError("development group split overlaps")
    write_partition(stage_path / "train-inputs.jsonl", train)
    write_partition(stage_path / "validation-inputs.jsonl", validation)
    report = {"protocol": PROTOCOL, "evidence_class": "public emulated-flow capture; offline",
              "source_archive_sha256": SOURCE_SHA256, "week1_member": WEEK1,
              "week1_uncompressed_bytes": info.file_size, "audit": audit,
              "train_scan_episode_groups": len(positive_train),
              "validation_scan_episode_groups": len(positive_validation),
              "train_benign_source_hour_groups": len(benign_train),
              "validation_benign_source_hour_groups": len(benign_validation),
              "cross_split_group_overlap": 0,
              "train_sha256": sha256_file(stage_path / "train-inputs.jsonl"),
              "validation_sha256": sha256_file(stage_path / "validation-inputs.jsonl"),
              "test_member_opened": False}
    write_json(stage_path / "development-audit.json", report, exclusive=True)
    print(json.dumps({"status": "development_prepared", **{k: report[k] for k in (
        "train_scan_episode_groups", "validation_scan_episode_groups",
        "train_benign_source_hour_groups", "validation_benign_source_hour_groups",
        "cross_split_group_overlap", "test_member_opened")},
        "development_audit": audit}, sort_keys=True))


def main():
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest="command", required=True)
    prepare = commands.add_parser("prepare-dev")
    prepare.add_argument("archive")
    prepare.add_argument("stage")
    freeze = commands.add_parser("train-freeze")
    freeze.add_argument("archive")
    freeze.add_argument("stage")
    freeze.add_argument("evidence")
    score = commands.add_parser("score-test")
    score.add_argument("archive")
    score.add_argument("stage")
    score.add_argument("evidence")
    args = parser.parse_args()
    if args.command == "prepare-dev":
        prepare_dev(args.archive, args.stage)
    elif args.command == "train-freeze":
        train_freeze(args.archive, args.stage, args.evidence)
    else:
        score_test(args.archive, args.stage, args.evidence)


if __name__ == "__main__":
    main()
