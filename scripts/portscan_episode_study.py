"""Offline, capture-separated DOROTHEA port-scan episode study."""

import argparse
import csv
import hashlib
import hmac
import ipaddress
import json
import math
import secrets
import shutil
import sys
import time
import warnings
from collections import Counter, defaultdict
from pathlib import Path

import joblib
import numpy as np
from scipy.stats import chi2
from sklearn.exceptions import ConvergenceWarning
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from threadpoolctl import threadpool_limits

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(Path(__file__).resolve().parent))
from ddos_flow_benchmark import paired_disagreements, sha256_file, wilson_interval
from portscan_flow_study import (
    FEATURES, RULE_INDEX, features_from_accumulator, new_accumulator, project, split_groups,
)

PROTOCOL = "portscan-dorothea-episode-v1"
MODEL_VERSION = "pt-portscan-flow-logreg-dorothea-v1"
D1_SHA256 = "469a31434b87b63f69ed702567390955c248602cbcc0ec95a272de48705fde95"
D1_MD5 = "0396cb42f15ef1cf397b31e5c91c5f1b"
D2_MD5 = "6c549b5b6d2b897adc984d62bbbc8a55"
D2_FILENAME = "netflow_without_sampling_50-50_test.csv"
D2_RECORD = "https://zenodo.org/records/4106738"
PIPELINE_PATH = ROOT / "scripts" / "portscan_flow_study.py"
PROTOCOL_PATH = ROOT / "docs" / "port-scan-episode-protocol-v1.md"
AUDIT_PATH = ROOT / "docs" / "port-scan-episode-data-audit.md"
WINDOW_SECONDS = 10
EPISODE_GAP_WINDOWS = 6
DEDUP_SILENCE_WINDOWS = 6
BENIGN_INCIDENT_BUDGET = 0.01
TEST_MIN_SCAN_EPISODES = 30
TEST_MIN_BENIGN_SOURCE_HOURS = 1000
FEATURE_BOUNDS = (1_000_000, 1024, 1024, 1, 1, 1, 1, 1, 60_000, 10_000_000)
REQUIRED_FIELDS = {
    "#:unix_secs", "sysuptime", "first", "last", "srcaddr", "dstaddr",
    "srcport", "dstport", "prot", "tcp_flags", "dpkts", "doctets", "Label",
}
ROW_FIELDS = {"source_id", "group_id", "scenario", "window_index", "label", "features"}


def digest(salt, value):
    return hmac.new(salt, value.encode("utf-8"), hashlib.sha256).hexdigest()


def write_json(path, value, exclusive=False):
    mode = "x" if exclusive else "w"
    with Path(path).open(mode, encoding="utf-8", newline="\n") as output:
        json.dump(value, output, indent=2, sort_keys=True, allow_nan=False)
        output.write("\n")


def md5_file(path):
    digestor = hashlib.md5()
    with Path(path).open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digestor.update(block)
    return digestor.hexdigest()


def flow_start_epoch(row):
    exporter_seconds = int(row["#:unix_secs"])
    system_uptime_ms = int(row["sysuptime"])
    first_packet_uptime_ms = int(row["first"])
    elapsed_ms = (system_uptime_ms - first_packet_uptime_ms) & 0xFFFFFFFF
    return exporter_seconds - elapsed_ms / 1000.0


def parse_flow(row):
    label = int((row.get("Label") or "").strip())
    if label not in (0, 1):
        raise ValueError("unknown label")
    source = ipaddress.ip_address((row.get("srcaddr") or "").strip())
    destination = ipaddress.ip_address((row.get("dstaddr") or "").strip())
    if source.version != 4 or destination.version != 4:
        raise ValueError("NetFlow v5 requires IPv4 addresses")
    source_port = int(row["srcport"])
    destination_port = int(row["dstport"])
    protocol = int(row["prot"])
    tcp_flags = int(row["tcp_flags"])
    packets = int(row["dpkts"])
    octets = int(row["doctets"])
    if not (0 <= source_port <= 65535 and 0 <= destination_port <= 65535):
        raise ValueError("invalid port")
    if not (0 <= protocol <= 255 and 0 <= tcp_flags <= 255 and packets > 0 and octets >= 0):
        raise ValueError("invalid numeric field")
    start = flow_start_epoch(row)
    duration = ((int(row["last"]) - int(row["first"])) & 0xFFFFFFFF) / 1000.0
    if not math.isfinite(start) or not math.isfinite(duration):
        raise ValueError("invalid time")
    return source.compressed, destination.compressed, destination_port, protocol, tcp_flags, packets, octets, duration, label, start


def aggregate_rows(rows, salt):
    windows = {}
    quality = Counter()
    for row in rows:
        quality["csv_rows"] += 1
        raw_label = (row.get("Label") or "").strip()
        if raw_label in ("0", "1"):
            quality[f"label_{raw_label}_rows"] += 1
        try:
            source, destination, port, protocol, flags, packets, octets, duration, label, start = parse_flow(row)
        except ValueError as exc:
            quality["unknown_label_rows" if str(exc) == "unknown label" else "invalid_required_rows"] += 1
            continue
        bucket = int(start // WINDOW_SECONDS)
        key = (source, bucket)
        acc = windows.get(key)
        if acc is None:
            acc = new_accumulator(source, bucket, salt)
            windows[key] = acc
        acc["flow_count"] += 1
        acc["normal_count"] += int(label == 0)
        acc["scan_count"] += int(label == 1)
        acc["destinations"].add(digest(salt, "destination:" + destination))
        acc["ports"].add(digest(salt, "port:" + str(port)))
        if protocol == 6:
            acc["tcp"] += 1
        elif protocol == 17:
            acc["udp"] += 1
        elif protocol in (1, 58):
            acc["icmp"] += 1
        acc["syn_without_ack"] += int(protocol == 6 and (flags & 0x02) and not (flags & 0x10))
        acc["single_packet"] += int(packets == 1)
        acc["packets"] += packets
        acc["bytes"] += octets
        acc["duration"] += duration

    if not windows:
        raise ValueError("capture produced no eligible source windows")
    scan_hours = {
        (acc["source_token"], bucket // 360)
        for (source, bucket), acc in windows.items() if acc["scan_count"]
    }
    global_first_bucket = min(bucket for _, bucket in windows)
    by_source = defaultdict(list)
    for source, bucket in windows:
        by_source[source].append(bucket)
    examples = []
    previous_source = None
    episode_start_bucket = None
    previous_scan_bucket = None
    for source in sorted(by_source, key=lambda value: digest(salt, "source:" + value)):
        source_id = digest(salt, "source:" + source)
        if source != previous_source:
            episode_start_bucket = None
            previous_scan_bucket = None
            previous_source = source
        for bucket in sorted(by_source[source]):
            acc = windows[(source, bucket)]
            is_scan = acc["scan_count"] > 0
            hour = bucket // 360
            if is_scan:
                if previous_scan_bucket is None or bucket - previous_scan_bucket > EPISODE_GAP_WINDOWS:
                    episode_start_bucket = bucket
                previous_scan_bucket = bucket
                group_id = digest(salt, f"episode:{source_id}:{episode_start_bucket}")
                scenario = "scan"
            else:
                if (source_id, hour) in scan_hours:
                    quality["benign_windows_purged_scan_source_hour"] += 1
                    continue
                group_id = digest(salt, f"benign-hour:{source_id}:{hour}")
                scenario = "benign"
            features = features_from_accumulator(acc)
            examples.append({
                "source_id": source_id, "group_id": group_id, "scenario": scenario,
                "window_index": bucket - global_first_bucket,
                "label": int(is_scan), "features": features,
            })
    examples.sort(key=lambda row: (row["source_id"], row["window_index"]))
    quality["source_windows"] = len(windows)
    quality["eligible_windows"] = len(examples)
    quality["scan_episode_groups"] = len({r["group_id"] for r in examples if r["label"]})
    quality["scan_source_groups"] = len({r["source_id"] for r in examples if r["label"]})
    quality["benign_source_hour_groups"] = len({r["group_id"] for r in examples if not r["label"]})
    quality["scan_windows"] = sum(r["label"] for r in examples)
    quality["benign_windows"] = sum(not r["label"] for r in examples)
    quality["source_ids"] = {r["source_id"] for r in examples}
    return examples, dict(quality)


def write_partition(path, rows):
    with Path(path).open("x", encoding="utf-8", newline="\n") as output:
        for row in rows:
            output.write(json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n")


def load_partition(path):
    rows = []
    with Path(path).open("r", encoding="utf-8") as source:
        for line_number, line in enumerate(source, 1):
            row = json.loads(line)
            if (not isinstance(row, dict) or set(row) != ROW_FIELDS
                    or len(row.get("source_id", "")) != 64 or len(row.get("group_id", "")) != 64
                    or row.get("scenario") not in ("scan", "benign")
                    or type(row.get("window_index")) is not int or row["window_index"] < 0
                    or type(row.get("label")) is not int or row["label"] not in (0, 1)
                    or row["label"] != int(row["scenario"] == "scan")):
                raise ValueError(f"invalid derived row {line_number}")
            project(row["features"])
            rows.append(row)
    if not rows:
        raise ValueError("partition is empty")
    group_labels = defaultdict(set)
    for row in rows:
        group_labels[row["group_id"]].add(row["label"])
    if any(len(labels) != 1 for labels in group_labels.values()):
        raise ValueError("group contains conflicting labels")
    x = np.vstack([project(row["features"]) for row in rows])
    return {
        "X": x,
        "y": np.asarray([row["label"] for row in rows], dtype=np.uint8),
        "groups": np.asarray([row["group_id"] for row in rows], dtype=object),
        "source_ids": np.asarray([row["source_id"] for row in rows], dtype=object),
        "scenarios": np.asarray([row["scenario"] for row in rows], dtype=object),
        "window_index": np.asarray([row["window_index"] for row in rows], dtype=np.int64),
        "rows": rows,
    }


def prepare_dev(d1_path, stage_path):
    d1_path, stage_path = Path(d1_path), Path(stage_path)
    if stage_path.exists():
        raise FileExistsError("refusing to overwrite the development stage")
    if sha256_file(d1_path) != D1_SHA256 or md5_file(d1_path) != D1_MD5:
        raise ValueError("D1 source digest differs from the audited Zenodo v1 file")
    stage_path.mkdir(parents=True)
    salt = secrets.token_bytes(32)
    (stage_path / "split-salt.bin").write_bytes(salt)
    with d1_path.open("r", newline="", encoding="utf-8-sig") as source:
        reader = csv.DictReader(source)
        if not reader.fieldnames or not REQUIRED_FIELDS.issubset(reader.fieldnames):
            raise ValueError("D1 schema lacks required NetFlow v5 fields")
        examples, quality = aggregate_rows(reader, salt)
    sources = quality.pop("source_ids")
    train_sources, validation_sources = split_groups(sources, salt, train_ratio=0.70)
    if train_sources & validation_sources or train_sources | validation_sources != sources:
        raise ValueError("source group split is not disjoint and exhaustive")
    train_rows = [r for r in examples if r["source_id"] in train_sources]
    validation_rows = [r for r in examples if r["source_id"] in validation_sources]
    if len({r["source_id"] for r in train_rows} & {r["source_id"] for r in validation_rows}):
        raise ValueError("source host crossed train and validation")
    write_partition(stage_path / "train-inputs.jsonl", train_rows)
    write_partition(stage_path / "validation-inputs.jsonl", validation_rows)
    write_json(stage_path / "data-audit.json", {
        "source": "DOROTHEA D1; public NetFlow v5; offline",
        "source_sha256": sha256_file(d1_path),
        "source_md5": md5_file(d1_path),
        "protocol": PROTOCOL,
        "quality": quality,
        "train": {
            "rows": len(train_rows), "scan_episodes": len({r["group_id"] for r in train_rows if r["label"]}),
            "benign_source_hours": len({r["group_id"] for r in train_rows if not r["label"]}),
            "sources": len(train_sources),
            "sha256": sha256_file(stage_path / "train-inputs.jsonl"),
        },
        "validation": {
            "rows": len(validation_rows), "scan_episodes": len({r["group_id"] for r in validation_rows if r["label"]}),
            "benign_source_hours": len({r["group_id"] for r in validation_rows if not r["label"]}),
            "sources": len(validation_sources),
            "sha256": sha256_file(stage_path / "validation-inputs.jsonl"),
        },
        "source_overlap": 0,
        "test_member_read": False,
        "raw_identifiers_persisted": False,
    }, exclusive=True)
    print(json.dumps({"status": "development_prepared", "train_sources": len(train_sources),
                      "validation_sources": len(validation_sources),
                      "train_scan_episodes": len({r["group_id"] for r in train_rows if r["label"]}),
                      "validation_scan_episodes": len({r["group_id"] for r in validation_rows if r["label"]}),
                      "test_member_read": False}, sort_keys=True))


def incident_decisions(data, predictions):
    emitted = np.zeros(len(predictions), dtype=bool)
    last_decision = {}
    for i, (row, predicted) in enumerate(zip(data["rows"], predictions)):
        if not predicted:
            continue
        source_id = row["source_id"]
        index = row["window_index"]
        if source_id not in last_decision or index - last_decision[source_id] > DEDUP_SILENCE_WINDOWS:
            emitted[i] = True
        last_decision[source_id] = index
    return emitted


def poisson_rate_interval(event_count, group_count):
    if group_count <= 0:
        return [None, None]
    lower = 0.0 if event_count == 0 else float(chi2.ppf(0.025, 2 * event_count) / (2 * group_count))
    upper = float(chi2.ppf(0.975, 2 * (event_count + 1)) / (2 * group_count))
    return [lower, upper]


def metrics(data, predictions):
    y = data["y"]
    predictions = np.asarray(predictions, dtype=bool)
    emitted = incident_decisions(data, predictions)
    tp = int(np.sum(predictions & (y == 1)))
    fp = int(np.sum(predictions & (y == 0)))
    fn = int(np.sum(~predictions & (y == 1)))
    tn = int(np.sum(~predictions & (y == 0)))
    episode_onset = {}
    episode_alert = {}
    benign_incidents = Counter()
    for row, is_incident in zip(data["rows"], emitted):
        group = row["group_id"]
        if row["label"]:
            episode_onset[group] = min(episode_onset.get(group, row["window_index"]), row["window_index"])
            if is_incident:
                episode_alert[group] = min(episode_alert.get(group, row["window_index"]), row["window_index"])
        elif is_incident:
            benign_incidents[group] += 1
    delays = {
        group: max(0, (alert_index - episode_onset[group] + 1) * WINDOW_SECONDS)
        for group, alert_index in episode_alert.items()
    }
    positive_groups = len(episode_onset)
    benign_groups = len({row["group_id"] for row in data["rows"] if not row["label"]})
    detected = len(delays)
    on_time = sum(delay <= 60 for delay in delays.values())
    false_incidents = sum(benign_incidents.values())
    false_groups = sum(count > 0 for count in benign_incidents.values())
    positives = int(np.sum(y == 1))
    negatives = int(np.sum(y == 0))
    result = {
        "confusion": {"tp": tp, "fp": fp, "fn": fn, "tn": tn},
        "support": {"windows": len(y), "scan_windows": positives, "benign_windows": negatives,
                    "scan_episodes": positive_groups, "benign_source_hour_groups": benign_groups},
        "window_precision": tp / (tp + fp) if tp + fp else 0.0,
        "window_precision_95_wilson_ci": wilson_interval(tp, tp + fp),
        "window_recall": tp / positives if positives else 0.0,
        "window_recall_95_wilson_ci": wilson_interval(tp, positives),
        "false_alerts_per_benign_window": fp / negatives if negatives else None,
        "false_alerts_per_benign_window_95_wilson_ci": wilson_interval(fp, negatives),
        "episode_recall": detected / positive_groups if positive_groups else None,
        "episode_recall_95_wilson_ci": wilson_interval(detected, positive_groups),
        "on_time_episode_recall_at_60s": on_time / positive_groups if positive_groups else None,
        "on_time_episode_recall_95_wilson_ci": wilson_interval(on_time, positive_groups),
        "episodes_detected": detected,
        "episodes_on_time": on_time,
        "time_to_first_incident_seconds": {
            "detected_episodes": detected, "missed_episodes": positive_groups - detected,
            "median": float(np.median(list(delays.values()))) if delays else None,
            "p95": float(np.percentile(list(delays.values()), 95)) if delays else None,
            "on_time_limit_seconds": 60,
        },
        "false_incidents": false_incidents,
        "false_incidents_per_benign_source_hour": false_incidents / benign_groups if benign_groups else None,
        "false_incidents_per_benign_source_hour_95_poisson_ci": poisson_rate_interval(false_incidents, benign_groups),
        "benign_source_hour_groups_alerted": false_groups,
        "benign_source_hour_groups_alerted_95_wilson_ci": wilson_interval(false_groups, benign_groups),
        "dedup_suppressed_decisions": int(np.sum(predictions) - int(np.sum(emitted))),
        "per_scenario": {
            "scan": {"windows": positives, "episodes": positive_groups, "episodes_detected": detected,
                     "on_time_episodes": on_time},
            "benign": {"windows": negatives, "source_hour_groups": benign_groups,
                       "false_incidents": false_incidents, "groups_alerted": false_groups},
        },
        "uncertainty": "Wilson 95% intervals for recall and group-alert probability; exact Poisson 95% interval for incident rate.",
        "_detected_episode_ids": set(delays),
        "_on_time_episode_ids": {group for group, delay in delays.items() if delay <= 60},
    }
    return result


def cutoff_candidates(scores):
    values = np.asarray(scores, dtype=np.float64)
    quantiles = np.quantile(values, np.linspace(0.0, 1.0, 201))
    return sorted(set(float(v) for v in quantiles) | {float(np.nextafter(np.max(values), np.inf))})


def select_incident_cutoff(data, scores):
    best = None
    for cutoff in cutoff_candidates(scores):
        evaluation = metrics(data, scores >= cutoff)
        if evaluation["false_incidents_per_benign_source_hour"] > BENIGN_INCIDENT_BUDGET:
            continue
        delay_p95 = evaluation["time_to_first_incident_seconds"]["p95"]
        key = (
            evaluation["on_time_episode_recall_at_60s"] or 0.0,
            evaluation["episode_recall"] or 0.0,
            evaluation["window_precision"],
            -(delay_p95 if delay_p95 is not None else math.inf),
            cutoff,
        )
        if best is None or key > best[0]:
            best = (key, cutoff, evaluation)
    if best is None:
        raise ValueError("validation had no cutoff within the benign incident budget")
    return {"cutoff": best[1], "selected_on": "validation only; 201 score quantiles plus no-alert point",
            "false_incident_budget_per_benign_source_hour": BENIGN_INCIDENT_BUDGET,
            "validation_false_incident_rate": best[2]["false_incidents_per_benign_source_hour"]}, best[2]


def public_metrics(value):
    return {key: item for key, item in value.items() if not key.startswith("_")}


def latency(model, row, rule_cutoff, repeats=1000):
    x = project(row["features"]).reshape(1, -1)
    model_times, rule_times = [], []
    with threadpool_limits(limits=1):
        for _ in range(300):
            model.predict_proba(x)
            _ = x[0, RULE_INDEX] >= rule_cutoff
        for _ in range(repeats):
            started = time.perf_counter_ns()
            model.predict_proba(x)
            model_times.append((time.perf_counter_ns() - started) / 1_000_000)
            started = time.perf_counter_ns()
            _ = x[0, RULE_INDEX] >= rule_cutoff
            rule_times.append((time.perf_counter_ns() - started) / 1_000_000)
    return {
        "scope": "warm in-process scorer; excludes flow collection and window formation",
        "warmup_calls": 300, "measured_calls": repeats,
        "model_p50_ms": float(np.percentile(model_times, 50)),
        "model_p95_ms": float(np.percentile(model_times, 95)),
        "fixed_rule_p50_ms": float(np.percentile(rule_times, 50)),
        "fixed_rule_p95_ms": float(np.percentile(rule_times, 95)),
    }


def load_train_validation(stage_path):
    train = load_partition(Path(stage_path) / "train-inputs.jsonl")
    validation = load_partition(Path(stage_path) / "validation-inputs.jsonl")
    if len(np.unique(train["y"])) != 2 or len(np.unique(validation["y"])) != 2:
        raise ValueError("train and validation each require both classes")
    if set(train["groups"]) & set(validation["groups"]):
        raise ValueError("episode or benign group leakage across partitions")
    if set(train["source_ids"]) & set(validation["source_ids"]):
        raise ValueError("source-host leakage across partitions")
    return train, validation


def train_freeze(stage_path, evidence_path):
    stage_path, evidence_path = Path(stage_path), Path(evidence_path)
    if (stage_path / "test-access-attempted.json").exists():
        raise RuntimeError("test access already attempted; refusing to fit or refreeze")
    if evidence_path.exists():
        raise FileExistsError("refusing to overwrite frozen episode evidence")
    audit = json.loads((stage_path / "data-audit.json").read_text(encoding="utf-8"))
    if audit["source_sha256"] != D1_SHA256 or audit["test_member_read"] is not False:
        raise ValueError("D1 audit provenance check failed")
    train, validation = load_train_validation(stage_path)
    evidence_path.mkdir(parents=True)
    model = make_pipeline(StandardScaler(), LogisticRegression(
        C=1.0, class_weight="balanced", solver="liblinear", max_iter=1000, random_state=20261205))
    with warnings.catch_warnings(record=True) as caught, threadpool_limits(limits=1):
        warnings.simplefilter("always", ConvergenceWarning)
        model.fit(train["X"], train["y"])
    converged = not any(issubclass(item.category, ConvergenceWarning) for item in caught)
    model_scores = model.predict_proba(validation["X"])[:, 1]
    model_selection, model_validation = select_incident_cutoff(validation, model_scores)
    rule_scores = validation["X"][:, RULE_INDEX]
    rule_selection, rule_validation = select_incident_cutoff(validation, rule_scores)
    model_prediction = model_scores >= model_selection["cutoff"]
    rule_prediction = rule_scores >= rule_selection["cutoff"]
    validation_results = {
        "model": public_metrics(model_validation),
        "fixed_rule": public_metrics(rule_validation),
        "paired_window_disagreements": paired_disagreements(validation["y"], model_prediction, rule_prediction),
        "candidate_grid": "201 equally spaced score quantiles plus no-alert point, unique values only",
    }
    evaluation_sets = {
        "model": model_validation["_detected_episode_ids"],
        "fixed_rule": rule_validation["_detected_episode_ids"],
    }
    all_episodes = set(validation["groups"][validation["y"] == 1])
    model_detected, rule_detected = evaluation_sets["model"], evaluation_sets["fixed_rule"]
    validation_results["episode_disagreements"] = {
        "support": len(all_episodes),
        "model_only": len(model_detected - rule_detected),
        "rule_only": len(rule_detected - model_detected),
        "both": len(model_detected & rule_detected),
        "neither": len(all_episodes - model_detected - rule_detected),
    }
    model_path = evidence_path / "model.joblib"
    joblib.dump(model, model_path, compress=3)
    latency_summary = latency(model, validation["rows"][0], rule_selection["cutoff"])
    config = {
        "protocol": PROTOCOL, "model_version": MODEL_VERSION, "feature_names": list(FEATURES),
        "window_seconds": WINDOW_SECONDS,
        "episode_gap_seconds": EPISODE_GAP_WINDOWS * WINDOW_SECONDS,
        "dedup_silence_seconds": DEDUP_SILENCE_WINDOWS * WINDOW_SECONDS,
        "preprocessing": "StandardScaler fitted on D1 train source groups only",
        "classifier": {"type": "LogisticRegression", "C": 1.0, "class_weight": "balanced",
                       "solver": "liblinear", "max_iter": 1000, "random_state": 20261205},
        "model_cutoff": model_selection["cutoff"], "model_cutoff_selection": model_selection,
        "fixed_rule": {"expression": "distinct_destination_ports_capped_1024 >= cutoff",
                       "cutoff": rule_selection["cutoff"], "selection": rule_selection},
        "false_incident_budget_per_benign_source_hour": BENIGN_INCIDENT_BUDGET,
        "latency": latency_summary,
    }
    model_file = model_path
    config_file = evidence_path / "config.json"
    write_json(config_file, config, exclusive=True)
    script_sha = sha256_file(Path(__file__))
    frozen = {
        "status": "frozen_before_D2_read",
        "protocol": PROTOCOL,
        "protocol_sha256": sha256_file(PROTOCOL_PATH),
        "audit_sha256": sha256_file(AUDIT_PATH),
        "D1_file_sha256": D1_SHA256,
        "D1_train_sha256": sha256_file(stage_path / "train-inputs.jsonl"),
        "D1_validation_sha256": sha256_file(stage_path / "validation-inputs.jsonl"),
        "feature_training_scoring_code_sha256": script_sha,
        "reused_flow_pipeline_sha256": sha256_file(PIPELINE_PATH),
        "model_sha256": sha256_file(model_file),
        "config_sha256": sha256_file(config_file),
        "model_cutoff": config["model_cutoff"],
        "fixed_rule_cutoff": config["fixed_rule"]["cutoff"],
        "D2_official_identity": {"record": D2_RECORD, "file": D2_FILENAME, "version": "v1",
                                 "official_md5": D2_MD5},
        "train_source_groups": len(set(train["source_ids"])),
        "validation_source_groups": len(set(validation["source_ids"])),
        "train_scan_episodes": len(set(train["groups"][train["y"] == 1])),
        "validation_scan_episodes": len(set(validation["groups"][validation["y"] == 1])),
        "train_validation_source_overlap": 0,
        "converged": converged,
        "D2_rows_read": False,
        "protected_holdouts_read": False,
        "dependencies": {
            "numpy": __import__("importlib.metadata", fromlist=["version"]).version("numpy"),
            "scikit_learn": __import__("importlib.metadata", fromlist=["version"]).version("scikit-learn"),
            "joblib": __import__("importlib.metadata", fromlist=["version"]).version("joblib"),
            "scipy": __import__("importlib.metadata", fromlist=["version"]).version("scipy"),
        },
    }
    write_json(evidence_path / "validation-results.json", validation_results, exclusive=True)
    write_json(evidence_path / "frozen.json", frozen, exclusive=True)
    snapshot = evidence_path / "frozen-scoring-source.py"
    shutil.copyfile(Path(__file__), snapshot)
    if sha256_file(snapshot) != script_sha:
        raise RuntimeError("frozen scoring-source snapshot hash mismatch")
    pretest = {
        "status": "passed",
        "frozen_record_sha256": sha256_file(evidence_path / "frozen.json"),
        "protocol_sha256_matches": sha256_file(PROTOCOL_PATH) == frozen["protocol_sha256"],
        "code_sha256_matches": sha256_file(Path(__file__)) == frozen["feature_training_scoring_code_sha256"],
        "pipeline_sha256_matches": sha256_file(PIPELINE_PATH) == frozen["reused_flow_pipeline_sha256"],
        "model_sha256_matches": sha256_file(model_file) == frozen["model_sha256"],
        "config_sha256_matches": sha256_file(config_file) == frozen["config_sha256"],
        "scoring_source_snapshot_matches": sha256_file(snapshot) == frozen["feature_training_scoring_code_sha256"],
        "D2_rows_read": False,
        "D2_member_or_file_downloaded": False,
        "protected_holdouts_read": False,
    }
    positive_checks = (
        "protocol_sha256_matches", "code_sha256_matches", "pipeline_sha256_matches",
        "model_sha256_matches", "config_sha256_matches", "scoring_source_snapshot_matches",
    )
    if (not all(pretest[key] is True for key in positive_checks)
            or pretest["D2_rows_read"] is not False
            or pretest["D2_member_or_file_downloaded"] is not False
            or pretest["protected_holdouts_read"] is not False):
        raise RuntimeError("pretest freeze verification failed")
    write_json(evidence_path / "pretest-verification.json", pretest, exclusive=True)
    print(json.dumps({"status": frozen["status"], "model_sha256": frozen["model_sha256"],
                      "config_sha256": frozen["config_sha256"],
                      "model_cutoff": frozen["model_cutoff"],
                      "fixed_rule_cutoff": frozen["fixed_rule_cutoff"],
                      "validation_model_on_time_recall": model_validation["on_time_episode_recall_at_60s"],
                      "validation_rule_on_time_recall": rule_validation["on_time_episode_recall_at_60s"],
                      "D2_rows_read": False}, sort_keys=True))


def score_test(d2_path, stage_path, evidence_path):
    d2_path, stage_path, evidence_path = Path(d2_path), Path(stage_path), Path(evidence_path)
    frozen_path = evidence_path / "frozen.json"
    config_path = evidence_path / "config.json"
    model_path = evidence_path / "model.joblib"
    frozen = json.loads(frozen_path.read_text(encoding="utf-8"))
    config = json.loads(config_path.read_text(encoding="utf-8"))
    if (frozen.get("status") != "frozen_before_D2_read"
            or frozen.get("D2_rows_read") is not False
            or frozen.get("feature_training_scoring_code_sha256") != sha256_file(Path(__file__))
            or frozen.get("reused_flow_pipeline_sha256") != sha256_file(PIPELINE_PATH)
            or frozen.get("protocol_sha256") != sha256_file(PROTOCOL_PATH)
            or frozen.get("model_sha256") != sha256_file(model_path)
            or frozen.get("config_sha256") != sha256_file(config_path)
            or frozen.get("D1_file_sha256") != D1_SHA256
            or config.get("protocol") != PROTOCOL):
        raise ValueError("frozen candidate verification failed before D2 access")
    marker = stage_path / "test-access-attempted.json"
    test_inputs = stage_path / "test-inputs.jsonl"
    if marker.exists() or test_inputs.exists() or (evidence_path / "final-results.json").exists():
        raise FileExistsError("D2 was already accessed; refusing any rescore")
    if md5_file(d2_path) != D2_MD5:
        raise ValueError("D2 file does not match official Zenodo v1 MD5")
    d2_sha256 = sha256_file(d2_path)
    write_json(marker, {"status": "read_started", "protocol": PROTOCOL,
                        "file_sha256": d2_sha256, "file_md5": D2_MD5,
                        "frozen_sha256": sha256_file(frozen_path)}, exclusive=True)
    with d2_path.open("r", newline="", encoding="utf-8-sig") as source:
        reader = csv.DictReader(source)
        if not reader.fieldnames or not REQUIRED_FIELDS.issubset(reader.fieldnames):
            raise ValueError("D2 schema differs from the frozen required-field contract")
        examples, quality = aggregate_rows(reader, (stage_path / "split-salt.bin").read_bytes())
    test_inputs.parent.mkdir(parents=True, exist_ok=True)
    write_partition(test_inputs, examples)
    test = load_partition(test_inputs)
    train, validation = load_train_validation(stage_path)
    dev_sources = set(train["source_ids"]) | set(validation["source_ids"])
    test_sources = set(test["source_ids"])
    source_overlap = len(dev_sources & test_sources)
    model = joblib.load(model_path)
    with threadpool_limits(limits=1):
        model_scores = model.predict_proba(test["X"])[:, 1]
    model_prediction = model_scores >= config["model_cutoff"]
    rule_scores = test["X"][:, RULE_INDEX]
    rule_prediction = rule_scores >= config["fixed_rule"]["cutoff"]
    model_metrics = metrics(test, model_prediction)
    rule_metrics = metrics(test, rule_prediction)
    latency_summary = latency(model, test["rows"][0], config["fixed_rule"]["cutoff"])
    model_detected = model_metrics["_detected_episode_ids"]
    rule_detected = rule_metrics["_detected_episode_ids"]
    all_episodes = set(test["groups"][test["y"] == 1])
    model_p95 = model_metrics["time_to_first_incident_seconds"]["p95"]
    rule_p95 = rule_metrics["time_to_first_incident_seconds"]["p95"]
    useful_advantage = (
        model_metrics["on_time_episode_recall_at_60s"] - rule_metrics["on_time_episode_recall_at_60s"] >= 0.10
        or (model_metrics["on_time_episode_recall_at_60s"] >= rule_metrics["on_time_episode_recall_at_60s"]
            and model_p95 is not None and rule_p95 is not None and model_p95 <= rule_p95 * 0.75)
    )
    support_pass = (
        model_metrics["support"]["scan_episodes"] >= TEST_MIN_SCAN_EPISODES
        and model_metrics["support"]["benign_source_hour_groups"] >= TEST_MIN_BENIGN_SOURCE_HOURS
    )
    gates = {
        "minimum_test_support": support_pass,
        "on_time_episode_recall_at_least_70_percent": model_metrics["on_time_episode_recall_at_60s"] >= 0.70,
        "false_incidents_per_benign_source_hour_at_most_0_01":
            model_metrics["false_incidents_per_benign_source_hour"] <= BENIGN_INCIDENT_BUDGET,
        "warm_p95_at_most_20ms": latency_summary["model_p95_ms"] <= 20.0,
        "no_train_or_validation_source_overlap": source_overlap == 0,
    }
    results = {
        "protocol": PROTOCOL,
        "evidence_class": "public rights-cleared emulated NetFlow; offline and previously published",
        "D2_record": D2_RECORD, "D2_file": D2_FILENAME,
        "D2_file_sha256": d2_sha256, "D2_file_md5": D2_MD5,
        "model_version": config["model_version"],
        "model_sha256": frozen["model_sha256"], "config_sha256": frozen["config_sha256"],
        "model_cutoff": config["model_cutoff"], "fixed_rule_cutoff": config["fixed_rule"]["cutoff"],
        "model": public_metrics(model_metrics), "fixed_rule": public_metrics(rule_metrics),
        "paired_window_disagreements": paired_disagreements(test["y"], model_prediction, rule_prediction),
        "episode_disagreements": {
            "support": len(all_episodes), "model_only": len(model_detected - rule_detected),
            "rule_only": len(rule_detected - model_detected),
            "both": len(model_detected & rule_detected),
            "neither": len(all_episodes - model_detected - rule_detected),
        },
        "warm_latency": latency_summary,
        "support_gates": {"scan_episodes_at_least": TEST_MIN_SCAN_EPISODES,
                          "benign_source_hour_groups_at_least": TEST_MIN_BENIGN_SOURCE_HOURS},
        "test_source_overlap_with_development": source_overlap,
        "screening_gates": gates,
        "model_pass": all(gates.values()),
        "useful_advantage_over_rule": bool(useful_advantage),
        "monitor_followup_eligible": bool(all(gates.values()) and useful_advantage),
        "test_data_audit": {key: value for key, value in quality.items() if key != "source_ids"},
        "test_feature_sha256": sha256_file(test_inputs),
        "limitations": [
            "single DOROTHEA source framework; public test was used in prior published research",
            "binary flow labels do not identify individual scan tools or benign application subtype",
            "no documented benign service-discovery or authorized-inventory control",
            "offline emulated-flow evidence only; no network traffic generation or enforcement",
        ],
    }
    write_json(evidence_path / "test-data-audit.json", results["test_data_audit"], exclusive=True)
    write_json(evidence_path / "final-results.json", results, exclusive=True)
    write_json(marker, {"status": "scored_once", "protocol": PROTOCOL,
                        "file_sha256": d2_sha256, "frozen_sha256": sha256_file(frozen_path)})
    print(json.dumps({
        "status": "scored_once", "model_pass": results["model_pass"],
        "monitor_followup_eligible": results["monitor_followup_eligible"],
        "model_on_time_episode_recall": model_metrics["on_time_episode_recall_at_60s"],
        "rule_on_time_episode_recall": rule_metrics["on_time_episode_recall_at_60s"],
        "model_false_incidents_per_benign_source_hour": model_metrics["false_incidents_per_benign_source_hour"],
        "rule_false_incidents_per_benign_source_hour": rule_metrics["false_incidents_per_benign_source_hour"],
        "test_source_overlap": source_overlap,
        "D2_rows_read_once": True,
    }, sort_keys=True))


def main():
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest="command", required=True)
    prep = commands.add_parser("prepare-dev")
    prep.add_argument("d1_csv")
    prep.add_argument("stage")
    freeze = commands.add_parser("train-freeze")
    freeze.add_argument("stage")
    freeze.add_argument("evidence")
    score = commands.add_parser("score-test")
    score.add_argument("d2_csv")
    score.add_argument("stage")
    score.add_argument("evidence")
    args = parser.parse_args()
    if args.command == "prepare-dev":
        prepare_dev(args.d1_csv, args.stage)
    elif args.command == "train-freeze":
        train_freeze(args.stage, args.evidence)
    else:
        score_test(args.d2_csv, args.stage, args.evidence)


if __name__ == "__main__":
    main()
