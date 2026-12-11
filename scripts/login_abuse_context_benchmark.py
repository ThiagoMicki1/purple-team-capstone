"""Loader and metrics for the PT-LOGIN-RATE-001 context follow-up."""

import hashlib
import json
import re
import sys
import time
from collections import OrderedDict
from datetime import datetime
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lab" / "protection"))
sys.path.insert(0, str(ROOT / "scripts"))
from login_abuse_features import append_outcome, new_history, project, rate_limit_decision
from login_abuse_context_features import (DEVICE_STATES, FEATURES_WITH_CONTEXT,
    add_device_context, early_warning_score)
from login_abuse_benchmark import (BOOTSTRAP_REPLICATES, TARGET_FALSE_ALERT_RATE,
                                   method_metrics, paired_disagreements, select_cutoff,
                                   sha256_file)


EVENT_FIELDS = {"event_id", "subject_key", "timestamp", "outcome", "label", "device_state"}
EVENT_ID = re.compile(r"[0-9a-f]{32}")
SUBJECT_KEY = re.compile(r"[0-9a-f]{64}")
SCENARIOS = {
    "takeover_after_six_failures", "takeover_after_four_failures",
    "valid_credential_takeover", "ordinary_success", "typo_retries",
    "benign_failures", "benign_rapid_failure_burst",
}


def iter_examples(path, model=None, mode=None):
    histories = OrderedDict()
    group_ids = {}
    device_by_subject = {}
    seen_event_ids = set()
    previous_time = None
    with Path(path).open("r", encoding="utf-8") as source:
        for line_number, line in enumerate(source, 1):
            row = json.loads(line)
            if not isinstance(row, dict) or set(row) != EVENT_FIELDS:
                raise ValueError(f"Invalid context event schema at row {line_number}")
            if (not isinstance(row["event_id"], str) or not EVENT_ID.fullmatch(row["event_id"])
                    or row["event_id"] in seen_event_ids
                    or not isinstance(row["subject_key"], str)
                    or not SUBJECT_KEY.fullmatch(row["subject_key"])):
                raise ValueError(f"Invalid or duplicate event key at row {line_number}")
            seen_event_ids.add(row["event_id"])
            if (not isinstance(row["outcome"], str)
                    or row["outcome"] not in ("success", "failure")
                    or type(row["label"]) is not int or row["label"] not in (0, 1)
                    or not isinstance(row["device_state"], str)
                    or row["device_state"] not in DEVICE_STATES
                    or not isinstance(row["timestamp"], str)):
                raise ValueError(f"Invalid outcome, label, or device state at row {line_number}")
            timestamp = datetime.fromisoformat(row["timestamp"].replace("Z", "+00:00"))
            if timestamp.tzinfo is None or timestamp.utcoffset().total_seconds() != 0:
                raise ValueError(f"Timestamp must be UTC at row {line_number}")
            seconds = timestamp.timestamp()
            if previous_time is not None and seconds < previous_time:
                raise ValueError("Partition events must be globally time ordered")
            previous_time = seconds

            subject = row["subject_key"]
            old_device = device_by_subject.setdefault(subject, row["device_state"])
            if old_device != row["device_state"]:
                raise ValueError("Synthetic device state must remain stable within a group")
            cutoff = seconds - 300
            while histories:
                first_key = next(iter(histories))
                first_history = histories[first_key]
                if not first_history or first_history[-1][0] <= cutoff:
                    histories.popitem(last=False)
                else:
                    break
            history = histories.get(subject)
            if history is None:
                history = new_history()
                histories[subject] = history

            started = time.perf_counter_ns() if mode else 0
            features = project(history, seconds)
            context_features = None
            score = None
            if mode == "context_model":
                context_features = add_device_context(features, row["device_state"])
                score = float(model.predict_proba(np.asarray([context_features], dtype=np.float64))[0, 1])
            elif mode == "original_model":
                score = float(model.predict_proba(np.asarray([features], dtype=np.float64))[0, 1])
            elif mode == "early_rule":
                score = early_warning_score(features, row["device_state"])
            elif mode == "fixed_rule":
                score = float(rate_limit_decision(history, seconds))
            elif mode is not None:
                raise ValueError("Unknown timing mode")
            if mode:
                elapsed_ns = time.perf_counter_ns() - started
            else:
                context_features = add_device_context(features, row["device_state"])
                elapsed_ns = None

            group_id = group_ids.setdefault(subject, len(group_ids))
            yield {
                "features": features,
                "features_with_context": context_features,
                "label": row["label"],
                "group": group_id,
                "subject_key": subject,
                "timestamp": seconds,
                "device_state": row["device_state"],
                "early_rule_score": early_warning_score(features, row["device_state"]),
                "fixed_rule": rate_limit_decision(history, seconds),
                "score": score,
                "latency_ns": elapsed_ns,
                "empty_history": not any(when > cutoff and when < seconds for when, _ in history),
            }
            append_outcome(history, seconds, row["outcome"])
            histories.move_to_end(subject)


def load_partition(path, expected_rows):
    rows = list(iter_examples(path))
    if len(rows) != expected_rows:
        raise ValueError(f"Expected {expected_rows} eligible rows, found {len(rows)}")
    X = np.asarray([row["features"] for row in rows], dtype=np.float64)
    X_context = np.asarray([row["features_with_context"] for row in rows], dtype=np.float64)
    y = np.asarray([row["label"] for row in rows], dtype=np.uint8)
    groups = np.asarray([row["group"] for row in rows], dtype=np.int32)
    timestamps = np.asarray([row["timestamp"] for row in rows], dtype=np.float64)
    subjects = np.asarray([row["subject_key"] for row in rows], dtype=object)
    device_states = np.asarray([row["device_state"] for row in rows], dtype=object)
    early_score = np.asarray([row["early_rule_score"] for row in rows], dtype=np.float64)
    fixed_rule = np.asarray([row["fixed_rule"] for row in rows], dtype=np.bool_)
    positive_per_group = {}
    for group, label in zip(groups, y):
        positive_per_group[int(group)] = positive_per_group.get(int(group), 0) + int(label)
    if any(count > 1 for count in positive_per_group.values()):
        raise ValueError("Each group may contain at most one labeled onset event")
    return {
        "X": X, "X_context": X_context, "y": y, "groups": groups,
        "timestamps": timestamps, "subjects": subjects, "device_states": device_states,
        "early_rule_score": early_score, "fixed_rule": fixed_rule,
        "empty_history_rows": sum(row["empty_history"] for row in rows),
        "group_count": int(len(np.unique(groups))),
    }


def measure_latency(path, method, model=None, warmup_events=100, max_events=10000):
    latency_ms = []
    for index, row in enumerate(iter_examples(path, model=model, mode=method)):
        if index >= warmup_events:
            latency_ms.append(row["latency_ns"] / 1_000_000)
        if index >= warmup_events + max_events - 1:
            break
    return {
        "scope": "warm per-event projection plus decision; validation stream",
        "warmup_events": min(warmup_events, index + 1 if "index" in locals() else 0),
        "measured_events": len(latency_ms),
        "p50_ms": float(np.percentile(latency_ms, 50)) if latency_ms else None,
        "p95_ms": float(np.percentile(latency_ms, 95)) if latency_ms else None,
        "target_ms": 20.0,
    }


def metrics_with_onset_timing(y, predictions, groups, timestamps):
    result = method_metrics(y, predictions, groups, timestamps)
    onset_by_group = {}
    first_alert_by_group = {}
    for label, prediction, group, timestamp in zip(y, predictions, groups, timestamps):
        group = int(group)
        if label == 1:
            onset_by_group.setdefault(group, float(timestamp))
        if prediction:
            first_alert_by_group.setdefault(group, float(timestamp))
    delays = [first_alert_by_group[group] - onset
              for group, onset in onset_by_group.items() if group in first_alert_by_group]
    result["false_alert_rate_per_benign_event"] = result["false_alert_rate_per_benign_window"]
    result["time_to_first_alert_seconds"] = {
        "positive_groups": len(onset_by_group),
        "alerted_positive_groups": len(delays),
        "detected_by_or_before_onset": sum(delay <= 0 for delay in delays),
        "positive_group_recall_by_onset": sum(delay <= 0 for delay in delays) / len(onset_by_group)
        if onset_by_group else None,
        "early_alert_groups": sum(delay < 0 for delay in delays),
        "median_signed_delay": float(np.median(delays)) if delays else None,
        "p95_signed_delay": float(np.percentile(delays, 95)) if delays else None,
        "negative_values_are_early_warnings": True,
    }
    return result


def select_context_cutoff(y, scores):
    try:
        return select_cutoff(y, scores)
    except ValueError:
        if not np.any(y == 1) or not np.any(y == 0) or not len(scores):
            raise
        return float(np.nextafter(float(np.max(scores)), np.inf))


def paired_group_recall_interval(y, first_predictions, second_predictions, groups, seed=17):
    positive_rows = np.flatnonzero(y == 1)
    positive_groups = groups[positive_rows]
    if len(np.unique(positive_groups)) != len(positive_groups) or len(positive_groups) < 30:
        return None
    differences = first_predictions[positive_rows].astype(np.float64) - \
        second_predictions[positive_rows].astype(np.float64)
    rng = np.random.default_rng(seed)
    samples = np.empty(BOOTSTRAP_REPLICATES)
    for index in range(BOOTSTRAP_REPLICATES):
        selected = rng.integers(0, len(differences), size=len(differences))
        samples[index] = differences[selected].mean()
    return {
        "method": "paired positive-account bootstrap",
        "replicates": BOOTSTRAP_REPLICATES,
        "recall_difference_95_ci": [float(value) for value in np.percentile(samples, [2.5, 97.5])],
    }


def scenario_metrics(data, predictions, scenarios):
    output = {}
    for scenario in sorted(set(scenarios.tolist())):
        selected = scenarios == scenario
        output[scenario] = metrics_with_onset_timing(
            data["y"][selected], predictions[selected], data["groups"][selected],
            data["timestamps"][selected])
    return output


__all__ = [
    "EVENT_FIELDS", "SCENARIOS", "iter_examples", "load_partition", "measure_latency",
    "metrics_with_onset_timing", "paired_group_recall_interval", "scenario_metrics",
    "select_context_cutoff", "select_cutoff", "sha256_file", "TARGET_FALSE_ALERT_RATE",
]
