"""Shared offline loader and metrics for the frozen login-abuse study."""

import hashlib
import json
import re
import time
from collections import OrderedDict
from datetime import datetime
from pathlib import Path

import numpy as np

import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lab" / "protection"))
from login_abuse_features import append_outcome, new_history, project, rate_limit_decision


TARGET_FALSE_ALERT_RATE = 0.01
BOOTSTRAP_REPLICATES = 1000
EVENT_ID = re.compile(r"[0-9a-f]{32}")
SUBJECT_KEY = re.compile(r"[0-9a-f]{64}")
EVENT_FIELDS = {"event_id", "subject_key", "timestamp", "outcome", "label"}


def sha256_file(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def iter_examples(path, model=None):
    histories = OrderedDict()
    group_ids = {}
    previous_time = None
    with Path(path).open("r", encoding="utf-8") as source:
        for line_number, line in enumerate(source, 1):
            row = json.loads(line)
            if not isinstance(row, dict) or set(row) != EVENT_FIELDS:
                raise ValueError(f"Invalid event schema at row {line_number}")
            if (not isinstance(row["event_id"], str) or not EVENT_ID.fullmatch(row["event_id"])
                    or not isinstance(row["subject_key"], str) or not SUBJECT_KEY.fullmatch(row["subject_key"])):
                raise ValueError(f"Invalid pseudonymous event key at row {line_number}")
            if row["outcome"] not in ("success", "failure") or row["label"] not in (0, 1):
                raise ValueError(f"Invalid outcome or label at row {line_number}")
            timestamp = datetime.fromisoformat(row["timestamp"].replace("Z", "+00:00"))
            if timestamp.tzinfo is None:
                raise ValueError(f"Timestamp must include a timezone at row {line_number}")
            seconds = timestamp.timestamp()
            if previous_time is not None and seconds < previous_time:
                raise ValueError("Partition events must be globally time ordered")
            previous_time = seconds

            cutoff = seconds - 300
            while histories:
                first_key = next(iter(histories))
                first_history = histories[first_key]
                if not first_history or first_history[-1][0] <= cutoff:
                    histories.popitem(last=False)
                else:
                    break
            subject = row["subject_key"]
            history = histories.get(subject)
            if history is None:
                history = new_history()
                histories[subject] = history
            started = time.perf_counter_ns() if model is not None else 0
            features = project(history, seconds)
            score = None
            elapsed_ns = None
            if model is not None:
                score = float(model.predict_proba(np.asarray([features], dtype=np.float64))[0, 1])
                elapsed_ns = time.perf_counter_ns() - started
            group_id = group_ids.setdefault(subject, len(group_ids))
            yield {
                "features": features, "label": row["label"], "group": group_id,
                "subject_key": subject,
                "timestamp": seconds, "rule": rate_limit_decision(history, seconds),
                "score": score, "latency_ns": elapsed_ns,
                "empty_history": not any(when > cutoff and when < seconds for when, _ in history),
            }
            append_outcome(history, seconds, row["outcome"])
            histories.move_to_end(subject)


def load_partition(path, expected_rows):
    X = np.empty((expected_rows, 6), dtype=np.float64)
    y = np.empty(expected_rows, dtype=np.uint8)
    groups = np.empty(expected_rows, dtype=np.int32)
    subjects = np.empty(expected_rows, dtype=object)
    timestamps = np.empty(expected_rows, dtype=np.float64)
    rule = np.empty(expected_rows, dtype=np.bool_)
    count = empty_history = 0
    for item in iter_examples(path):
        X[count] = item["features"]
        y[count] = item["label"]
        groups[count] = item["group"]
        subjects[count] = item["subject_key"]
        timestamps[count] = item["timestamp"]
        rule[count] = item["rule"]
        empty_history += item["empty_history"]
        count += 1
    if count != expected_rows:
        raise ValueError(f"Expected {expected_rows} eligible rows, found {count}")
    return {"X": X, "y": y, "groups": groups, "subjects": subjects, "timestamps": timestamps,
            "rule": rule, "empty_history_rows": int(empty_history),
            "group_count": int(len(np.unique(groups)))}


def select_cutoff(y, scores, max_false_alert_rate=TARGET_FALSE_ALERT_RATE):
    positives = int(np.sum(y == 1))
    negatives = int(np.sum(y == 0))
    if positives == 0 or negatives == 0:
        raise ValueError("Validation must contain both labels")
    best_recall = -1.0
    best_threshold = None
    for threshold in np.unique(scores):
        predictions = scores >= threshold
        false_alert_rate = int(np.sum(predictions & (y == 0))) / negatives
        recall = int(np.sum(predictions & (y == 1))) / positives
        if false_alert_rate <= max_false_alert_rate and recall >= best_recall:
            if recall > best_recall or best_threshold is None or threshold < best_threshold:
                best_recall = recall
                best_threshold = float(threshold)
    if best_threshold is None:
        raise ValueError("Validation did not yield a cutoff within the false-alert budget")
    return best_threshold


def confusion(y, predictions):
    return {"tp": int(np.sum(predictions & (y == 1))),
            "fp": int(np.sum(predictions & (y == 0))),
            "fn": int(np.sum(~predictions & (y == 1))),
            "tn": int(np.sum(~predictions & (y == 0)))}


def bootstrap_intervals(y, predictions, groups, seed=17):
    unique_groups, inverse = np.unique(groups, return_inverse=True)
    positive = np.bincount(inverse, weights=(y == 1).astype(np.int64))
    negative = np.bincount(inverse, weights=(y == 0).astype(np.int64))
    tp = np.bincount(inverse, weights=(predictions & (y == 1)).astype(np.int64))
    fp = np.bincount(inverse, weights=(predictions & (y == 0)).astype(np.int64))
    if int(np.sum(positive > 0)) < 30 or int(np.sum((positive == 0) & (negative > 0))) < 100:
        return None
    rng = np.random.default_rng(seed)
    recall_values = np.empty(BOOTSTRAP_REPLICATES)
    false_alert_values = np.empty(BOOTSTRAP_REPLICATES)
    for index in range(BOOTSTRAP_REPLICATES):
        sample = rng.integers(0, len(unique_groups), size=len(unique_groups))
        recall_values[index] = tp[sample].sum() / positive[sample].sum()
        false_alert_values[index] = fp[sample].sum() / negative[sample].sum()
    return {
        "method": "account-group bootstrap",
        "replicates": BOOTSTRAP_REPLICATES,
        "recall_95_ci": [float(v) for v in np.percentile(recall_values, [2.5, 97.5])],
        "false_alert_rate_95_ci": [float(v) for v in np.percentile(false_alert_values, [2.5, 97.5])],
    }


def method_metrics(y, predictions, groups, timestamps):
    cm = confusion(y, predictions)
    positive_events = cm["tp"] + cm["fn"]
    benign_events = cm["fp"] + cm["tn"]
    positive_groups = set(groups[y == 1].tolist())
    benign_groups = set(groups[y == 0].tolist()) - positive_groups
    alerted_positive_groups = set(groups[(y == 1) & predictions].tolist())
    alerted_benign_groups = set(groups[(y == 0) & predictions].tolist()) & benign_groups
    precision = cm["tp"] / (cm["tp"] + cm["fp"]) if cm["tp"] + cm["fp"] else 0.0
    recall = cm["tp"] / positive_events if positive_events else 0.0
    delays = {}
    first_positive = {}
    first_alert_after_positive = {}
    for label, prediction, group, timestamp in zip(y, predictions, groups, timestamps):
        group = int(group)
        if label == 1:
            first_positive.setdefault(group, float(timestamp))
        if prediction and group in first_positive:
            first_alert_after_positive.setdefault(group, float(timestamp))
    for group in first_positive.keys() & first_alert_after_positive.keys():
        delays[group] = max(0.0, first_alert_after_positive[group] - first_positive[group])
    return {
        "confusion": cm,
        "support": {"scored_events": int(len(y)), "positive_events": int(positive_events),
                    "benign_events": int(benign_events), "positive_groups": len(positive_groups),
                    "benign_groups": len(benign_groups)},
        "precision": precision, "recall": recall,
        "false_alert_rate_per_benign_window": cm["fp"] / benign_events if benign_events else None,
        "false_alert_groups": len(alerted_benign_groups),
        "false_alert_rate_per_benign_group": len(alerted_benign_groups) / len(benign_groups)
        if benign_groups else None,
        "positive_group_recall": len(alerted_positive_groups) / len(positive_groups)
        if positive_groups else None,
        "missed_positive_events": cm["fn"],
        "time_to_first_alert_seconds": {
            "detected_groups": len(delays),
            "median": float(np.median(list(delays.values()))) if delays else None,
            "p95": float(np.percentile(list(delays.values()), 95)) if delays else None,
        },
        "uncertainty": bootstrap_intervals(y, predictions, groups),
    }


def paired_disagreements(y, model_predictions, rule_predictions):
    return {
        "model_only": int(np.sum(model_predictions & ~rule_predictions)),
        "rule_only": int(np.sum(rule_predictions & ~model_predictions)),
        "both_alert": int(np.sum(model_predictions & rule_predictions)),
        "neither": int(np.sum(~model_predictions & ~rule_predictions)),
    }
