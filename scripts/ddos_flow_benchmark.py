"""Strict loader, operating-point selection, and grouped metrics for flow windows."""

import hashlib
import json
import re
import sys
from collections import defaultdict
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lab" / "protection"))
from ddos_flow import FEATURES, project


TARGET_FPR = 0.01
GROUP_BOOTSTRAP_REPLICATES = 2000
SCENARIOS = {"distributed_udp", "distributed_syn", "low_rate_multivector",
             "ordinary", "flash_crowd", "maintenance_surge"}
ROW_FIELDS = {"episode_id", "scenario", "window_index", "offset_seconds", "label", "summary"}


def sha256_file(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def load_partition(path):
    rows = []
    with Path(path).open("r", encoding="utf-8") as source:
        for line_number, line in enumerate(source, 1):
            row = json.loads(line)
            if not isinstance(row, dict) or set(row) != ROW_FIELDS:
                raise ValueError(f"Invalid flow row schema at row {line_number}")
            if (not isinstance(row["episode_id"], str) or not re.fullmatch(r"[0-9a-f]{32}", row["episode_id"])
                    or row["scenario"] not in SCENARIOS
                    or type(row["window_index"]) is not int or not 0 <= row["window_index"] <= 6
                    or row["offset_seconds"] != row["window_index"] * 10
                    or type(row["label"]) is not int or row["label"] not in (0, 1)):
                raise ValueError(f"Invalid flow row metadata at row {line_number}")
            positive_scenario = row["scenario"] in {
                "distributed_udp", "distributed_syn", "low_rate_multivector"}
            expected_label = int(positive_scenario and row["window_index"] >= 2)
            if row["label"] != expected_label:
                raise ValueError(f"Label does not match the predeclared episode schedule at row {line_number}")
            rows.append(row)
    groups = defaultdict(list)
    for row in rows:
        groups[row["episode_id"]].append(row)
    for episode_id, group_rows in groups.items():
        indices = [row["window_index"] for row in group_rows]
        if sorted(indices) != list(range(7)) or len(set(indices)) != 7:
            raise ValueError(f"Incomplete or overlapping episode windows: {episode_id}")
        scenario_labels = {(row["scenario"], row["label"]) for row in group_rows}
        if len({item[0] for item in scenario_labels}) != 1:
            raise ValueError(f"Scenario changed within an episode: {episode_id}")
        if len({row["label"] for row in group_rows if row["window_index"] >= 2}) > 1:
            raise ValueError(f"Episode label changed after onset: {episode_id}")
    X = np.vstack([project(row["summary"]) for row in rows])
    return {"X": X, "y": np.asarray([row["label"] for row in rows], dtype=np.uint8),
            "groups": np.asarray([row["episode_id"] for row in rows], dtype=object),
            "scenarios": np.asarray([row["scenario"] for row in rows], dtype=object),
            "window_index": np.asarray([row["window_index"] for row in rows], dtype=np.int8),
            "rows": rows, "group_count": len(groups)}


def select_cutoff(y, scores, budget=TARGET_FPR):
    y = np.asarray(y)
    scores = np.asarray(scores, dtype=np.float64)
    positive = int(np.sum(y == 1))
    negative = int(np.sum(y == 0))
    if not positive or not negative:
        raise ValueError("Validation needs both positive and benign windows")
    candidates = np.r_[np.unique(scores), np.nextafter(float(np.max(scores)), np.inf)]
    eligible = []
    for cutoff in candidates:
        pred = scores >= cutoff
        fp = int(np.sum(pred & (y == 0)))
        tp = int(np.sum(pred & (y == 1)))
        fpr = fp / negative
        recall = tp / positive
        precision = tp / (tp + fp) if tp + fp else 0.0
        if fpr <= budget:
            eligible.append((recall, precision, float(cutoff), fp, tp))
    if not eligible:
        raise ValueError("No validation cutoff satisfies the benign-alert budget")
    recall, precision, cutoff, fp, tp = max(eligible, key=lambda item: (item[0], item[1], item[2]))
    return {"cutoff": cutoff, "validation_recall": recall, "validation_precision": precision,
            "validation_false_alerts": fp, "validation_true_positives": tp,
            "validation_benign_windows": negative, "validation_fpr": fp / negative,
            "budget": budget, "selected_on": "validation only"}


def _bootstrap(y, pred, groups, seed=20261205):
    group_rows = defaultdict(list)
    for index, group in enumerate(groups):
        group_rows[str(group)].append(index)
    values = list(group_rows.values())
    if sum(any(y[i] for i in indices) for indices in values) < 20:
        return None
    rng = np.random.default_rng(seed)
    result = np.empty((GROUP_BOOTSTRAP_REPLICATES, 3), dtype=np.float64)
    for replicate in range(GROUP_BOOTSTRAP_REPLICATES):
        sample = rng.integers(0, len(values), len(values))
        indices = np.concatenate([values[item] for item in sample])
        truth, guess = y[indices], pred[indices]
        tp = int(np.sum(guess & (truth == 1)))
        fp = int(np.sum(guess & (truth == 0)))
        positive, benign = int(np.sum(truth == 1)), int(np.sum(truth == 0))
        result[replicate] = (tp / positive if positive else np.nan,
                             fp / benign if benign else np.nan,
                             tp / (tp + fp) if tp + fp else np.nan)
    return {"method": "episode-group bootstrap", "replicates": GROUP_BOOTSTRAP_REPLICATES,
            "window_recall_95_ci": np.nanpercentile(result[:, 0], [2.5, 97.5]).tolist(),
            "benign_window_fpr_95_ci": np.nanpercentile(result[:, 1], [2.5, 97.5]).tolist(),
            "precision_95_ci": np.nanpercentile(result[:, 2], [2.5, 97.5]).tolist()}


def metrics(data, pred):
    y, groups, scenarios = data["y"], data["groups"], data["scenarios"]
    pred = np.asarray(pred, dtype=bool)
    tp = int(np.sum(pred & (y == 1)))
    fp = int(np.sum(pred & (y == 0)))
    fn = int(np.sum(~pred & (y == 1)))
    tn = int(np.sum(~pred & (y == 0)))
    positive_groups = {str(group) for group, label in zip(groups, y) if label}
    benign_groups = {str(group) for group, label in zip(groups, y) if not label} - positive_groups
    alerted_positive = {str(group) for group, label, alert in zip(groups, y, pred) if label and alert}
    alerted_benign = ({str(group) for group, label, alert in zip(groups, y, pred) if not label and alert}
                      & benign_groups)
    pre_onset_false_alert_groups = {
        str(group) for group in positive_groups
        if any(pred[i] and y[i] == 0 for i, value in enumerate(groups)
               if str(value) == str(group))
    }
    delays = []
    delays_by_scenario = defaultdict(list)
    for group in positive_groups:
        indices = [i for i, value in enumerate(groups) if value == group and y[i] == 1]
        alerts = [i for i in indices if pred[i]]
        if alerts:
            onset = min(data["window_index"][i] for i in indices)
            first = min(data["window_index"][i] for i in alerts)
            delay = float((first - onset + 1) * 10)
            delays.append(delay)
            delays_by_scenario[str(scenarios[indices[0]])].append(delay)
    by_scenario = {}
    for scenario in sorted(set(scenarios)):
        mask = scenarios == scenario
        if np.any(y[mask] == 1):
            scenario_groups = set(groups[mask & (y == 1)].tolist())
            caught = {group for group in scenario_groups
                      if np.any(pred[(groups == group) & (y == 1)])}
            scenario_window_count = int(np.sum(mask & (y == 1)))
            scenario_tp = int(np.sum(pred & mask & (y == 1)))
            scenario_delays = delays_by_scenario[scenario]
            by_scenario[scenario] = {
                "positive_windows": scenario_window_count,
                "window_recall": scenario_tp / scenario_window_count,
                "window_recall_95_wilson_ci": wilson_interval(scenario_tp, scenario_window_count),
                "positive_groups": len(scenario_groups), "groups_detected": len(caught),
                "episode_recall": len(caught) / len(scenario_groups),
                "episode_recall_95_wilson_ci": wilson_interval(len(caught), len(scenario_groups)),
                "time_to_first_alert_seconds": {
                    "detected_episodes": len(scenario_delays),
                    "missed_episodes": len(scenario_groups) - len(scenario_delays),
                    "median": float(np.median(scenario_delays)) if scenario_delays else None,
                    "p95": float(np.percentile(scenario_delays, 95)) if scenario_delays else None,
                },
            }
        else:
            scenario_groups = set(groups[mask].tolist())
            alerted = {group for group in scenario_groups if np.any(pred[(groups == group) & mask])}
            by_scenario[scenario] = {
                "benign_windows": int(np.sum(mask)), "false_alerts": int(np.sum(pred & mask)),
                "false_alert_rate_per_benign_window": int(np.sum(pred & mask)) / int(np.sum(mask)),
                "false_alert_rate_per_benign_window_95_wilson_ci":
                    wilson_interval(int(np.sum(pred & mask)), int(np.sum(mask))),
                "benign_groups": len(scenario_groups), "groups_alerted": len(alerted),
                "false_alert_rate_per_benign_group": len(alerted) / len(scenario_groups),
                "false_alert_rate_per_benign_group_95_wilson_ci":
                    wilson_interval(len(alerted), len(scenario_groups)),
            }
    return {
        "confusion": {"tp": tp, "fp": fp, "fn": fn, "tn": tn},
        "support": {"windows": len(y), "positive_windows": tp + fn, "benign_windows": fp + tn,
                    "positive_episode_groups": len(positive_groups), "benign_episode_groups": len(benign_groups)},
        "precision": tp / (tp + fp) if tp + fp else 0.0,
        "precision_95_wilson_ci": wilson_interval(tp, tp + fp),
        "window_recall": tp / (tp + fn) if tp + fn else 0.0,
        "window_recall_95_wilson_ci": wilson_interval(tp, tp + fn),
        "false_alerts_per_benign_window": fp / (fp + tn) if fp + tn else None,
        "false_alerts_per_benign_window_95_wilson_ci": wilson_interval(fp, fp + tn),
        "positive_episode_recall": len(alerted_positive) / len(positive_groups) if positive_groups else None,
        "positive_episode_recall_95_wilson_ci": wilson_interval(len(alerted_positive), len(positive_groups)),
        "false_alerted_benign_groups": len(alerted_benign),
        "positive_episodes_with_pre_onset_false_alert": len(pre_onset_false_alert_groups),
        "false_alerts_per_benign_group": len(alerted_benign) / len(benign_groups) if benign_groups else None,
        "false_alerts_per_benign_group_95_wilson_ci":
            wilson_interval(len(alerted_benign), len(benign_groups)),
        "time_to_first_alert_seconds": {"detected_episodes": len(delays),
                                        "missed_episodes": len(positive_groups) - len(delays),
                                        "median": float(np.median(delays)) if delays else None,
                                        "p95": float(np.percentile(delays, 95)) if delays else None},
        "per_scenario": by_scenario,
        "uncertainty": _bootstrap(y, pred, groups),
    }


def paired_disagreements(y, model_predictions, rule_predictions):
    model_predictions = np.asarray(model_predictions, dtype=bool)
    rule_predictions = np.asarray(rule_predictions, dtype=bool)
    return {"model_only": int(np.sum(model_predictions & ~rule_predictions)),
            "rule_only": int(np.sum(rule_predictions & ~model_predictions)),
            "both_alert": int(np.sum(model_predictions & rule_predictions)),
            "neither": int(np.sum(~model_predictions & ~rule_predictions))}


def wilson_interval(successes, total):
    if total <= 0:
        return None
    z = 1.959963984540054
    rate = successes / total
    denominator = 1 + z * z / total
    center = (rate + z * z / (2 * total)) / denominator
    margin = z * ((rate * (1 - rate) / total + z * z / (4 * total * total)) ** .5) / denominator
    return [max(0.0, center - margin), min(1.0, center + margin)]


def write_json(path, value):
    Path(path).write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")
