"""Focused contract and metric checks for the synthetic context follow-up."""

import json
import random
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "lab" / "protection"))

from login_abuse_context_benchmark import (iter_examples, metrics_with_onset_timing,
    select_context_cutoff)
from evaluate_login_abuse_context import verify_seal_metadata
from login_abuse_context_features import (DEVICE_STATES, FEATURES_WITH_CONTEXT,
    early_warning_score, project_with_context)
from login_abuse_features import FEATURES, append_outcome, new_history, project, rate_limit_decision
from prepare_login_abuse_context_synthetic import (DEVICE_PROBABILITIES,
    assign_labels, device_state_for, events_for, outside_workspace, split_for)


class LoginAbuseContextTest(unittest.TestCase):
    def test_categorical_states_add_only_the_declared_indicators(self):
        history = new_history()
        base = project(history, 1000.0)
        self.assertEqual(len(FEATURES), 6)
        self.assertEqual(len(FEATURES_WITH_CONTEXT), 8)
        self.assertEqual(project_with_context(history, 1000.0, "recognized"), base + [0, 0])
        self.assertEqual(project_with_context(history, 1000.0, "unfamiliar"), base + [1, 0])
        self.assertEqual(project_with_context(history, 1000.0, "unknown"), base + [0, 1])
        with self.assertRaises(ValueError):
            project_with_context(history, 1000.0, "device-id")

    def test_early_warning_weights_only_failures_and_device_state(self):
        history = new_history()
        for offset in range(4):
            append_outcome(history, 1000.0 + offset, "failure")
        features = project(history, 1004.0)
        self.assertEqual(early_warning_score(features, "recognized"), 4)
        self.assertEqual(early_warning_score(features, "unknown"), 5)
        self.assertEqual(early_warning_score(features, "unfamiliar"), 6)

    def test_existing_ten_failure_limiter_is_unchanged(self):
        history = new_history()
        for offset in range(9):
            append_outcome(history, 1000.0 + offset, "failure")
        self.assertFalse(rate_limit_decision(history, 1009.0))
        append_outcome(history, 1009.0, "failure")
        self.assertTrue(rate_limit_decision(history, 1010.0))

    def test_zero_alert_cutoff_is_available_when_every_alert_breaches_budget(self):
        y = np.array([1, 0], dtype=np.uint8)
        scores = np.array([0.1, 0.9])
        cutoff = select_context_cutoff(y, scores)
        self.assertGreater(cutoff, scores.max())
        self.assertFalse(np.any(scores >= cutoff))

    def test_freeze_checks_seal_hashes_and_support_in_their_recorded_fields(self):
        frozen = {"data_sha256": {"test_sha256": "a", "test_scenario_map_sha256": "b",
                                  "test_seed_sha256": "c"},
                  "test_rows": 12, "test_positive_groups": 3, "test_benign_groups": 7}
        seal = {"test_sha256": "a", "test_scenario_map_sha256": "b", "test_seed_sha256": "c",
                "test_rows": 12, "test_positive_groups": 3, "test_benign_groups": 7}
        verify_seal_metadata(frozen, seal)
        seal["test_rows"] += 1
        with self.assertRaises(ValueError):
            verify_seal_metadata(frozen, seal)

    def test_signed_first_alert_delay_covers_early_and_late_detections(self):
        y = np.array([0, 1, 0, 1, 0], dtype=np.uint8)
        predictions = np.array([1, 0, 0, 0, 1], dtype=np.bool_)
        groups = np.array([0, 0, 0, 1, 1], dtype=np.int32)
        timestamps = np.array([5.0, 10.0, 12.0, 20.0, 25.0])
        report = metrics_with_onset_timing(y, predictions, groups, timestamps)
        timing = report["time_to_first_alert_seconds"]
        self.assertEqual(timing["detected_by_or_before_onset"], 1)
        self.assertEqual(timing["early_alert_groups"], 1)
        self.assertEqual(timing["median_signed_delay"], 0.0)
        self.assertTrue(timing["negative_values_are_early_warnings"])

    def test_loader_rejects_identifying_fields_and_projects_three_states(self):
        rows = []
        for index, outcome in enumerate(("failure", "failure", "success")):
            rows.append({"event_id": f"{index + 1:032x}", "subject_key": "a" * 64,
                         "timestamp": datetime.fromtimestamp(1000 + index, timezone.utc)
                         .isoformat().replace("+00:00", "Z"),
                         "outcome": outcome, "label": int(index == 2),
                         "device_state": "unfamiliar"})
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "inert.jsonl"
            path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
            examples = list(iter_examples(path))
            self.assertEqual(len(examples), 3)
            self.assertEqual(examples[0]["features_with_context"][-2:], [1, 0])
            rows[0]["username"] = "must-not-enter"
            path.write_text(json.dumps(rows[0]) + "\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                list(iter_examples(path))

    def test_generator_keeps_context_and_scenario_inputs_bounded(self):
        self.assertEqual(set(DEVICE_PROBABILITIES), {
            "takeover_after_six_failures", "takeover_after_four_failures",
            "valid_credential_takeover", "ordinary_success", "typo_retries",
            "benign_failures", "benign_rapid_failure_burst"})
        self.assertTrue(all(abs(sum(values) - 1.0) < 1e-12
                            for values in DEVICE_PROBABILITIES.values()))
        ordinary = DEVICE_PROBABILITIES["ordinary_success"]
        self.assertGreater(ordinary[1] + ordinary[2], 0)
        labels = assign_labels(["a", "b", "c", "d"], random.Random(11))
        self.assertEqual(sum(labels.values()), 1)
        self.assertIn(device_state_for("ordinary_success", random.Random(7)), DEVICE_STATES)
        self.assertEqual([label for _, _, label in events_for(
            "takeover_after_six_failures", random.Random(7))], [0] * 6 + [1])
        self.assertEqual(split_for("account-00123"), split_for("account-00123"))
        self.assertFalse(outside_workspace(ROOT / "evidence"))


if __name__ == "__main__":
    unittest.main()
