"""Small leakage and boundary checks for PT-LOGIN-RATE-001."""

import json
import random
from contextlib import redirect_stdout
from datetime import datetime, timezone
from io import StringIO
from pathlib import Path
import sys
import tempfile
import unittest

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "lab" / "protection"))

from login_abuse_benchmark import load_partition, select_cutoff
from login_abuse_features import (FEATURES, append_outcome, new_history, project,
                                  rate_limit_decision)
from prepare_login_abuse import sampled, split_for
from prepare_login_abuse_synthetic import events_for, split_for as synthetic_split_for
from prepare_login_abuse_synthetic_v3 import prepare as prepare_synthetic_v3


class LoginAbuseFeatureTest(unittest.TestCase):
    def test_empty_history_is_zeroed_and_fixed_rule_does_not_alert(self):
        history = new_history()
        self.assertEqual(project(history, 1000.0), [0, 0, 0, 0.0, 0, 300])
        self.assertFalse(rate_limit_decision(history, 1000.0))

    def test_rule_uses_ten_prior_failures_in_five_minutes(self):
        history = new_history()
        for offset in range(10):
            append_outcome(history, 1000.0 + offset, "failure")
        self.assertTrue(rate_limit_decision(history, 1010.0))
        self.assertEqual(project(history, 1010.0)[:5], [10, 10, 0, 1.0, 10])
        self.assertFalse(rate_limit_decision(history, 1309.0))

    def test_projection_drops_boundary_and_caps_history(self):
        history = new_history()
        append_outcome(history, 700.0, "failure")
        append_outcome(history, 800.0, "success")
        self.assertEqual(project(history, 1000.0), [1, 0, 1, 0.0, 0, 200.0])
        for offset in range(21):
            append_outcome(history, 1001.0 + offset, "failure")
        self.assertLessEqual(len(history), 20)
        self.assertEqual(project(history, 1022.0)[0], 20)

    def test_group_split_and_sample_are_deterministic(self):
        first = {str(index): split_for(str(index)) for index in range(5000)}
        second = {str(index): split_for(str(index)) for index in range(5000)}
        self.assertEqual(first, second)
        self.assertEqual({"train", "validation", "test"}, set(first.values()))
        self.assertEqual(sampled("42"), sampled("42"))
        self.assertEqual(len(FEATURES), 6)

    def test_labels_and_subject_keys_never_enter_features(self):
        rows = []
        for index, outcome in enumerate(("failure", "failure", "success")):
            rows.append({"event_id": f"{index + 1:032x}", "subject_key": "a" * 64,
                         "timestamp": datetime.fromtimestamp(1000 + index, timezone.utc).isoformat().replace("+00:00", "Z"),
                         "outcome": outcome, "label": index % 2})
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "inputs.jsonl"
            path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
            original = load_partition(path, len(rows))["X"].copy()
            for row in rows:
                row["label"] = 1 - row["label"]
            path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
            relabeled = load_partition(path, len(rows))["X"]
            np.testing.assert_array_equal(original, relabeled)

    def test_validation_cutoff_obeys_benign_alert_budget(self):
        y = np.array([1, 1] + [0] * 100, dtype=np.uint8)
        scores = np.array([0.95, 0.80, 0.90] + [0.2] * 99)
        cutoff = select_cutoff(y, scores, 0.01)
        predictions = scores >= cutoff
        self.assertEqual(cutoff, 0.8)
        self.assertEqual(int(np.sum(predictions & (y == 0))), 1)
        self.assertEqual(int(np.sum(predictions & (y == 1))), 2)

    def test_synthetic_scenarios_label_only_predeclared_takeover_onset(self):
        takeover = events_for("takeover_after_six_failures", random.Random(7))
        benign = events_for("benign_rapid_failure_burst", random.Random(7))
        self.assertEqual([label for _, _, label in takeover], [0] * 6 + [1])
        self.assertEqual([outcome for _, outcome, _ in takeover][-1], "success")
        self.assertTrue(all(label == 0 for _, _, label in benign))
        self.assertEqual(synthetic_split_for("account-00001"),
                         synthetic_split_for("account-00001"))

    def test_v3_fixture_hides_test_scenario_counts_and_records_support(self):
        with tempfile.TemporaryDirectory() as directory:
            output_dir = Path(directory) / "fresh-synthetic"
            output = StringIO()
            with redirect_stdout(output):
                manifest = prepare_synthetic_v3(output_dir)
            seal = json.loads((output_dir / "sealed-test-manifest.json").read_text(encoding="utf-8"))
            printed = json.loads(output.getvalue())
            self.assertEqual(set(manifest["scenario_counts"]), {"train", "validation"})
            self.assertEqual(set(printed["development_scenario_counts"]), {"train", "validation"})
            self.assertTrue(seal["validation_test_support_pass"])
            self.assertEqual(manifest["test_seed_sha256"], seal["test_seed_sha256"])
            self.assertTrue((output_dir / "sealed-test-generation-seed.bin").exists())


if __name__ == "__main__":
    unittest.main()
