import json
import unittest

import numpy as np

from scripts.portscan_flow_study import (
    FEATURES, aggregate_rows, metrics, project, select_cutoff, split_groups,
)


class PortScanFlowStudyTests(unittest.TestCase):
    def row(self, label, attack_id="---", stamp="2026-12-05T10:00:01",
            source="192.168.1.10", destination="192.168.1.20", port="80",
            protocol="TCP", flags="S", packets="1", bytes_="60"):
        return {
            "label": label, "attackType": "scan" if label in ("attacker", "victim") else "---",
            "attackID": attack_id, "Date first seen": stamp, "Duration": "0.25",
            "Packets": packets, "Bytes": bytes_, "Src IP Addr": source,
            "Dst IP Addr": destination, "Dst Pt": port, "Proto": protocol,
            "Flags": flags,
        }

    def test_labels_use_dataset_roles_and_ids_not_feature_thresholds(self):
        rows = [
            self.row("attacker", "episode-private", port="80"),
            self.row("attacker", "episode-private", port="443", destination="192.168.1.21"),
            self.row("normal", stamp="2026-12-05T11:00:01", port="22"),
            self.row("victim", "victim-private", stamp="2026-12-05T11:00:02", port="23"),
        ]
        examples, audit = aggregate_rows(rows, b"test-salt")
        scan = next(row for row in examples if row["label"] == 1)
        benign = next(row for row in examples if row["label"] == 0)
        self.assertEqual(scan["features"]["flows_per_10s_window"], 2)
        self.assertEqual(scan["features"]["distinct_destination_ports_capped_1024"], 2)
        self.assertEqual(benign["scenario"], "benign")
        self.assertEqual(audit["scan_episode_groups"], 1)
        serialized = json.dumps(examples, sort_keys=True)
        for raw in ("episode-private", "victim-private", "192.168.1.10", "192.168.1.20", "443"):
            self.assertNotIn(raw, serialized)
        self.assertEqual(set(scan["features"]), set(FEATURES))
        self.assertTrue(np.isfinite(project(scan["features"])).all())

    def test_ambiguous_attack_ids_in_one_window_are_dropped(self):
        examples, _ = aggregate_rows([
            self.row("attacker", "episode-one"),
            self.row("attacker", "episode-two", port="81"),
        ], b"test-salt")
        self.assertEqual(examples, [])

    def test_non_private_sources_do_not_enter_the_summary(self):
        examples, audit = aggregate_rows([
            self.row("normal", source="8.8.8.8"),
        ], b"test-salt")
        self.assertEqual(examples, [])
        self.assertEqual(audit["excluded_nonprivate_source_rows"], 1)

    def test_group_split_is_deterministic_disjoint_and_70_30(self):
        groups = [f"{index:064x}" for index in range(20)]
        train, validation = split_groups(groups, b"split-salt")
        self.assertEqual((len(train), len(validation)), (14, 6))
        self.assertFalse(train & validation)
        self.assertEqual((train, validation), split_groups(groups, b"split-salt"))

    def test_cutoff_respects_benign_window_budget(self):
        y = np.asarray([1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0], dtype=np.uint8)
        scores = np.asarray([.9, .8, .7, .6, .5, .4, .3, .2, .1, .0, -.1])
        selection = select_cutoff(y, scores, budget=.10)
        self.assertEqual(selection["cutoff"], .8)
        self.assertEqual(selection["validation_recall"], 1.0)
        self.assertEqual(selection["validation_fpr"], 0.0)

    def test_group_metrics_report_scan_episode_recall_and_benign_group_alerts(self):
        data = {
            "y": np.asarray([1, 1, 0, 0], dtype=np.uint8),
            "groups": np.asarray(["scan-a", "scan-a", "benign-a", "benign-b"], dtype=object),
            "scenarios": np.asarray(["scan", "scan", "benign", "benign"], dtype=object),
            "window_index": np.asarray([0, 1, 0, 0], dtype=np.int64),
        }
        result = metrics(data, np.asarray([False, True, True, False]))
        self.assertEqual(result["positive_episode_recall"], 1.0)
        self.assertEqual(result["false_alerts_per_benign_group"], 0.5)
        self.assertEqual(result["support"]["benign_source_hour_groups"], 2)
        self.assertEqual(result["time_to_first_alert_seconds"]["median"], 20.0)


if __name__ == "__main__":
    unittest.main()
