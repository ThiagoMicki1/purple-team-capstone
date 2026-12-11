import json
import unittest

import numpy as np

from scripts.portscan_episode_study import (
    aggregate_rows,
    flow_start_epoch,
    incident_decisions,
    metrics,
    select_incident_cutoff,
)
from scripts.portscan_flow_study import FEATURES, split_groups


class PortScanEpisodeStudyTests(unittest.TestCase):
    def row(self, label, source="10.1.1.10", destination="10.1.1.20",
            port=80, unix_seconds=1000, protocol=6, flags=2, packets=1, octets=60):
        return {
            "#:unix_secs": str(unix_seconds),
            "unix_nsecs": "0",
            "sysuptime": "100000",
            "first": "100000",
            "last": "101000",
            "engine_type": "0",
            "engine_id": "0",
            "srcaddr": source,
            "dstaddr": destination,
            "srcport": "40000",
            "dstport": str(port),
            "prot": str(protocol),
            "tcp_flags": str(flags),
            "dpkts": str(packets),
            "doctets": str(octets),
            "Label": str(label),
        }

    def test_flow_start_uses_record_uptime(self):
        row = self.row(1, unix_seconds=1000)
        row["sysuptime"] = "100000"
        row["first"] = "99000"
        self.assertEqual(flow_start_epoch(row), 999.0)

    def test_labels_features_and_redaction(self):
        rows, audit = aggregate_rows([
            self.row(1, port=80, unix_seconds=1000),
            self.row(1, destination="10.1.1.21", port=443, unix_seconds=1005),
            self.row(0, source="10.1.1.30", port=25, unix_seconds=1010, protocol=17),
        ], b"fixed-test-salt")
        scan = next(item for item in rows if item["label"])
        benign = next(item for item in rows if not item["label"])
        self.assertEqual(scan["features"]["flows_per_10s_window"], 2)
        self.assertEqual(scan["features"]["distinct_destination_ports_capped_1024"], 2)
        self.assertEqual(benign["scenario"], "benign")
        self.assertEqual(set(scan["features"]), set(FEATURES))
        serialized = json.dumps(rows, sort_keys=True)
        for raw in ("10.1.1.10", "10.1.1.20", "10.1.1.21", "10.1.1.30", '"443"', '"40000"'):
            self.assertNotIn(raw, serialized)
        self.assertEqual(audit["scan_episode_groups"], 1)

    def test_mixed_label_window_is_positive_and_idle_gap_starts_episode(self):
        rows, audit = aggregate_rows([
            self.row(1, unix_seconds=1000),
            self.row(0, unix_seconds=1002),
            self.row(1, port=81, unix_seconds=1010),
            self.row(1, port=82, unix_seconds=1080),
        ], b"fixed-test-salt")
        scans = [item for item in rows if item["label"]]
        self.assertEqual(len(scans), 3)
        self.assertEqual(len({item["group_id"] for item in scans}), 2)
        self.assertEqual(audit["scan_episode_groups"], 2)
        self.assertTrue(all(item["scenario"] == "scan" for item in scans))

    def test_source_groups_are_disjoint_and_deterministic(self):
        groups = [f"{index:064x}" for index in range(20)]
        train, validation = split_groups(groups, b"split-secret")
        self.assertEqual((len(train), len(validation)), (14, 6))
        self.assertFalse(train & validation)
        self.assertEqual((train, validation), split_groups(groups, b"split-secret"))

    def test_duplicate_alerts_suppress_until_sixty_seconds_of_silence(self):
        source = "a" * 64
        rows = [{"source_id": source, "window_index": index} for index in (0, 1, 2, 9)]
        self.assertEqual(incident_decisions({"rows": rows}, np.ones(4, dtype=bool)).tolist(),
                         [True, False, False, True])

    def test_episode_and_benign_incident_metrics(self):
        source_a, source_b, source_c = "a" * 64, "b" * 64, "c" * 64
        rows = [
            {"source_id": source_a, "group_id": "1" * 64, "scenario": "scan",
             "window_index": 0, "label": 1, "features": {}},
            {"source_id": source_a, "group_id": "1" * 64, "scenario": "scan",
             "window_index": 1, "label": 1, "features": {}},
            {"source_id": source_a, "group_id": "2" * 64, "scenario": "scan",
             "window_index": 10, "label": 1, "features": {}},
            {"source_id": source_b, "group_id": "3" * 64, "scenario": "benign",
             "window_index": 0, "label": 0, "features": {}},
            {"source_id": source_b, "group_id": "3" * 64, "scenario": "benign",
             "window_index": 1, "label": 0, "features": {}},
            {"source_id": source_c, "group_id": "4" * 64, "scenario": "benign",
             "window_index": 0, "label": 0, "features": {}},
        ]
        data = {
            "y": np.asarray([row["label"] for row in rows], dtype=np.uint8),
            "rows": rows,
        }
        result = metrics(data, np.asarray([True, True, True, True, True, False]))
        self.assertEqual(result["episode_recall"], 1.0)
        self.assertEqual(result["on_time_episode_recall_at_60s"], 1.0)
        self.assertEqual(result["time_to_first_incident_seconds"]["median"], 10.0)
        self.assertEqual(result["false_incidents"], 1)
        self.assertEqual(result["false_incidents_per_benign_source_hour"], 0.5)

    def test_cutoff_uses_validation_and_respects_incident_budget(self):
        rows = [{
            "source_id": f"{index:064x}",
            "group_id": (f"{1000 + index:064x}" if index == 0 else f"{2000 + index:064x}"),
            "scenario": "scan" if index == 0 else "benign",
            "window_index": 0,
            "label": 1 if index == 0 else 0,
            "features": {},
        } for index in range(101)]
        data = {"rows": rows, "y": np.asarray([row["label"] for row in rows], dtype=np.uint8)}
        scores = np.asarray([0.9] + [0.85] + [0.1] * 99)
        selection, validation = select_incident_cutoff(data, scores)
        self.assertLessEqual(validation["false_incidents_per_benign_source_hour"], 0.01)
        self.assertEqual(validation["episode_recall"], 1.0)
        self.assertEqual(selection["selected_on"], "validation only; 201 score quantiles plus no-alert point")


if __name__ == "__main__":
    unittest.main()
