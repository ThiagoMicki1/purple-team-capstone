"""Focused contract, freeze-input, monitor, and recorder-policy regressions."""

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import threading
import types
import unittest
from datetime import datetime, timedelta, timezone
from http.server import ThreadingHTTPServer
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen
from unittest.mock import patch

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "lab" / "protection"), str(ROOT / "lab" / "checks"),
               str(ROOT / "scripts"), str(ROOT / "lab" / "ddos_flow")]
try:
    import fcntl  # noqa: F401
except ModuleNotFoundError:
    # Windows unit runs exercise one writer; the Linux Compose demo verifies real flock behavior.
    lock_stub = types.ModuleType("fcntl")
    lock_stub.LOCK_EX = 1
    lock_stub.flock = lambda *_: None
    sys.modules["fcntl"] = lock_stub
os.environ.setdefault("PURPLE_TEAM_APP_ID", "capstone-ddos-recorder")
os.environ.setdefault("PURPLE_TEAM_ENVIRONMENT", "isolated-ddos-lab")

import ddos_flow
import ddos_flow_benchmark as benchmark
import ids
import gate_operator
import proxy
from prepare_ddos_synthetic import rows_for_split


SECRET = b"test-only-ddos-flow-secret-32-byte-minimum"


def summary():
    return {"packets_per_second": 900.0, "bytes_per_second": 400000.0,
            "flows_per_window": 500.0, "distinct_source_count_bucket": 40.0,
            "syn_fraction": .55, "udp_fraction": .35, "icmp_fraction": .1,
            "mean_flow_duration_ms": 50.0, "bytes_per_packet": 260.0}


def event(window_id="1" * 32, **overrides):
    value = {"schema_version": 1, "app_id": ids.APP_ID, "environment": ids.ENVIRONMENT,
             "service_id": ddos_flow.SERVICE_ID, "route": ddos_flow.ROUTE,
             "window_id": window_id, "issued_at": datetime.now(timezone.utc).isoformat(),
             "window_seconds": 10, "summary": summary()}
    value.update(overrides)
    return value


class AlwaysAlert:
    version = "frozen-test-model"
    cutoff = .8
    model_sha256 = "b" * 64
    config_sha256 = "c" * 64

    def score(self, _summary):
        return {"score": .99, "threshold": .8, "alert": True,
                "feature_digest": "a" * 64, "model_version": self.version,
                "model_sha256": "b" * 64, "config_sha256": "c" * 64}


class DdosFlowTests(unittest.TestCase):
    def test_detector_image_includes_eager_ids_dependencies(self):
        dockerfile = (ROOT / "lab" / "Detector.Dockerfile").read_text(encoding="utf-8")
        dockerignore = (ROOT / "lab" / "Detector.Dockerfile.dockerignore").read_text(encoding="utf-8")
        for name in ("runtime.py", "input_profiles.py"):
            self.assertIn(f"lab/protection/{name}", dockerfile)
            self.assertIn(f"!lab/protection/{name}", dockerignore)

    def test_existing_ids_modes_do_not_require_the_ddos_runtime_module(self):
        code = f"""
import sys, types
from pathlib import Path
root = Path({str(ROOT)!r})
sys.path[:0] = [str(root / 'lab' / 'protection'), str(root / 'lab' / 'checks'), str(root / 'scripts')]
try:
    import fcntl
except ModuleNotFoundError:
    stub = types.ModuleType('fcntl'); stub.LOCK_EX = 1; stub.flock = lambda *_: None
    sys.modules['fcntl'] = stub
import ids
assert 'ddos_flow' not in sys.modules
"""
        completed = subprocess.run([sys.executable, "-B", "-c", code], cwd=ROOT,
                                   capture_output=True, text=True, check=False)
        self.assertEqual(completed.returncode, 0, completed.stderr)

    def test_projection_is_allowlisted_bounded_and_ordered(self):
        values = ddos_flow.project(summary())
        self.assertEqual(values.shape, (len(ddos_flow.FEATURES),))
        with self.assertRaises(ValueError):
            ddos_flow.project({**summary(), "src_ip": "192.0.2.1"})
        with self.assertRaises(ValueError):
            ddos_flow.project({**summary(), "packets_per_second": -1})
        with self.assertRaises(ValueError):
            ddos_flow.project({**summary(), "flows_per_window": 500.5})
        with self.assertRaises(ValueError):
            ddos_flow.project({**summary(), "syn_fraction": .9, "udp_fraction": .9})

    def test_signed_flow_summary_rejects_forged_stale_and_wrong_scope(self):
        body, signature = ddos_flow.sign_summary(event(), SECRET)
        accepted = ddos_flow.validate_signed_summary(body, signature, SECRET, ids.APP_ID, ids.ENVIRONMENT)
        self.assertEqual(accepted["window_id"], "1" * 32)
        with self.assertRaises(PermissionError):
            ddos_flow.validate_signed_summary(body, "0" * 64, SECRET, ids.APP_ID, ids.ENVIRONMENT)
        for bad in (event(app_id="wrong-app"), event(issued_at=(
                datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat())):
            bad_body, bad_signature = ddos_flow.sign_summary(bad, SECRET)
            with self.assertRaises(ValueError):
                ddos_flow.validate_signed_summary(bad_body, bad_signature, SECRET,
                                                  ids.APP_ID, ids.ENVIRONMENT)

    def test_generator_keeps_episode_groups_disjoint_and_labels_predeclared_windows(self):
        train, train_counts, train_scenarios = rows_for_split("train", 91)
        valid, valid_counts, valid_scenarios = rows_for_split("validation", 92)
        self.assertEqual(train_counts, {"positive": 30, "benign": 120})
        self.assertEqual(valid_counts, {"positive": 30, "benign": 120})
        self.assertEqual(sum(train_scenarios.values()), 150)
        self.assertEqual(sum(valid_scenarios.values()), 150)
        train_ids = {row["episode_id"] for row in train}
        valid_ids = {row["episode_id"] for row in valid}
        self.assertFalse(train_ids & valid_ids)
        for row in train + valid:
            positive = row["scenario"] in {
                "distributed_udp", "distributed_syn", "low_rate_multivector"}
            self.assertEqual(row["label"], int(positive and row["window_index"] >= 2))

    def test_loader_rejects_wrong_schedule_and_cutoff_respects_validation_budget(self):
        rows, _, _ = rows_for_split("train", 93)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "train.jsonl"
            path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
            data = benchmark.load_partition(path)
            self.assertEqual(data["group_count"], 150)
            result = benchmark.metrics(data, data["y"] == 1)
            self.assertEqual(result["support"]["positive_episode_groups"], 30)
            self.assertEqual(result["support"]["benign_episode_groups"], 120)
            pre_onset_only = data["y"] == 0
            pre_onset_only &= np.isin(data["groups"], list({
                row["episode_id"] for row in rows if row["label"] == 1}))
            result = benchmark.metrics(data, pre_onset_only)
            self.assertEqual(result["false_alerted_benign_groups"], 0)
            self.assertEqual(result["positive_episodes_with_pre_onset_false_alert"], 30)
            rows[0]["label"] = 1 - rows[0]["label"]
            path.write_text(json.dumps(rows[0]) + "\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                benchmark.load_partition(path)
        y = [1, 1, 0, 0, 0, 0]
        scores = [.95, .8, .9, .3, .2, .1]
        selected = benchmark.select_cutoff(y, scores, budget=.25)
        self.assertEqual(selected["cutoff"], .8)
        self.assertLessEqual(selected["validation_fpr"], .25)

    def test_zero_alert_wilson_bound_does_not_claim_zero_population_risk(self):
        interval = benchmark.wilson_interval(0, 120)
        self.assertEqual(interval[0], 0.0)
        self.assertGreater(interval[1], 0.0)

    def test_real_ids_handler_records_redacted_alert_and_suppresses_duplicate(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            previous_state = ids.STATE
            previous_latest = os.environ.get("PURPLE_TEAM_DDOS_LATEST_PATH")
            ids.STATE = root / "ids-incidents.json"
            os.environ["PURPLE_TEAM_DDOS_LATEST_PATH"] = str(root / "latest.json")
            server = ids.ScoringServer(("127.0.0.1", 0), ids.ScoringHandler)
            server.ddos_flow_model = AlwaysAlert()
            server.ddos_hmac_secret = SECRET
            server.app_event_secret = ""
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                body, signature = ddos_flow.sign_summary(event(), SECRET)
                request = Request(f"http://127.0.0.1:{server.server_port}/flow-summary", data=body,
                                  headers={"Content-Type": "application/json",
                                           "X-Purple-Signature": signature}, method="POST")
                with urlopen(request, timeout=2) as response:
                    first = json.loads(response.read())
                with urlopen(request, timeout=2) as response:
                    duplicate = json.loads(response.read())
                self.assertEqual(first["decision"], "alert")
                self.assertEqual(first["incident_action"], "incident_created")
                self.assertEqual(duplicate["incident_action"], "duplicate_suppressed")
                incidents = json.loads(ids.STATE.read_text(encoding="utf-8"))
                self.assertEqual(len(incidents), 1)
                evidence = next(iter(incidents.values()))["evidence"]
                self.assertNotIn("summary", evidence)
                self.assertNotIn("src_ip", evidence)
                self.assertFalse(evidence["raw_summary_serialized"])
                self.assertEqual(json.loads((root / "latest.json").read_text())["decision"], "alert")
                forged = Request(f"http://127.0.0.1:{server.server_port}/flow-summary", data=body,
                                 headers={"Content-Type": "application/json",
                                          "X-Purple-Signature": "0" * 64}, method="POST")
                with self.assertRaises(HTTPError) as rejected:
                    urlopen(forged, timeout=2)
                self.assertEqual(rejected.exception.code, 403)
                self.assertEqual(json.loads((root / "latest.json").read_text())["decision"], "no_score")
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=2)
                ids.STATE = previous_state
                if previous_latest is None:
                    os.environ.pop("PURPLE_TEAM_DDOS_LATEST_PATH", None)
                else:
                    os.environ["PURPLE_TEAM_DDOS_LATEST_PATH"] = previous_latest

    def test_gate_is_exact_scope_fail_open_stale_safe_and_expires(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            old_frozen = proxy.FROZEN
            old_approved = proxy.APPROVED_CONFIG_SHA256
            proxy.FROZEN = root
            model_sha = "a" * 64
            config_path = root / "config.json"
            config_path.write_text(json.dumps({"model_cutoff": .8}), encoding="utf-8")
            config_sha = hashlib.sha256(config_path.read_bytes()).hexdigest()
            proxy.APPROVED_CONFIG_SHA256 = config_sha
            (root / "frozen.json").write_text(json.dumps({
                "model_sha256": model_sha, "config_sha256": config_sha,
                "candidate": "frozen-test-model"}), encoding="utf-8")
            now = datetime.now(timezone.utc)
            gate = {"mode": "active", "approval_id": gate_operator.APPROVAL_ID,
                    "service_id": ddos_flow.SERVICE_ID, "method": "GET", "route": ddos_flow.ROUTE,
                    "model_sha256": model_sha, "config_sha256": config_sha,
                    "threshold": .8, "expiry_seconds": 600,
                    "expires_at": (now + timedelta(minutes=10)).isoformat()}
            latest = {"service_id": ddos_flow.SERVICE_ID, "route": ddos_flow.ROUTE,
                      "model_version": "frozen-test-model", "model_sha256": model_sha,
                      "config_sha256": config_sha, "threshold": .8, "decision": "alert",
                      "timestamp": now.isoformat()}
            try:
                self.assertEqual(proxy.gate_decision("GET", ddos_flow.ROUTE, gate, latest, True, now)[0], True)
                for method, route, state, decision, ready in (
                        ("GET", "/ddos-recorder/control", gate, latest, True),
                        ("GET", ddos_flow.ROUTE, gate, None, True),
                        ("GET", ddos_flow.ROUTE, gate, {**latest, "decision": "benign"}, True),
                        ("GET", ddos_flow.ROUTE, gate, latest, False),
                        ("POST", ddos_flow.ROUTE, gate, latest, True),
                        ("GET", ddos_flow.ROUTE,
                         {**gate, "expires_at": (now - timedelta(seconds=1)).isoformat()}, latest, True),
                        ("GET", ddos_flow.ROUTE, {**gate, "route": "/elsewhere"}, latest, True),
                        ("GET", ddos_flow.ROUTE, gate,
                         {**latest, "timestamp": (now - timedelta(minutes=2)).isoformat()}, True),
                        ("GET", ddos_flow.ROUTE, gate,
                         {key: value for key, value in latest.items() if key != "config_sha256"}, True),
                        ("GET", ddos_flow.ROUTE, gate,
                         {**latest, "config_sha256": "f" * 64}, True)):
                    with self.subTest(route=route, method=method, ready=ready):
                        blocked, _ = proxy.gate_decision(method, route, state, decision, ready, now)
                        self.assertFalse(blocked)
                with self.assertRaises(ValueError):
                    gate_operator.activate("wrong-approval")
            finally:
                proxy.FROZEN = old_frozen
                proxy.APPROVED_CONFIG_SHA256 = old_approved

    def test_missing_or_mismatched_config_hash_forwards_target_request(self):
        class Upstream:
            status = 200

            def __enter__(self):
                return self

            def __exit__(self, *_):
                return False

            def read(self, _limit):
                return b'{"recorded":true}'

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config_path = root / "config.json"
            config_path.write_text(json.dumps({"model_cutoff": .8}), encoding="utf-8")
            config_sha = hashlib.sha256(config_path.read_bytes()).hexdigest()
            model_sha = "a" * 64
            (root / "frozen.json").write_text(json.dumps({
                "model_sha256": model_sha, "config_sha256": config_sha,
                "candidate": "frozen-test-model"}), encoding="utf-8")
            now = datetime.now(timezone.utc)
            gate = {"mode": "active", "approval_id": gate_operator.APPROVAL_ID,
                    "service_id": ddos_flow.SERVICE_ID, "method": "GET", "route": ddos_flow.ROUTE,
                    "model_sha256": model_sha, "config_sha256": config_sha,
                    "threshold": .8, "expiry_seconds": 600,
                    "expires_at": (now + timedelta(minutes=10)).isoformat()}
            latest = {"service_id": ddos_flow.SERVICE_ID, "route": ddos_flow.ROUTE,
                      "model_version": "frozen-test-model", "model_sha256": model_sha,
                      "config_sha256": config_sha, "threshold": .8, "decision": "alert",
                      "timestamp": now.isoformat()}
            gate_path, latest_path = root / "active.json", root / "latest.json"
            gate_path.write_text(json.dumps(gate), encoding="utf-8")
            old = (proxy.FROZEN, proxy.GATE_STATE, proxy.LATEST)
            proxy.FROZEN, proxy.GATE_STATE, proxy.LATEST = root, gate_path, latest_path
            proxy.APPROVED_CONFIG_SHA256 = config_sha
            server = ThreadingHTTPServer(("127.0.0.1", 0), proxy.Handler)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                for invalid in (
                        {key: value for key, value in latest.items() if key != "config_sha256"},
                        {**latest, "config_sha256": "f" * 64}):
                    latest_path.write_text(json.dumps(invalid), encoding="utf-8")
                    with self.subTest(config_sha=invalid.get("config_sha256")):
                        with patch("proxy.monitor_ready", return_value=True), \
                                patch("proxy.urlopen", return_value=Upstream()):
                            with urlopen(f"http://127.0.0.1:{server.server_port}{ddos_flow.ROUTE}",
                                         timeout=2) as response:
                                self.assertEqual(response.status, 200)
                                self.assertEqual(json.loads(response.read()), {"recorded": True})
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=2)
                proxy.FROZEN, proxy.GATE_STATE, proxy.LATEST = old
                proxy.APPROVED_CONFIG_SHA256 = gate_operator.APPROVED_CONFIG_SHA256

    def test_gate_activation_requires_agreed_config_hashes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "gate").mkdir()
            candidate, model_sha, test_sha = "frozen-test-model", "a" * 64, "d" * 64
            config_path = root / "config.json"
            config_path.write_text(json.dumps({"model_cutoff": .8}), encoding="utf-8")
            config_sha = hashlib.sha256(config_path.read_bytes()).hexdigest()
            (root / "frozen.json").write_text(json.dumps({
                "status": "frozen_before_test_read", "candidate": candidate,
                "model_sha256": model_sha, "config_sha256": config_sha,
                "data_sha256": {"sealed_test": test_sha}}), encoding="utf-8")
            (root / "final-results.json").write_text(json.dumps({
                "candidate": candidate, "test_sha256": test_sha,
                "model_gate_eligible_for_controlled_lab_alert": True}), encoding="utf-8")
            now = datetime.now(timezone.utc)
            latest = {"service_id": ddos_flow.SERVICE_ID, "route": ddos_flow.ROUTE,
                      "model_version": candidate, "model_sha256": model_sha,
                      "config_sha256": config_sha, "threshold": .8,
                      "decision": "alert", "timestamp": now.isoformat()}
            latest_path, state_path = root / "latest.json", root / "gate" / "active.json"
            saved = {name: getattr(gate_operator, name) for name in
                     ("BUNDLE", "LATEST", "STATE", "APPROVED_CONFIG_SHA256")}
            try:
                gate_operator.BUNDLE, gate_operator.LATEST, gate_operator.STATE = root, latest_path, state_path
                gate_operator.APPROVED_CONFIG_SHA256 = config_sha
                for invalid in (
                        {key: value for key, value in latest.items() if key != "config_sha256"},
                        {**latest, "config_sha256": "f" * 64}):
                    latest_path.write_text(json.dumps(invalid), encoding="utf-8")
                    with self.assertRaisesRegex(ValueError, "configuration hashes must agree"):
                        gate_operator.activate(gate_operator.APPROVAL_ID)
                    self.assertFalse(state_path.exists())
                config_path.write_text(json.dumps({"model_cutoff": .81}), encoding="utf-8")
                latest_path.write_text(json.dumps(latest), encoding="utf-8")
                with self.assertRaisesRegex(ValueError, "configuration hashes must agree"):
                    gate_operator.activate(gate_operator.APPROVAL_ID)
                self.assertFalse(state_path.exists())
                config_path.write_text(json.dumps({"model_cutoff": .8}), encoding="utf-8")
                latest_path.write_text(json.dumps(latest), encoding="utf-8")
                active = gate_operator.activate(gate_operator.APPROVAL_ID)
                self.assertEqual(active["config_sha256"], config_sha)
                self.assertEqual(json.loads(state_path.read_text())["config_sha256"], config_sha)
                gate_operator.retire(gate_operator.APPROVAL_ID)
            finally:
                for name, value in saved.items():
                    setattr(gate_operator, name, value)


if __name__ == "__main__":
    unittest.main()
