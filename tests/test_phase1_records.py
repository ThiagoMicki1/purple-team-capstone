"""Check scoped IDS records and per-finding gate state without running a gate."""

import contextlib
import http.client
import io
import json
from pathlib import Path
import sys
import tempfile
import threading
import types
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "lab" / "checks"))
sys.path.insert(0, str(ROOT / "lab" / "protection"))
try:
    import fcntl
except ModuleNotFoundError:
    # These tests exercise record and state behavior, not POSIX file locking.
    sys.modules["fcntl"] = types.SimpleNamespace(LOCK_EX=0, flock=lambda *_args: None)

import gate
import ids


SQLI = "PT-SQLI-001"
XSS = "PT-XSS-001"


class FlaggedDetector:
    contract = {"model_version": "test-model-v1"}

    def score(self, _request):
        return {"scores": {"sqli": 0.99, "xss": 0.0}, "flags": {"sqli": True, "xss": False}}


class Phase1RecordTest(unittest.TestCase):
    def test_decision_record_has_scope_model_finding_and_outcome(self):
        result = {"classification": ["sqli"], "finding_id": SQLI, "rule_version": gate.RULE_VERSION,
                  "disposition": "blocked", "source": "controlled_lab"}
        with patch.object(ids, "APP_ID", "test-app"), patch.object(ids, "ENVIRONMENT", "isolated-test"):
            event = ids.event_record("/same-route", result, "frozen-model-v1")

        self.assertEqual(event["app_id"], "test-app")
        self.assertEqual(event["environment"], "isolated-test")
        self.assertEqual(event["model_version"], "frozen-model-v1")
        self.assertEqual(event["rule_version"], gate.RULE_VERSION)
        self.assertEqual(event["categories"], ["sqli"])
        self.assertEqual(event["finding_id"], SQLI)
        self.assertEqual(event["enforcement_outcome"], "blocked")
        self.assertEqual(event["classification"], ["sqli"])

    def test_findings_keep_independent_state_when_their_route_matches(self):
        with tempfile.TemporaryDirectory() as directory:
            with (patch.object(gate, "STATE", Path(directory)),
                  patch.dict(gate.FINDING_ROUTES, {SQLI: "/same-route", XSS: "/same-route"}),
                  contextlib.redirect_stdout(io.StringIO())):
                gate.marker(SQLI, "active").touch()
                gate.marker(XSS, "active").touch()
                gate.marker(SQLI, "active").replace(gate.marker(SQLI, "retired"))
                gate.audit("retire", SQLI, "active")
                gate.audit("preserve", XSS, "active")
                self.assertEqual(gate.mode(SQLI), "retired")
                self.assertEqual(gate.mode(XSS), "active")

            records = [json.loads(line) for line in (Path(directory) / "audit.jsonl").read_text().splitlines()]
            self.assertEqual({row["finding_id"] for row in records}, {SQLI, XSS})
            self.assertEqual({row["route"] for row in records}, {"/same-route"})
            self.assertEqual({row["category"] for row in records}, {"sqli", "xss"})
            self.assertTrue(all(row["app_id"] == ids.APP_ID and row["environment"] == ids.ENVIRONMENT
                                and row["rule_version"] == gate.RULE_VERSION for row in records))

    def test_spoofed_http_events_cannot_create_or_retire_gate_state(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            gate_state, ids_state = root / "gate", root / "ids"
            gate_state.mkdir()
            ids_state.mkdir()
            emitted = []
            with (patch.object(gate, "STATE", gate_state),
                  patch.object(ids, "STATE", ids_state / "incidents.json"),
                  patch.object(ids, "emit", side_effect=emitted.append)):
                gate.marker(SQLI, "active").touch()
                server = ids.ScoringServer(("127.0.0.1", 0), ids.ScoringHandler)
                server.detector = FlaggedDetector()
                server.inert = False
                server.inert_route = None
                server.routes = set()
                server.gate = gate
                thread = threading.Thread(target=server.serve_forever, daemon=True)
                thread.start()
                try:
                    def request(path, route):
                        connection = http.client.HTTPConnection(*server.server_address, timeout=3)
                        try:
                            connection.request("GET", path, headers={"X-Purple-Route": route})
                            response = connection.getresponse()
                            status = response.status
                            response.read()
                            return status
                        finally:
                            connection.close()

                    self.assertEqual(request("/gate", "/forged-route"), 404)
                    self.assertEqual(request("/retire/PT-SQLI-001", "/purple-fixtures/inventory"), 404)
                    self.assertEqual(request("/score", "/purple-fixtures/inventory"), 204)
                    self.assertEqual(gate.mode(SQLI), "active")
                    self.assertEqual(gate.mode(XSS), "ids")
                    self.assertFalse(gate.marker(XSS, "active").exists())
                    self.assertEqual(emitted[0]["event"], "detector_alert")
                    self.assertEqual(emitted[0]["app_id"], ids.APP_ID)
                    self.assertEqual(emitted[0]["environment"], ids.ENVIRONMENT)
                    self.assertEqual(emitted[0]["finding_id"], SQLI)
                    self.assertEqual(emitted[0]["enforcement_outcome"], "forwarded")
                    incidents = json.loads((ids_state / "incidents.json").read_text())
                    self.assertEqual(len(incidents), 1)
                    self.assertEqual(incidents[next(iter(incidents))]["evidence"], emitted[0])
                finally:
                    server.shutdown()
                    server.server_close()
                    thread.join(timeout=3)


if __name__ == "__main__":
    unittest.main()
