"""Exercise the frozen SQLi decision against the disposable local recorder."""

import hashlib
import json
import os
import sys
import threading
import types
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import urlopen

import joblib

ROOT = Path(__file__).resolve().parents[4]
sys.path[:0] = [str(ROOT / "scripts"), str(ROOT / "lab" / "checks"),
               str(ROOT / "lab" / "gate"), str(ROOT / "lab" / "protection")]

if os.name == "nt":
    sys.modules["fcntl"] = types.SimpleNamespace(LOCK_EX=0, flock=lambda *_args: None)

import demo
import fixture_release
import inventory_fixture

HERE = Path(__file__).resolve().parent
PACKAGE = HERE / "candidate-package-v1"
ATTEMPT = HERE / "attempt-2"
ROUTER_PATH = ROOT / "evidence/original-workflow/ten-category-phase-5/phase5-sqli-controlled-benchmark-20261122/step2-profile-router-freeze-v2.json"
ROUTER_SHA = "96153eb4570091d8ca8de05e0c721dc35770ecdd91ecafd6e16f9e2d895beac5"
MODEL_SHA = "e8f8e610ae56f9d9169b1a8bff582ec9c22bf27738e0659408a3716839d76f76"
VECTORIZER_SHA = "daf8b2330557e9ca4feb28a340417626bc4c9394f0b4474891ec28c7fce184cb"
FINGERPRINT = "b6a234a6bab4b2b10c99a1f814a91e92e014c594eec6a2d24bece5c497421804"
THRESHOLD_A = 0.20708153611682614
THRESHOLD_B = 0.35786529154200997


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def last_json_line(path):
    for line in reversed(path.read_text(encoding="utf-8").splitlines()):
        if line.lstrip().startswith("{"):
            return json.loads(line)
    raise AssertionError("No JSON result line in staging log")


def make_signal(score, threshold):
    return {"source": "controlled_lab_model_decision", "eligible": True,
            "scores": {"sqli": score}, "flags": {"sqli": score >= threshold}}


class CountingRecorder(fixture_release.Handler):
    def do_GET(self):
        self.server.paths.append(urlsplit(self.path).path)
        super().do_GET()


class GateToRecorder(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def do_GET(self):
        route = "inventory" if urlsplit(self.path).path == "/purple-fixtures/inventory" else "other"
        outcome = demo.decide(self.server.state, route, self.server.signal)
        status = 403
        if outcome["forward"]:
            try:
                with urlopen(self.server.recorder + self.path, timeout=3) as response:
                    response.read(4096)
                    status = response.status
            except HTTPError as error:
                status = error.code
        self.server.results.append({"route": route, "http_status": status,
                                    "forward": outcome["forward"], "alert": outcome["alert"],
                                    "reason": outcome["reason"]})
        self.send_response(status)
        self.send_header("Content-Length", "0")
        self.end_headers()


def main():
    contract = read_json(PACKAGE / "contract.json")
    router = read_json(ROUTER_PATH)
    comparison = read_json(ATTEMPT / "parameterized-search-ids-comparison.json")
    incident = read_json(ATTEMPT / "candidate-positive-incident.json")
    scorer = read_json(ATTEMPT / "candidate-positive-scorer-result.json")
    http = read_json(ATTEMPT / "parameterized-search-http-results.json")
    latest = HERE / "attempt-3"
    latest_score = last_json_line(latest / "compose-score-offline-fixture.log")
    latest_incident = last_json_line(latest / "compose-verify-positive-incident.log")
    compose_cleanup = (latest / "compose-down.log").read_text(encoding="utf-8")

    assert sha256(ROUTER_PATH) == ROUTER_SHA
    assert sha256(PACKAGE / "model.joblib") == MODEL_SHA == contract["model_sha256"]
    assert sha256(PACKAGE / "vectorizer.joblib") == VECTORIZER_SHA == contract["vectorizer_sha256"]
    assert contract["model_fingerprint"] == FINGERPRINT
    assert contract["threshold"] == THRESHOLD_B
    assert sha256(PACKAGE / "contract.json") == comparison["candidate_contract_sha256"]
    assert router["models_unchanged"]["A"]["threshold"] == THRESHOLD_A
    assert router["models_unchanged"]["B"]["threshold"] == THRESHOLD_B
    assert router["profile_selection"]["juice_shop_query"]["selected_model"] == "B"
    assert http["status"] == "PASS" and len(http["cases"]) == 9
    assert all(row["http_status"] == 200 for row in http["cases"])
    assert all(row["decoded_handoff_matches_expected"] for row in comparison["cases"]
               if row["case"] not in ("empty_q", "missing_q"))
    assert sum(row["input_only_scored"] for row in comparison["cases"]) == 7
    assert sum(not row["input_only_scored"] for row in comparison["cases"]) == 2
    assert comparison["raw_search_values_in_ids_log"] is False
    assert comparison["raw_offline_fixture_in_ids_log"] is False
    assert comparison["status"] == "PASS"

    positive = comparison["candidate_positive_fixture"]
    positive_score = float(positive["development_model_score"])
    positive_threshold = float(positive["candidate_threshold"])
    assert positive_threshold == THRESHOLD_B and positive_score >= positive_threshold
    assert incident["candidate_alert"] is True and incident["candidate_fingerprint"] == FINGERPRINT
    assert incident["candidate_threshold"] == positive_threshold
    assert incident["correlation_id"] == scorer["correlation_id"] == comparison["candidate_positive_fixture"]["incident"]["correlation_id"]
    assert incident["status"] == scorer["status"] == "PASS"
    assert incident["disposition"] == "monitor_only"
    assert incident["raw_fixture_in_incident"] is False and incident["raw_target_recorded"] is False
    assert scorer["fixture_sha256"] == positive["fixture_sha256"]
    assert positive["incident"] == incident
    assert latest_score["status"] == latest_incident["status"] == "PASS"
    assert latest_score["correlation_id"] == latest_incident["correlation_id"]
    assert latest_score["fixture_sha256"] == positive["fixture_sha256"]
    assert latest_incident["candidate_fingerprint"] == FINGERPRINT
    assert latest_incident["candidate_threshold"] == THRESHOLD_B and latest_incident["candidate_alert"]
    assert latest_incident["raw_fixture_in_incident"] is False
    assert latest_incident["raw_target_recorded"] is False
    assert "ids-state Removed" in compose_cleanup and "_origin Removed" in compose_cleanup

    model = joblib.load(PACKAGE / "model.joblib")
    vectorizer = joblib.load(PACKAGE / "vectorizer.joblib")
    positive_column = list(model.classes_).index(True)
    benign_value = "Lime & Pear"
    benign_score = float(model.predict_proba(vectorizer.transform([benign_value]))[0, positive_column])
    benign_flag = benign_score >= THRESHOLD_B
    assert not benign_flag

    calls = []

    def record_lookup(value):
        result = inventory_fixture.describe_lookup(value)
        assert result[0] == "SELECT sku FROM inventory WHERE name = ?"
        assert result[1] == (value,)
        calls.append("inventory_lookup")
        return result

    recorder = ThreadingHTTPServer(("127.0.0.1", 0), CountingRecorder)
    recorder.release = "previous"
    recorder.revisions = {}
    recorder.recorders = {"/purple-fixtures/inventory": (record_lookup, benign_value)}
    recorder.paths = []
    recorder_thread = threading.Thread(target=recorder.serve_forever, daemon=True)
    recorder_thread.start()

    gate_state = {"findings": {"PT-SQLI-001": {"gate_enabled": True, "mode": "gate",
                                                 "ids_response": False}}}
    gateway = ThreadingHTTPServer(("127.0.0.1", 0), GateToRecorder)
    gateway.state = gate_state
    gateway.signal = make_signal(positive_score, positive_threshold)
    gateway.recorder = "http://127.0.0.1:%s" % recorder.server_port
    gateway.results = []
    gateway_thread = threading.Thread(target=gateway.serve_forever, daemon=True)
    gateway_thread.start()

    def request(path, signal):
        gateway.signal = signal
        try:
            with urlopen("http://127.0.0.1:%s%s" % (gateway.server_port, path), timeout=3) as response:
                response.read(256)
                return response.status
        except HTTPError as error:
            error.read(256)
            return error.code

    cleanup = False
    try:
        positive_status = request("/purple-fixtures/inventory", make_signal(positive_score, positive_threshold))
        assert positive_status == 403
        assert recorder.paths == [] and calls == []

        benign_signal = make_signal(benign_score, THRESHOLD_B)
        benign_status = request("/purple-fixtures/inventory", benign_signal)
        assert benign_status == 200
        assert calls == ["inventory_lookup"]

        out_of_scope_status = request("/revision", make_signal(positive_score, positive_threshold))
        assert out_of_scope_status == 200
        assert recorder.paths == ["/purple-fixtures/inventory", "/revision"]

        observed = gateway.results
        assert observed[0]["forward"] is False and observed[0]["reason"] == "simulated_gate_block"
        assert observed[1]["forward"] is True and observed[1]["reason"] == "uncertain"
        assert observed[2]["forward"] is True and observed[2]["reason"] == "outside_finding_scope"
    finally:
        gateway.shutdown()
        gateway.server_close()
        recorder.shutdown()
        recorder.server_close()
        gateway_thread.join(timeout=3)
        recorder_thread.join(timeout=3)
        cleanup = not gateway_thread.is_alive() and not recorder_thread.is_alive()

    assert cleanup
    result = {
        "status": "PASS",
        "scope": "SQLi only; local loopback ephemeral gate adapter and disposable recorder",
        "frozen": {"router_sha256": ROUTER_SHA, "profile": "juice_shop_query", "selected_model": "B",
                   "model_fingerprint": FINGERPRINT, "model_sha256": MODEL_SHA,
                   "vectorizer_sha256": VECTORIZER_SHA,
                   "contract_sha256": comparison["candidate_contract_sha256"],
                   "threshold_A": THRESHOLD_A, "threshold_B": THRESHOLD_B},
        "benign_app_handoff": {"status": "PASS", "app_revision": http["source_revision"],
                               "app_image_id": http["image_id"], "http_200_cases": 9,
                               "decoded_nonempty_handoffs_matched": 7,
                               "empty_or_missing_no_score_cases": 2,
                               "benign_sqli_alerts": comparison["benign_alert_counts"]["input_only"]},
        "ids": {"status": incident["status"], "event": incident["event"],
                "incident_id": incident["incident_id"], "correlation_id": incident["correlation_id"],
                "source": incident["source"], "disposition": incident["disposition"],
                "model_score": positive_score, "threshold": positive_threshold,
                "alert": incident["candidate_alert"], "redacted": not incident["raw_fixture_in_incident"]
                and not incident["raw_target_recorded"], "app_revision": comparison["source_revision"],
                "app_image_id": comparison["app_image_id"], "ids_image_id": comparison["detector_image_id"],
                "latest_isolated_rerun": {"correlation_id": latest_incident["correlation_id"],
                                          "incident_id": latest_incident["incident_id"],
                                          "status": latest_incident["status"],
                                          "same_fixture_sha256": latest_score["fixture_sha256"] == positive["fixture_sha256"],
                                          "redacted": not latest_incident["raw_fixture_in_incident"]
                                          and not latest_incident["raw_target_recorded"]}},
        "recorder_gate": {
            "positive_model_decision": {**observed[0], "score": positive_score,
                                         "threshold": positive_threshold, "model_fingerprint": FINGERPRINT,
                                         "recorder_calls": 0},
            "benign_model_decision": {**observed[1], "score": benign_score,
                                      "threshold": THRESHOLD_B, "positive": benign_flag,
                                      "recorder_calls": 1},
            "out_of_scope_positive_decision": {**observed[2], "score": positive_score,
                                               "threshold": positive_threshold,
                                               "recorder_paths": 1},
            "cleanup_verified": cleanup,
            "compose_cleanup_verified": True,
            "transport": "127.0.0.1 only; ephemeral ports",
        },
        "limits": [
            "The IDS incident is the previously successful exact-artifact monitor-only run; its positive fixture stayed offline.",
            "The disposable gate harness passes the same score, threshold, and derived positive flag into the existing lab decision helper using a test-only source label.",
            "The IDS event intentionally omits the numeric score; the redacted scorer comparison carries it and shares a correlation ID with the incident.",
            "The normal offline_model source remains monitor-only; this does not enable shared gate enforcement or production blocking.",
            "The benign below-threshold score is forwarded with the existing helper's uncertain alert classification.",
        ],
    }
    output = HERE / "gate-decision-proof.json"
    output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
