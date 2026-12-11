"""Exercise the capstone's policy with trusted inputs on disposable recorder routes."""

import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from demo import FINDINGS, decide, simulated


CONTROL = Path("/control")
RECORDER_CASES = {
    "": ("DVWA-SQLI-001", "inventory", "state.json"),
    "/xss": ("DVWA-XSS-001", "display", "state-xss.json"),
}


def controlled_decision(control, finding, alias):
    if (not isinstance(control, dict) or control.get("finding_id") != finding
            or control.get("mode") not in ("monitor", "active")
            or control.get("stimulus") not in ("benign", "eligible")
            or not isinstance(control.get("source_revision"), str)):
        raise ValueError("Invalid recorder control")
    active = control["mode"] == "active"
    fixture, family = FINDINGS[alias]
    state = {"findings": {fixture: {
        "gate_enabled": active, "mode": "gate" if active else "ids", "ids_response": False,
    }}}
    signal = simulated(family, .99) if control["stimulus"] == "eligible" else simulated()
    return {**decide(state, alias, signal), "finding_id": finding}


class Recorder(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def reply(self, status, body=None):
        self.send_response(status)
        if body is not None:
            self.send_header("Content-Type", "application/json")
        self.end_headers()
        if body is not None:
            self.wfile.write(json.dumps(body).encode())

    def do_GET(self):
        if self.path == "/health":
            self.reply(200)
            return
        prefix, _, action = self.path.rpartition("/")
        if prefix not in RECORDER_CASES:
            self.reply(404)
            return
        finding, alias, file_name = RECORDER_CASES[prefix]
        snapshot = self.server.snapshots[prefix]
        if action == "snapshot":
            self.reply(200, snapshot)
        elif action == "record":
            snapshot["recorder_calls"] += 1
            self.reply(200, {"recorder": True})
        elif action == "decision":
            try:
                control = json.loads((CONTROL / file_name).read_text(encoding="utf-8"))
                outcome = controlled_decision(control, finding, alias)
            except (OSError, ValueError):
                self.reply(503)
                return
            snapshot["decision"] = outcome
            if outcome["alert"] and outcome["forward"]:
                snapshot["incident"] = {
                    "finding_id": finding, "source": "simulated", "status": "open",
                    "source_revision": control["source_revision"], "rule_version": "capstone-simulated-v1",
                }
            self.reply(204 if outcome["forward"] else 403)
        else:
            self.reply(404)


if __name__ == "__main__":
    with HTTPServer(("0.0.0.0", 8000), Recorder) as server:
        server.snapshots = {prefix: {"recorder_calls": 0, "decision": None, "incident": None}
                            for prefix in RECORDER_CASES}
        server.serve_forever()
