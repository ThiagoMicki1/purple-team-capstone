"""Review-only proof of the proposed process adapter boundary; no process is launched."""

import hashlib
import hmac
import http.client
import json
import os
import sys
import tempfile
import threading
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "lab" / "protection"))
try:
    import fcntl
except ModuleNotFoundError:
    import types
    sys.modules["fcntl"] = types.SimpleNamespace(LOCK_EX=0, flock=lambda *_args: None)
import ids

FINDING = "PT-OS-COMMAND-INJECTION-001"
POLICY = ("os_command_injection", "/process-adapter/catalog", "catalog.lookup",
          "process-adapter-policy-v1")
SECRET = "phase-three-process-adapter-test-secret-32-bytes"
REVISION = "b" * 40
ALLOWED = {"sku-001", "sku-002"}
WORKER = ROOT / "lab" / "checks" / "process_adapter_worker.py"
ATTACK = "sku-001; whoami"


class Response:
    def __init__(self, status):
        self.status = status

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False


def main():
    ids.APP_EVENT_POLICY[FINDING] = POLICY
    with tempfile.TemporaryDirectory() as temporary:
        state = Path(temporary) / "incidents.json"
        emitted = []
        with (patch.object(ids, "STATE", state), patch.object(ids, "APP_ID", "test-app"),
              patch.object(ids, "ENVIRONMENT", "isolated-test"),
              patch.object(ids, "emit", side_effect=emitted.append),
              patch.dict(os.environ, {"PURPLE_TEAM_SOURCE_REVISION": REVISION})):
            server = ids.ScoringServer(("127.0.0.1", 0), ids.ScoringHandler)
            server.app_event_secret = SECRET
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            sent = []

            def report_denial():
                event = {
                    "app_id": "test-app", "environment": "isolated-test",
                    "category": POLICY[0], "route": POLICY[1], "operation": POLICY[2],
                    "finding_id": FINDING, "source_revision": REVISION, "decision": "deny",
                    "rule_version": POLICY[3], "timestamp": datetime.now(timezone.utc).isoformat()
                }
                body = json.dumps(event, separators=(",", ":")).encode()
                signature = hmac.new(SECRET.encode(), body, hashlib.sha256).hexdigest()
                connection = http.client.HTTPConnection(*server.server_address, timeout=3)
                try:
                    connection.request("POST", "/app-event", body, {
                        "Content-Type": "application/json", "X-Purple-Signature": signature
                    })
                    response = connection.getresponse()
                    status = response.status
                    response.read()
                finally:
                    connection.close()
                sent.append(event)
                return status == 204

            runner = Mock(return_value=SimpleNamespace(stdout='{"sku":"sku-001"}'))

            def lookup(item):
                if not isinstance(item, str) or item not in ALLOWED:
                    report_denial()
                    raise PermissionError("Unsupported catalog item")
                completed = runner(
                    [sys.executable, str(WORKER), "lookup", item],
                    shell=False, check=True, capture_output=True, text=True, timeout=2
                )
                return json.loads(completed.stdout)

            try:
                with patch.dict(os.environ, {
                    "PURPLE_TEAM_EVENT_SECRET": SECRET,
                    "PURPLE_TEAM_SOURCE_REVISION": REVISION,
                    "PURPLE_TEAM_APP_ID": "test-app",
                    "PURPLE_TEAM_ENVIRONMENT": "isolated-test"
                }):
                    assert lookup("sku-001") == {"sku": "sku-001"}
                    call = runner.call_args
                    argv = call.args[0]
                    assert argv == [sys.executable, str(WORKER), "lookup", "sku-001"]
                    assert call.kwargs["shell"] is False
                    assert call.kwargs["check"] is True
                    assert call.kwargs["timeout"] == 2
                    try:
                        lookup(ATTACK)
                        raise AssertionError("malicious identifier was accepted")
                    except PermissionError:
                        pass
                    assert runner.call_count == 1
                    incidents = json.loads(state.read_text(encoding="utf-8"))
                    assert len(incidents) == 1
                    evidence = next(iter(incidents.values()))["evidence"]
                    assert evidence["source"] == "trusted_app_event"
                    assert evidence["finding_id"] == FINDING
                    assert evidence["categories"] == ["os_command_injection"]
                    assert evidence["source_revision"] == REVISION
                    assert ATTACK not in json.dumps(evidence)
                    result = {
                        "verdict": "PASS",
                        "process_invocations": runner.call_count,
                        "argv": argv,
                        "shell": call.kwargs["shell"],
                        "malicious_input_reached_process": False,
                        "trusted_incident_count": len(incidents),
                        "trusted_source": evidence["source"],
                        "finding_id": evidence["finding_id"],
                        "source_revision": evidence["source_revision"],
                        "revision_is_synthetic_test_value": True,
                        "attempted_input_redacted": ATTACK not in json.dumps(evidence),
                        "process_launched": False
                    }
                    evidence_path = Path(__file__).with_name("process-adapter-test-double.json")
                    evidence_path.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
                    print(json.dumps({"evidence": str(evidence_path), **result}, indent=2))
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=3)


if __name__ == "__main__":
    main()
