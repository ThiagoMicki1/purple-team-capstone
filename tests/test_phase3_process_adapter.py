"""Exercise safe argv handling and a trusted IDS event without launching a process."""

import http.client
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "lab" / "checks"))
sys.path.insert(0, str(ROOT / "lab" / "protection"))
try:
    import fcntl
except ModuleNotFoundError:
    import types
    sys.modules["fcntl"] = types.SimpleNamespace(LOCK_EX=0, flock=lambda *_args: None)

import ids
import process_adapter

FINDING = "PT-OS-COMMAND-INJECTION-001"
POLICY = ("os_command_injection", "/process-adapter/catalog", "catalog.lookup",
          "process-adapter-policy-v1")
SECRET = "phase-three-process-adapter-test-secret-32-bytes"
ATTACK = "sku-001; whoami"


def adapter_revision():
    digest = hashlib.sha1()
    for source in (Path(process_adapter.__file__), process_adapter.WORKER):
        digest.update(source.read_bytes())
        digest.update(b"\0")
    return digest.hexdigest()


REVISION = adapter_revision()


class Response:
    def __init__(self, status):
        self.status = status

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False


class Phase3ProcessAdapterTest(unittest.TestCase):
    def test_safe_argv_denial_and_trusted_redacted_event(self):
        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory) / "incidents.json"
            emitted = []
            with (
                patch.dict(ids.APP_EVENT_POLICY, {FINDING: POLICY}),
                patch.object(ids, "STATE", state),
                patch.object(ids, "APP_ID", "test-app"),
                patch.object(ids, "ENVIRONMENT", "isolated-test"),
                patch.object(ids, "emit", side_effect=emitted.append),
                patch.dict(os.environ, {
                    "PURPLE_TEAM_EVENT_SECRET": SECRET,
                    "PURPLE_TEAM_SOURCE_REVISION": REVISION,
                    "PURPLE_TEAM_APP_ID": "test-app",
                    "PURPLE_TEAM_ENVIRONMENT": "isolated-test",
                }),
            ):
                server = ids.ScoringServer(("127.0.0.1", 0), ids.ScoringHandler)
                server.app_event_secret = SECRET
                thread = threading.Thread(target=server.serve_forever, daemon=True)
                thread.start()
                forwarded = []

                def send_to_local_ids(request, timeout):
                    signature = next(
                        value for name, value in request.header_items()
                        if name.lower() == "x-purple-signature"
                    )
                    connection = http.client.HTTPConnection(*server.server_address, timeout=timeout)
                    try:
                        connection.request("POST", "/app-event", request.data, {
                            "Content-Type": "application/json",
                            "X-Purple-Signature": signature,
                        })
                        response = connection.getresponse()
                        status = response.status
                        response.read()
                    finally:
                        connection.close()
                    forwarded.append(request.data)
                    return Response(status)

                result = json.dumps({"sku": "sku-001", "available": True})
                try:
                    with (
                        patch.object(
                            process_adapter.subprocess,
                            "run",
                            return_value=process_adapter.subprocess.CompletedProcess(
                                args=[], returncode=0, stdout=result, stderr=""
                            ),
                        ) as runner,
                        patch.object(process_adapter, "urlopen", side_effect=send_to_local_ids),
                    ):
                        self.assertEqual(
                            process_adapter.lookup_catalog("sku-001"),
                            {"sku": "sku-001", "available": True},
                        )
                        argv_call = runner.call_args
                        argv = argv_call.args[0]
                        self.assertEqual(argv, [
                            sys.executable, str(process_adapter.WORKER), "lookup", "sku-001"
                        ])
                        self.assertIs(argv_call.kwargs["shell"], False)
                        self.assertTrue(argv_call.kwargs["check"])
                        self.assertEqual(argv_call.kwargs["timeout"], 2)

                        with self.assertRaises(PermissionError):
                            process_adapter.lookup_catalog(ATTACK)

                    self.assertEqual(runner.call_count, 1)
                    self.assertEqual(len(forwarded), 1)
                    incidents = json.loads(state.read_text(encoding="utf-8"))
                    self.assertEqual(len(incidents), 1)
                    evidence = next(iter(incidents.values()))["evidence"]
                    self.assertEqual(evidence["source"], "trusted_app_event")
                    self.assertEqual(evidence["finding_id"], FINDING)
                    self.assertEqual(evidence["categories"], ["os_command_injection"])
                    self.assertEqual(evidence["source_revision"], REVISION)
                    self.assertNotIn(ATTACK, json.dumps(evidence))
                    self.assertEqual(len(emitted), 1)
                finally:
                    server.shutdown()
                    server.server_close()
                    thread.join(timeout=3)

    def test_denial_survives_event_transport_failure(self):
        with (
            patch.object(process_adapter, "urlopen", side_effect=OSError("offline")),
            patch.object(process_adapter.subprocess, "run") as runner,
            patch.dict(os.environ, {
                "PURPLE_TEAM_EVENT_SECRET": SECRET,
                "PURPLE_TEAM_SOURCE_REVISION": REVISION,
            }),
        ):
            with self.assertRaises(PermissionError):
                process_adapter.lookup_catalog(ATTACK)
            runner.assert_not_called()


if __name__ == "__main__":
    unittest.main()
