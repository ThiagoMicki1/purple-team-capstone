"""Isolated Paperless process-boundary + Capstone IDS observation check.

This is a review artifact. It requires the proposed IDS receiver patch to be
approved and applied to the isolated candidate before it can pass.
"""
import hashlib
import hmac
import http.client
import json
import os
from datetime import datetime, timezone
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import types
from unittest.mock import patch

CAPSTONE = Path(r"C:\p5s20261120\capstone")
PAPERLESS = Path(r"C:\p5s20261120\paperless")
PAPERLESS_SRC = PAPERLESS / "src"
CAPSTONE_REVISION = "244fafd667a43063be9a981ea3bfb7aa1a973a68"
PAPERLESS_REVISION = "4973be8499bc61dc4f791a609d0d31e9ac9ccd41"
EVENT_SECRET = "phase-five-paperless-observation-secret-32-bytes"
FINDING_ID = "PT-OS-COMMAND-INJECTION-002"


class GateMustNotRun:
    APP_FINDINGS = {FINDING_ID}

    def mode(self, _finding_id):
        raise AssertionError("observe events must bypass gate evaluation")


def git_head(path):
    return subprocess.run(
        ["git", "-C", str(path), "rev-parse", "HEAD"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()


if git_head(CAPSTONE) != CAPSTONE_REVISION:
    raise RuntimeError("Capstone candidate revision changed; re-review before running")
if git_head(PAPERLESS) != PAPERLESS_REVISION:
    raise RuntimeError("Paperless reference revision changed; re-review before running")

sys.path.insert(0, str(CAPSTONE / "lab" / "protection"))
sys.path.insert(0, str(PAPERLESS_SRC))

try:
    import fcntl
except ModuleNotFoundError:
    fcntl = types.ModuleType("fcntl")
    fcntl.LOCK_EX = 0
    fcntl.flock = lambda *_args: None
    sys.modules["fcntl"] = fcntl

import ids


def install_package(name, path):
    module = types.ModuleType(name)
    module.__package__ = name
    module.__path__ = [str(path)]
    sys.modules[name] = module


install_package("documents", PAPERLESS_SRC / "documents")
install_package("paperless", PAPERLESS_SRC / "paperless")
install_package("paperless.parsers", PAPERLESS_SRC / "paperless" / "parsers")
registry = types.ModuleType("paperless.parsers.registry")
registry.get_parser_registry = lambda: None
sys.modules[registry.__name__] = registry

import documents.parsers
import documents.utils


def main():
    with tempfile.TemporaryDirectory(prefix="phase5-cmdi-e2e-") as temp:
        root = Path(temp)
        input_path = root / "invoice & echo P5_CMDI_MARKER.pdf"
        output_path = root / "preview & echo P5_CMDI_MARKER.png"
        input_path.write_bytes(b"%PDF-1.4\n")

        captured = {}

        def process_double(**kwargs):
            captured.update(kwargs)
            return subprocess.CompletedProcess(
                args=kwargs["args"], returncode=0, stdout=b"", stderr=b""
            )

        with patch.object(documents.utils, "run", side_effect=process_double):
            documents.parsers.rasterize_pdf_page_to_png(
                input_path, output_path, dpi=72.5
            )

        expected_args = [
            "pdftoppm", "-f", "1", "-l", "1", "-r", "72.5", "-png",
            "-singlefile", "-cropbox", str(input_path), str(output_path.with_suffix("")),
        ]
        assert captured.get("args") == expected_args, captured
        assert isinstance(captured["args"], list)
        assert captured.get("shell", False) is False, captured
        assert not (root / "P5_CMDI_MARKER").exists()

        state = root / "ids-incidents.json"
        emitted = []
        event = {
            "app_id": "paperless-reference",
            "environment": "isolated-test",
            "category": "os_command_injection",
            "route": "/documents/thumbnail",
            "operation": "pdf.thumbnail",
            "finding_id": FINDING_ID,
            "source_revision": PAPERLESS_REVISION,
            "decision": "observe",
            "rule_version": "paperless-process-observation-v1",
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        body = json.dumps(event, separators=(",", ":")).encode()
        signature = hmac.new(EVENT_SECRET.encode(), body, hashlib.sha256).hexdigest()

        with (
            patch.object(ids, "STATE", state),
            patch.object(ids, "APP_ID", "paperless-reference"),
            patch.object(ids, "ENVIRONMENT", "isolated-test"),
            patch.object(ids, "emit", side_effect=emitted.append),
            patch.dict(os.environ, {"PURPLE_TEAM_SOURCE_REVISION": PAPERLESS_REVISION}),
        ):
            server = ids.ScoringServer(("127.0.0.1", 0), ids.ScoringHandler)
            server.app_event_secret = EVENT_SECRET
            server.gate = GateMustNotRun()
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                connection = http.client.HTTPConnection(*server.server_address, timeout=3)
                try:
                    connection.request("POST", "/app-event", body, {
                        "Content-Type": "application/json",
                        "X-Purple-Signature": signature,
                    })
                    response = connection.getresponse()
                    status = response.status
                    response.read()
                finally:
                    connection.close()

                incidents = json.loads(state.read_text(encoding="utf-8"))
                assert status == 204, status
                assert len(incidents) == 1, incidents
                evidence = next(iter(incidents.values()))["evidence"]
                assert evidence["source"] == "trusted_app_event", evidence
                assert evidence["finding_id"] == FINDING_ID, evidence
                assert evidence["reason"] == "process_input_observed", evidence
                assert evidence["enforcement_outcome"] == "forwarded", evidence
                assert evidence["gate_mode"] == "ids", evidence
                assert evidence["source_revision"] == PAPERLESS_REVISION, evidence
                assert emitted == [evidence], emitted
                assert "P5_CMDI_MARKER" not in json.dumps(incidents)
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=3)

        print(json.dumps({
            "paperless_revision": PAPERLESS_REVISION,
            "capstone_revision": CAPSTONE_REVISION,
            "safe_argv_list": True,
            "shell_enabled": False,
            "test_double_used": True,
            "trusted_observation_stored": True,
            "incident_forwarded_not_denied": True,
            "payload_marker_redacted": True,
            "external_network_used": False,
        }, sort_keys=True))


if __name__ == "__main__":
    main()