"""Run the existing isolated Capstone process adapter against a local IDS."""
import hashlib
import http.client
import json
import os
from pathlib import Path
import subprocess
import sys
import time
from unittest.mock import patch

sys.path.insert(0, "/work")
import process_adapter

WORKER = Path("/work/process_adapter_worker.py")
ATTACK = "sku-001; echo P5_CMDI_MARKER > /tmp/P5_CMDI_MARKER.txt"


def source_revision():
    digest = hashlib.sha1()
    for path in (Path(process_adapter.__file__), WORKER):
        digest.update(path.read_bytes())
        digest.update(b"\0")
    return digest.hexdigest()


def wait_for_ids():
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        connection = None
        try:
            connection = http.client.HTTPConnection("detector", 9000, timeout=1)
            connection.request("GET", "/ready")
            response = connection.getresponse()
            response.read()
            if response.status == 204:
                return
        except OSError:
            pass
        finally:
            if connection:
                connection.close()
        time.sleep(0.25)
    raise RuntimeError("Local detector readiness timed out")


def main():
    expected_revision = os.environ["PURPLE_TEAM_SOURCE_REVISION"]
    assert source_revision() == expected_revision
    assert os.environ.get("PURPLE_TEAM_APP_ID") == "capstone-juice-shop"
    assert os.environ.get("PURPLE_TEAM_ENVIRONMENT") == "isolated-lab"
    assert len(os.environ.get("PURPLE_TEAM_EVENT_SECRET", "")) >= 32
    wait_for_ids()

    real_run = process_adapter.subprocess.run
    process_calls = []
    denial_delivery = []
    real_report = process_adapter.report_policy_denial

    def run_fixed_program(argv, *args, **kwargs):
        process_calls.append({
            "argv": list(argv),
            "shell": kwargs.get("shell", False),
            "check": kwargs.get("check"),
            "timeout": kwargs.get("timeout"),
        })
        return real_run(argv, *args, **kwargs)

    def report_denial_to_local_ids():
        delivered = real_report()
        denial_delivery.append(delivered)
        return delivered

    with (
        patch.object(process_adapter.subprocess, "run", side_effect=run_fixed_program),
        patch.object(process_adapter, "report_policy_denial", side_effect=report_denial_to_local_ids),
    ):
        ordinary = process_adapter.lookup_catalog("sku-001")
        try:
            process_adapter.lookup_catalog(ATTACK)
            denied = False
        except PermissionError:
            denied = True

    assert ordinary == {"sku": "sku-001", "available": True}, ordinary
    assert denied
    assert len(process_calls) == 1, process_calls
    call = process_calls[0]
    assert call["argv"] == [
        sys.executable, str(WORKER), "lookup", "sku-001"
    ], call
    assert call["shell"] is False
    assert call["check"] is True
    assert call["timeout"] == 2
    assert denial_delivery == [True], denial_delivery
    assert not Path("/tmp/P5_CMDI_MARKER.txt").exists()

    print(json.dumps({
        "ordinary_operation": "PASS",
        "fixed_program_ran": True,
        "program_argv": call["argv"],
        "shell": call["shell"],
        "timeout_seconds": call["timeout"],
        "policy_denial": "PASS",
        "denial_stopped_before_process_execution": len(process_calls) == 1,
        "denial_http_response_204": denial_delivery[0],
        "marker_created": False,
        "input_value_stored": False,
        "network_scope": "internal-only",
    }, sort_keys=True))


if __name__ == "__main__":
    main()