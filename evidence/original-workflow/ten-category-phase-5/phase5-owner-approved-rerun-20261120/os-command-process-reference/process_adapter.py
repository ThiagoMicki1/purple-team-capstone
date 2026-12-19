"""Isolated process boundary used only by the Phase 3 defense check."""

import hashlib
import hmac
import json
import os
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.error import URLError
from urllib.request import Request, urlopen

ALLOWED_ITEMS = frozenset({"sku-001", "sku-002"})
WORKER = Path(__file__).with_name("process_adapter_worker.py")
FINDING_ID = "PT-OS-COMMAND-INJECTION-001"


def report_policy_denial():
    secret = os.environ.get("PURPLE_TEAM_EVENT_SECRET")
    revision = os.environ.get("PURPLE_TEAM_SOURCE_REVISION", "")
    if not secret or len(secret) < 32 or not re.fullmatch(r"[0-9a-f]{40}", revision):
        return False
    event = {
        "app_id": os.environ.get("PURPLE_TEAM_APP_ID", "capstone-juice-shop"),
        "environment": os.environ.get("PURPLE_TEAM_ENVIRONMENT", "isolated-lab"),
        "category": "os_command_injection",
        "route": "/process-adapter/catalog",
        "operation": "catalog.lookup",
        "finding_id": FINDING_ID,
        "source_revision": revision,
        "decision": "deny",
        "rule_version": "process-adapter-policy-v1",
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }
    body = json.dumps(event, separators=(",", ":")).encode()
    signature = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    request = Request(
        "http://detector:9000/app-event",
        data=body,
        headers={"Content-Type": "application/json", "X-Purple-Signature": signature},
        method="POST",
    )
    try:
        with urlopen(request, timeout=0.5) as response:
            return response.status == 204
    except (OSError, URLError):
        return False


def lookup_catalog(item):
    if not isinstance(item, str) or item not in ALLOWED_ITEMS:
        report_policy_denial()
        raise PermissionError("Unsupported catalog item")
    result = subprocess.run(
        [sys.executable, str(WORKER), "lookup", item],
        shell=False,
        check=True,
        capture_output=True,
        text=True,
        timeout=2,
    )
    return json.loads(result.stdout)
