"""Send an inert validation summary through the real frozen IDS scorer."""

import json
import os
import sys
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid5, NAMESPACE_URL

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "lab" / "protection"))
sys.path.insert(0, str(ROOT / "scripts"))
from ddos_flow import FrozenDdosModel, sign_summary
from ddos_flow_benchmark import load_partition


def send(event, url, secret):
    body, signature = sign_summary(event, secret)
    request = urllib.request.Request(url, data=body,
        headers={"Content-Type": "application/json", "X-Purple-Signature": signature}, method="POST")
    with urllib.request.urlopen(request, timeout=3) as response:
        return response.status, json.loads(response.read(4096))


def run(staging_dir, bundle, kind, url="http://127.0.0.1:9001/flow-summary"):
    secret = os.environ.get("PURPLE_TEAM_DDOS_HMAC_SECRET", "").encode("utf-8")
    if len(secret) < 32:
        raise ValueError("Set a fresh per-run PURPLE_TEAM_DDOS_HMAC_SECRET")
    data = load_partition(Path(staging_dir) / "validation-inputs.jsonl")
    model = FrozenDdosModel(bundle)
    candidates = []
    for row in data["rows"]:
        if kind == "positive" and row["label"] == 1:
            decision = model.score(row["summary"])
            if decision["alert"]:
                candidates.append((decision["score"], row["summary"]))
        if kind == "benign" and row["label"] == 0 and row["scenario"] == "ordinary":
            decision = model.score(row["summary"])
            if not decision["alert"]:
                candidates.append((decision["score"], row["summary"]))
    if not candidates:
        raise ValueError(f"No frozen {kind} validation example is available for the demonstration")
    score, summary = (max(candidates, key=lambda item: item[0]) if kind == "positive"
                      else min(candidates, key=lambda item: item[0]))
    event = {"schema_version": 1, "app_id": "capstone-ddos-recorder",
             "environment": "isolated-ddos-lab", "service_id": "capstone-ddos-recorder",
             "route": "/ddos-recorder/targeted",
             "window_id": uuid5(NAMESPACE_URL, f"capstone-ddos-demo:{kind}").hex,
             "issued_at": datetime.now(timezone.utc).isoformat(),
             "window_seconds": 10, "summary": summary}
    status, response = send(event, url, secret)
    output = {"http_status": status, "decision": response["decision"],
              "incident_action": response["incident_action"],
              "score": response["score"], "threshold": response["threshold"],
              "model_version": response["model_version"],
              "disposition": response["disposition"], "input_values_serialized": False}
    print(json.dumps(output, sort_keys=True))
    return output


if __name__ == "__main__":
    if len(sys.argv) != 4 or sys.argv[3] not in ("positive", "benign"):
        raise SystemExit("usage: python -B lab/ddos_flow/demo.py STAGING_DIR BUNDLE positive|benign")
    run(sys.argv[1], sys.argv[2], sys.argv[3])
