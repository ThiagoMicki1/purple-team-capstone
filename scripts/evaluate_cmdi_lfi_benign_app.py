"""Score a redacted aggregate of ordinary pinned-app requests and check safe auth/basket flows."""

import http.client
import json
import os
import secrets
import sys
import time
import uuid
from pathlib import Path
from time import perf_counter_ns

import numpy as np
from threadpoolctl import threadpool_limits


PROJECT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT / "scripts"))

from offline_cmdi_lfi_detector import Detector, FAMILIES, request_text, sha256
from train_detectors import write_json


LOCAL = Path(os.environ["LOCALAPPDATA"]) / "CapstoneCmdiLfiExtension"
CAPTURE = LOCAL / "app-benign-captures" / "phase4-20261203.json"
BUNDLE = LOCAL / "models" / "frozen-v2" / "separate"
REPORT = PROJECT / "evidence" / "cmdi-lfi-extension" / "phase-4-app-behavior-rerun-01.json"
EXPECTED_CAPTURE_SHA256 = "37040150cf16c0da9f263cc309f717a0a06794bb85b6cad11d88484f22fc3a0e"
EXPECTED_IMAGE = "sha256:547bd3fef4a6d7e25e131da68f454e6dc4a59d281f8793df6853e6796c9bbf58"
EXPECTED_REVISION = "36870cbbdfe7864698e1adf644c7bf772f67ebb7"
EXPECTED_FLOWS = {"storefront", "catalog", "search", "product_detail", "product_reviews"}


def request(method, path, body=None, headers=None):
    connection = http.client.HTTPConnection("127.0.0.1", 8080, timeout=10)
    try:
        connection.request(method, path, body, headers or {})
        response = connection.getresponse()
        return response.status, response.read()
    finally:
        connection.close()


def post_json(path, value):
    body = json.dumps(value).encode("utf-8")
    status, content = request("POST", path, body, {"Content-Type": "application/json"})
    return status, json.loads(content) if content else {}


def ordinary_auth_basket():
    email = "phase4-cmdi-" + uuid.uuid4().hex + "@juice-sh.op"
    password = "phase4-cmdi-" + secrets.token_urlsafe(24)
    registered, _ = post_json("/api/Users", {"email": email, "password": password})
    login, result = post_json("/rest/user/login", {"email": email, "password": password})
    token = result.get("authentication", {}).get("token")
    if not token:
        return {"register_status": registered, "login_status": login,
                "whoami_status": None, "basket_status": None, "passed": False}
    auth_headers = {"Cookie": "token=" + token, "Authorization": "Bearer " + token}
    whoami_status, user_body = request("GET", "/rest/user/whoami", headers=auth_headers)
    user = json.loads(user_body).get("user", {}) if whoami_status == 200 else {}
    user_id = user.get("id")
    basket_status = None
    if isinstance(user_id, int):
        basket_status, _ = request("GET", f"/rest/basket/{user_id}", headers=auth_headers)
    passed = registered == 201 and login == 200 and whoami_status == 200 and basket_status == 200
    return {"register_status": registered, "login_status": login,
            "whoami_status": whoami_status, "basket_status": basket_status,
            "synthetic_credentials_recorded": False, "passed": passed}


def main():
    if REPORT.exists():
        raise FileExistsError(f"Preserving existing app behavior report: {REPORT}")
    if sha256(CAPTURE) != EXPECTED_CAPTURE_SHA256:
        raise ValueError("Ordinary app capture differs from the saved collector digest")
    data = json.loads(CAPTURE.read_text(encoding="utf-8"))
    rows = data.get("rows", [])
    flows = {row.get("flow") for row in rows}
    groups = {row.get("group") for row in rows}
    if (data.get("image") != EXPECTED_IMAGE or data.get("revision") != EXPECTED_REVISION
            or len(rows) < 100 or len(groups) < 20 or flows != EXPECTED_FLOWS
            or any(row.get("label") != "benign" or row.get("method") != "GET"
                   or row.get("body") != "" for row in rows)):
        raise ValueError("Ordinary app suite did not match the predeclared benign capture")

    detector = Detector(BUNDLE)
    by_flow = {flow: {"requests": 0, "flagged": {family: 0 for family in FAMILIES},
                      "max_score": {family: 0.0 for family in FAMILIES}}
                for flow in sorted(flows)}
    scores_by_family = {family: [] for family in FAMILIES}
    elapsed = []
    with threadpool_limits(limits=1):
        for row in rows:
            request_input = {key: row[key] for key in ("method", "target", "body")}
            started = perf_counter_ns()
            scored = detector.score(request_input)
            elapsed.append((perf_counter_ns() - started) / 1e6)
            bucket = by_flow[row["flow"]]
            bucket["requests"] += 1
            for family in FAMILIES:
                score = scored["scores"][family]
                scores_by_family[family].append(score)
                bucket["flagged"][family] += int(scored["flags"][family])
                bucket["max_score"][family] = max(bucket["max_score"][family], score)

    auth_basket = ordinary_auth_basket()
    app_ids = {"image": data["image"], "source_revision": data["revision"]}
    semantic_flows = {
        "browsing": by_flow["storefront"]["requests"] + by_flow["catalog"]["requests"],
        "search": by_flow["search"]["requests"],
        "product_detail_or_reviews": (by_flow["product_detail"]["requests"]
                                       + by_flow["product_reviews"]["requests"]),
        "sign_in": int(auth_basket["login_status"] == 200),
        "basket_inspection": int(auth_basket["basket_status"] == 200),
    }
    report = {
        "schema_version": 1,
        "evaluation_set": "benign-only ordinary pinned-app capture",
        "capture_sha256": EXPECTED_CAPTURE_SHA256,
        "capture_rows": len(rows),
        "profile_capture_session_groups": len(groups),
        "ordinary_use_session_groups": len(groups) + 1,
        "flows": by_flow,
        "semantic_flows": semantic_flows,
        "app": app_ids,
        "app_proxy": "http://127.0.0.1:8080; pinned app origin has no host-published port",
        "ordinary_auth_basket_control": auth_basket,
        "model_version": detector.contract["model_version"],
        "thresholds": detector.contract["thresholds"],
        "eligible_profile": {"fields": ["method", "target", "body"],
                              "scored_requests": len(rows), "zero_flags_required": True},
        "family_scores": {family: {
            "flagged": sum(value >= detector.contract["thresholds"][family]
                            for value in scores_by_family[family]),
            "eligible_benign_denominator": len(rows),
            "mean_score": float(np.mean(scores_by_family[family])),
            "max_score": float(np.max(scores_by_family[family])),
        } for family in FAMILIES},
        "inference_latency_ms": {"calls": len(elapsed), "p50": float(np.percentile(elapsed, 50)),
                                 "p95": float(np.percentile(elapsed, 95))},
        "ordinary_flows_passed": all(row["requests"] > 0 for row in by_flow.values())
                                 and auth_basket["passed"],
        "zero_model_flags": all(count == 0 for entry in by_flow.values()
                                 for count in entry["flagged"].values()),
        "positive_app_metrics": "unmeasured; this suite contains only benign app traffic",
        "gate_activation": "not performed; separate authorization required",
    }
    report["ordinary_gate_controls_passed"] = (
        report["ordinary_flows_passed"] and report["zero_model_flags"]
    )
    write_json(REPORT, report)
    print(json.dumps({"report": str(REPORT), "capture_rows": len(rows),
                      "session_groups": report["ordinary_use_session_groups"],
                      "flows": semantic_flows,
                      "auth_basket": auth_basket,
                      "family_scores": report["family_scores"],
                      "ordinary_gate_controls_passed": report["ordinary_gate_controls_passed"]},
                     indent=2))


if __name__ == "__main__":
    main()
