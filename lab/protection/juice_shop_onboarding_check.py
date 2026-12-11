"""Verify the frozen Juice Shop profile with benign inputs and offline fixtures."""

import hashlib
import hmac
import json
import os
import uuid
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote
from urllib.request import Request, urlopen

from sqli_router_runtime import FrozenSqliRouter
from xss_candidate_runtime import XssCandidate


INPUTS = Path("/profile-inputs.json")
APPROVED_SQLI_FIXTURE = Path("/approved-sqli-fixture.json")
APPROVED_SQLI_VALUE_SHA256 = "824a362b55d17e550c2f0b2c7e503861b45c9296fa805d97d1ab9a0ae546988d"


def encode(value):
    return quote(value, safe="-_.!~*'()", encoding="utf-8", errors="strict")


def target(path, value):
    return path if value is None else f"{path}?q={encode(value)}"


def expected():
    inputs = json.loads(INPUTS.read_text(encoding="utf-8"))
    router, xss = FrozenSqliRouter(), XssCandidate()
    sqli_rows = []
    for name, value in inputs["sqli_live"].items():
        request_target = target("/rest/products/search", value)
        raw_input = value if isinstance(value, str) else ""
        scored, meta = router.score("juice_shop_query", "GET", request_target, "", raw_input)
        sqli_rows.append({"case": name, "target_utf8_bytes": len(request_target.encode("utf-8")),
                          "input_bytes": meta["input_bytes"], "selected_model": meta["selected_model"],
                          "model_version": meta["model_version"], "score": meta.get("score"),
                          "threshold": meta.get("threshold"),
                          "flag": bool(scored["flags"].get("sqli", False))})
    xss_rows = []
    for name, value in inputs["xss_live"].items():
        request_target = target("/search", value)
        result = xss.score("GET", request_target)
        xss_rows.append({"case": name, "target_utf8_bytes": len(request_target.encode("utf-8")),
                         "score": result["score"], "threshold": result["threshold"],
                         "no_score": result["no_score"], "flag": result["flag"]})
    print(json.dumps({"status": "PASS", "sqli": sqli_rows, "xss": xss_rows,
                      "raw_values_written": False}, sort_keys=True))


def post_fixture(profile, request_target, case, value, score, threshold, model_version):
    secret = os.environ.get("PURPLE_TEAM_APP_EVENT_SECRET", "")
    revision = os.environ.get("PURPLE_TEAM_SOURCE_REVISION", "")
    if len(secret) < 32 or len(revision) != 40:
        raise ValueError("temporary signed-scoring configuration is missing")
    event = {"app_id": os.environ["PURPLE_TEAM_APP_ID"],
             "environment": os.environ["PURPLE_TEAM_ENVIRONMENT"],
             "input_profile": profile, "correlation_id": uuid.uuid4().hex,
             "target": request_target, "source_revision": revision,
             "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")}
    body = json.dumps(event, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    signature = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
    request = Request("http://127.0.0.1:9000/offline-score-input", data=body,
                      headers={"Content-Type": "application/json", "X-Purple-Signature": signature},
                      method="POST")
    with urlopen(request, timeout=5) as response:
        if response.status != 204:
            raise AssertionError("offline scorer rejected the approved fixture")
    return {"case": case, "profile": profile, "model_version": model_version,
            "score": score, "threshold": threshold,
            "input_sha256": hashlib.sha256(value.encode("utf-8")).hexdigest(),
            "target_utf8_bytes": len(request_target.encode("utf-8")),
            "correlation_id": event["correlation_id"]}


def incidents():
    inputs = json.loads(INPUTS.read_text(encoding="utf-8"))
    router, xss = FrozenSqliRouter(), XssCandidate()
    sql_positive = None
    for name, value in inputs["offline_sqli_candidates"].items():
        request_target = target("/rest/products/search", value)
        scored, meta = router.score("juice_shop_query", "GET", request_target, "", value)
        if scored["flags"].get("sqli"):
            sql_positive = post_fixture("sqli_search", request_target, name, value,
                                        meta["score"], meta["threshold"], meta["model_version"])
            break
    if sql_positive is None:
        try:
            fixture = json.loads(APPROVED_SQLI_FIXTURE.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
            raise ValueError("approved offline SQLi fixture is unavailable to the isolated scorer") from error
        if not isinstance(fixture, dict) or set(fixture) != {"value"} or not isinstance(fixture["value"], str):
            raise ValueError("approved offline SQLi fixture does not match the expected schema")
        value = fixture["value"]
        value_hash = hashlib.sha256(value.encode("utf-8")).hexdigest()
        if value_hash != APPROVED_SQLI_VALUE_SHA256:
            raise ValueError("approved offline SQLi fixture fingerprint did not match")
        request_target = target("/rest/products/search", value)
        scored, meta = router.score("juice_shop_query", "GET", request_target, "", value)
        if (not scored["flags"].get("sqli")
                or meta.get("model_version") != "sqli-superviz26-char-superviz26-v1-dev"
                or meta.get("selected_model") != "B"):
            raise ValueError("approved offline SQLi fixture did not cross the frozen model B threshold")
        sql_positive = post_fixture("sqli_search", request_target, "approved_frozen_superviz_fixture", value,
                                    meta["score"], meta["threshold"], meta["model_version"])
        sql_positive["fixture_sha256"] = value_hash
    xss_positive = None
    for name, value in inputs["offline_xss_candidates"].items():
        request_target = target("/search", value)
        decision = xss.score("GET", request_target)
        if decision["flag"]:
            xss_positive = post_fixture("xss_search", request_target, name, value,
                                        decision["score"], decision["threshold"], xss.version)
            break
    if xss_positive is None:
        raise ValueError("no harmless offline input produced a real frozen XSS decision")
    print(json.dumps({"status": "PASS_POSTED_TO_ISOLATED_SCORER",
                      "source": "approved_offline_fixture", "sqli": sql_positive, "xss": xss_positive,
                      "raw_values_written": False}, sort_keys=True))


if __name__ == "__main__":
    import sys
    if sys.argv[1:] == ["expected"]:
        expected()
    elif sys.argv[1:] == ["incidents"]:
        incidents()
    else:
        raise SystemExit("usage: juice_shop_onboarding_check.py expected|incidents")
