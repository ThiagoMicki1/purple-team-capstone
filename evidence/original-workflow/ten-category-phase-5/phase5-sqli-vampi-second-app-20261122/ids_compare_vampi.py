"""Temporary VAmPI input-profile receiver for isolated Phase 5 comparison."""
import hashlib
import hmac
import importlib.util
import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import unquote_to_bytes, urlsplit

import joblib
from threadpoolctl import threadpool_limits

APP_ID = "capstone-vampi"
ENVIRONMENT = "isolated-lab"
APP_REVISION = "f16052dce83f05847133ec98f01c5193a41de7d8"
PROFILE = "vampi_username_lookup"
ROUTE = "/users/v1/{username}"
PREFIX = "/users/v1/"
FINGERPRINT = "b6a234a6bab4b2b10c99a1f814a91e92e014c594eec6a2d24bece5c497421804"
NEW_THRESHOLD = 0.35786529154200997
OLD_THRESHOLD = 0.20708153611682614
EVENT_FIELDS = {"app_id", "environment", "input_profile", "correlation_id",
                "target", "decoded_sha256", "source_revision", "timestamp", "selected_model"}


def load_base():
    path = Path("/staging/ids_base.py")
    spec = importlib.util.spec_from_file_location("phase5_base_ids", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def sha(value):
    return hashlib.sha256(value).hexdigest()


def artifact_sha(path):
    with Path(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def candidate_fingerprint(vectorizer, model):
    vocab = sorted(((term, int(index)) for term, index in vectorizer.vocabulary_.items()),
                   key=lambda pair: pair[1])
    digest = hashlib.sha256(json.dumps(vocab, ensure_ascii=False,
                                       separators=(",", ":")).encode("utf-8"))
    import numpy as np
    for name in ("idf_", "coef_", "intercept_", "feature_log_prob_", "class_log_prior_"):
        value = getattr(model, name, None)
        if value is not None:
            digest.update(name.encode())
            digest.update(np.asarray(value).tobytes())
    return digest.hexdigest()


def bounded_value(value):
    return value.encode("utf-8", errors="replace")[:2048].decode("utf-8", errors="ignore")


def decode_target(target):
    parsed = urlsplit(target)
    if parsed.scheme or parsed.netloc or parsed.query or parsed.fragment or not parsed.path.startswith(PREFIX):
        raise ValueError("Input target is outside the VAmPI username profile")
    encoded = parsed.path[len(PREFIX):]
    if "/" in encoded:
        raise ValueError("VAmPI username must be one path segment")
    value = unquote_to_bytes(encoded).decode("utf-8", errors="strict")
    if "/" in value or "\\" in value:
        raise ValueError("Decoded username must remain one path segment")
    return value


def validate_event(body, signature, secret):
    if not secret or len(secret) < 32:
        raise ValueError("Input-event signing is not configured")
    expected = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    if not signature or not hmac.compare_digest(signature, expected):
        raise PermissionError("Invalid input-event signature")
    event = json.loads(body)
    if not isinstance(event, dict) or set(event) != EVENT_FIELDS:
        raise ValueError("Invalid VAmPI event schema")
    if not all(isinstance(event[name], str) for name in EVENT_FIELDS):
        raise ValueError("VAmPI event fields must be strings")
    if (event["app_id"] != APP_ID or event["environment"] != ENVIRONMENT
            or event["input_profile"] != PROFILE or event["source_revision"] != APP_REVISION
            or os.environ.get("PURPLE_TEAM_SOURCE_REVISION") != APP_REVISION
            or event["selected_model"] not in {"both", "old_frozen", "superviz"}
            or not re.fullmatch(r"[0-9a-f]{32}", event["correlation_id"])
            or not re.fullmatch(r"[0-9a-f]{64}", event["decoded_sha256"])):
        raise ValueError("VAmPI input-event scope mismatch")
    if not isinstance(event["target"], str) or len(event["target"].encode("utf-8")) > 8192:
        raise ValueError("Invalid VAmPI target size")
    timestamp = datetime.fromisoformat(event["timestamp"].replace("Z", "+00:00"))
    if timestamp.tzinfo is None or abs((datetime.now(timezone.utc) - timestamp).total_seconds()) > 120:
        raise ValueError("Stale VAmPI input event")
    value = decode_target(event["target"])
    if sha(value.encode("utf-8")) != event["decoded_sha256"]:
        raise ValueError("Decoded username digest mismatch")
    return event, value


def compare(server, event, value):
    detector = server.detector
    old_request = {"method": "GET", "target": event["target"], "body": ""}
    old = detector.score(old_request)
    old_score = old["scores"]["sqli"]
    old_alert = old_score >= OLD_THRESHOLD
    scored_value = bounded_value(value)
    new_score = None
    new_alert = None
    if scored_value:
        positive = list(server.value_model.classes_).index(True)
        new_score = float(server.value_model.predict_proba(
            server.value_vectorizer.transform([scored_value]))[0, positive])
        new_alert = new_score >= NEW_THRESHOLD
    selected = event["selected_model"]
    selected_alert = (old_alert if selected == "old_frozen" else
                      new_alert is True if selected == "superviz" else
                      old_alert or new_alert is True)
    version = (detector.contract["model_version"] if selected == "old_frozen" else
              server.value_contract["model_version"] if selected == "superviz" else
              "old+superviz-comparison")
    result = {"classification": ["sqli"] if selected_alert else [],
              "disposition": "monitor_only", "source": "signed_app_input",
              "reason": "fixed_model_score"}
    record = server.base.event_record(ROUTE, result, version)
    record.update({
        "app_id": APP_ID, "environment": ENVIRONMENT, "route": ROUTE,
        "signal_profile": PROFILE + ("_" + selected if selected != "both" else ""),
        "signal_category": "sqli", "source_revision": APP_REVISION,
        "timestamp": event["timestamp"], "correlation_id": event["correlation_id"],
        "decoded_value_sha256": event["decoded_sha256"],
        "raw_input_recorded": False, "raw_target_recorded": False,
        "comparison": {
            "old_frozen": {
                "model_version": detector.contract["model_version"],
                "model_sha256": detector.contract["files"]["shared.joblib"],
                "vectorizer_sha256": detector.contract["files"]["tfidf.joblib"],
                "threshold": OLD_THRESHOLD, "score": old_score, "alert": old_alert,
                "scored": True, "input_fields": ["method", "target", "body"],
                "body_empty": True,
                "target_bytes_received": len(event["target"].encode("utf-8")),
                "target_bytes_scored": min(len(event["target"].encode("utf-8")), 2048),
            },
            "superviz": {
                "model_version": server.value_contract["model_version"],
                "fingerprint": server.value_contract["model_fingerprint"],
                "model_sha256": server.value_contract["model_sha256"],
                "vectorizer_sha256": server.value_contract["vectorizer_sha256"],
                "threshold": NEW_THRESHOLD, "score": new_score, "alert": new_alert,
                "scored": bool(scored_value), "input_field": "decoded username only",
                "decoded_value_bytes": len(value.encode("utf-8")),
                "input_bytes_scored": len(scored_value.encode("utf-8")),
            },
            "selected_model": selected, "selected_alert": selected_alert,
        },
    })
    incident = None
    if selected_alert:
        server.base.record_scored_incident(record)
        with server.base.incident_store() as incidents:
            match = next((item for item in incidents.values()
                          if item.get("evidence", {}).get("correlation_id") == event["correlation_id"]), None)
        if match is None:
            raise RuntimeError("Model alert did not reach the IDS incident store")
        incident = {"incident_id": match["id"], "status": match["status"],
                    "event": record["event"], "categories": record["categories"],
                    "source": record["source"], "disposition": record["disposition"],
                    "signal_profile": record["signal_profile"],
                    "raw_input_recorded": False, "raw_target_recorded": False}
    return {"status": "PASS", "record": record, "incident": incident}


def make_handler(base):
    class Handler(base.ScoringHandler):
        def do_GET(self):
            self.send_response_only(204 if self.path == "/ready" else 404)
            self.end_headers()

        def do_POST(self):
            if self.path != "/score-input":
                self.send_response_only(404)
                self.end_headers()
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if not 0 < length <= 16384:
                    raise ValueError("Invalid event size")
                event, value = validate_event(self.rfile.read(length),
                                              self.headers.get("X-Purple-Signature"),
                                              self.server.app_event_secret)
                result = compare(self.server, event, value)
            except PermissionError:
                self.send_response_only(403)
                self.end_headers()
                return
            except (ValueError, TypeError, KeyError, json.JSONDecodeError,
                    UnicodeDecodeError, RuntimeError):
                self.send_response_only(400)
                self.end_headers()
                return
            payload = json.dumps(result, separators=(",", ":")).encode("utf-8")
            self.send_response_only(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    return Handler


def main():
    base = load_base()
    detector, _frozen = base.load_detector()
    contract_path = Path("/sqli-candidate/contract.json")
    model_path = Path("/sqli-candidate/model.joblib")
    vectorizer_path = Path("/sqli-candidate/vectorizer.joblib")
    contract = json.loads(contract_path.read_text(encoding="utf-8"))
    from importlib.metadata import version
    if any(version(name) != expected for name, expected in contract["runtime_versions"].items()):
        raise RuntimeError("Candidate runtime version mismatch")
    if (contract["model_fingerprint"] != FINGERPRINT or contract["threshold"] != NEW_THRESHOLD
            or contract["model_sha256"] != artifact_sha(model_path)
            or contract["vectorizer_sha256"] != artifact_sha(vectorizer_path)):
        raise RuntimeError("Frozen Superviz artifact identity mismatch")
    if detector.contract["model_version"] != "v1-17914f353edfc958":
        raise RuntimeError("Frozen baseline version mismatch")
    if detector.contract["thresholds"]["sqli"] != OLD_THRESHOLD:
        raise RuntimeError("Frozen baseline threshold mismatch")
    value_model = joblib.load(model_path)
    value_vectorizer = joblib.load(vectorizer_path)
    if candidate_fingerprint(value_vectorizer, value_model) != FINGERPRINT:
        raise RuntimeError("Frozen Superviz fingerprint mismatch")
    with threadpool_limits(limits=1):
        with base.ScoringServer(("0.0.0.0", 9000), make_handler(base)) as server:
            server.base = base
            server.detector = detector
            server.value_model = value_model
            server.value_vectorizer = value_vectorizer
            server.value_contract = contract
            server.app_event_secret = os.environ.get("PURPLE_TEAM_APP_EVENT_SECRET", "")
            server.serve_forever()


if __name__ == "__main__":
    main()
