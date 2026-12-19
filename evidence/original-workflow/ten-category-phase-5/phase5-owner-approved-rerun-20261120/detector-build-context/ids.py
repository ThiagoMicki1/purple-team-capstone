"""Score allowlisted reads from the lab proxy and retain redacted incidents."""

import fcntl
import hashlib
import hmac
import json
import os
import re
import sys
from contextlib import contextmanager
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from importlib import import_module
from pathlib import Path
from uuid import uuid4
from urllib.parse import parse_qsl, urlsplit

from threadpoolctl import threadpool_limits

from runtime import APP_ID, ENVIRONMENT, RESPONSE, advance_incident, load_detector, save_json


STATE = Path("/state/ids-incidents.json")
ROUTES = {"/", "/api/Products", "/rest/products/search", "/api/Products/1",
          "/rest/products/1/reviews"}
ROUTE = re.compile(r"/[A-Za-z0-9._~/-]*")
APP_EVENT_POLICY = {
    "PT-PATH-TRAVERSAL-001": ("path_traversal", "/ftp/:file", "file.read", "juice-shop-policy-v1"),
    "PT-BAC-001": ("broken_access_control", "/rest/basket/:id", "basket.read", "juice-shop-policy-v1"),
    "PT-CSRF-001": ("csrf", "/profile", "profile.update", "juice-shop-policy-v2"),
    "PT-CSRF-002": ("csrf", "/profile/image/file", "profile.image_file_upload", "juice-shop-policy-v3"),
    "PT-CSRF-003": ("csrf", "/profile/image/url", "profile.image_url_upload", "juice-shop-policy-v3"),
    "PT-CSRF-004": ("csrf", "/dataerasure", "privacy.erase_request", "juice-shop-policy-v3"),
    "PT-OS-COMMAND-INJECTION-001": (
        "os_command_injection", "/process-adapter/catalog", "catalog.lookup", "process-adapter-policy-v1"),
    "PT-SSRF-001": ("ssrf", "/profile/image/url", "profile.image_url_fetch", "juice-shop-policy-v1"),
    "PT-UPLOAD-001": ("unsafe_file_upload", "/rest/memories", "memory.image_upload", "juice-shop-policy-v1"),
    "PT-UPLOAD-002": ("unsafe_file_upload", "/profile/image/file", "profile.image_file_upload", "juice-shop-policy-v1"),
    "PT-UPLOAD-003": ("unsafe_file_upload", "/file-upload", "legacy.upload_reject", "juice-shop-policy-v1"),
    "PT-LOGIN-RATE-001": ("login_abuse", "/rest/user/login", "auth.login_rate_limit", "juice-shop-policy-v1"),
    "PT-UNSAFE-DESERIALIZATION-001": (
        "unsafe_deserialization", "/file-upload", "deserialize.reject", "juice-shop-policy-v2"),
}
APP_EVENT_OBSERVATION_POLICY = {
    "PT-OS-COMMAND-INJECTION-002": (
        "os_command_injection", "/documents/thumbnail", "pdf.thumbnail", "paperless-process-observation-v1"),
}
APP_EVENT_FIELDS = {"app_id", "environment", "category", "route", "operation", "finding_id",
                    "source_revision", "decision", "rule_version", "timestamp"}
SCORE_INPUT_FIELDS = {"app_id", "environment", "input_profile", "correlation_id", "target", "source_revision", "timestamp"}
SCORE_INPUT_PROFILES = {
    "sqli_search": ("sqli", "/rest/products/search", "PT-SQLI-001", "/rest/products/search"),
    "xss_search": ("xss", "/#/search", "PT-XSS-001", "/search"),
}


def configured_routes():
    raw = os.environ.get("PURPLE_TEAM_IDS_ROUTES")
    if raw is None:
        return ROUTES
    routes = json.loads(raw)
    if (not isinstance(routes, list) or not routes or any(
            not isinstance(route, str) or not ROUTE.fullmatch(route) or "//" in route
            or "." in route.split("/") or ".." in route.split("/") for route in routes)):
        raise ValueError("IDS routes must be a non-empty list of fixed local paths")
    return set(routes)


@contextmanager
def incident_store():
    with STATE.with_suffix(".lock").open("a") as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        incidents = json.loads(STATE.read_text(encoding="utf-8")) if STATE.exists() else {}
        yield incidents


def emit(event):
    print(json.dumps(event, separators=(",", ":")), flush=True)


def validate_app_event(body, signature, secret):
    if not secret or len(secret) < 32:
        raise ValueError("App-event signing is not configured")
    expected = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    if not signature or not hmac.compare_digest(signature, expected):
        raise PermissionError("Invalid app-event signature")
    event = json.loads(body)
    if not isinstance(event, dict) or set(event) != APP_EVENT_FIELDS:
        raise ValueError("Invalid app-event schema")
    finding_id = event.get("finding_id")
    policy = APP_EVENT_POLICY.get(finding_id)
    observation_policy = APP_EVENT_OBSERVATION_POLICY.get(finding_id)
    if policy is None and observation_policy is None:
        raise ValueError("Unknown app-event finding")
    category, route, operation, rule_version = policy or observation_policy
    expected_decision = "deny" if policy else "observe"
    source_revision = event.get("source_revision")
    expected_revision = os.environ.get("PURPLE_TEAM_SOURCE_REVISION")
    if (event.get("app_id") != APP_ID or event.get("environment") != ENVIRONMENT
            or (event.get("category"), event.get("route"), event.get("operation")) !=
            (category, route, operation) or event.get("decision") != expected_decision
            or event.get("rule_version") != rule_version
            or not isinstance(source_revision, str) or not re.fullmatch(r"[0-9a-f]{40}", source_revision)
            or (expected_revision and source_revision != expected_revision)
            or not isinstance(event.get("timestamp"), str)):
        raise ValueError("App-event scope or policy mismatch")
    timestamp = datetime.fromisoformat(event["timestamp"].replace("Z", "+00:00"))
    if timestamp.tzinfo is None or abs((datetime.now(timezone.utc) - timestamp).total_seconds()) > 120:
        raise ValueError("Stale app event")
    return event


def validate_score_input(body, signature, secret):
    if not secret or len(secret) < 32:
        raise ValueError("Score-input signing is not configured")
    expected = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    if not signature or not hmac.compare_digest(signature, expected):
        raise PermissionError("Invalid score-input signature")
    event = json.loads(body)
    if not isinstance(event, dict) or set(event) != SCORE_INPUT_FIELDS:
        raise ValueError("Invalid score-input schema")
    profile = SCORE_INPUT_PROFILES.get(event.get("input_profile"))
    target = event.get("target")
    if profile is None or not isinstance(target, str) or not target or len(target.encode("utf-8")) > 2048:
        raise ValueError("Invalid score-input profile or target")
    parsed = urlsplit(target)
    parameters = parse_qsl(parsed.query, keep_blank_values=True, strict_parsing=True, max_num_fields=1)
    if (parsed.scheme or parsed.netloc or parsed.fragment or parsed.path != profile[3]
            or len(parameters) != 1 or parameters[0][0] != "q"):
        raise ValueError("Score-input target does not match its profile")
    source_revision = event.get("source_revision")
    correlation_id = event.get("correlation_id")
    expected_revision = os.environ.get("PURPLE_TEAM_SOURCE_REVISION")
    if (event.get("app_id") != APP_ID or event.get("environment") != ENVIRONMENT
            or not isinstance(source_revision, str) or not re.fullmatch(r"[0-9a-f]{40}", source_revision)
            or not isinstance(correlation_id, str) or not re.fullmatch(r"[0-9a-f]{32}", correlation_id)
            or (expected_revision and source_revision != expected_revision)
            or not isinstance(event.get("timestamp"), str)):
        raise ValueError("Score-input scope mismatch")
    timestamp = datetime.fromisoformat(event["timestamp"].replace("Z", "+00:00"))
    if timestamp.tzinfo is None or abs((datetime.now(timezone.utc) - timestamp).total_seconds()) > 120:
        raise ValueError("Stale score input")
    return event


def record_app_incident(event):
    with incident_store() as incidents:
        active = next((row for row in incidents.values() if row["status"] != "closed"
                       and row["evidence"].get("source") == "trusted_app_event"
                       and row["evidence"].get("finding_id") == event["finding_id"]), None)
        if active:
            active["occurrences"] = active.get("occurrences", 1) + 1
            active["last_seen"] = event["timestamp"]
            active["evidence"] = event
        else:
            ident = uuid4().hex
            incidents[ident] = {"id": ident, "status": "open", "history": [],
                                "evidence": event, "occurrences": 1, "last_seen": event["timestamp"]}
        save_json(STATE, incidents)


def record_scored_incident(event):
    with incident_store() as incidents:
        active = next((row for row in incidents.values() if row["status"] != "closed"
                       and row["evidence"].get("source") == "signed_app_input"
                       and row["evidence"].get("signal_profile") == event["signal_profile"]), None)
        if active:
            active["occurrences"] = active.get("occurrences", 1) + 1
            active["last_seen"] = event["timestamp"]
            active["evidence"] = event
        else:
            ident = uuid4().hex
            incidents[ident] = {"id": ident, "status": "open", "history": [],
                                "evidence": event, "occurrences": 1, "last_seen": event["timestamp"]}
        save_json(STATE, incidents)


def event_record(route, result, model_version):
    return {"event": "detector_alert" if result["classification"] else "decision",
            "app_id": APP_ID, "environment": ENVIRONMENT, "route": route,
            "model_version": model_version, "categories": result["classification"],
            "finding_id": result.get("finding_id"), "rule_version": result.get("rule_version"),
            "enforcement_outcome": result["disposition"], **result}


class ScoringServer(HTTPServer):
    def handle_error(self, request, client_address):
        emit({"event": "detector_error", "app_id": APP_ID, "environment": ENVIRONMENT,
              "categories": [], "model_version": None, "finding_id": None,
              "rule_version": None, "enforcement_outcome": "forwarded"})


class ScoringHandler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def do_POST(self):
        if self.path not in ("/app-event", "/score-input"):
            self.send_response_only(404)
            self.end_headers()
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            limit = 4096 if self.path == "/score-input" else 2048
            if not 0 < length <= limit:
                raise ValueError("Invalid event size")
            body = self.rfile.read(length)
            signature = self.headers.get("X-Purple-Signature")
            if self.path == "/score-input":
                event = validate_score_input(body, signature, self.server.app_event_secret)
                category, route, finding_id, _target_path = SCORE_INPUT_PROFILES[event["input_profile"]]
                scored = self.server.detector.score({"method": "GET", "target": event["target"], "body": ""})
                classification = [category] if scored["flags"].get(category) else []
                result = {"classification": classification, "scores": scored["scores"],
                          "finding_id": finding_id, "rule_version": None,
                          "disposition": "monitor_only", "source": "signed_app_input", "reason": "model_score"}
                record = event_record(route, result, self.server.detector.contract["model_version"])
                record.update({"signal_profile": event["input_profile"], "signal_category": category,
                               "source_revision": event["source_revision"], "timestamp": event["timestamp"],
                               "correlation_id": event["correlation_id"]})
                if classification:
                    record_scored_incident(record)
                emit(record)
                self.send_response_only(204)
                self.end_headers()
                return
            event = validate_app_event(body, signature, self.server.app_event_secret)
        except PermissionError:
            self.send_response_only(403)
            self.end_headers()
            return
        except (ValueError, TypeError, KeyError, json.JSONDecodeError, UnicodeDecodeError):
            self.send_response_only(400)
            self.end_headers()
            return
        observed = event["decision"] == "observe"
        gate = getattr(self.server, "gate", None)
        gate_mode = (gate.mode(event["finding_id"])
                     if not observed and gate and event["finding_id"] in gate.APP_FINDINGS else "ids")
        record = {"event": "detector_alert", "app_id": APP_ID, "environment": ENVIRONMENT,
                  "route": event["route"], "model_version": None, "categories": [event["category"]],
                  "finding_id": event["finding_id"], "rule_version": event["rule_version"],
                  "enforcement_outcome": ("forwarded" if observed else
                                           "gate_and_app_denied" if gate_mode == "active" else "app_denied"),
                  "source": "trusted_app_event",
                  "reason": "process_input_observed" if observed else "application_policy_denied",
                  "operation": event["operation"], "source_revision": event["source_revision"],
                  "gate_mode": gate_mode, "timestamp": event["timestamp"]}
        record_app_incident(record)
        emit(record)
        self.send_response_only(403 if not observed and gate_mode == "active" else 204)
        self.end_headers()

    def do_GET(self):
        if self.path == "/ready":
            self.send_response_only(204)
            self.end_headers()
            return
        route = self.headers.get("X-Purple-Route")
        gate = self.server.gate
        gate_route = gate and route in gate.ROUTES
        if not ((self.path == "/score" and (route in self.server.routes or gate_route))
                or (self.path == "/gate" and gate_route)):
            self.send_response_only(404)
            self.end_headers()
            return
        detector = self.server.detector
        scored = detector.score({"method": "GET", "target": route, "body": ""})
        inert = self.server.inert and route == self.server.inert_route
        result = {"classification": ["sqli"] if inert else
                  [family for family, flag in scored["flags"].items() if flag],
                  "disposition": "monitor_only", "source": "inert_test" if inert else "offline_model"}
        if gate_route:
            result = gate.evaluate(route, scored, self.path == "/gate")
        event = event_record(route, result, detector.contract["model_version"])
        if result["classification"]:
            with incident_store() as incidents:
                if not any(row["evidence"] == event and row["status"] != "closed"
                           for row in incidents.values()):
                    ident = uuid4().hex
                    incidents[ident] = {"id": ident, "status": "open", "history": [], "evidence": event}
                    save_json(STATE, incidents)
        emit(event)
        self.send_response_only(403 if result["disposition"] == "blocked" else 204)
        self.end_headers()


def main(command, args):
    if command == "gate" and args:
        import_module("gate").operate(args[0], args[1:])
        return
    if command in ("serve", "serve-inert", "serve-gate-lab") and not args:
        with threadpool_limits(limits=1):
            detector, _ = load_detector()
            with ScoringServer(("0.0.0.0", 9000), ScoringHandler) as server:
                server.detector = detector
                server.app_event_secret = os.environ.get("PURPLE_TEAM_APP_EVENT_SECRET", "")
                server.inert = command == "serve-inert"
                server.routes = configured_routes()
                server.inert_route = os.environ.get("PURPLE_TEAM_IDS_INERT_ROUTE") or "/rest/products/search"
                if server.inert and server.inert_route not in server.routes:
                    raise ValueError("The controlled IDS route must be allowlisted")
                server.gate = import_module("gate") if command == "serve-gate-lab" else None
                server.serve_forever()
        return
    with incident_store() as incidents:
        if command == "list" and not args:
            print(json.dumps(list(incidents.values()), sort_keys=True))
        elif command in RESPONSE and len(args) == 1 and args[0] in incidents:
            incident = incidents[args[0]]
            advance_incident(incident, command)
            save_json(STATE, incidents)
            print(json.dumps(incident, sort_keys=True))
        else:
            raise ValueError("Use list, or acknowledge, investigate, document, close with an incident ID")


if __name__ == "__main__":
    try:
        main(sys.argv[1], sys.argv[2:])
    except ValueError as error:
        sys.exit(str(error))
