import hashlib
import importlib.util
import json
import os
import sys
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

import joblib
from threadpoolctl import threadpool_limits


def load_base():
    spec = importlib.util.spec_from_file_location("phase5_base_ids", "/staging/ids_base.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def artifact_hash(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def candidate_fingerprint(vectorizer, model):
    vocab = sorted(((term, int(index)) for term, index in vectorizer.vocabulary_.items()),
                   key=lambda item: item[1])
    h = hashlib.sha256(json.dumps(
        vocab, ensure_ascii=False, separators=(",", ":")).encode())
    for name in ("idf_", "coef_", "intercept_", "feature_log_prob_", "class_log_prior_"):
        value = getattr(model, name, None)
        if value is not None:
            import numpy as np
            h.update(name.encode())
            h.update(np.asarray(value).tobytes())
    return h.hexdigest()


def bounded_value(value):
    return value.encode("utf-8", errors="replace")[:2048].decode("utf-8", errors="ignore")


def comparison_record(server, event):
    params = parse_qsl(urlsplit(event["target"]).query, keep_blank_values=True,
                       strict_parsing=True, max_num_fields=1)
    value = params[0][1]
    old_score = server.detector.score({
        "method": "GET", "target": event["target"], "body": ""
    })
    old_alert = bool(old_score["flags"]["sqli"])
    value_present = bool(value)
    new_alert = None
    value_bytes = 0
    if value_present:
        bounded = bounded_value(value)
        value_bytes = len(bounded.encode("utf-8"))
        positive = list(server.value_model.classes_).index(True)
        new_score = float(server.value_model.predict_proba(
            server.value_vectorizer.transform([bounded]))[0, positive])
        new_alert = new_score >= server.value_contract["threshold"]
    either = old_alert or (new_alert is True)
    overlap = ("both" if old_alert and new_alert is True else
               "old_only" if old_alert else "new_only" if new_alert is True else "neither")
    result = {
        "classification": ["sqli"] if either else [],
        "disposition": "monitor_only",
        "source": "signed_app_input",
        "reason": "model_score",
    }
    record = server.base.event_record(
        "/rest/products/search", result, server.detector.contract["model_version"])
    record.update({
        "source": "signed_app_input",
        "signal_profile": event["input_profile"],
        "signal_category": "sqli",
        "source_revision": event["source_revision"],
        "timestamp": event["timestamp"],
        "correlation_id": event["correlation_id"],
        "comparison": {
            "old_frozen": {
                "model_version": server.detector.contract["model_version"],
                "threshold": server.detector.contract["thresholds"]["sqli"],
                "scored": True,
                "alert": old_alert,
                "input_fields": ["method=GET", "target=decoded search re-encoded as q", "body=empty"],
            },
            "input_only": {
                "model_fingerprint": server.value_contract["model_fingerprint"],
                "threshold": server.value_contract["threshold"],
                "scored": value_present,
                "alert": new_alert,
                "input_value_bytes": value_bytes,
                "input_field": "decoded q value only",
            },
            "either": {"alert": either, "missing_value_fallback": not value_present},
            "overlap": overlap,
        },
        "raw_target_recorded": False,
    })
    if os.environ.get("PURPLE_TEAM_IDS_VERIFY_HANDOFF") == "true" and value_present:
        record["handoff_digest"] = hashlib.sha256(bounded_value(value).encode("utf-8")).hexdigest()
    return record


class ComparisonHandler:
    def do_POST(self):
        if self.path != "/score-input":
            return self._base_handler.do_POST(self)
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 < length <= 4096:
                raise ValueError("Invalid event size")
            event = self.server.base.validate_score_input(
                self.rfile.read(length), self.headers.get("X-Purple-Signature"),
                self.server.app_event_secret)
        except PermissionError:
            self.send_response_only(403)
            self.end_headers()
            return
        except (ValueError, TypeError, KeyError, json.JSONDecodeError, UnicodeDecodeError):
            self.send_response_only(400)
            self.end_headers()
            return
        record = comparison_record(self.server, event)
        if record["categories"]:
            self.server.base.record_scored_incident(record)
        self.server.base.emit(record)
        self.send_response_only(204)
        self.end_headers()

    def do_GET(self):
        if self.path != "/score":
            return self._base_handler.do_GET(self)
        if self.headers.get("X-Purple-Route") == "/ready":
            self.send_response_only(204)
            self.end_headers()
            return
        route = self.headers.get("X-Purple-Route")
        if route not in self.server.routes:
            self.send_response_only(404)
            self.end_headers()
            return
        scored = self.server.detector.score({"method": "GET", "target": route, "body": ""})
        old_alert = bool(scored["flags"]["sqli"])
        result = {
            "classification": ["sqli"] if old_alert else [],
            "disposition": "monitor_only",
            "source": "route_only_mirror",
            "reason": "query_value_not_forwarded_to_legacy_mirror",
        }
        record = self.server.base.event_record(route, result, self.server.detector.contract["model_version"])
        record.update({
            "source": "route_only_mirror",
            "comparison": {
                "old_frozen": {"scored": True, "alert": old_alert},
                "input_only": {"scored": False, "alert": None},
                "either": {"alert": old_alert, "missing_value_fallback": True},
                "overlap": "old_only" if old_alert else "neither",
            },
            "raw_target_recorded": False,
        })
        if old_alert:
            with self.server.base.incident_store() as incidents:
                if not any(row["evidence"] == record and row["status"] != "closed"
                           for row in incidents.values()):
                    ident = self.server.base.uuid4().hex
                    incidents[ident] = {
                        "id": ident, "status": "open", "history": [], "evidence": record
                    }
                    self.server.base.save_json(self.server.base.STATE, incidents)
        self.server.base.emit(record)
        self.send_response_only(204)
        self.end_headers()


def make_handler(base):
    class Handler(ComparisonHandler, base.ScoringHandler):
        pass
    Handler._base_handler = base.ScoringHandler
    return Handler


def main():
    base = load_base()
    detector, _frozen = base.load_detector()
    contract_path = Path("/sqli-candidate/contract.json")
    model_path = Path("/sqli-candidate/model.joblib")
    vectorizer_path = Path("/sqli-candidate/vectorizer.joblib")
    contract = json.loads(contract_path.read_text(encoding="utf-8"))
    from importlib.metadata import version
    assert all(version(name) == expected for name, expected in contract["runtime_versions"].items())
    assert contract["model_fingerprint"] == "b6a234a6bab4b2b10c99a1f814a91e92e014c594eec6a2d24bece5c497421804"
    assert contract["threshold"] == 0.35786529154200997
    assert artifact_hash(model_path) == contract["model_sha256"]
    assert artifact_hash(vectorizer_path) == contract["vectorizer_sha256"]
    value_model = joblib.load(model_path)
    value_vectorizer = joblib.load(vectorizer_path)
    assert candidate_fingerprint(value_vectorizer, value_model) == contract["model_fingerprint"]
    assert detector.contract["thresholds"]["sqli"] == 0.20708153611682614
    with threadpool_limits(limits=1):
        with base.ScoringServer(("0.0.0.0", 9000), make_handler(base)) as server:
            server.base = base
            server.detector = detector
            server.value_contract = contract
            server.value_model = value_model
            server.value_vectorizer = value_vectorizer
            server.app_event_secret = os.environ.get("PURPLE_TEAM_APP_EVENT_SECRET", "")
            server.routes = base.configured_routes()
            server.serve_forever()


if __name__ == "__main__":
    main()
